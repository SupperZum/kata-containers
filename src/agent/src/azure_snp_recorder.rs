// SPDX-License-Identifier: Apache-2.0
//! Recorder registration for the Azure SNP vTPM profile.

use super::{Attempt, ProofOwner};
use anyhow::{ensure, Context, Result};
use execution_proof_contract::{
    azure_snp::{
        bootstrap_report_data, verify_challenge, BootstrapCapture, BootstrapReceipt,
        ExecutionCapture,
    },
    bootstrap::{BootstrapChallenge, VerifiedTenantIntent},
    execution::ExecutionRecord,
    Signed,
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use std::{
    convert::TryInto,
    sync::{Mutex, OnceLock},
};

pub(super) struct Recorder {
    // Retained with the attempt. No public API returns or serializes the key.
    key: Mutex<Option<Ed25519KeyPair>>,
    challenge: BootstrapChallenge,
    authority_public_key: [u8; 32],
    receipt: OnceLock<BootstrapReceipt>,
    capture: BootstrapCapture,
}

pub struct BootstrapInputs<'a> {
    pub authority_public_key: &'a [u8; 32],
    pub expected_producer_sha384: &'a str,
    pub intent: &'a VerifiedTenantIntent,
    pub challenge: &'a Signed<BootstrapChallenge>,
    pub now: u64,
}

fn ensure_armed(attempt: &Attempt) -> Result<()> {
    let snapshot = attempt.snapshot();
    ensure!(
        snapshot.armed && !snapshot.observed && !snapshot.terminal && snapshot.failure.is_none(),
        "Azure SNP task is not armed"
    );
    Ok(())
}

impl crate::final_task_runtime::FinalTaskRuntime {
    /// Called by a trusted runner after Create while the child is held.
    /// The request has no recorder public key field.
    pub async fn azure_snp_bootstrap(
        &self,
        cid: &str,
        inputs: BootstrapInputs<'_>,
    ) -> Result<BootstrapCapture> {
        ensure!(
            self.azure_snp_bootstrap_enabled(),
            "Azure SNP recorder is disabled"
        );
        verify_challenge(
            inputs.challenge,
            inputs.authority_public_key,
            inputs.intent,
            inputs.expected_producer_sha384,
            inputs.now,
        )?;
        let challenge = &inputs.challenge.statement;
        let attempt = self.attempt(cid)?;
        ensure_armed(&attempt)?;
        let recorder = {
            let state = attempt
                .entry
                .proof
                .as_ref()
                .context("missing final task owner")?
                .lock()
                .map_err(|_| anyhow::anyhow!("task state poisoned"))?;
            let Some(ProofOwner::Bound(bound)) = &state.owner else {
                anyhow::bail!("task has no bound execution lease");
            };
            ensure!(
                bound.matches_azure_snp_intent(inputs.intent.statement()),
                "Azure SNP intent differs from the prepared launch"
            );
            state.azure_snp.clone()
        };
        let registered = recorder
            .get_or_try_init(|| async {
                let encoded = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                    .map_err(|_| anyhow::anyhow!("generate recorder key"))?;
                let key = Ed25519KeyPair::from_pkcs8(encoded.as_ref())
                    .map_err(|_| anyhow::anyhow!("initialize recorder key"))?;
                let public = key.public_key().as_ref().try_into()?;
                let data = bootstrap_report_data(challenge, &public)?;
                let evidence = tokio::task::spawn_blocking(move || {
                    attester::az_snp_vtpm::execution_evidence_with_maa(&data)
                })
                .await??;
                let mut capture = BootstrapCapture {
                    recorder_public_key: public,
                    evidence_json: serde_json::to_string(&evidence)?,
                    possession_signature: String::new(),
                };
                capture.possession_signature = key
                    .sign(&capture.signing_bytes(challenge)?)
                    .as_ref()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                Ok::<_, anyhow::Error>(Recorder {
                    key: Mutex::new(Some(key)),
                    challenge: challenge.clone(),
                    authority_public_key: *inputs.authority_public_key,
                    receipt: OnceLock::new(),
                    capture,
                })
            })
            .await?;
        ensure_armed(&attempt)?;
        ensure!(
            registered.challenge == *challenge
                && registered.authority_public_key == *inputs.authority_public_key,
            "recorder already belongs to another challenge"
        );
        Ok(registered.capture.clone())
    }

    pub fn accept_azure_snp_receipt(
        &self,
        cid: &str,
        signed: &Signed<BootstrapReceipt>,
        now: u64,
    ) -> Result<()> {
        ensure!(
            self.azure_snp_bootstrap_enabled(),
            "Azure SNP recorder is disabled"
        );
        let attempt = self.attempt(cid)?;
        ensure_armed(&attempt)?;
        let recorder = attempt.azure_snp_recorder()?;
        let recorder = recorder.get().context("Azure SNP recorder missing")?;
        let receipt = &signed.statement;
        BootstrapReceipt::verify(signed, &recorder.authority_public_key)?;
        recorder.challenge.validity.check_at(now)?;
        ensure!(
            receipt.appraised_at <= now
                && *receipt
                    == BootstrapReceipt::new(
                        &recorder.challenge,
                        &recorder.capture,
                        receipt.report_id,
                        receipt.appraised_at,
                    )?,
            "receipt does not match the local recorder"
        );
        let accepted = recorder.receipt.get_or_init(|| receipt.clone());
        ensure!(
            accepted == receipt,
            "Azure SNP recorder already has a different receipt"
        );
        Ok(())
    }

    pub async fn azure_snp_execution(&self, cid: &str) -> Result<ExecutionCapture> {
        let record = self
            .captured_record(cid)?
            .context("missing Azure SNP kernel record")?;
        let signed = record
            .azure_snp
            .as_ref()
            .context("missing Azure SNP signed kernel record")?;
        let execution = ExecutionRecord::decode(record.canonical_bytes())?;
        let data = signed.report_data;
        let evidence = tokio::task::spawn_blocking(move || {
            attester::az_snp_vtpm::execution_evidence_with_maa(&data)
        })
        .await??;
        Ok(ExecutionCapture {
            record: execution,
            record_signature: signed.signature.clone(),
            evidence_json: serde_json::to_string(&evidence)?,
        })
    }
}

impl Attempt {
    fn azure_snp_recorder(&self) -> Result<std::sync::Arc<tokio::sync::OnceCell<Recorder>>> {
        let state = self
            .entry
            .proof
            .as_ref()
            .context("missing final task owner")?
            .lock()
            .map_err(|_| anyhow::anyhow!("task state poisoned"))?;
        Ok(state.azure_snp.clone())
    }

    #[cfg(feature = "azure-snp-proof-startup")]
    pub(crate) async fn wait_azure_snp_ready(&self) -> Result<()> {
        let recorder = self.azure_snp_recorder()?;
        loop {
            let status = self.snapshot();
            ensure!(
                !status.terminal && status.failure.is_none(),
                "Azure SNP task ended during Create"
            );
            if recorder
                .get()
                .is_some_and(|value| value.receipt.get().is_some())
            {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs();
                return self.check_azure_snp_ready(now);
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }

    pub(crate) fn check_azure_snp_ready(&self, now: u64) -> Result<()> {
        let recorder = self.azure_snp_recorder()?;
        let recorder = recorder.get().context("Azure SNP recorder pending")?;
        recorder
            .receipt
            .get()
            .context("Azure SNP receipt pending")?;
        Ok(recorder.challenge.validity.check_at(now)?)
    }
}

pub(super) struct SignedStop {
    report_data: [u8; 48],
    signature: String,
}

impl Recorder {
    /// Called only by the owner of the final-task kernel exec stop.
    pub(super) fn sign(&self, record: &ExecutionRecord) -> Result<SignedStop> {
        let receipt = self.receipt.get().context("Azure SNP receipt pending")?;
        let key = self
            .key
            .lock()
            .map_err(|_| anyhow::anyhow!("recorder key poisoned"))?
            .take()
            .context("recorder key already consumed")?;
        let signature: String = key
            .sign(&ExecutionCapture::signing_bytes(receipt, record)?)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(SignedStop {
            report_data: ExecutionCapture::report_data(receipt, record, &signature)?,
            signature,
        })
    }
}

#[cfg(all(test, feature = "azure-snp-proof-startup"))]
mod tests {
    use super::*;
    use crate::final_task_runtime::FinalTaskRuntime;
    use execution_proof_contract::{
        bootstrap::{BOOTSTRAP_VERSION, CHALLENGE_PURPOSE},
        ValidityWindow,
    };

    fn signed(authority: &Ed25519KeyPair, statement: BootstrapReceipt) -> Signed<BootstrapReceipt> {
        let bytes = statement.signing_bytes().unwrap();
        Signed {
            signature: authority
                .sign(&bytes)
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            statement,
        }
    }

    #[tokio::test]
    async fn foreign_or_expired_receipt_cannot_release_and_retries_keep_one_receipt() {
        let (runtime, _input) = FinalTaskRuntime::with_azure_snp_bootstrap()
            .unwrap()
            .with_output_fixture("app");
        let attempt = runtime.attempt("app").unwrap();
        attempt.arm_fixture();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(attempt.check_azure_snp_ready(now).is_err());
        let authority = Ed25519KeyPair::from_seed_unchecked(&[31; 32]).unwrap();
        let key = Ed25519KeyPair::from_seed_unchecked(&[37; 32]).unwrap();
        let capture = BootstrapCapture {
            recorder_public_key: key.public_key().as_ref().try_into().unwrap(),
            evidence_json: "{}".into(),
            possession_signature: String::new(),
        };
        let challenge = BootstrapChallenge {
            version: BOOTSTRAP_VERSION,
            purpose: CHALLENGE_PURPOSE.into(),
            audience: "test".into(),
            authority: "test-authority".into(),
            tenant: "test-tenant".into(),
            workload_id: "test-workload".into(),
            attempt_id: "test-attempt".into(),
            challenge_id: "test-challenge".into(),
            nonce_hex: "11".repeat(32),
            intent_sha384: "22".repeat(48),
            boot_profile_sha384: "33".repeat(48),
            producer_profile_sha384: "44".repeat(48),
            validity: ValidityWindow {
                not_before: now,
                expires: now + 60,
            },
        };
        let receipt = BootstrapReceipt::new(&challenge, &capture, [13; 32], now).unwrap();
        let valid = signed(&authority, receipt.clone());
        let wrong = signed(
            &authority,
            BootstrapReceipt {
                challenge_sha384: "55".repeat(48),
                ..receipt.clone()
            },
        );
        attempt
            .azure_snp_recorder()
            .unwrap()
            .set(Recorder {
                key: Mutex::new(Some(key)),
                challenge,
                authority_public_key: authority.public_key().as_ref().try_into().unwrap(),
                capture,
                receipt: OnceLock::new(),
            })
            .ok()
            .unwrap();
        assert!(runtime
            .accept_azure_snp_receipt("app", &wrong, now)
            .is_err());
        assert!(runtime
            .accept_azure_snp_receipt("app", &valid, now + 60)
            .is_err());
        assert!(attempt.check_azure_snp_ready(now).is_err());
        runtime
            .accept_azure_snp_receipt("app", &valid, now)
            .unwrap();
        runtime
            .accept_azure_snp_receipt("app", &valid, now)
            .unwrap();
        runtime
            .finish_azure_snp_create("app", 1_000_000_000)
            .await
            .unwrap();
        assert!(attempt.check_azure_snp_ready(now + 60).is_err());
        let different = signed(
            &authority,
            BootstrapReceipt {
                report_id: [17; 32],
                ..receipt
            },
        );
        assert!(runtime
            .accept_azure_snp_receipt("app", &different, now)
            .is_err());
        runtime.remove("app").await.unwrap();
        assert!(runtime.record("app").unwrap().is_none());
    }
}
