// SPDX-License-Identifier: Apache-2.0
//! An attempt's Ed25519 key is created after spawn, while the child is gated.
//! Only the observer's kernel-stop path can consume the armed signing key.
use super::{Attempt, ProofOwner, TaskIdentity};
use anyhow::{ensure, Context, Result};
use attester::gcp_snp::{read_snp_report, shielded_quote};
use execution_proof_contract::{
    bootstrap::{verify_bootstrap_challenge, BootstrapChallenge, VerifiedTenantIntent},
    execution::ExecutionRecord,
    gcp_bootstrap::{GcpBootstrapBinding, GCP_BOOTSTRAP_BINDING_PURPOSE, GCP_BOOTSTRAP_VERSION},
    gcp_snp::{
        session::{BootstrapCapture, BootstrapReceipt, ExecutionCapture, Trust},
        shielded_quote_nonce,
        wire::{fixed_hex, Evidence},
        ReportContext,
    },
    Signed,
};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use sha2::{Digest, Sha384};
use std::{convert::TryInto, num::NonZeroU64, sync::Arc};

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

struct Scope {
    project_number: NonZeroU64,
    zone: String,
    instance_id: NonZeroU64,
    intent: [u8; 48],
    intermediate: Vec<u8>,
}
impl Scope {
    fn context(&self, nonce: [u8; 32]) -> ReportContext<'_> {
        ReportContext {
            project_number: self.project_number,
            zone: &self.zone,
            instance_id: self.instance_id,
            intent_sha384: self.intent,
            nonce,
        }
    }
    fn collect(&self, data: [u8; 64]) -> Result<Evidence> {
        let raw = read_snp_report(data)?;
        let quoted = shielded_quote(shielded_quote_nonce(&data, &raw.report, &raw.event_log))?;
        Ok(Evidence {
            report: raw.report.to_vec(),
            vcek_der: raw.vcek_der,
            ak_der: quoted.ak_der,
            ak_intermediate_der: self.intermediate.clone(),
            quote: quoted.quote,
            signature: quoted.signature,
            event_log: raw.event_log,
        })
    }
}

/// Local state between the possession proof and the authenticated receipt.
pub struct PendingRecorder {
    gate: Option<tokio::sync::watch::Sender<Option<execution_proof_contract::ValidityWindow>>>,
    attempt: Arc<Attempt>,
    key: Ed25519KeyPair,
    scope: Scope,
    authority: [u8; 32],
    capture: BootstrapCapture,
    challenge: BootstrapChallenge,
    key_release_delivery_sha384: Option<String>,
}

/// Trusted launch inputs and public endorsement material for one prepared task.
pub struct BootstrapInputs<'a> {
    pub trust: &'a Trust,
    pub intent: &'a VerifiedTenantIntent,
    pub challenge: &'a Signed<BootstrapChallenge>,
    pub boot_id: &'a str,
    pub keywrap_sha384: String,
    pub key_release_delivery_sha384: Option<String>,
    pub ak_intermediate: Vec<u8>,
    pub now: u64,
}

impl crate::final_task_runtime::FinalTaskRuntime {
    /// Begin after Create has armed the task and before Start releases its gate.
    pub fn snp_bootstrap(&self, cid: &str, inputs: BootstrapInputs<'_>) -> Result<PendingRecorder> {
        let attempt = self.attempt(cid)?;
        let BootstrapInputs {
            trust,
            intent,
            challenge,
            boot_id,
            keywrap_sha384,
            key_release_delivery_sha384,
            ak_intermediate,
            now,
        } = inputs;
        let c = &challenge.statement;
        let tenant = intent.statement();
        ensure!(
            c.intent_sha384 == intent.digest_sha384()
                && key_release_delivery_sha384.is_some() == trust.key_release.is_some()
                && c.producer_profile_sha384 == trust.digest()?
                && c.boot_profile_sha384 == tenant.profile_sha384
                && c.authority == tenant.authority
                && c.tenant == tenant.tenant
                && c.audience == tenant.audience
                && c.workload_id == tenant.workload_id
                && c.attempt_id == tenant.attempt_id
                && c.validity.not_before >= tenant.validity.not_before
                && c.validity.expires <= tenant.validity.expires,
            "SNP challenge scope mismatch"
        );
        verify_bootstrap_challenge(
            &serde_json::to_vec(challenge)?,
            &trust.authority_public_key,
            c,
            now,
        )?;
        ensure!(
            (1..=16384).contains(&ak_intermediate.len()),
            "Shielded intermediate size"
        );
        let state = attempt.snapshot();
        ensure!(
            state.armed && !state.observed && !state.terminal && state.failure.is_none(),
            "SNP task is not armed"
        );
        {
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
                state.snp.is_none() && bound.matches_snp_launch(tenant),
                "SNP intent differs from the prepared launch"
            );
        }
        let scope = Scope {
            project_number: trust.platform.project_number,
            zone: trust.platform.zone.clone(),
            instance_id: trust.platform.instance_id,
            intent: fixed_hex(intent.digest_sha384())?,
            intermediate: ak_intermediate,
        };
        let random = SystemRandom::new();
        let encoded = Ed25519KeyPair::generate_pkcs8(&random)
            .map_err(|_| anyhow::anyhow!("recorder key generation"))?;
        let key = Ed25519KeyPair::from_pkcs8(encoded.as_ref())
            .map_err(|_| anyhow::anyhow!("initialize recorder key"))?;
        let mut boot_nonce = [0; 32];
        random
            .fill(&mut boot_nonce)
            .map_err(|_| anyhow::anyhow!("boot nonce generation"))?;
        let public = key.public_key().as_ref().try_into()?;
        let binding = GcpBootstrapBinding {
            version: GCP_BOOTSTRAP_VERSION,
            purpose: GCP_BOOTSTRAP_BINDING_PURPOSE.into(),
            challenge_sha384: c.digest_sha384()?,
            boot_binding_sha384: c.producer_profile_sha384.clone(),
            boot_id: boot_id.to_owned(),
            boot_nonce_hex: hex(&boot_nonce),
            recorder_key_sha384: hex(&Sha384::digest(public)),
            keywrap_key_sha384: keywrap_sha384,
        };
        let data = scope
            .context(fixed_hex(&c.nonce_hex)?)
            .bootstrap_report_data(&binding)?;
        let mut capture = BootstrapCapture {
            binding,
            recorder_public_key: public,
            possession_signature: String::new(),
            evidence: scope.collect(data)?,
        };
        capture.possession_signature = hex(key.sign(&capture.possession_bytes()?).as_ref());
        Ok(PendingRecorder {
            gate: self.snp_gate().cloned(),
            attempt,
            key,
            scope,
            authority: trust.authority_public_key,
            capture,
            challenge: c.clone(),
            key_release_delivery_sha384,
        })
    }
    /// Hardware I/O runs after detach. The returned signature was made at the stop.
    pub fn snp_execution(&self, cid: &str) -> Result<ExecutionCapture> {
        let record = self
            .captured_record(cid)?
            .context("SNP kernel capture missing")?;
        let signed = record.snp.as_ref().context("SNP signed capture missing")?;
        let record = ExecutionRecord::decode(record.canonical_bytes())?;
        let evidence = signed.scope.collect(signed.report_data)?;
        Ok(ExecutionCapture {
            record,
            capture_signature: signed.signature.clone(),
            evidence,
        })
    }
}
impl PendingRecorder {
    pub fn capture(&self) -> &BootstrapCapture {
        &self.capture
    }
    pub fn accept(self, signed: &Signed<BootstrapReceipt>, now: u64) -> Result<()> {
        BootstrapReceipt::verify(signed, &self.authority)?;
        let r = &signed.statement;
        self.challenge.validity.check_at(now)?;
        self.challenge.validity.check_at(r.appraised_at)?;
        let report_id: [u8; 32] = self
            .capture
            .evidence
            .report
            .get(0x140..0x160)
            .context("missing REPORT_ID")?
            .try_into()?;
        ensure!(
            r.appraised_at <= now
                && r.challenge_sha384 == self.challenge.digest_sha384()?
                && r.report_id == report_id
                && r.recorder_public_key == self.capture.recorder_public_key
                && r.bootstrap_context_sha384 == self.capture.context(&report_id)?
                && r.key_release_delivery_sha384 == self.key_release_delivery_sha384
                && r.execution_nonce != [0; 32],
            "receipt does not match local bootstrap"
        );
        let mut state = self
            .attempt
            .entry
            .proof
            .as_ref()
            .context("missing final task owner")?
            .lock()
            .map_err(|_| anyhow::anyhow!("task state poisoned"))?;
        let snapshot = self.attempt.snapshot();
        ensure!(
            snapshot.armed
                && !snapshot.observed
                && !snapshot.terminal
                && snapshot.failure.is_none()
                && matches!(state.owner, Some(ProofOwner::Bound(_)))
                && state.record.is_none()
                && state.snp.is_none(),
            "task cannot accept an SNP receipt"
        );
        state.snp = Some(ArmedRecorder {
            key: self.key,
            scope: self.scope,
            receipt: r.clone(),
        });
        if let Some(gate) = self.gate {
            gate.send_replace(Some(self.challenge.validity));
        }
        Ok(())
    }
}
pub(super) struct ArmedRecorder {
    key: Ed25519KeyPair,
    scope: Scope,
    receipt: BootstrapReceipt,
}
pub(super) struct SignedStop {
    scope: Scope,
    report_data: [u8; 64],
    signature: String,
}
impl ArmedRecorder {
    pub(super) fn sign(self, record: &ExecutionRecord, task: &TaskIdentity) -> Result<SignedStop> {
        ensure!(
            record.task.container_id == task.container_id
                && record.task.generation == task.generation
                && record.task.pid == task.pid as u32,
            "recorder task identity mismatch"
        );
        let r = &self.receipt;
        let report_data = self
            .scope
            .context(r.execution_nonce)
            .execution_report_data(&r.bootstrap_context_sha384, &r.recorder_public_key, record)?;
        let signature = hex(self
            .key
            .sign(&ExecutionCapture::signing_bytes(record, r)?)
            .as_ref());
        Ok(SignedStop {
            scope: self.scope,
            report_data,
            signature,
        })
    }
}
