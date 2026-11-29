// SPDX-License-Identifier: Apache-2.0
//! SNP bootstrap and execution publication on the finalized custody channel.
use super::*;
use crate::exec_observer::snp_recorder::BootstrapInputs;
use execution_proof_contract::{
    admission::snp::Authorization,
    bootstrap::VerifiedTenantIntent,
    gcp_snp::{
        session::{BootstrapReceipt, HardwarePack},
        PROFILE,
    },
    Signed,
};
use execution_proof_handoff::gcp_snp_startup::{
    measured_boot_id, Launch, RolePolicy, Session, ARGUMENT,
};

fn now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

pub(crate) fn entrypoint() -> Result<()> {
    protect_process()?;
    ensure!(
        std::env::args_os().skip(1).eq([OsString::from(ARGUMENT)])
            && unsafe { libc::getpid() } != 1,
        "SNP role requires its preparation owner"
    );
    let role = startup::load_embedded(Role::Kata)?;
    let policy = RolePolicy::load(&role)?;
    let boot_id = measured_boot_id()?;
    // SAFETY: this single-threaded role owns the descriptors reserved by spawn_role.
    let capsule = unsafe { startup::take_inherited_capsule()? };
    let bytes = startup::read_sealed_public(
        &capsule,
        execution_proof_contract::gcp_startup::MAX_CAPSULE_BYTES,
    )?;
    let launch: Launch = serde_json::from_slice(&bytes)?;
    let (intent, admission) = launch.authenticate(&role, &policy, now()?)?;
    let rootfs = policy.rootfs(
        &role,
        launch.session.key_release.as_ref().map(|e| &e.delivery),
    )?;
    let spec = parse_spec(
        &launch.effective_spec,
        &intent.statement().effective_launch_sha384,
    )?;
    let channel =
        unsafe { StartupBoundChannel::accept_inherited(role.expected_startup(), STARTUP_TIME)? };
    capctl::prctl::set_subreaper(true)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let deadline = Instant::now() + ROLE_TIME;
            let factory = ReceiverFactory::new(1)?;
            let receiver =
                factory.begin_snp(channel, admission, spec, receiver_limits(), rootfs)?;
            let (lease, mut channel) = finalize_custody(receiver, deadline).await?;
            let pod_admission = lease.snp_authorization().cloned();
            let tasks = FinalTaskRuntime::with_snp_protected_export()?;
            let cid = launch.container_id;
            tasks.stage(&cid, lease)?;
            let mut observer = OwnedObserver::new()?;
            let result = serve_role(
                role.sandbox_gateway_enabled(),
                &tasks,
                &observer,
                &cid,
                publish(
                    &tasks,
                    &cid,
                    &mut channel,
                    deadline,
                    launch.session,
                    intent,
                    boot_id,
                    pod_admission,
                ),
            )
            .await;
            let end = observer.begin_shutdown();
            let cleanup = tokio::time::timeout_at(end.into(), tasks.remove(&cid)).await;
            observer.finish()?;
            cleanup.context("SNP task cleanup deadline")??;
            ensure!(factory.active() == 0, "receiver lease cleanup incomplete");
            result
        })
}

pub(crate) fn parse_spec(bytes: &[u8], digest: &str) -> Result<BoundEffectiveSpec> {
    parse_spec_with_syscalls(bytes, digest, &["execveat", "exit_group", "read", "write"])
}

fn stop_requested(channel: &mut StartupBoundChannel) -> Result<bool> {
    let Some(packet) = channel.try_receive_bound(FdExpectation::None)? else {
        return Ok(false);
    };
    let (bytes, _) = packet.into_parts();
    ensure!(
        Publication::decode(&bytes)?.kind == PublicationKind::Stop,
        "unexpected SNP control frame"
    );
    Ok(true)
}

async fn export<T: serde::Serialize>(
    channel: &mut StartupBoundChannel,
    value: &T,
    deadline: Instant,
) -> Result<()> {
    let (header, file) = Publication::export(&serde_json::to_vec(value)?)?;
    send(channel, &header, Some(&file), deadline).await
}

async fn wait_for_stop(channel: &mut StartupBoundChannel, deadline: Instant) -> Result<()> {
    loop {
        ensure!(Instant::now() < deadline, "SNP publication deadline");
        if stop_requested(channel)? {
            return Ok(());
        }
        tokio::time::sleep(POLL).await;
    }
}

async fn unproven(channel: &mut StartupBoundChannel, deadline: Instant) -> Result<()> {
    send(
        channel,
        &Publication::control(PublicationKind::Unproven)?,
        None,
        deadline,
    )
    .await?;
    wait_for_stop(channel, deadline).await
}

pub(crate) async fn publish(
    tasks: &FinalTaskRuntime,
    cid: &str,
    channel: &mut StartupBoundChannel,
    deadline: Instant,
    session: Session,
    intent: VerifiedTenantIntent,
    boot_id: String,
    pod_admission: Option<Signed<Authorization>>,
) -> Result<()> {
    send(
        channel,
        &Publication::control(PublicationKind::Ready)?,
        None,
        deadline,
    )
    .await?;
    loop {
        ensure!(Instant::now() < deadline, "SNP create deadline");
        if stop_requested(channel)? {
            return Ok(());
        }
        if tasks.gcp_proof_unavailable(cid)? {
            return unproven(channel, deadline).await;
        }
        if tasks.attempt(cid).is_ok_and(|a| a.snapshot().armed) {
            break;
        }
        tokio::time::sleep(POLL).await;
    }
    let runtime = tasks.clone();
    let id = cid.to_owned();
    let (pending, signed_intent, challenge, key_release) =
        tokio::task::spawn_blocking(move || -> Result<_> {
            let pending = runtime.snp_bootstrap(
                &id,
                BootstrapInputs {
                    trust: &session.trust,
                    intent: &intent,
                    challenge: &session.challenge,
                    boot_id: &boot_id,
                    keywrap_sha384: session.keywrap_sha384,
                    key_release_delivery_sha384: session
                        .key_release
                        .as_ref()
                        .map(|evidence| evidence.delivery.statement.digest_sha384())
                        .transpose()?,
                    ak_intermediate: session.ak_intermediate_der,
                    now: now()?,
                },
            )?;
            Ok((
                pending,
                session.signed_intent,
                session.challenge,
                session.key_release,
            ))
        })
        .await??;
    export(channel, pending.capture(), deadline).await?;
    let receipt: Signed<BootstrapReceipt> = loop {
        ensure!(Instant::now() < deadline, "SNP bootstrap receipt deadline");
        if tasks.gcp_proof_unavailable(cid)? {
            return unproven(channel, deadline).await;
        }
        if let Some(packet) = channel.try_receive_bound(FdExpectation::Optional)? {
            let (wire, descriptor) = packet.into_parts();
            let header = Publication::decode(&wire)?;
            if header.kind == PublicationKind::Stop && descriptor.is_none() {
                return Ok(());
            }
            let file = File::from(descriptor.context("missing SNP receipt descriptor")?);
            ensure!(file.metadata()?.len() <= 16384, "oversize SNP receipt");
            break serde_json::from_slice(&header.read_export(&file)?)?;
        }
        tokio::time::sleep(POLL).await;
    };
    let bootstrap = pending.capture().clone();
    pending.accept(&receipt, now()?)?;
    loop {
        ensure!(Instant::now() < deadline, "SNP capture deadline");
        if stop_requested(channel)? {
            return Ok(());
        }
        if tasks.captured_record(cid)?.is_some() {
            break;
        }
        if tasks.gcp_proof_unavailable(cid)? {
            return unproven(channel, deadline).await;
        }
        tokio::time::sleep(POLL).await;
    }
    let runtime = tasks.clone();
    let id = cid.to_owned();
    let execution = tokio::task::spawn_blocking(move || runtime.snp_execution(&id)).await??;
    export(
        channel,
        &HardwarePack {
            profile: PROFILE.into(),
            signed_intent,
            challenge,
            bootstrap,
            receipt,
            execution,
            key_release,
            pod_admission,
        },
        deadline,
    )
    .await?;
    wait_for_stop(channel, deadline).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interactive_snp_allowlist_is_scoped_to_the_snp_role() {
        let candidate = crate::gcp_sandbox_projection::tests::candidate();
        let mut value: serde_json::Value = serde_json::from_slice(candidate.raw_bytes()).unwrap();
        let rules = value
            .pointer_mut("/linux/seccomp/syscalls")
            .unwrap()
            .as_array_mut()
            .unwrap();
        rules.push(serde_json::json!({"names":["read"],"action":"SCMP_ACT_ALLOW"}));
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(parse_spec(&bytes, &hash(&bytes)).is_ok());
        assert!(parse_effective_spec(&bytes, &hash(&bytes)).is_err());
    }
}
