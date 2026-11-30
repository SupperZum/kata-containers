// SPDX-License-Identifier: Apache-2.0
//! Measured Azure SNP Kata role over the private custody channel.
use super::*;
use crate::exec_observer::azure_snp_recorder::BootstrapInputs;
use execution_proof_contract::{
    azure_snp::{BootstrapReceipt, HardwarePack, PROFILE},
    bootstrap::VerifiedTenantIntent,
    Signed,
};
use execution_proof_handoff::azure_snp_startup::{Launch, ARGUMENT};

pub(crate) fn entrypoint() -> Result<()> {
    protect_process()?;
    ensure!(
        std::env::args_os().skip(1).eq([OsString::from(ARGUMENT)])
            && unsafe { libc::getpid() } != 1,
        "Azure SNP role requires its preparation owner"
    );
    let role = startup::load_embedded(Role::Kata)?;
    // The startup role owns these descriptors before it opens any service.
    let capsule = unsafe { startup::take_inherited_capsule()? };
    let bytes = startup::read_sealed_public(
        &capsule,
        execution_proof_contract::gcp_startup::MAX_CAPSULE_BYTES,
    )?;
    let launch: Launch = serde_json::from_slice(&bytes)?;
    let (intent, admission, policy) = launch.authenticate(&role, now()?)?;
    let rootfs = policy.rootfs(&role, None)?;
    let spec = parse_spec_with_syscalls(
        &launch.effective_spec,
        &intent.statement().effective_launch_sha384,
        &["execveat", "exit_group", "read", "write"],
    )?;
    let channel =
        unsafe { StartupBoundChannel::accept_inherited(role.expected_startup(), STARTUP_TIME)? };
    capctl::prctl::set_subreaper(true)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        let deadline = Instant::now() + ROLE_TIME;
        let factory = ReceiverFactory::new(1)?;
        let receiver =
            factory.begin_azure_snp(channel, admission, spec, receiver_limits(), rootfs)?;
        let (lease, mut channel) = finalize_custody(receiver, deadline).await?;
        let tasks = FinalTaskRuntime::with_azure_snp_bootstrap()?;
        let cid = launch.container_id.clone();
        tasks.stage(&cid, lease)?;
        let mut observer = OwnedObserver::new()?;
        let result = serve_role(
            false,
            &tasks,
            &observer,
            &cid,
            publish(
                &tasks,
                &mut channel,
                deadline,
                launch,
                intent,
                role.config().roots.authority_public_key,
            ),
        )
        .await;
        observer.finish()?;
        ensure!(
            factory.active() == 0,
            "Azure SNP receiver lease cleanup incomplete"
        );
        result
    });
    runtime.shutdown_background();
    result
}

fn now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

enum Control {
    Stop,
    Receipt(Signed<BootstrapReceipt>),
}

fn control(channel: &mut StartupBoundChannel) -> Result<Option<Control>> {
    let Some(packet) = channel.try_receive_bound(FdExpectation::Optional)? else {
        return Ok(None);
    };
    let (bytes, fd) = packet.into_parts();
    let publication = Publication::decode(&bytes)?;
    if publication.kind == PublicationKind::Stop && fd.is_none() {
        return Ok(Some(Control::Stop));
    }
    let file = File::from(fd.context("missing Azure SNP receipt descriptor")?);
    ensure!(
        file.metadata()?.len() <= 16384,
        "Azure SNP receipt too large"
    );
    Ok(Some(Control::Receipt(serde_json::from_slice(
        &publication.read_export(&file)?,
    )?)))
}

async fn export<T: serde::Serialize>(
    channel: &mut StartupBoundChannel,
    value: &T,
    deadline: Instant,
) -> Result<()> {
    let (header, file) = Publication::export(&serde_json::to_vec(value)?)?;
    send(channel, &header, Some(&file), deadline).await
}

async fn wait_stop(channel: &mut StartupBoundChannel, deadline: Instant) -> Result<()> {
    loop {
        ensure!(Instant::now() < deadline, "Azure SNP role deadline");
        match control(channel)? {
            Some(Control::Stop) => return Ok(()),
            Some(Control::Receipt(_)) => {}
            None => tokio::time::sleep(POLL).await,
        }
    }
}

async fn unavailable(tasks: &FinalTaskRuntime, cid: &str) -> Result<()> {
    while !tasks.gcp_proof_unavailable(cid)? {
        tokio::time::sleep(POLL).await;
    }
    Ok(())
}

async fn unproven(channel: &mut StartupBoundChannel, deadline: Instant) -> Result<()> {
    send(
        channel,
        &Publication::control(PublicationKind::Unproven)?,
        None,
        deadline,
    )
    .await?;
    wait_stop(channel, deadline).await
}

async fn await_stop(channel: &mut StartupBoundChannel) -> Result<()> {
    loop {
        match control(channel)? {
            Some(Control::Stop) => return Ok(()),
            Some(Control::Receipt(_)) => anyhow::bail!("unexpected Azure SNP receipt"),
            None => tokio::time::sleep(POLL).await,
        }
    }
}

async fn publish(
    tasks: &FinalTaskRuntime,
    channel: &mut StartupBoundChannel,
    deadline: Instant,
    launch: Launch,
    intent: VerifiedTenantIntent,
    authority: [u8; 32],
) -> Result<()> {
    let cid = &launch.container_id;
    send(
        channel,
        &Publication::control(PublicationKind::Ready)?,
        None,
        deadline,
    )
    .await?;
    loop {
        ensure!(Instant::now() < deadline, "Azure SNP Create deadline");
        match control(channel)? {
            Some(Control::Stop) => return Ok(()),
            Some(Control::Receipt(_)) => anyhow::bail!("receipt before Azure SNP bootstrap"),
            None => {}
        }
        if tasks.gcp_proof_unavailable(cid)? {
            return unproven(channel, deadline).await;
        }
        if tasks.attempt(cid).is_ok_and(|task| task.snapshot().armed) {
            break;
        }
        tokio::time::sleep(POLL).await;
    }
    let producer = launch.hardware.producer_sha384()?;
    let bootstrap = tokio::select! {
        result = await_stop(channel) => return result,
        _ = tokio::time::sleep_until(deadline.into()) => anyhow::bail!("Azure SNP bootstrap deadline"),
        outcome = unavailable(tasks, cid) => { outcome?; return unproven(channel, deadline).await; }
        result = tasks.azure_snp_bootstrap(cid, BootstrapInputs {
            authority_public_key: &authority, expected_producer_sha384: &producer,
            intent: &intent, challenge: &launch.challenge, now: now()?,
        }) => match result {
            Ok(bootstrap) => bootstrap,
            Err(_) => return unproven(channel, deadline).await,
        }
    };
    export(channel, &bootstrap, deadline).await?;
    let receipt = loop {
        ensure!(Instant::now() < deadline, "Azure SNP receipt deadline");
        if tasks.gcp_proof_unavailable(cid)? {
            return unproven(channel, deadline).await;
        }
        match control(channel)? {
            Some(Control::Stop) => return Ok(()),
            Some(Control::Receipt(receipt)) => {
                if tasks
                    .accept_azure_snp_receipt(cid, &receipt, now()?)
                    .is_err()
                {
                    if let Ok(attempt) = tasks.attempt(cid) {
                        attempt.cancel();
                    }
                    return unproven(channel, deadline).await;
                }
                break receipt;
            }
            None => tokio::time::sleep(POLL).await,
        }
    };
    loop {
        ensure!(Instant::now() < deadline, "Azure SNP Start deadline");
        match control(channel)? {
            Some(Control::Stop) => return Ok(()),
            Some(Control::Receipt(repeated)) => ensure!(
                repeated.signature == receipt.signature && repeated.statement == receipt.statement,
                "conflicting Azure SNP receipt"
            ),
            None => {}
        }
        if tasks.captured_record(cid)?.is_some() {
            break;
        }
        if tasks.gcp_proof_unavailable(cid)? {
            return unproven(channel, deadline).await;
        }
        tokio::time::sleep(POLL).await;
    }
    let execution = tokio::time::timeout_at(deadline.into(), tasks.azure_snp_execution(cid)).await;
    match execution {
        Ok(Ok(execution)) => {
            export(
                channel,
                &HardwarePack {
                    profile: PROFILE.into(),
                    signed_intent: launch.signed_intent,
                    challenge: launch.challenge,
                    bootstrap,
                    receipt,
                    execution,
                },
                deadline,
            )
            .await?
        }
        _ => return unproven(channel, deadline).await,
    }
    wait_stop(channel, deadline).await
}
