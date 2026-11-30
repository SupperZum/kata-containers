// SPDX-License-Identifier: Apache-2.0
//! Authenticate the immutable guest artifacts and signed attempt before
//! accepting the preparation role's private channel.
use crate::{
    exec_observer::{Observer, SHUTDOWN_GRACE},
    final_task_runtime::FinalTaskRuntime,
    gcp_protected_export::GcpExportConfig,
    rootfs_custody::{ReceiverFactory, ReceiverLimits, ReceiverProgress},
};
use anyhow::{anyhow, ensure, Context, Result};
use execution_proof_contract::{gcp_policy_receipt::GcpAggregateExpectations, GrantExpectations};
use execution_proof_handoff::{
    admission::gcp::GcpGuestAdmissionConfig,
    fd_transport::{FdExpectation, SendOutcome},
    gcp_startup::{self as startup, LoadedRole, Publication, PublicationKind, KATA_SOCKET},
    startup::{Role, StartupBoundChannel},
};
use image_rs::preparation::{
    erofs_mount::{ErofsMountLimits, MountedViewLimits},
    launch_spec::{
        BoundEffectiveSpec, EffectiveSpecPolicy, GCP_PATH_BYTES, GCP_PATH_COMPONENTS,
        GCP_SPEC_LIMITS,
    },
    received_view::ReceivedViewLimits,
    static_elf::StaticElfLimits,
};
use std::{
    ffi::OsString,
    fs::File,
    os::{fd::AsFd, unix::fs::MetadataExt},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const STARTUP_TIME: Duration = Duration::from_secs(60);
const RECEIVER_TIME: Duration = Duration::from_secs(300);
const ROLE_TIME: Duration = Duration::from_secs(600);
const POLL: Duration = Duration::from_millis(1);
const IMAGE_BYTES: usize = startup::MAX_IMAGE_BYTES as usize;
const IMAGE_INODES: usize = startup::MAX_IMAGE_INODES as usize;

pub(super) fn entrypoint() -> Result<()> {
    protect_process()?;
    validate_arguments(std::env::args_os())?;
    ensure!(
        unsafe { libc::getpid() } != 1,
        "Kata proof role requires its preparation owner"
    );
    // C/D fixed paths, readonly EROFS and all actual leaves are checked here.
    // SAFETY: this single-threaded role entrypoint takes the unique capsule
    // descriptor reserved by spawn_role before anything can reassign it.
    let loaded =
        unsafe { startup::load(Role::Kata) }.context("authenticate immutable role closure")?;
    ensure!(
        loaded.artifacts().config().rpc_policy_sha384
            == hash(startup::rpc_policy_bytes(loaded.sandbox_gateway_enabled())),
        "compiled RPC policy mismatch"
    );
    // SAFETY: this dedicated entrypoint owns the inherited startup descriptors,
    // calls once before any other code can close/reassign them, and obtains all
    // expected role/config/executable pins from the independent fixed loader.
    let channel =
        unsafe { StartupBoundChannel::accept_inherited(loaded.expected_startup(), STARTUP_TIME) }
            .context("authenticate private role channel")?;
    capctl::prctl::set_subreaper(true).context("initialize private task reaper")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(run(loaded, channel))
}

pub(super) fn protect_process() -> Result<()> {
    // exec resets dumpability. Establish this before reading the capsule or
    // starting any worker.
    ensure!(
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } == 0,
        "disable role dumping"
    );
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    ensure!(
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) } == 0,
        "disable role core dumps"
    );
    // Before any worker or listener: prevent the bind's initial socket inode
    // from being publicly accessible before its explicit role-group ownership.
    unsafe {
        libc::umask(0o077);
    }
    Ok(())
}
fn validate_arguments(args: impl IntoIterator<Item = OsString>) -> Result<()> {
    ensure!(
        args.into_iter().count() == 1,
        "proof role accepts no configuration arguments"
    );
    Ok(())
}
pub(super) fn hash(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha384};
    Sha384::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn raw<const N: usize>(value: &str) -> Result<[u8; N]> {
    ensure!(
        value.len() == N * 2
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid role commitment"
    );
    let mut result = [0; N];
    for (index, byte) in result.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)?;
    }
    ensure!(result != [0; N], "empty role commitment");
    Ok(result)
}
fn receiver_limits() -> ReceiverLimits {
    ReceiverLimits {
        admission_bytes: 1 << 20,
        provenance_bytes: 1 << 20,
        view: ReceivedViewLimits {
            mount: ErofsMountLimits {
                view: MountedViewLimits {
                    inodes: IMAGE_INODES,
                    live_file_bytes: IMAGE_BYTES,
                    path_bytes: GCP_PATH_BYTES,
                    path_components: GCP_PATH_COMPONENTS,
                    directory_entry_bytes: 4 << 20,
                },
                backing_bytes: IMAGE_BYTES,
                ramfs_data_bytes: IMAGE_BYTES,
                wall_time: RECEIVER_TIME,
            },
            inventory_path_bytes: 4 << 20,
        },
        elf: StaticElfLimits {
            file_bytes: IMAGE_BYTES,
            program_headers: 128,
            mapped_bytes: IMAGE_BYTES as u64,
            virtual_span_bytes: IMAGE_BYTES as u64,
        },
        wall_time: RECEIVER_TIME,
    }
}

pub(super) fn parse_effective_spec(bytes: &[u8], sha384: &str) -> Result<BoundEffectiveSpec> {
    parse_spec_with_syscalls(bytes, sha384, startup::WORKLOAD_SYSCALLS.as_ref())
}

fn parse_spec_with_syscalls(
    bytes: &[u8],
    sha384: &str,
    syscalls: &[&str],
) -> Result<BoundEffectiveSpec> {
    BoundEffectiveSpec::parse(
        bytes,
        sha384,
        &EffectiveSpecPolicy {
            uid: startup::WORKLOAD_UID,
            gid: startup::WORKLOAD_GID,
            seccomp_syscalls: syscalls.iter().map(|name| (*name).into()).collect(),
        },
        image_rs::preparation::launch_spec::EffectiveSpecLimits {
            syscalls: syscalls.len(),
            ..GCP_SPEC_LIMITS
        },
    )
    .context("validate signed effective spec")
}
fn admission(loaded: &LoadedRole) -> GcpGuestAdmissionConfig {
    let config = loaded.artifacts().config();
    GcpGuestAdmissionConfig {
        grant: GrantExpectations {
            authority_public_key: config.roots.authority_public_key,
            audience: config.grant_audience.clone(),
            authority: config.authority.clone(),
            tenant: config.tenant.clone(),
            profile_sha384: loaded.grant().binding.profile_sha384.clone(),
            launch_policy_sha384: config.launch_policy_sha384.clone(),
            image_policy_sha384: config.image_policy_sha384.clone(),
        },
        expected_grant: loaded.grant().clone(),
        aggregate: GcpAggregateExpectations {
            kbs_proof_public_key: config.roots.kbs_proof_public_key,
            boot_binding: loaded.binding().clone(),
            expected: loaded.aggregate().clone(),
        },
        audience: config.admission_receipt_audience.clone(),
        issuer: config.authority.clone(),
        admission_policy_sha384: loaded.plan().admission_policy_sha384.clone(),
    }
}
async fn run(loaded: LoadedRole, channel: StartupBoundChannel) -> Result<()> {
    let deadline = Instant::now()
        .checked_add(ROLE_TIME)
        .ok_or_else(|| anyhow!("role lifetime invalid"))?;
    let startup_binding = channel.binding_commitment();
    let cid = loaded.plan().container_id.clone();
    let spec = parse_effective_spec(
        &loaded.capsule().effective_spec,
        &loaded.plan().effective_spec_sha384,
    )?;
    let factory = ReceiverFactory::new(1)?;
    let receiver = factory.begin_gcp(channel, admission(&loaded), spec, receiver_limits())?;
    let (lease, mut channel) = finalize_custody(receiver, deadline).await?;
    let (tasks, export_owner) = FinalTaskRuntime::with_gcp_protected_export(
        1,
        GcpExportConfig {
            audience: loaded.plan().execution_audience.clone(),
            boot_binding: loaded.binding().clone(),
            trust_snapshot_sha384: raw(&loaded.plan().trust_snapshot_sha384)?,
            expected_startup_binding_sha384: startup_binding,
        },
    )?;
    tasks.stage(&cid, lease)?;
    let mut observer = OwnedObserver::new()?;
    let result = serve(&loaded, &tasks, &observer, &cid, &mut channel, deadline).await;
    // Stop new requests before task cleanup. Existing calls select only the
    // one runtime tombstone; no additional lease can enter through RPC.
    let deadline = observer.begin_shutdown();
    let cleanup = tokio::time::timeout_at(deadline.into(), tasks.remove(&cid)).await;
    observer.finish()?;
    drop(tasks);
    let export_cleanup = export_owner.shutdown();
    ensure!(factory.active() == 0, "receiver lease cleanup incomplete");
    result?;
    cleanup.context("task removal missed observer shutdown deadline")??;
    export_cleanup?;
    Ok(())
}
async fn finalize_custody(
    mut receiver: crate::rootfs_custody::ReceiverOwner,
    deadline: Instant,
) -> Result<(
    crate::rootfs_custody::PreparedRootfsLease,
    StartupBoundChannel,
)> {
    // This owner is retained across synchronous parsing/mount calls. Cancellation
    // is cooperative; the external preparation owner retains a physical timeout.
    let lease = loop {
        ensure!(Instant::now() < deadline, "role deadline");
        if receiver.advance(&|| Instant::now() >= deadline)? == ReceiverProgress::Finalized {
            break receiver.take_lease()?;
        }
        tokio::time::sleep(POLL).await;
    };
    let channel = receiver.take_completed_channel()?;
    Ok((lease, channel))
}
async fn serve(
    loaded: &LoadedRole,
    tasks: &FinalTaskRuntime,
    observer: &OwnedObserver,
    cid: &str,
    channel: &mut StartupBoundChannel,
    deadline: Instant,
) -> Result<()> {
    serve_role(
        loaded.sandbox_gateway_enabled(),
        tasks,
        observer,
        cid,
        publish_until_stop(loaded, tasks, cid, channel, deadline),
    )
    .await
}

async fn serve_role(
    sandbox_gateway: bool,
    tasks: &FinalTaskRuntime,
    observer: &OwnedObserver,
    cid: &str,
    publication: impl std::future::Future<Output = Result<()>>,
) -> Result<()> {
    let socket_parent = private_socket_parent(KATA_SOCKET)?;
    let address = format!("unix://{KATA_SOCKET}");
    #[cfg(feature = "azure-snp-proof-startup")]
    let mut server = if tasks.azure_snp_bootstrap_enabled() {
        crate::gcp_rpc::start_azure_proof(&address, observer.observer.clone(), tasks.clone())?
    } else {
        crate::gcp_rpc::start_gcp_proof(&address, observer.observer.clone(), tasks.clone())?
    };
    #[cfg(not(feature = "azure-snp-proof-startup"))]
    let mut server =
        crate::gcp_rpc::start_gcp_proof(&address, observer.observer.clone(), tasks.clone())?;
    let mode = if sandbox_gateway { 0o600 } else { 0o660 };
    let name = std::ffi::CStr::from_bytes_with_nul(b"kata-agent.sock\0")?;
    private_socket_permissions(&socket_parent, name, mode)?;
    server.start().await?;
    let result = publication.await;
    let deadline = observer.begin_shutdown().into();
    let cleanup = tokio::time::timeout_at(deadline, async {
        server.stop_listen().await;
        // Release in-flight WaitProcess/Start calls before waiting for disconnect.
        tasks.remove(cid).await
    })
    .await;
    let shutdown = tokio::time::timeout_at(deadline, server.shutdown()).await;
    result?;
    cleanup.context("GCP task cleanup missed observer shutdown deadline")??;
    shutdown.context("GCP RPC shutdown deadline")??;
    Ok(())
}
pub(super) fn private_socket_parent(path: &str) -> Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let root = File::open("/")?;
    let open = |parent: &File, name: &std::ffi::CStr| -> Result<File> {
        let raw = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )
        };
        ensure!(raw >= 0, "private listener parent unavailable");
        Ok(unsafe { File::from_raw_fd(raw) })
    };
    let run = open(&root, std::ffi::CStr::from_bytes_with_nul(b"run\0")?)?;
    let run_metadata = run.metadata()?;
    ensure!(
        run_metadata.uid() == 0 && run_metadata.mode() & 0o022 == 0,
        "runtime parent writable"
    );
    let parent = open(&run, std::ffi::CStr::from_bytes_with_nul(b"onb17\0")?)?;
    let metadata = parent.metadata()?;
    ensure!(
        metadata.uid() == 0 && metadata.gid() == 1001 && metadata.mode() & 0o777 == 0o750,
        "private listener parent invalid"
    );
    let mut filesystem: libc::statfs = unsafe { std::mem::zeroed() };
    ensure!(
        unsafe { libc::fstatfs(parent.as_raw_fd(), &mut filesystem) } == 0
            && [0x8584_58f6u64, 0x0102_1994u64].contains(&(filesystem.f_type as u64)),
        "private runtime filesystem rejected"
    );
    ensure!(
        std::fs::symlink_metadata(path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
        "private listener already exists"
    );
    Ok(parent)
}

pub(super) fn private_socket_permissions(
    parent: &File,
    name: &std::ffi::CStr,
    mode: libc::mode_t,
) -> Result<()> {
    use std::os::fd::AsRawFd;
    let fd = parent.as_raw_fd();
    ensure!(
        unsafe { libc::fchownat(fd, name.as_ptr(), 0, 1001, libc::AT_SYMLINK_NOFOLLOW) } == 0,
        "private listener ownership failed"
    );
    // Direct fchmodat2 has no libc path-following fallback. Unsupported kernels
    // fail closed; the selected kernel/closure must support this operation.
    ensure!(
        unsafe {
            libc::syscall(
                libc::SYS_fchmodat2,
                fd,
                name.as_ptr(),
                mode,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0,
        "private listener mode failed"
    );
    let mut metadata: libc::stat = unsafe { std::mem::zeroed() };
    ensure!(
        unsafe { libc::fstatat(fd, name.as_ptr(), &mut metadata, libc::AT_SYMLINK_NOFOLLOW) } == 0
            && metadata.st_mode & libc::S_IFMT == libc::S_IFSOCK
            && metadata.st_uid == 0
            && metadata.st_gid == 1001
            && metadata.st_mode & 0o777 == mode,
        "private listener invalid"
    );
    Ok(())
}

async fn publish_until_stop(
    loaded: &LoadedRole,
    tasks: &FinalTaskRuntime,
    cid: &str,
    channel: &mut StartupBoundChannel,
    deadline: Instant,
) -> Result<()> {
    send(
        channel,
        &Publication::control(PublicationKind::Ready)?,
        None,
        deadline,
    )
    .await?;
    let mut requested = false;
    let mut published = false;
    loop {
        ensure!(Instant::now() < deadline, "role lifetime exceeded");
        if let Some(packet) = channel.try_receive_bound(FdExpectation::None)? {
            let (wire, fd) = packet.into_parts();
            ensure!(
                fd.is_none() && Publication::decode(&wire)?.kind == PublicationKind::Stop,
                "unexpected private control frame"
            );
            return Ok(());
        }
        if !requested && !published && tasks.record(cid)?.is_some() {
            let challenge =
                tasks.gcp_export_challenge(cid, raw(&loaded.plan().execution_nonce_hex)?)?;
            tasks.request_gcp_export(cid, &challenge)?;
            requested = true;
        }
        if !requested && !published && tasks.gcp_proof_unavailable(cid)? {
            // Missing proof is not a NoExec claim, even after a failed start.
            send(
                channel,
                &Publication::control(PublicationKind::Unproven)?,
                None,
                deadline,
            )
            .await?;
            published = true;
        }
        if requested && !published {
            use crate::protected_export::ExportStatus;
            match tasks.gcp_export_status(cid)? {
                ExportStatus::Ready => {
                    let output = tasks
                        .gcp_exported(cid)?
                        .ok_or_else(|| anyhow!("public export unavailable"))?;
                    let bytes = output.encode_public()?;
                    let (publication, file) = Publication::export(&bytes)?;
                    send(channel, &publication, Some(&file), deadline).await?;
                    published = true;
                }
                status @ (ExportStatus::Exhausted(_) | ExportStatus::Stopped) => {
                    let kind = match status {
                        ExportStatus::Exhausted(
                            crate::protected_export::ExportError::ReportCleanup(error),
                        ) => {
                            let code =
                                startup::ReportCleanupCode::from_class(error.public_class())?;
                            PublicationKind::ReportCleanup(code)
                        }
                        _ => PublicationKind::Unproven,
                    };
                    send(channel, &Publication::control(kind)?, None, deadline).await?;
                    published = true;
                }
                ExportStatus::Pending { .. } => (),
            }
        }
        tokio::time::sleep(POLL).await;
    }
}
async fn send(
    channel: &mut StartupBoundChannel,
    publication: &Publication,
    file: Option<&File>,
    deadline: Instant,
) -> Result<()> {
    let wire = publication.encode()?;
    loop {
        ensure!(Instant::now() < deadline, "publication deadline");
        if channel.try_send(&wire, file.map(AsFd::as_fd))? == SendOutcome::Sent {
            return Ok(());
        }
        tokio::time::sleep(POLL).await;
    }
}
struct OwnedObserver {
    observer: Observer,
    owner: Option<JoinHandle<Result<()>>>,
    reaper: Option<JoinHandle<Result<()>>>,
}
impl OwnedObserver {
    fn new() -> Result<Self> {
        let (observer, owner) = Observer::start(4)?;
        let observed = observer.clone();
        let reaper = thread::Builder::new()
            .name("gcp-proof-reaper".into())
            .spawn(move || loop {
                let idle = {
                    let _gate = observed.wait_guard()?;
                    if let Some(deadline) = observed.gcp_shutdown_deadline() {
                        if observed.active_tasks()? == 0 {
                            return Ok(());
                        }
                        ensure!(
                            Instant::now() < deadline,
                            "reaper shutdown timed out waiting for terminal status"
                        );
                    }
                    observed.poll_kernel_wait()?.is_none()
                };
                if idle {
                    thread::sleep(POLL);
                }
            });
        let reaper = match reaper {
            Ok(reaper) => reaper,
            Err(error) => {
                observer.shutdown();
                let _ = owner.join();
                return Err(error.into());
            }
        };
        Ok(Self {
            observer,
            owner: Some(owner),
            reaper: Some(reaper),
        })
    }
    fn begin_shutdown(&self) -> Instant {
        self.observer
            .begin_gcp_shutdown(Instant::now() + SHUTDOWN_GRACE)
    }
    fn finish(&mut self) -> Result<()> {
        // Allow a worker in its 20 ms receive/poll cycle to report its drain result.
        const JOIN_GRACE: Duration = Duration::from_millis(100);
        let join_deadline = self.begin_shutdown() + JOIN_GRACE;
        while [&self.owner, &self.reaper]
            .iter()
            .any(|worker| worker.as_ref().is_some_and(|handle| !handle.is_finished()))
            && Instant::now() < join_deadline
        {
            thread::sleep(POLL);
        }
        let owner = Self::join_finished(&mut self.owner, "observer");
        let reaper = Self::join_finished(&mut self.reaper, "reaper");
        owner.and(reaper)
    }
    fn join_finished(worker: &mut Option<JoinHandle<Result<()>>>, name: &str) -> Result<()> {
        if let Some(handle) = worker {
            ensure!(
                handle.is_finished(),
                "{name} thread missed shutdown deadline"
            );
        }
        if let Some(handle) = worker.take() {
            handle
                .join()
                .map_err(|_| anyhow!("{name} thread panicked"))??;
        }
        Ok(())
    }
}
impl Drop for OwnedObserver {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "driven by the CDH signed candidate boundary test via KATA_GCP_SPEC_TEST"]
    fn replay_signed_candidate_boundaries() {
        let cases: Vec<(String, String, bool)> =
            serde_json::from_reader(std::io::stdin().lock()).unwrap();
        assert!(!cases.is_empty());
        for (raw, digest, expected) in cases {
            let spec = parse_effective_spec(raw.as_bytes(), &digest);
            assert_eq!(spec.is_ok(), expected);
            if let Ok(spec) = spec {
                assert_eq!(spec.raw_bytes(), raw.as_bytes());
                assert!(parse_effective_spec(format!("{raw} ").as_bytes(), &digest).is_err());
            }
        }
    }

    #[test]
    fn role_arguments_cannot_select_config_paths_or_runtime_mode() {
        assert!(validate_arguments([OsString::from("kata-agent")]).is_ok());
        assert!(validate_arguments([
            OsString::from("kata-agent"),
            OsString::from("--config"),
            OsString::from("/host/config")
        ])
        .is_err());
        assert!(validate_arguments(std::iter::empty()).is_err());
    }
    #[tokio::test]
    async fn private_observer_terminal_drain() {
        // The role owns waitpid(-1). Give it its own process so it cannot reap
        // another parallel test's children. A watchdog also catches a stuck join.
        const CHILD: &str = "KATA_TEST_PRIVATE_REAPER";
        if std::env::var_os(CHILD).is_none() {
            let mut worker = tokio::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "gcp_startup::tests::private_observer_terminal_drain",
                ])
                .env(CHILD, "1")
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let status =
                tokio::time::timeout(SHUTDOWN_GRACE + Duration::from_secs(4), worker.wait())
                    .await
                    .expect("private observer shutdown hung")
                    .unwrap();
            assert!(status.success());
            return;
        }

        for with_status in [true, false] {
            let mut role = OwnedObserver::new().unwrap();
            let observed = role.observer.clone();
            let gate = observed.wait_guard().unwrap();
            let mut child = std::process::Command::new("sleep")
                .arg("10")
                .spawn()
                .unwrap();
            let attempt = observed.register_shutdown_fixture(child.id() as i32);
            if !with_status {
                child.kill().unwrap();
                child.wait().unwrap(); // Consume the status before releasing the reaper.
            }
            let deadline = role.begin_shutdown();
            drop(gate);
            let result = role.finish();
            if with_status {
                result.unwrap();
                assert!(Instant::now() < deadline);
                assert!(attempt.snapshot().cleaned);
                assert_eq!(attempt.wait_cleaned().await.unwrap(), 128 + libc::SIGKILL);
                assert_eq!(observed.active_tasks().unwrap(), 0);
            } else {
                assert!(result
                    .unwrap_err()
                    .to_string()
                    .contains("terminal drain timed out"));
                assert!(Instant::now() >= deadline);
                assert!(Instant::now() < deadline + Duration::from_secs(1));
                assert!(!attempt.snapshot().terminal && !attempt.snapshot().cleaned);
                assert_eq!(observed.active_tasks().unwrap(), 1);
            }
            assert!(role.owner.is_none() && role.reaper.is_none());
        }

        // A stuck wait-gate holder must not turn either join into an unbounded wait.
        let mut role = OwnedObserver::new().unwrap();
        let observed = role.observer.clone();
        let gate = observed.wait_guard().unwrap();
        let deadline = Instant::now() + Duration::from_millis(50);
        observed.begin_gcp_shutdown(deadline);
        let error = role.finish().unwrap_err();
        assert!(error
            .to_string()
            .contains("thread missed shutdown deadline"));
        assert_eq!(role.begin_shutdown(), deadline);
        assert!(Instant::now() < deadline + Duration::from_secs(1));
        drop(gate);
        role.owner.take().unwrap().join().unwrap().unwrap();
        role.reaper.take().unwrap().join().unwrap().unwrap();
    }

    #[test]
    fn private_observer_owner_stops_and_joins_without_task_state() {
        let mut owner = OwnedObserver::new().unwrap();
        owner.finish().unwrap();
        assert!(owner.owner.is_none() && owner.reaper.is_none());
    }
}

#[cfg(feature = "protected-export-gcp-snp")]
#[path = "gcp_snp_role.rs"]
pub(super) mod snp;

#[cfg(feature = "azure-snp-proof-startup")]
#[path = "azure_snp_role.rs"]
pub mod azure_snp;
