// SPDX-License-Identifier: Apache-2.0
//! Dedicated guest entrypoint for the GCP execution-proof profile.
#[path = "../exec_observer.rs"]
pub mod exec_observer;
#[path = "../final_task.rs"]
mod final_task;
#[path = "../final_task_runtime.rs"]
pub mod final_task_runtime;
#[path = "../gcp_protected_export.rs"]
pub mod gcp_protected_export;
#[path = "../gcp_rpc.rs"]
mod gcp_rpc;
#[path = "../gcp_sandbox_entry.rs"]
mod gcp_sandbox_entry;
#[path = "../gcp_sandbox_gateway.rs"]
mod gcp_sandbox_gateway;
#[path = "../gcp_sandbox_projection.rs"]
mod gcp_sandbox_projection;
#[path = "../gcp_startup.rs"]
mod gcp_startup;
#[path = "../protected_export.rs"]
pub mod protected_export;
#[path = "../rootfs_custody.rs"]
pub mod rootfs_custody;

fn main() -> std::process::ExitCode {
    let mode = std::env::args_os().nth(1);
    let mode = mode.as_deref().and_then(|arg| arg.to_str());
    let result = match mode {
        #[cfg(feature = "azure-snp-proof-startup")]
        Some(execution_proof_handoff::azure_snp_startup::ARGUMENT) => {
            gcp_startup::azure_snp::entrypoint()
        }
        #[cfg(feature = "protected-export-gcp-snp")]
        Some(execution_proof_handoff::gcp_snp_startup::ARGUMENT) => gcp_startup::snp::entrypoint(),
        Some(execution_proof_handoff::sandbox_gateway::ARGUMENT) => gcp_sandbox_entry::entrypoint(),
        Some(gcp_sandbox_entry::PAUSE_ARGUMENT) => gcp_sandbox_entry::pause_entrypoint(),
        _ => gcp_startup::entrypoint(),
    };
    if result.is_ok() {
        std::process::ExitCode::SUCCESS
    } else {
        #[cfg(feature = "azure-snp-proof-startup")]
        if mode == Some(execution_proof_handoff::azure_snp_startup::ARGUMENT) {
            eprintln!("Azure SNP proof role startup or lifecycle rejected");
            return std::process::ExitCode::FAILURE;
        }
        eprintln!("GCP proof role startup or lifecycle rejected");
        std::process::ExitCode::FAILURE
    }
}
