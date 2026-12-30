pub mod dispatcher;
pub mod win_acl;
pub mod win_dpapi;
pub mod win_pipe;
pub mod win_power;
pub mod win_scm;

use dispatcher::ServiceState;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("--foreground");

    match mode {
        "--service" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_scm::scm::run_as_windows_service() {
                    eprintln!("[VaultGuardSvc] {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                eprintln!("--service mode is Windows-only");
                std::process::exit(1);
            }
        }
        "--install" => {
            #[cfg(windows)]
            {
                let exe = std::env::current_exe()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| "vault-service.exe".into());
                if let Err(e) = win_scm::scm::install_service(&exe) {
                    eprintln!("[VaultGuardSvc] Install failed: {e}");
                    std::process::exit(1);
                }
                println!("Installed hardened service VaultGuardSvc (zero network ports, Session 0, sleep/hibernate/lock auto-lock enabled).");
            }
            #[cfg(not(windows))]
            {
                eprintln!("--install is Windows-only");
                std::process::exit(1);
            }
        }
        "--self-test" => {
            let st = ServiceState::new(false);
            let resp = st.handle_request(vault_ipc::IpcRequest::GetStatus, false, "ci-self-test");
            println!("{}", serde_json::to_string_pretty(&resp).expect("serialize"));

            let denied = st.handle_request(
                vault_ipc::IpcRequest::AuthorizeExit {
                    vault_dir: "D:\\nonexistent".into(),
                    auth: vault_ipc::AuthProof::Password("anything123".into()),
                },
                false,
                "unprivileged-script",
            );
            match denied {
                vault_ipc::IpcResponse::Error { code, .. } if code == "ADMIN_REQUIRED" => {
                    println!("PASS: non-admin script AuthorizeExit blocked (ADMIN_REQUIRED)");
                }
                other => {
                    eprintln!("FAIL: expected ADMIN_REQUIRED, got {other:?}");
                    std::process::exit(1);
                }
            }

            let cancel = st.handle_request(vault_ipc::IpcRequest::CancelScan, false, "ci-self-test");
            if matches!(cancel, vault_ipc::IpcResponse::Ok { .. }) {
                println!("PASS: CancelScan signal handled");
            } else {
                eprintln!("FAIL: CancelScan unexpected response: {cancel:?}");
                std::process::exit(1);
            }

            let pol_denied = st.handle_request(
                vault_ipc::IpcRequest::SetPowerPolicy {
                    policy: vault_ipc::PowerPolicy::default(),
                },
                false,
                "unprivileged-script",
            );
            if matches!(pol_denied, vault_ipc::IpcResponse::Error { code, .. } if code == "ADMIN_REQUIRED") {
                println!("PASS: non-admin SetPowerPolicy blocked (ADMIN_REQUIRED)");
            } else {
                eprintln!("FAIL: expected ADMIN_REQUIRED for SetPowerPolicy");
                std::process::exit(1);
            }

            let missing_vault = st.handle_request(
                vault_ipc::IpcRequest::LockFolder {
                    vault_dir: "D:\\__nonexistent_vault_ci__".into(),
                    source_dir: "D:\\__nonexistent_src_ci__".into(),
                    remove_source: false,
                    apply_ntfs_acl: false,
                    auth: vault_ipc::AuthProof::Password("anything1234".into()),
                },
                true,
                "ci-self-test",
            );
            if matches!(&missing_vault, vault_ipc::IpcResponse::Error { code, .. } if code == "VAULT_NOT_FOUND") {
                println!("PASS: missing vault returns VAULT_NOT_FOUND (not misleading AUTH_FAILED)");
            } else {
                eprintln!("FAIL: expected VAULT_NOT_FOUND, got {missing_vault:?}");
                std::process::exit(1);
            }
        }
        "--foreground" => {
            use std::io::Write;
            let _ = writeln!(
                std::io::stdout(),
                "VaultGuardSvc v{} running (zero network ports, Named Pipe IPC, sleep/hibernate/lock auto-lock).",
                env!("CARGO_PKG_VERSION")
            );
            let state = ServiceState::new(false);
            state.spawn_idle_and_battery_reaper();
            win_power::spawn_power_and_session_watcher(state.clone());
            win_power::trim_working_set();
            #[cfg(windows)]
            {
                win_pipe::server::run_pipe_loop(state);
            }
            #[cfg(not(windows))]
            {
                let _ = state;
                let _ = writeln!(std::io::stderr(), "Named Pipe server requires Windows.");
            }
        }
        other => {
            eprintln!("Usage: vault-service [--service | --foreground | --install | --self-test] (got: {other})");
            std::process::exit(2);
        }
    }
}
