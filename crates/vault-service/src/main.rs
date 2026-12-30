pub mod dispatcher;
pub mod win_acl;
pub mod win_dpapi;
pub mod win_pipe;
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
                println!("Installed hardened service VaultGuardSvc (zero network ports, Session 0).");
            }
            #[cfg(not(windows))]
            {
                eprintln!("--install is Windows-only");
                std::process::exit(1);
            }
        }
        "--self-test" => {
            // Safe smoke test for CI runners (no SCM mutation, no host security weakening, zero ports).
            let st = ServiceState::new(false);
            let resp = st.handle_request(vault_ipc::IpcRequest::GetStatus, false, "ci-self-test");
            println!("{}", serde_json::to_string_pretty(&resp).expect("serialize"));
            // Verify non-admin InitVault is denied (dual authorization guard)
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
        }
        "--foreground" => {
            println!("VaultGuardSvc running in foreground mode (zero network ports, Named Pipe IPC only).");
            let state = ServiceState::new(false);
            #[cfg(windows)]
            {
                win_pipe::server::run_pipe_loop(state);
            }
            #[cfg(not(windows))]
            {
                let _ = state;
                eprintln!("Named Pipe server requires Windows.");
            }
        }
        other => {
            eprintln!("Usage: vault-service [--service | --foreground | --install | --self-test] (got: {other})");
            std::process::exit(2);
        }
    }
}
