//! VaultGuard Dual-Authorized CLI (`vault-cli.exe`).
//! Security design:
//!   1. Privileged commands check `is_elevated_admin()` and refuse non-admin scripts immediately.
//!   2. Rejects plaintext `--password` flags so passwords never leak into shell history or process logs.
//!   3. Prompts masked password via Win32 console mode (`ENABLE_ECHO_INPUT` disabled).
//!   4. Communicates strictly over local Named Pipe `\\.\pipe\VaultGuardSvc` (ZERO network ports).

use std::fs::OpenOptions;
use std::io::{self, BufRead, Write};
use std::path::Path;
use vault_ipc::{read_frame, write_frame, Argon2Profile, AuthProof, IpcRequest, IpcResponse, PIPE_NAME};
use vault_scanner::scan_folder;
use zeroize::Zeroizing;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Refuse plaintext passwords passed on CLI command lines (anti-leakage rule).
    for a in &args {
        if a == "--password" || a.starts_with("--password=") || a == "-p" {
            eprintln!(
                "SECURITY ERROR: Passing plaintext passwords via CLI flags is disabled.\n\
                 Run interactively so VaultGuard reads your password from a masked prompt."
            );
            std::process::exit(2);
        }
    }

    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("help");
    match cmd {
        "scan" => {
            let Some(path) = args.get(2) else {
                eprintln!("Usage: vault-cli scan <folder_path>");
                std::process::exit(2);
            };
            let report = scan_folder(Path::new(path));
            println!("{}", serde_json::to_string_pretty(&report).expect("json"));
            if report.blocked_system_path {
                std::process::exit(3);
            }
        }
        "status" => {
            send_and_print(IpcRequest::GetStatus);
        }
        "init" => {
            require_admin("init");
            let Some(vault_dir) = args.get(2) else {
                eprintln!("Usage: vault-cli init <vault_dir> [--enable-platform-slot] [--battery-mode | --high-security]");
                std::process::exit(2);
            };
            let enable_platform_slot = args.iter().any(|a| a == "--enable-platform-slot");
            let argon2_profile = if args.iter().any(|a| a == "--battery-mode") {
                Argon2Profile::BatteryLowRam
            } else if args.iter().any(|a| a == "--high-security") {
                Argon2Profile::HighSecurity
            } else {
                Argon2Profile::Balanced
            };
            let pw = prompt_masked("New Vault Master Password (min 10 chars): ");
            let pw2 = prompt_masked("Confirm Master Password: ");
            if pw.as_str() != pw2.as_str() {
                eprintln!("Passwords do not match.");
                std::process::exit(1);
            }
            send_and_print(IpcRequest::InitVault {
                vault_dir: vault_dir.clone(),
                password: pw.to_string(),
                enable_platform_slot,
                argon2_profile,
            });
        }
        "cancel-scan" => {
            send_and_print(IpcRequest::CancelScan);
        }
        "power-policy" => {
            send_and_print(IpcRequest::GetPowerPolicy);
        }
        "lock" => {
            require_admin("lock");
            if args.len() < 4 {
                eprintln!("Usage: vault-cli lock <vault_dir> <source_dir> [--remove-source] [--apply-ntfs-acl]");
                std::process::exit(2);
            }
            let remove_source = args.iter().any(|a| a == "--remove-source");
            let apply_ntfs_acl = args.iter().any(|a| a == "--apply-ntfs-acl");
            let pw = prompt_masked("Vault Lock Password: ");
            send_and_print(IpcRequest::LockFolder {
                vault_dir: args[2].clone(),
                source_dir: args[3].clone(),
                remove_source,
                apply_ntfs_acl,
                auth: AuthProof::Password(pw.to_string()),
            });
        }
        "unlock" => {
            require_admin("unlock");
            let Some(vault_dir) = args.get(2) else {
                eprintln!("Usage: vault-cli unlock <vault_dir>");
                std::process::exit(2);
            };
            let pw = prompt_masked("Vault Lock Password: ");
            send_and_print(IpcRequest::UnlockVault {
                vault_dir: vault_dir.clone(),
                auth: AuthProof::Password(pw.to_string()),
            });
        }
        "recover" => {
            require_admin("recover");
            let Some(vault_dir) = args.get(2) else {
                eprintln!("Usage: vault-cli recover <vault_dir>");
                std::process::exit(2);
            };
            let phrase = prompt_masked("Enter 24-word Offline Recovery Key: ");
            send_and_print(IpcRequest::UnlockVault {
                vault_dir: vault_dir.clone(),
                auth: AuthProof::RecoveryPhrase24Words(phrase.to_string()),
            });
        }
        "recover-shamir" => {
            require_admin("recover-shamir");
            let Some(vault_dir) = args.get(2) else {
                eprintln!("Usage: vault-cli recover-shamir <vault_dir>");
                std::process::exit(2);
            };
            let s1 = prompt_masked("Shamir Share 1 (VGS1-2-...): ");
            let s2 = prompt_masked("Shamir Share 2 (VGS1-2-...): ");
            send_and_print(IpcRequest::UnlockVault {
                vault_dir: vault_dir.clone(),
                auth: AuthProof::ShamirShares(vec![s1.to_string(), s2.to_string()]),
            });
        }
        "verify-audit" => {
            let Some(vault_dir) = args.get(2) else {
                eprintln!("Usage: vault-cli verify-audit <vault_dir>");
                std::process::exit(2);
            };
            send_and_print(IpcRequest::VerifyAudit {
                vault_dir: vault_dir.clone(),
            });
        }
        "stop-service" => {
            require_admin("stop-service");
            let Some(vault_dir) = args.get(2) else {
                eprintln!("Usage: vault-cli stop-service <vault_dir>");
                std::process::exit(2);
            };
            let pw = prompt_masked("Vault Lock Password to authorize service exit: ");
            send_and_print(IpcRequest::AuthorizeExit {
                vault_dir: vault_dir.clone(),
                auth: AuthProof::Password(pw.to_string()),
            });
        }
        "panic-lock" => {
            send_and_print(IpcRequest::PanicLockAll);
        }
        _ => {
            println!(
                "VaultGuard CLI (Zero Network Ports, Dual-Authorized)\n\n\
                 Commands:\n\
                 \x20 scan <folder>                                   Run Security Posture Scanner\n\
                 \x20 cancel-scan                                     Stop an active scan/lock job\n\
                 \x20 power-policy                                    Show hibernate/sleep/lock auto-lock policy\n\
                 \x20 status                                          Query Session-0 service, RAM & battery status\n\
                 \x20 init <vault_dir> [--enable-platform-slot] [--battery-mode|--high-security]  [Admin+PW]\n\
                 \x20 lock <vault_dir> <src> [--remove-source] [--apply-ntfs-acl]  [Admin+PW]\n\
                 \x20 unlock <vault_dir>                              [Admin+PW] Unlock vault session\n\
                 \x20 recover <vault_dir>                             [Admin+24-word Key] Recover access\n\
                 \x20 recover-shamir <vault_dir>                      [Admin+2-of-3 Shares] Recover access\n\
                 \x20 verify-audit <vault_dir>                        Verify SHA-256 hash-chained audit log\n\
                 \x20 panic-lock                                      Lock all active sessions & zeroize keys\n\
                 \x20 stop-service <vault_dir>                        [Admin+PW] Authorize service exit"
            );
        }
    }
}

fn require_admin(action: &str) {
    if !is_elevated_admin() {
        eprintln!(
            "ACCESS DENIED: '{action}' requires BOTH elevated Administrator rights AND the Vault Lock Password.\n\
             Re-run this command from an elevated Administrator prompt."
        );
        std::process::exit(5);
    }
}

#[cfg(windows)]
fn is_elevated_admin() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, TokenElevation,
        WinBuiltinAdministratorsSid, SECURITY_MAX_SID_SIZE, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret,
        );
        let mut member = 0i32;
        if ok != 0 && elev.TokenIsElevated != 0 {
            let mut sid_buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
            let mut sid_size = sid_buf.len() as u32;
            if CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                std::ptr::null_mut(),
                sid_buf.as_mut_ptr().cast(),
                &mut sid_size,
            ) != 0
            {
                CheckTokenMembership(token, sid_buf.as_mut_ptr().cast(), &mut member);
            }
        }
        CloseHandle(token);
        member != 0
    }
}

#[cfg(not(windows))]
fn is_elevated_admin() -> bool {
    false
}

fn prompt_masked(label: &str) -> Zeroizing<String> {
    eprint!("{label}");
    let _ = io::stderr().flush();

    #[cfg(windows)]
    let saved_mode = {
        use windows_sys::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
        };
        unsafe {
            let h = GetStdHandle(STD_INPUT_HANDLE);
            let mut mode = 0u32;
            if GetConsoleMode(h, &mut mode) != 0 {
                let _ = SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT);
                Some((h, mode))
            } else {
                None
            }
        }
    };

    let mut line = String::new();
    let stdin = io::stdin();
    let _ = stdin.lock().read_line(&mut line);

    #[cfg(windows)]
    if let Some((h, mode)) = saved_mode {
        use windows_sys::Win32::System::Console::SetConsoleMode;
        unsafe {
            let _ = SetConsoleMode(h, mode);
        }
    }
    eprintln!();
    Zeroizing::new(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}

fn send_and_print(req: IpcRequest) {
    let mut pipe = match OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
        Ok(f) => f,
        Err(e) => {
            eprintln!(
                "Cannot connect to local Named Pipe {PIPE_NAME}: {e}\n\
                 Start VaultGuardSvc (`vault-service.exe --service` or `--foreground`) first."
            );
            std::process::exit(1);
        }
    };
    if let Err(e) = write_frame(&mut pipe, &req) {
        eprintln!("IPC send error: {e}");
        std::process::exit(1);
    }
    match read_frame::<_, IpcResponse>(&mut pipe) {
        Ok(resp) => {
            println!("{}", serde_json::to_string_pretty(&resp).expect("json"));
            if matches!(resp, IpcResponse::Error { .. }) {
                std::process::exit(4);
            }
        }
        Err(e) => {
            eprintln!("IPC read error: {e}");
            std::process::exit(1);
        }
    }
}
