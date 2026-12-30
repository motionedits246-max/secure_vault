//! Core stateful request dispatcher (zero network ports, strict dual-authorization checks).

use crate::win_acl;
use crate::win_dpapi;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::{rngs::OsRng, RngCore};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use vault_core::{
    init_vault, unlock_with_password, unlock_with_recovery_phrase, unlock_with_shamir_shares,
    unlock_with_unsealed_platform_kek, Argon2Params, AuditLog, UnlockedVault, AUDIT_FILE,
};
use vault_ipc::{
    AuthProof, IpcRequest, IpcResponse, ServiceStatus, VaultEntrySummary,
};
use vault_scanner::{check_system_folder_blocklist, scan_folder};
use zeroize::Zeroizing;

pub const DEFAULT_SESSION_TIMEOUT_SECS: u64 = 300; // 5 minutes auto-relock

pub struct ActiveSession {
    pub vault: UnlockedVault,
    pub last_activity: Instant,
    pub timeout: Duration,
}

#[derive(Clone)]
pub struct ServiceState {
    pub running_as_service: bool,
    pub authorized_exit: Arc<AtomicBool>,
    pub sessions: Arc<Mutex<HashMap<String, ActiveSession>>>,
    pub kernel_connected: Arc<AtomicBool>,
}

impl ServiceState {
    pub fn new(running_as_service: bool) -> Self {
        Self {
            running_as_service,
            authorized_exit: Arc::new(AtomicBool::new(false)),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            kernel_connected: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn reap_expired(&self) {
        let mut guard = self.sessions.lock().expect("sessions lock");
        guard.retain(|_, sess| sess.last_activity.elapsed() < sess.timeout);
    }

    pub fn panic_lock_all(&self) {
        let mut guard = self.sessions.lock().expect("sessions lock");
        guard.clear(); // Dropping UnlockedVault zeroizes DEK in RAM immediately.
    }

    pub fn is_exit_authorized(&self) -> bool {
        self.authorized_exit.load(Ordering::SeqCst)
    }

    pub fn handle_request(
        &self,
        req: IpcRequest,
        caller_is_elevated: bool,
        actor: &str,
    ) -> IpcResponse {
        self.reap_expired();

        match req {
            IpcRequest::Ping => IpcResponse::Pong,
            IpcRequest::GetStatus => {
                let active = self.sessions.lock().expect("sessions lock").len();
                IpcResponse::Status(ServiceStatus {
                    service_version: env!("CARGO_PKG_VERSION").to_string(),
                    running_as_service: self.running_as_service,
                    zero_network_ports: true,
                    kernel_driver_connected: self.kernel_connected.load(Ordering::SeqCst),
                    active_unlocked_sessions: active,
                    authorized_exit_armed: self.is_exit_authorized(),
                    caller_is_elevated,
                })
            }
            IpcRequest::ScanFolder { path } => {
                IpcResponse::ScanReport(scan_folder(Path::new(&path)))
            }
            IpcRequest::InitVault {
                vault_dir,
                password,
                enable_platform_slot,
            } => {
                if !caller_is_elevated {
                    return err("ADMIN_REQUIRED", "Administrator rights are required to initialize a protected vault.");
                }
                if let Some(reason) = check_system_folder_blocklist(Path::new(&vault_dir)) {
                    return err("SYS_PATH_BLOCKED", &reason);
                }
                let pw = Zeroizing::new(password.into_bytes());
                let res = match init_vault(
                    Path::new(&vault_dir),
                    pw.as_slice(),
                    Argon2Params::default(),
                    actor,
                ) {
                    Ok(r) => r,
                    Err(e) => return err("INIT_FAILED", &e.to_string()),
                };

                let mut platform_slot_enabled = false;
                if enable_platform_slot {
                    if let Ok(mut unlocked) =
                        unlock_with_password(Path::new(&vault_dir), pw.as_slice(), actor)
                    {
                        let mut raw_kek = Zeroizing::new([0u8; 32]);
                        OsRng.fill_bytes(raw_kek.as_mut());
                        if let Ok((provider, sealed_b64)) = win_dpapi::seal_platform_kek(&raw_kek) {
                            let user = std::env::var("USERNAME").unwrap_or_else(|_| "unknown".into());
                            if unlocked
                                .prepare_platform_slot(&provider, sealed_b64, &raw_kek, user)
                                .is_ok()
                            {
                                platform_slot_enabled = true;
                            }
                        }
                    }
                }

                IpcResponse::VaultInitialized {
                    vault_id_hex: res.header.vault_id_hex,
                    recovery_fingerprint: res.recovery_bundle.fingerprint,
                    recovery_24_words: res.recovery_bundle.mnemonic_24_words.to_string(),
                    shamir_2_of_3: res.recovery_bundle.shamir_2_of_3,
                    platform_slot_enabled,
                }
            }
            IpcRequest::LockFolder {
                vault_dir,
                source_dir,
                remove_source,
                apply_ntfs_acl,
                auth,
            } => {
                if !caller_is_elevated {
                    return err("ADMIN_REQUIRED", "Administrator rights AND lock password are required to lock a folder.");
                }
                if let Some(reason) = check_system_folder_blocklist(Path::new(&source_dir)) {
                    return err("SYS_PATH_BLOCKED", &reason);
                }
                if let Some(reason) = check_system_folder_blocklist(Path::new(&vault_dir)) {
                    return err("SYS_PATH_BLOCKED", &reason);
                }
                let mut vault = match authenticate_vault(Path::new(&vault_dir), &auth, actor) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                let count = match vault.ingest_directory(Path::new(&source_dir), remove_source, actor) {
                    Ok(n) => n,
                    Err(e) => return err("LOCK_FAILED", &e.to_string()),
                };
                drop(vault);

                let mut ntfs_ok = false;
                if apply_ntfs_acl {
                    ntfs_ok = win_acl::lock_folder_ntfs(Path::new(&vault_dir)).is_ok();
                }

                IpcResponse::FolderLocked {
                    files_encrypted: count,
                    ntfs_acl_applied: ntfs_ok,
                }
            }
            IpcRequest::UnlockVault { vault_dir, auth } => {
                if !caller_is_elevated {
                    return err("ADMIN_REQUIRED", "Administrator rights AND lock password/recovery key are required to unlock.");
                }
                let vault = match authenticate_vault(Path::new(&vault_dir), &auth, actor) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                let entries = vault
                    .list_entries()
                    .iter()
                    .map(|e| VaultEntrySummary {
                        rel_path: e.rel_path.clone(),
                        plaintext_size: e.plaintext_size,
                        modified_unix: e.modified_unix,
                        blob_name: e.blob_name.clone(),
                    })
                    .collect();

                let token = random_token_hex();
                let mut guard = self.sessions.lock().expect("sessions lock");
                guard.insert(
                    token.clone(),
                    ActiveSession {
                        vault,
                        last_activity: Instant::now(),
                        timeout: Duration::from_secs(DEFAULT_SESSION_TIMEOUT_SECS),
                    },
                );
                IpcResponse::VaultUnlocked {
                    session_token: token,
                    expires_in_secs: DEFAULT_SESSION_TIMEOUT_SECS,
                    entries,
                }
            }
            IpcRequest::ReadEntry {
                session_token,
                rel_path,
            } => {
                let mut guard = self.sessions.lock().expect("sessions lock");
                let Some(sess) = guard.get_mut(&session_token) else {
                    return err("LOCKED", "Session expired or invalid token");
                };
                sess.last_activity = Instant::now();
                match sess.vault.read_entry(&rel_path) {
                    Ok(pt) => IpcResponse::EntryBytes {
                        rel_path,
                        bytes_b64: B64.encode(pt.as_slice()),
                    },
                    Err(e) => err("READ_FAILED", &e.to_string()),
                }
            }
            IpcRequest::ExportEntry {
                session_token,
                rel_path,
                dest_path,
                auth,
            } => {
                if !caller_is_elevated {
                    return err("ADMIN_REQUIRED", "Administrator rights AND lock password are required to export plaintext.");
                }
                let mut guard = self.sessions.lock().expect("sessions lock");
                let Some(sess) = guard.get_mut(&session_token) else {
                    return err("LOCKED", "Session expired or invalid token");
                };
                // Re-authenticate before exporting plaintext outside the Built-in Vault Browser.
                if let Err(resp) = authenticate_vault(&sess.vault.vault_dir, &auth, actor) {
                    return resp;
                }
                sess.last_activity = Instant::now();
                match sess.vault.export_entry_to_path(&rel_path, Path::new(&dest_path), actor) {
                    Ok(n) => IpcResponse::EntryExported {
                        dest_path,
                        bytes_written: n,
                    },
                    Err(e) => err("EXPORT_FAILED", &e.to_string()),
                }
            }
            IpcRequest::LockSession { session_token } => {
                let mut guard = self.sessions.lock().expect("sessions lock");
                guard.remove(&session_token);
                IpcResponse::Ok {
                    message: "Vault session locked and DEK zeroized.".into(),
                }
            }
            IpcRequest::PanicLockAll => {
                self.panic_lock_all();
                IpcResponse::Ok {
                    message: "All vault sessions locked and keys zeroized.".into(),
                }
            }
            IpcRequest::ChangePassword {
                vault_dir,
                new_password,
                auth,
            } => {
                if !caller_is_elevated {
                    return err("ADMIN_REQUIRED", "Administrator rights AND current lock password are required.");
                }
                let mut vault = match authenticate_vault(Path::new(&vault_dir), &auth, actor) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                let new_pw = Zeroizing::new(new_password.into_bytes());
                match vault.change_password(new_pw.as_slice(), Argon2Params::default(), actor) {
                    Ok(()) => IpcResponse::Ok {
                        message: "Master password rotated cleanly (DEK re-wrapped).".into(),
                    },
                    Err(e) => err("ROTATE_FAILED", &e.to_string()),
                }
            }
            IpcRequest::VerifyAudit { vault_dir } => {
                match AuditLog::verify(&Path::new(&vault_dir).join(AUDIT_FILE)) {
                    Ok(count) => IpcResponse::AuditVerified { entry_count: count },
                    Err(e) => err("AUDIT_TAMPERED", &e.to_string()),
                }
            }
            IpcRequest::ReadAudit { vault_dir } => {
                match AuditLog::read_all(&Path::new(&vault_dir).join(AUDIT_FILE)) {
                    Ok(entries) => IpcResponse::AuditEntries { entries },
                    Err(e) => err("AUDIT_ERROR", &e.to_string()),
                }
            }
            IpcRequest::AuthorizeExit { vault_dir, auth } => {
                if !caller_is_elevated {
                    let _ = AuditLog::append(
                        &Path::new(&vault_dir).join(AUDIT_FILE),
                        "EXIT_DENIED_NO_ADMIN",
                        actor,
                        "unauthorized exit attempt without elevation",
                    );
                    return err("ADMIN_REQUIRED", "Administrator rights AND lock password are required to stop VaultGuard.");
                }
                if let Err(resp) = authenticate_vault(Path::new(&vault_dir), &auth, actor) {
                    let _ = AuditLog::append(
                        &Path::new(&vault_dir).join(AUDIT_FILE),
                        "EXIT_DENIED_BAD_AUTH",
                        actor,
                        "unauthorized exit attempt failed credential check",
                    );
                    return resp;
                }
                self.panic_lock_all();
                self.authorized_exit.store(true, Ordering::SeqCst);
                let _ = AuditLog::append(
                    &Path::new(&vault_dir).join(AUDIT_FILE),
                    "EXIT_AUTHORIZED",
                    actor,
                    "dual-authorized teardown armed",
                );
                IpcResponse::ExitAuthorized {
                    message: "Authorized teardown armed. Service may now stop cleanly.".into(),
                }
            }
        }
    }
}

fn authenticate_vault(
    vault_dir: &Path,
    auth: &AuthProof,
    actor: &str,
) -> Result<UnlockedVault, IpcResponse> {
    match auth {
        AuthProof::Password(pw) => unlock_with_password(vault_dir, pw.as_bytes(), actor)
            .map_err(|e| err("AUTH_FAILED", &e.to_string())),
        AuthProof::RecoveryPhrase24Words(phrase) => {
            unlock_with_recovery_phrase(vault_dir, phrase, actor)
                .map_err(|e| err("AUTH_FAILED", &e.to_string()))
        }
        AuthProof::ShamirShares(shares) => unlock_with_shamir_shares(vault_dir, shares, actor)
            .map_err(|e| err("AUTH_FAILED", &e.to_string())),
        AuthProof::PlatformSealedSlot => {
            let header = vault_core::load_header(vault_dir)
                .map_err(|e| err("INVALID_VAULT", &e.to_string()))?;
            let slot = header.platform_slot.as_ref().ok_or_else(|| {
                err("SLOT_MISSING", "Windows DPAPI/TPM convenience slot is not enabled for this vault.")
            })?;
            let raw_kek = win_dpapi::unseal_platform_kek(&slot.sealed_kek_b64)
                .map_err(|e| err("PLATFORM_UNSEAL_FAILED", &e))?;
            unlock_with_unsealed_platform_kek(vault_dir, &raw_kek, actor)
                .map_err(|e| err("AUTH_FAILED", &e.to_string()))
        }
    }
}

fn random_token_hex() -> String {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    let mut s = String::with_capacity(64);
    for byte in b {
        s.push_str(&format!("{byte:02x}"));
    }
    s
}

fn err(code: &str, message: &str) -> IpcResponse {
    IpcResponse::Error {
        code: code.to_string(),
        message: message.to_string(),
    }
}
