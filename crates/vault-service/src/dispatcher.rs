//! Core stateful request dispatcher (zero network ports, strict dual-authorization checks,
//! memory/battery-efficient Condvar reaper, and auto-lock on sleep/hibernate/Win+L/low-battery).

use crate::win_acl;
use crate::win_dpapi;
use crate::win_power;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::{rngs::OsRng, RngCore};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use vault_core::{
    init_vault, unlock_with_password, unlock_with_recovery_phrase, unlock_with_shamir_shares,
    unlock_with_unsealed_platform_kek, Argon2Params, AuditLog, UnlockedVault, VaultError,
    AUDIT_FILE, HEADER_FILE,
};
use vault_ipc::{
    Argon2Profile, AuthProof, IpcRequest, IpcResponse, PowerPolicy, ServiceStatus,
    VaultEntrySummary,
};
use vault_scanner::{check_system_folder_blocklist, scan_folder_cancellable};
use zeroize::Zeroizing;

pub const MAX_PREVIEW_BYTES: usize = 1024 * 1024; // 1 MiB cap for in-RAM preview

pub struct ActiveSession {
    pub vault: UnlockedVault,
    pub last_activity: Instant,
    pub timeout: Duration,
}

#[derive(Clone)]
pub struct ServiceState {
    pub running_as_service: bool,
    pub authorized_exit: Arc<AtomicBool>,
    pub scan_cancel: Arc<AtomicBool>,
    pub sessions: Arc<Mutex<HashMap<String, ActiveSession>>>,
    pub kernel_connected: Arc<AtomicBool>,
    pub power_policy: Arc<Mutex<PowerPolicy>>,
    pub auto_locks_triggered: Arc<AtomicU64>,
    pub last_auto_lock_reason: Arc<Mutex<Option<String>>>,
    session_wakeup: Arc<(Mutex<bool>, Condvar)>,
}

impl ServiceState {
    pub fn new(running_as_service: bool) -> Self {
        Self {
            running_as_service,
            authorized_exit: Arc::new(AtomicBool::new(false)),
            scan_cancel: Arc::new(AtomicBool::new(false)),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            kernel_connected: Arc::new(AtomicBool::new(false)),
            power_policy: Arc::new(Mutex::new(PowerPolicy::default())),
            auto_locks_triggered: Arc::new(AtomicU64::new(0)),
            last_auto_lock_reason: Arc::new(Mutex::new(None)),
            session_wakeup: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    fn notify_reaper(&self) {
        let (lock, cvar) = &*self.session_wakeup;
        if let Ok(mut active) = lock.lock() {
            *active = true;
            cvar.notify_all();
        }
    }

    /// Zero-polling background reaper: sleeps indefinitely on a Condvar when ALL vaults are locked
    /// (0.00% CPU, zero battery wakeups), and checks idle timeout + low battery every 15s only
    /// while at least one vault is unlocked.
    pub fn spawn_idle_and_battery_reaper(&self) {
        let st = self.clone();
        let _ = std::thread::Builder::new()
            .name("vg-idle-reaper".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                let (lock, cvar) = &*st.session_wakeup;
                while !st.is_exit_authorized() {
                    let has_sessions = {
                        let g = st.sessions.lock().expect("sessions lock");
                        !g.is_empty()
                    };
                    if !has_sessions {
                        let mut guard = lock.lock().expect("wakeup lock");
                        *guard = false;
                        while !*guard && !st.is_exit_authorized() {
                            guard = cvar.wait(guard).expect("cvar wait");
                        }
                        continue;
                    }
                    // Sleep passively for 15 seconds (or wake early on exit/lock)
                    let guard = lock.lock().expect("wakeup lock");
                    let _ = cvar.wait_timeout(guard, Duration::from_secs(15));

                    st.reap_expired();
                    let policy = st.power_policy.lock().expect("policy lock").clone();
                    if policy.lock_on_low_battery {
                        let (on_bat, pct) = win_power::current_power_status();
                        if on_bat == Some(true) {
                            if let Some(p) = pct {
                                if p <= policy.low_battery_threshold_pct {
                                    st.auto_lock_all(&format!("LOW_BATTERY_{p}%"));
                                }
                            }
                        }
                    }
                }
            });
    }

    pub fn reap_expired(&self) {
        let mut locked_dirs = Vec::new();
        {
            let mut guard = self.sessions.lock().expect("sessions lock");
            guard.retain(|_, sess| {
                let keep = sess.last_activity.elapsed() < sess.timeout;
                if !keep {
                    locked_dirs.push(sess.vault.vault_dir.clone());
                }
                keep
            });
        }
        if !locked_dirs.is_empty() {
            for dir in &locked_dirs {
                let _ = AuditLog::append(
                    &dir.join(AUDIT_FILE),
                    "AUTO_LOCK_IDLE",
                    "system",
                    "session expired due to idle timeout; DEK zeroized",
                );
            }
            self.auto_locks_triggered
                .fetch_add(locked_dirs.len() as u64, Ordering::Relaxed);
            *self.last_auto_lock_reason.lock().expect("reason lock") =
                Some("IDLE_TIMEOUT".to_string());
            win_power::trim_working_set();
        }
    }

    pub fn handle_power_suspend(&self) {
        let enabled = self
            .power_policy
            .lock()
            .expect("policy lock")
            .lock_on_sleep_hibernate;
        if enabled {
            self.auto_lock_all("SLEEP_OR_HIBERNATE");
        }
    }

    pub fn handle_session_lock(&self) {
        let enabled = self
            .power_policy
            .lock()
            .expect("policy lock")
            .lock_on_session_lock;
        if enabled {
            self.auto_lock_all("WINDOWS_LOCK_OR_LOGOFF");
        }
    }

    pub fn auto_lock_all(&self, reason: &str) {
        let vault_dirs: Vec<_> = {
            let mut guard = self.sessions.lock().expect("sessions lock");
            let dirs = guard.values().map(|s| s.vault.vault_dir.clone()).collect::<Vec<_>>();
            guard.clear(); // Dropping UnlockedVault zeroizes DEK in RAM immediately.
            dirs
        };
        if !vault_dirs.is_empty() {
            for dir in &vault_dirs {
                let _ = AuditLog::append(
                    &dir.join(AUDIT_FILE),
                    "AUTO_LOCK_SECURITY_EVENT",
                    "system",
                    &format!("reason={reason}; all DEKs zeroized"),
                );
            }
            self.auto_locks_triggered
                .fetch_add(1, Ordering::Relaxed);
            *self.last_auto_lock_reason.lock().expect("reason lock") =
                Some(reason.to_string());
        }
        // Always cancel any running scan & trim memory on suspend/lock.
        self.scan_cancel.store(true, Ordering::Relaxed);
        win_power::trim_working_set();
        self.notify_reaper();
    }

    pub fn panic_lock_all(&self) {
        self.auto_lock_all("PANIC_LOCK");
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
                let (on_battery, battery_percent) = win_power::current_power_status();
                let policy = self.power_policy.lock().expect("policy lock").clone();
                let last_reason = self.last_auto_lock_reason.lock().expect("reason lock").clone();
                IpcResponse::Status(ServiceStatus {
                    service_version: env!("CARGO_PKG_VERSION").to_string(),
                    running_as_service: self.running_as_service,
                    zero_network_ports: true,
                    kernel_driver_connected: self.kernel_connected.load(Ordering::SeqCst),
                    active_unlocked_sessions: active,
                    authorized_exit_armed: self.is_exit_authorized(),
                    caller_is_elevated,
                    working_set_kb: win_power::current_working_set_kb(),
                    on_battery,
                    battery_percent,
                    auto_locks_triggered: self.auto_locks_triggered.load(Ordering::Relaxed),
                    last_auto_lock_reason: last_reason,
                    power_policy: policy,
                })
            }
            IpcRequest::CancelScan => {
                self.scan_cancel.store(true, Ordering::Relaxed);
                IpcResponse::Ok {
                    message: "Scan cancellation signal sent.".into(),
                }
            }
            IpcRequest::ScanFolder { path } => {
                self.scan_cancel.store(false, Ordering::Relaxed);
                IpcResponse::ScanReport(scan_folder_cancellable(Path::new(&path), &self.scan_cancel))
            }
            IpcRequest::GetPowerPolicy => {
                IpcResponse::PowerPolicy(self.power_policy.lock().expect("policy lock").clone())
            }
            IpcRequest::SetPowerPolicy { policy } => {
                if !caller_is_elevated {
                    return err("ADMIN_REQUIRED", "Administrator rights are required to change auto-lock power policy.");
                }
                let mut p = policy;
                p.low_battery_threshold_pct = p.low_battery_threshold_pct.clamp(3, 50);
                p.idle_timeout_secs = p.idle_timeout_secs.clamp(30, 3600);
                *self.power_policy.lock().expect("policy lock") = p.clone();
                IpcResponse::PowerPolicy(p)
            }
            IpcRequest::InitVault {
                vault_dir,
                password,
                enable_platform_slot,
                argon2_profile,
            } => {
                if !caller_is_elevated {
                    return err("ADMIN_REQUIRED", "Administrator rights are required to initialize a protected vault.");
                }
                if let Some(reason) = check_system_folder_blocklist(Path::new(&vault_dir)) {
                    return err("SYS_PATH_BLOCKED", &reason);
                }
                let a2 = match argon2_profile {
                    Argon2Profile::BatteryLowRam => Argon2Params::battery_low_ram(),
                    Argon2Profile::Balanced => Argon2Params::default(),
                    Argon2Profile::HighSecurity => Argon2Params::high_security(),
                };
                let pw = Zeroizing::new(password.into_bytes());
                let res = match init_vault(Path::new(&vault_dir), pw.as_slice(), a2, actor) {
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
                // Immediately secure VaultGuard's own storage directory on C: with protected NTFS DACL
                let _ = win_acl::lock_folder_ntfs(Path::new(&vault_dir), self.running_as_service);
                win_power::trim_working_set();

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
                if !Path::new(&vault_dir).join(HEADER_FILE).exists() {
                    return err(
                        "VAULT_NOT_FOUND",
                        &format!(
                            "No vault found at '{vault_dir}'. Open 'Vault Setup' first to create a vault and save your Recovery Key."
                        ),
                    );
                }
                if !Path::new(&source_dir).is_dir() {
                    return err(
                        "SOURCE_NOT_FOUND",
                        &format!("Target folder '{source_dir}' does not exist."),
                    );
                }
                let mut vault = match authenticate_vault(Path::new(&vault_dir), &auth, actor) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                self.scan_cancel.store(false, Ordering::Relaxed);
                let count = match vault.ingest_directory_cancellable(
                    Path::new(&source_dir),
                    remove_source,
                    actor,
                    &self.scan_cancel,
                ) {
                    Ok(n) => n,
                    Err(e) => return err("LOCK_FAILED", &e.to_string()),
                };
                drop(vault);

                let mut ntfs_ok = false;
                if apply_ntfs_acl {
                    ntfs_ok = win_acl::lock_folder_ntfs(Path::new(&vault_dir), self.running_as_service).is_ok();
                }
                win_power::trim_working_set();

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

                let timeout_secs = self.power_policy.lock().expect("policy lock").idle_timeout_secs;
                let token = random_token_hex();
                let mut guard = self.sessions.lock().expect("sessions lock");
                guard.insert(
                    token.clone(),
                    ActiveSession {
                        vault,
                        last_activity: Instant::now(),
                        timeout: Duration::from_secs(timeout_secs),
                    },
                );
                drop(guard);
                self.notify_reaper();

                IpcResponse::VaultUnlocked {
                    session_token: token,
                    expires_in_secs: timeout_secs,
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
                match sess.vault.read_entry_capped(&rel_path, MAX_PREVIEW_BYTES) {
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
            IpcRequest::AddSingleFile {
                session_token,
                src_path,
                rel_path,
            } => {
                if !caller_is_elevated {
                    return err("ADMIN_REQUIRED", "Administrator rights are required to add files into a locked vault.");
                }
                let mut guard = self.sessions.lock().expect("sessions lock");
                let Some(sess) = guard.get_mut(&session_token) else {
                    return err("LOCKED", "Session expired or invalid token");
                };
                sess.last_activity = Instant::now();
                match sess.vault.put_file_from_path(&rel_path, Path::new(&src_path), actor) {
                    Ok(entry) => IpcResponse::Ok {
                        message: format!("Added {} ({} bytes) as {}", entry.rel_path, entry.plaintext_size, entry.blob_name),
                    },
                    Err(e) => err("ADD_FAILED", &e.to_string()),
                }
            }
            IpcRequest::RemoveEntry {
                session_token,
                rel_path,
                auth,
            } => {
                if !caller_is_elevated {
                    return err("ADMIN_REQUIRED", "Administrator rights AND password are required to delete vault entries.");
                }
                let mut guard = self.sessions.lock().expect("sessions lock");
                let Some(sess) = guard.get_mut(&session_token) else {
                    return err("LOCKED", "Session expired or invalid token");
                };
                if let Err(resp) = authenticate_vault(&sess.vault.vault_dir, &auth, actor) {
                    return resp;
                }
                sess.last_activity = Instant::now();
                match sess.vault.remove_entry(&rel_path, actor) {
                    Ok(()) => IpcResponse::Ok {
                        message: format!("Removed encrypted entry {rel_path}"),
                    },
                    Err(e) => err("REMOVE_FAILED", &e.to_string()),
                }
            }
            IpcRequest::VerifyVaultIntegrity { session_token } => {
                let mut guard = self.sessions.lock().expect("sessions lock");
                let Some(sess) = guard.get_mut(&session_token) else {
                    return err("LOCKED", "Session expired or invalid token");
                };
                sess.last_activity = Instant::now();
                match sess.vault.verify_all_blobs() {
                    Ok(n) => IpcResponse::IntegrityVerified { blobs_verified: n },
                    Err(e) => err("INTEGRITY_FAILED", &e.to_string()),
                }
            }
            IpcRequest::LockSession { session_token } => {
                let mut guard = self.sessions.lock().expect("sessions lock");
                guard.remove(&session_token);
                drop(guard);
                win_power::trim_working_set();
                IpcResponse::Ok {
                    message: "Vault session locked, DEK zeroized, working set trimmed.".into(),
                }
            }
            IpcRequest::PanicLockAll => {
                self.panic_lock_all();
                IpcResponse::Ok {
                    message: "All vault sessions locked, keys zeroized, memory trimmed.".into(),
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
                    Ok(()) => {
                        win_power::trim_working_set();
                        IpcResponse::Ok {
                            message: "Master password rotated cleanly (DEK re-wrapped).".into(),
                        }
                    }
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
                self.notify_reaper();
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

#[allow(clippy::result_large_err)]
fn map_vault_err(e: VaultError) -> IpcResponse {
    match e {
        VaultError::InvalidCredential => err("AUTH_FAILED", "Invalid password or recovery key."),
        VaultError::Throttled(secs) => err("THROTTLED", &format!("Too many failed attempts; retry in {secs}s.")),
        VaultError::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => err(
            "VAULT_NOT_FOUND",
            "Vault files not found at that folder. Open 'Vault Setup' first to create a vault.",
        ),
        VaultError::Io(io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied => err(
            "ACCESS_DENIED",
            "Access denied reading vault files. If locked by Session-0 service, use the service mode.",
        ),
        VaultError::Io(io_err) => err("IO_ERROR", &format!("I/O error: {io_err}")),
        VaultError::InvalidFormat(msg) => err("INVALID_VAULT", &msg),
        VaultError::Denied(msg) => err("DENIED", &msg),
        other => err("AUTH_FAILED", &other.to_string()),
    }
}

#[allow(clippy::result_large_err)]
fn authenticate_vault(
    vault_dir: &Path,
    auth: &AuthProof,
    actor: &str,
) -> Result<UnlockedVault, IpcResponse> {
    if !vault_dir.join(HEADER_FILE).exists() {
        return Err(err(
            "VAULT_NOT_FOUND",
            &format!(
                "No vault found at '{}'. Open 'Vault Setup' first to create a vault and save your Recovery Key.",
                vault_dir.display()
            ),
        ));
    }
    match auth {
        AuthProof::Password(pw) => unlock_with_password(vault_dir, pw.as_bytes(), actor)
            .map_err(map_vault_err),
        AuthProof::RecoveryPhrase24Words(phrase) => {
            unlock_with_recovery_phrase(vault_dir, phrase, actor)
                .map_err(map_vault_err)
        }
        AuthProof::ShamirShares(shares) => unlock_with_shamir_shares(vault_dir, shares, actor)
            .map_err(map_vault_err),
        AuthProof::PlatformSealedSlot => {
            let header = vault_core::load_header(vault_dir)
                .map_err(map_vault_err)?;
            let slot = header.platform_slot.as_ref().ok_or_else(|| {
                err("SLOT_MISSING", "Windows DPAPI/TPM convenience slot is not enabled for this vault.")
            })?;
            let raw_kek = win_dpapi::unseal_platform_kek(&slot.sealed_kek_b64)
                .map_err(|e| err("PLATFORM_UNSEAL_FAILED", &e))?;
            unlock_with_unsealed_platform_kek(vault_dir, &raw_kek, actor)
                .map_err(map_vault_err)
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
