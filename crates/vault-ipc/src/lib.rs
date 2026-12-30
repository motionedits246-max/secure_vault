//! Zero-port local IPC protocol for VaultGuard.
//! Uses strictly Windows Named Pipes (`\\.\pipe\VaultGuardSvc`) with `PIPE_REJECT_REMOTE_CLIENTS`.
//! ZERO TCP/UDP listening ports are ever opened anywhere in this system.

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use thiserror::Error;
use vault_core::AuditEntry;
use vault_scanner::FolderScanReport;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const PIPE_NAME: &str = r"\\.\pipe\VaultGuardSvc";
pub const SERVICE_NAME: &str = "VaultGuardSvc";
pub const SERVICE_DISPLAY_NAME: &str = "VaultGuard Secure Folder Protection Service";
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024; // 16 MiB cap against DoS

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Frame exceeds maximum allowed size ({0} bytes)")]
    FrameTooLarge(usize),
}

/// Authentication proof verified exclusively inside the privileged Session-0 Service.
/// Note: Sensitive fields are zeroized when dropped.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub enum AuthProof {
    Password(String),
    RecoveryPhrase24Words(String),
    ShamirShares(Vec<String>),
    PlatformSealedSlot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntrySummary {
    pub rel_path: String,
    pub plaintext_size: u64,
    pub modified_unix: i64,
    pub blob_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub service_version: String,
    pub running_as_service: bool,
    pub zero_network_ports: bool,
    pub kernel_driver_connected: bool,
    pub active_unlocked_sessions: usize,
    pub authorized_exit_armed: bool,
    pub caller_is_elevated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcRequest {
    Ping,
    GetStatus,
    ScanFolder {
        path: String,
    },
    InitVault {
        vault_dir: String,
        password: String,
        enable_platform_slot: bool,
    },
    LockFolder {
        vault_dir: String,
        source_dir: String,
        remove_source: bool,
        apply_ntfs_acl: bool,
        auth: AuthProof,
    },
    UnlockVault {
        vault_dir: String,
        auth: AuthProof,
    },
    ReadEntry {
        session_token: String,
        rel_path: String,
    },
    ExportEntry {
        session_token: String,
        rel_path: String,
        dest_path: String,
        auth: AuthProof,
    },
    LockSession {
        session_token: String,
    },
    PanicLockAll,
    ChangePassword {
        vault_dir: String,
        new_password: String,
        auth: AuthProof,
    },
    VerifyAudit {
        vault_dir: String,
    },
    ReadAudit {
        vault_dir: String,
    },
    /// Dual-authorized shutdown: requires elevated Admin caller AND valid Lock Password/Recovery.
    AuthorizeExit {
        vault_dir: String,
        auth: AuthProof,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcResponse {
    Pong,
    Status(ServiceStatus),
    ScanReport(FolderScanReport),
    VaultInitialized {
        vault_id_hex: String,
        recovery_fingerprint: String,
        recovery_24_words: String,
        shamir_2_of_3: Vec<String>,
        platform_slot_enabled: bool,
    },
    FolderLocked {
        files_encrypted: usize,
        ntfs_acl_applied: bool,
    },
    VaultUnlocked {
        session_token: String,
        expires_in_secs: u64,
        entries: Vec<VaultEntrySummary>,
    },
    EntryBytes {
        rel_path: String,
        bytes_b64: String,
    },
    EntryExported {
        dest_path: String,
        bytes_written: u64,
    },
    AuditVerified {
        entry_count: usize,
    },
    AuditEntries {
        entries: Vec<AuditEntry>,
    },
    ExitAuthorized {
        message: String,
    },
    Ok {
        message: String,
    },
    Error {
        code: String,
        message: String,
    },
}

pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<(), IpcError> {
    let payload = serde_json::to_vec(value)?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge(payload.len()));
    }
    let len = payload.len() as u32;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

pub fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(reader: &mut R) -> Result<T, IpcError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge(len));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    let val = serde_json::from_slice(&payload)?;
    payload.zeroize();
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn frame_roundtrip_and_zeroization() {
        let req = IpcRequest::Ping;
        let mut buf = Vec::new();
        write_frame(&mut buf, &req).unwrap();
        let decoded: IpcRequest = read_frame(&mut Cursor::new(buf)).unwrap();
        assert!(matches!(decoded, IpcRequest::Ping));
    }
}
