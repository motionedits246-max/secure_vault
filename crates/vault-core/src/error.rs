use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Cryptographic error: {0}")]
    Crypto(String),

    #[error("Invalid password or authentication credential")]
    InvalidCredential,

    #[error("Vault is locked or session expired")]
    VaultLocked,

    #[error("Vault is temporarily throttled; retry in {0} seconds")]
    Throttled(u64),

    #[error("Invalid vault format or header integrity check failed: {0}")]
    InvalidFormat(String),

    #[error("Recovery key error: {0}")]
    Recovery(String),

    #[error("Shamir secret sharing error: {0}")]
    Shamir(String),

    #[error("Entry not found: {0}")]
    NotFound(String),

    #[error("Audit log integrity violation at sequence {0}: {1}")]
    AuditTampered(u64, String),

    #[error("Path traversal or invalid relative path rejected: {0}")]
    UnsafePath(String),

    #[error("Operation denied: {0}")]
    Denied(String),
}

pub type VaultResult<T> = Result<T, VaultError>;
