//! Exponential backoff rate-limiter for failed authentication attempts.
//! Protected by HMAC-SHA256 integrity verification (fail-closed cooldown on tamper).
//! Note: In user mode alone, an Admin could delete this file; Phase 2 minifilter prevents deletion.

use crate::crypto::{derive_subkey, hmac_sha256, verify_hmac_sha256};
use crate::error::{VaultError, VaultResult};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

const TAMPER_COOLDOWN_SECS: i64 = 30;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthThrottleState {
    pub failed_attempts: u32,
    pub locked_until_unix: i64,
    pub last_failure_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedThrottleEnvelope {
    state: AuthThrottleState,
    hmac_hex: String,
}

fn state_mac_key(vault_salt: &[u8]) -> VaultResult<[u8; 32]> {
    Ok(*derive_subkey(vault_salt, b"VaultGuard-Throttle", b"hmac-v1")?)
}

fn compute_backoff_seconds(failed_attempts: u32) -> i64 {
    match failed_attempts {
        0..=2 => 0,
        3 => 5,
        4 => 15,
        5 => 30,
        6 => 60,
        7 => 180,
        8 => 300,
        _ => 900, // cap at 15 minutes
    }
}

pub fn load_state(path: &Path, vault_salt: &[u8]) -> AuthThrottleState {
    if !path.exists() {
        return AuthThrottleState::default();
    }
    let now = Utc::now().timestamp();
    let fail_closed = || AuthThrottleState {
        failed_attempts: 5,
        locked_until_unix: now + TAMPER_COOLDOWN_SECS,
        last_failure_unix: now,
    };

    let Ok(raw) = fs::read(path) else {
        return fail_closed();
    };
    let Ok(env) = serde_json::from_slice::<SignedThrottleEnvelope>(&raw) else {
        return fail_closed();
    };
    let Ok(payload) = serde_json::to_vec(&env.state) else {
        return fail_closed();
    };
    let Ok(tag) = hex::decode(&env.hmac_hex) else {
        return fail_closed();
    };
    let Ok(key) = state_mac_key(vault_salt) else {
        return fail_closed();
    };
    if !verify_hmac_sha256(&key, &payload, &tag) {
        return fail_closed();
    }
    env.state
}

pub fn save_state(path: &Path, vault_salt: &[u8], state: &AuthThrottleState) -> VaultResult<()> {
    let key = state_mac_key(vault_salt)?;
    let payload = serde_json::to_vec(state)?;
    let tag = hmac_sha256(&key, &payload)?;
    let env = SignedThrottleEnvelope {
        state: state.clone(),
        hmac_hex: hex::encode(tag),
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(&env)?)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn check_allowed(path: &Path, vault_salt: &[u8]) -> VaultResult<()> {
    let state = load_state(path, vault_salt);
    let now = Utc::now().timestamp();
    if state.locked_until_unix > now {
        return Err(VaultError::Throttled((state.locked_until_unix - now) as u64));
    }
    Ok(())
}

pub fn record_failure(path: &Path, vault_salt: &[u8]) -> VaultResult<AuthThrottleState> {
    let mut state = load_state(path, vault_salt);
    let now = Utc::now().timestamp();
    state.failed_attempts = state.failed_attempts.saturating_add(1);
    state.last_failure_unix = now;
    let delay = compute_backoff_seconds(state.failed_attempts);
    state.locked_until_unix = now + delay;
    save_state(path, vault_salt, &state)?;
    Ok(state)
}

pub fn record_success(path: &Path, vault_salt: &[u8]) -> VaultResult<()> {
    save_state(path, vault_salt, &AuthThrottleState::default())
}
