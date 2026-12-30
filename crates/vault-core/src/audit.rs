use crate::crypto::sha256_hex;
use crate::error::{VaultError, VaultResult};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_utc: String,
    pub event_type: String,
    pub actor: String,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl AuditEntry {
    fn compute_hash(
        seq: u64,
        timestamp_utc: &str,
        event_type: &str,
        actor: &str,
        detail: &str,
        prev_hash: &str,
    ) -> String {
        let canonical = format!(
            "{seq}|{timestamp_utc}|{event_type}|{actor}|{detail}|{prev_hash}"
        );
        sha256_hex(canonical.as_bytes())
    }
}

pub struct AuditLog;

impl AuditLog {
    pub fn append(
        log_path: &Path,
        event_type: &str,
        actor: &str,
        detail: &str,
    ) -> VaultResult<AuditEntry> {
        let (last_seq, prev_hash) = match Self::read_tail_state(log_path) {
            Ok(Some((seq, hash))) => (seq, hash),
            Ok(None) => (0, GENESIS_HASH.to_string()),
            Err(e) => return Err(e),
        };

        let seq = last_seq + 1;
        let timestamp_utc = Utc::now().to_rfc3339();
        let entry_hash = AuditEntry::compute_hash(
            seq,
            &timestamp_utc,
            event_type,
            actor,
            detail,
            &prev_hash,
        );
        let entry = AuditEntry {
            seq,
            timestamp_utc,
            event_type: event_type.to_string(),
            actor: actor.to_string(),
            detail: detail.to_string(),
            prev_hash,
            entry_hash,
        };

        if let Some(parent) = log_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)?;
        let line = serde_json::to_string(&entry)?;
        writeln!(file, "{line}")?;
        file.sync_all()?;
        Ok(entry)
    }

    pub fn read_all(log_path: &Path) -> VaultResult<Vec<AuditEntry>> {
        if !log_path.exists() {
            return Ok(Vec::new());
        }
        let file = fs::File::open(log_path)?;
        let reader = BufReader::new(file);
        let mut entries = Vec::new();
        for (line_idx, line_res) in reader.lines().enumerate() {
            let line = line_res?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: AuditEntry = serde_json::from_str(&line).map_err(|e| {
                VaultError::AuditTampered((line_idx + 1) as u64, format!("Corrupt JSON: {e}"))
            })?;
            entries.push(entry);
        }
        Ok(entries)
    }

    /// Verifies the full SHA-256 hash chain from genesis to head.
    pub fn verify(log_path: &Path) -> VaultResult<usize> {
        let entries = Self::read_all(log_path)?;
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut expected_seq = 1u64;
        for entry in &entries {
            if entry.seq != expected_seq {
                return Err(VaultError::AuditTampered(
                    entry.seq,
                    format!("Sequence break: expected {expected_seq}"),
                ));
            }
            if entry.prev_hash != expected_prev {
                return Err(VaultError::AuditTampered(
                    entry.seq,
                    "Previous hash link mismatch".into(),
                ));
            }
            let recomputed = AuditEntry::compute_hash(
                entry.seq,
                &entry.timestamp_utc,
                &entry.event_type,
                &entry.actor,
                &entry.detail,
                &entry.prev_hash,
            );
            if entry.entry_hash != recomputed {
                return Err(VaultError::AuditTampered(
                    entry.seq,
                    "Entry hash mismatch (content modified)".into(),
                ));
            }
            expected_prev = entry.entry_hash.clone();
            expected_seq += 1;
        }
        Ok(entries.len())
    }

    fn read_tail_state(log_path: &Path) -> VaultResult<Option<(u64, String)>> {
        let entries = Self::read_all(log_path)?;
        if entries.is_empty() {
            return Ok(None);
        }
        // Verify before appending so silent mid-file tampering cannot be sealed over.
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut expected_seq = 1u64;
        for entry in &entries {
            if entry.seq != expected_seq || entry.prev_hash != expected_prev {
                return Err(VaultError::AuditTampered(
                    entry.seq,
                    "Broken chain detected prior to append".into(),
                ));
            }
            let recomputed = AuditEntry::compute_hash(
                entry.seq,
                &entry.timestamp_utc,
                &entry.event_type,
                &entry.actor,
                &entry.detail,
                &entry.prev_hash,
            );
            if entry.entry_hash != recomputed {
                return Err(VaultError::AuditTampered(
                    entry.seq,
                    "Tampered entry detected prior to append".into(),
                ));
            }
            expected_prev = entry.entry_hash.clone();
            expected_seq += 1;
        }
        let last = entries.last().expect("non-empty");
        Ok(Some((last.seq, last.entry_hash.clone())))
    }
}
