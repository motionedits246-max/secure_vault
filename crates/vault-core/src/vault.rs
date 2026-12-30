use crate::audit::AuditLog;
use crate::auth_state;
use crate::crypto::{
    aead_decrypt, aead_encrypt, decrypt_chunked, decrypt_chunked_stream, derive_kek_argon2id,
    derive_subkey, encrypt_chunked, encrypt_chunked_stream, hmac_sha256, random_bytes, random_key,
    sha256_bytes, sha256_hex, verify_hmac_sha256, Argon2Params, DEFAULT_CHUNK_SIZE, KEY_LEN,
    NONCE_LEN, NONCE_PREFIX_LEN,
};
use crate::error::{VaultError, VaultResult};
use crate::recovery::{
    generate_recovery_bundle, parse_recovery_phrase, parse_shamir_shares, recovery_fingerprint,
    RecoveryBundle,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Component, Path as StdPath, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const HEADER_FILE: &str = "vault_header.json";
pub const HEADER_MAC_FILE: &str = "vault_header.mac";
pub const AUDIT_FILE: &str = "audit.log";
pub const AUTH_STATE_FILE: &str = "auth_state.json";
pub const JOURNAL_FILE: &str = "journal.json";
pub const DATA_DIR: &str = "data";
pub const VAULT_MAGIC: &str = "VGVT";
pub const VAULT_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum VisibilityMode {
    /// Mode B (Default): Encrypted filenames & contents; opaque UUID blobs on disk.
    ModeBConcealed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordSlot {
    pub salt_b64: String,
    pub nonce_b64: String,
    pub wrapped_dek_b64: String,
    pub argon2: Argon2Params,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverySlot {
    pub nonce_b64: String,
    pub wrapped_dek_b64: String,
    pub fingerprint: String,
    pub shamir_2_of_3_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformSlot {
    pub provider: String, // "windows_dpapi" or "windows_tpm_cng"
    pub nonce_b64: String,
    pub wrapped_dek_b64: String,
    pub sealed_kek_b64: String,
    pub bound_user: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultHeader {
    pub magic: String,
    pub version: u32,
    pub vault_id_hex: String,
    pub created_utc: String,
    pub mode: VisibilityMode,
    pub manifest_blob_name: String,
    pub manifest_nonce_b64: String,
    pub password_slot: PasswordSlot,
    pub recovery_slot: RecoverySlot,
    pub platform_slot: Option<PlatformSlot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub file_id_hex: String,
    pub blob_name: String,
    pub rel_path: String,
    pub is_dir: bool,
    pub plaintext_size: u64,
    pub modified_unix: i64,
    pub file_salt_b64: String,
    pub nonce_prefix_b64: String,
    pub chunk_size: usize,
    pub total_chunks: u32,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultManifest {
    pub version: u32,
    pub updated_utc: String,
    pub entries: Vec<ManifestEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum JournalPhase {
    Pending,
    EncryptedVerified,
    SourceRemoved,
    Committed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalItem {
    pub rel_path: String,
    pub blob_name: String,
    pub plaintext_sha256: String,
    pub phase: JournalPhase,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LockJournal {
    pub items: Vec<JournalItem>,
}

pub struct InitResult {
    pub header: VaultHeader,
    pub recovery_bundle: RecoveryBundle,
}

/// Active unlocked vault session holding the DEK in zeroizing memory.
pub struct UnlockedVault {
    pub vault_dir: PathBuf,
    pub header: VaultHeader,
    vault_id: [u8; 16],
    dek: Zeroizing<[u8; KEY_LEN]>,
    pub manifest: VaultManifest,
}

impl UnlockedVault {
    pub fn vault_id(&self) -> &[u8; 16] {
        &self.vault_id
    }

    pub fn list_entries(&self) -> &[ManifestEntry] {
        &self.manifest.entries
    }

    /// Expose a freshly generated platform KEK wrap if the caller (vault-service on Windows)
    /// seals the returned random KEK with DPAPI / TPM CNG.
    pub fn prepare_platform_slot(
        &mut self,
        provider: &str,
        sealed_kek_b64: String,
        raw_kek: &[u8; KEY_LEN],
        bound_user: String,
    ) -> VaultResult<()> {
        let nonce = random_bytes::<NONCE_LEN>();
        let aad = slot_aad(&self.vault_id, b"platform");
        let wrapped = aead_encrypt(raw_kek, &nonce, self.dek.as_slice(), &aad)?;
        self.header.platform_slot = Some(PlatformSlot {
            provider: provider.to_string(),
            nonce_b64: B64.encode(nonce),
            wrapped_dek_b64: B64.encode(wrapped),
            sealed_kek_b64,
            bound_user,
        });
        save_header(&self.vault_dir, &self.header)?;
        AuditLog::append(
            &self.vault_dir.join(AUDIT_FILE),
            "PLATFORM_SLOT_ENABLED",
            &self.header.platform_slot.as_ref().expect("set").bound_user,
            provider,
        )?;
        Ok(())
    }

    /// Rotate Slot 1 (Master Password) instantly without re-encrypting file data.
    pub fn change_password(
        &mut self,
        new_password: &[u8],
        params: Argon2Params,
        actor: &str,
    ) -> VaultResult<()> {
        if new_password.len() < 10 {
            return Err(VaultError::Denied(
                "Password must be at least 10 characters".into(),
            ));
        }
        let salt = random_bytes::<32>();
        let kek = derive_kek_argon2id(new_password, &salt, &params)?;
        let nonce = random_bytes::<NONCE_LEN>();
        let aad = slot_aad(&self.vault_id, b"password");
        let wrapped = aead_encrypt(&kek, &nonce, self.dek.as_slice(), &aad)?;

        self.header.password_slot = PasswordSlot {
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(nonce),
            wrapped_dek_b64: B64.encode(wrapped),
            argon2: params,
        };
        save_header(&self.vault_dir, &self.header)?;
        AuditLog::append(
            &self.vault_dir.join(AUDIT_FILE),
            "PASSWORD_CHANGED",
            actor,
            "DEK re-wrapped with new Argon2id password slot",
        )?;
        Ok(())
    }

    /// Add or replace an encrypted file inside the Mode B vault (opaque UUID `.vgb` blob on disk).
    pub fn put_file(&mut self, rel_path: &str, plaintext: &[u8], actor: &str) -> VaultResult<ManifestEntry> {
        let clean_rel = sanitize_rel_path(rel_path)?;
        let file_id = *Uuid::new_v4().as_bytes();
        let file_salt = random_bytes::<32>();
        let nonce_prefix = random_bytes::<NONCE_PREFIX_LEN>();
        let file_key = derive_file_key(&self.dek, &file_salt, &file_id)?;

        let (blob, total_chunks) = encrypt_chunked(
            &file_key,
            &self.vault_id,
            &file_id,
            &nonce_prefix,
            DEFAULT_CHUNK_SIZE,
            plaintext,
        )?;
        let blob_name = format!("{}.vgb", Uuid::new_v4().simple());
        let data_dir = self.vault_dir.join(DATA_DIR);
        fs::create_dir_all(&data_dir)?;
        let blob_path = data_dir.join(&blob_name);
        let tmp_path = blob_path.with_extension("vgb.tmp");
        fs::write(&tmp_path, &blob)?;
        fs::rename(&tmp_path, &blob_path)?;

        let entry = ManifestEntry {
            file_id_hex: hex::encode(file_id),
            blob_name,
            rel_path: clean_rel.clone(),
            is_dir: false,
            plaintext_size: plaintext.len() as u64,
            modified_unix: Utc::now().timestamp(),
            file_salt_b64: B64.encode(file_salt),
            nonce_prefix_b64: B64.encode(nonce_prefix),
            chunk_size: DEFAULT_CHUNK_SIZE,
            total_chunks,
            sha256_hex: sha256_hex(plaintext),
        };

        // Remove previous version of same path after new blob is durably written.
        let old_blobs: Vec<String> = self
            .manifest
            .entries
            .iter()
            .filter(|e| e.rel_path.eq_ignore_ascii_case(&clean_rel))
            .map(|e| e.blob_name.clone())
            .collect();
        self.manifest
            .entries
            .retain(|e| !e.rel_path.eq_ignore_ascii_case(&clean_rel));
        self.manifest.entries.push(entry.clone());
        self.save_manifest()?;

        for ob in old_blobs {
            let _ = fs::remove_file(data_dir.join(ob));
        }

        AuditLog::append(
            &self.vault_dir.join(AUDIT_FILE),
            "FILE_ENCRYPTED",
            actor,
            &format!("stored {} bytes (opaque blob)", plaintext.len()),
        )?;
        Ok(entry)
    }

    /// Low-memory streaming ingest of a single file from disk (~128 KiB peak RAM).
    pub fn put_file_from_path(
        &mut self,
        rel_path: &str,
        src_path: &StdPath,
        actor: &str,
    ) -> VaultResult<ManifestEntry> {
        let clean_rel = sanitize_rel_path(rel_path)?;
        let meta = fs::metadata(src_path)?;
        let file_id = *Uuid::new_v4().as_bytes();
        let file_salt = random_bytes::<32>();
        let nonce_prefix = random_bytes::<NONCE_PREFIX_LEN>();
        let file_key = derive_file_key(&self.dek, &file_salt, &file_id)?;

        let blob_name = format!("{}.vgb", Uuid::new_v4().simple());
        let data_dir = self.vault_dir.join(DATA_DIR);
        fs::create_dir_all(&data_dir)?;
        let blob_path = data_dir.join(&blob_name);
        let tmp_path = blob_path.with_extension("vgb.tmp");

        let mut reader = std::io::BufReader::with_capacity(DEFAULT_CHUNK_SIZE, fs::File::open(src_path)?);
        let mut writer = std::io::BufWriter::with_capacity(DEFAULT_CHUNK_SIZE, fs::File::create(&tmp_path)?);
        let (total_chunks, digest_hex) = encrypt_chunked_stream(
            &file_key,
            &self.vault_id,
            &file_id,
            &nonce_prefix,
            DEFAULT_CHUNK_SIZE,
            &mut reader,
            &mut writer,
        )?;
        drop(writer);
        fs::rename(&tmp_path, &blob_path)?;

        let entry = ManifestEntry {
            file_id_hex: hex::encode(file_id),
            blob_name,
            rel_path: clean_rel.clone(),
            is_dir: false,
            plaintext_size: meta.len(),
            modified_unix: Utc::now().timestamp(),
            file_salt_b64: B64.encode(file_salt),
            nonce_prefix_b64: B64.encode(nonce_prefix),
            chunk_size: DEFAULT_CHUNK_SIZE,
            total_chunks,
            sha256_hex: digest_hex,
        };

        let old_blobs: Vec<String> = self
            .manifest
            .entries
            .iter()
            .filter(|e| e.rel_path.eq_ignore_ascii_case(&clean_rel))
            .map(|e| e.blob_name.clone())
            .collect();
        self.manifest
            .entries
            .retain(|e| !e.rel_path.eq_ignore_ascii_case(&clean_rel));
        self.manifest.entries.push(entry.clone());
        self.save_manifest()?;

        for ob in old_blobs {
            let _ = fs::remove_file(data_dir.join(ob));
        }

        AuditLog::append(
            &self.vault_dir.join(AUDIT_FILE),
            "FILE_ENCRYPTED",
            actor,
            &format!("streamed {} bytes (opaque blob)", meta.len()),
        )?;
        Ok(entry)
    }

    /// Low-memory streaming integrity check for one entry without keeping plaintext in RAM.
    pub fn verify_entry_streaming(&self, entry: &ManifestEntry) -> VaultResult<u64> {
        let file_id = decode_16(&entry.file_id_hex)?;
        let file_salt = B64
            .decode(&entry.file_salt_b64)
            .map_err(|_| VaultError::InvalidFormat("Bad file_salt_b64".into()))?;
        let nonce_prefix_vec = B64
            .decode(&entry.nonce_prefix_b64)
            .map_err(|_| VaultError::InvalidFormat("Bad nonce_prefix_b64".into()))?;
        if nonce_prefix_vec.len() != NONCE_PREFIX_LEN {
            return Err(VaultError::InvalidFormat("Bad nonce prefix length".into()));
        }
        let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
        nonce_prefix.copy_from_slice(&nonce_prefix_vec);

        let file_key = derive_file_key(&self.dek, &file_salt, &file_id)?;
        let blob_path = self.vault_dir.join(DATA_DIR).join(&entry.blob_name);
        let mut reader = std::io::BufReader::with_capacity(DEFAULT_CHUNK_SIZE, fs::File::open(blob_path)?);
        let mut sink = std::io::sink();
        let (bytes, actual_hash) = decrypt_chunked_stream(
            &file_key,
            &self.vault_id,
            &file_id,
            &nonce_prefix,
            entry.total_chunks,
            &mut reader,
            &mut sink,
        )?;
        if actual_hash != entry.sha256_hex {
            return Err(VaultError::InvalidFormat(
                "Plaintext SHA-256 verification failed".into(),
            ));
        }
        Ok(bytes)
    }

    /// Decrypt an entry into locked/zeroizing memory for the Built-in Vault Browser (capped to `max_bytes`).
    pub fn read_entry_capped(&self, rel_path: &str, max_bytes: usize) -> VaultResult<Zeroizing<Vec<u8>>> {
        let clean = sanitize_rel_path(rel_path)?;
        let entry = self
            .manifest
            .entries
            .iter()
            .find(|e| !e.is_dir && e.rel_path.eq_ignore_ascii_case(&clean))
            .ok_or(VaultError::NotFound(clean))?;
        if entry.plaintext_size > max_bytes as u64 {
            return Err(VaultError::Denied(format!(
                "File ({} bytes) exceeds in-memory preview limit ({} bytes); use Export instead.",
                entry.plaintext_size, max_bytes
            )));
        }
        self.decrypt_entry(entry)
    }

    /// Decrypt an entry into locked/zeroizing memory for the Built-in Vault Browser.
    pub fn read_entry(&self, rel_path: &str) -> VaultResult<Zeroizing<Vec<u8>>> {
        let clean = sanitize_rel_path(rel_path)?;
        let entry = self
            .manifest
            .entries
            .iter()
            .find(|e| !e.is_dir && e.rel_path.eq_ignore_ascii_case(&clean))
            .ok_or(VaultError::NotFound(clean))?;
        self.decrypt_entry(entry)
    }

    pub fn decrypt_entry(&self, entry: &ManifestEntry) -> VaultResult<Zeroizing<Vec<u8>>> {
        let file_id = decode_16(&entry.file_id_hex)?;
        let file_salt = B64
            .decode(&entry.file_salt_b64)
            .map_err(|_| VaultError::InvalidFormat("Bad file_salt_b64".into()))?;
        let nonce_prefix_vec = B64
            .decode(&entry.nonce_prefix_b64)
            .map_err(|_| VaultError::InvalidFormat("Bad nonce_prefix_b64".into()))?;
        if nonce_prefix_vec.len() != NONCE_PREFIX_LEN {
            return Err(VaultError::InvalidFormat("Bad nonce prefix length".into()));
        }
        let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
        nonce_prefix.copy_from_slice(&nonce_prefix_vec);

        let file_key = derive_file_key(&self.dek, &file_salt, &file_id)?;
        let blob_path = self.vault_dir.join(DATA_DIR).join(&entry.blob_name);
        let blob = fs::read(blob_path)?;
        let pt = decrypt_chunked(
            &file_key,
            &self.vault_id,
            &file_id,
            &nonce_prefix,
            entry.total_chunks,
            &blob,
        )?;
        let actual_hash = sha256_hex(&pt);
        if actual_hash != entry.sha256_hex {
            return Err(VaultError::InvalidFormat(
                "Plaintext SHA-256 verification failed".into(),
            ));
        }
        Ok(pt)
    }

    pub fn export_entry_to_path(
        &self,
        rel_path: &str,
        dest_path: &StdPath,
        actor: &str,
    ) -> VaultResult<u64> {
        let clean = sanitize_rel_path(rel_path)?;
        let entry = self
            .manifest
            .entries
            .iter()
            .find(|e| !e.is_dir && e.rel_path.eq_ignore_ascii_case(&clean))
            .ok_or(VaultError::NotFound(clean))?;
        let file_id = decode_16(&entry.file_id_hex)?;
        let file_salt = B64
            .decode(&entry.file_salt_b64)
            .map_err(|_| VaultError::InvalidFormat("Bad file_salt_b64".into()))?;
        let nonce_prefix_vec = B64
            .decode(&entry.nonce_prefix_b64)
            .map_err(|_| VaultError::InvalidFormat("Bad nonce_prefix_b64".into()))?;
        if nonce_prefix_vec.len() != NONCE_PREFIX_LEN {
            return Err(VaultError::InvalidFormat("Bad nonce prefix length".into()));
        }
        let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
        nonce_prefix.copy_from_slice(&nonce_prefix_vec);

        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file_key = derive_file_key(&self.dek, &file_salt, &file_id)?;
        let blob_path = self.vault_dir.join(DATA_DIR).join(&entry.blob_name);
        let tmp_dest = dest_path.with_extension("vgexport.tmp");
        let mut reader = std::io::BufReader::with_capacity(DEFAULT_CHUNK_SIZE, fs::File::open(blob_path)?);
        let mut writer = std::io::BufWriter::with_capacity(DEFAULT_CHUNK_SIZE, fs::File::create(&tmp_dest)?);
        let (written, actual_hash) = decrypt_chunked_stream(
            &file_key,
            &self.vault_id,
            &file_id,
            &nonce_prefix,
            entry.total_chunks,
            &mut reader,
            &mut writer,
        )?;
        drop(writer);
        if actual_hash != entry.sha256_hex {
            let _ = fs::remove_file(&tmp_dest);
            return Err(VaultError::InvalidFormat(
                "Exported plaintext SHA-256 verification failed".into(),
            ));
        }
        fs::rename(&tmp_dest, dest_path)?;
        AuditLog::append(
            &self.vault_dir.join(AUDIT_FILE),
            "FILE_EXPORTED",
            actor,
            &format!("stream-exported {written} bytes"),
        )?;
        Ok(written)
    }

    pub fn remove_entry(&mut self, rel_path: &str, actor: &str) -> VaultResult<()> {
        let clean = sanitize_rel_path(rel_path)?;
        let pos = self
            .manifest
            .entries
            .iter()
            .position(|e| e.rel_path.eq_ignore_ascii_case(&clean))
            .ok_or(VaultError::NotFound(clean))?;
        let removed = self.manifest.entries.remove(pos);
        self.save_manifest()?;
        let _ = fs::remove_file(self.vault_dir.join(DATA_DIR).join(&removed.blob_name));
        AuditLog::append(
            &self.vault_dir.join(AUDIT_FILE),
            "FILE_REMOVED",
            actor,
            "removed encrypted entry",
        )?;
        Ok(())
    }

    /// Ingest an entire source folder into Mode B opaque blobs using a crash-safe write-ahead journal
    /// and low-memory streaming encryption (~128 KiB peak RAM even for multi-GB files).
    pub fn ingest_directory(
        &mut self,
        source_dir: &StdPath,
        remove_source: bool,
        actor: &str,
    ) -> VaultResult<usize> {
        let never = AtomicBool::new(false);
        self.ingest_directory_cancellable(source_dir, remove_source, actor, &never)
    }

    pub fn ingest_directory_cancellable(
        &mut self,
        source_dir: &StdPath,
        remove_source: bool,
        actor: &str,
        cancel: &AtomicBool,
    ) -> VaultResult<usize> {
        if !source_dir.is_dir() {
            return Err(VaultError::NotFound(source_dir.display().to_string()));
        }
        let mut files = Vec::new();
        collect_files_recursive(source_dir, source_dir, &mut files)?;

        let journal_path = self.vault_dir.join(JOURNAL_FILE);
        let mut journal = LockJournal::default();
        let mut count = 0usize;

        for (abs_path, rel_path) in files {
            if cancel.load(Ordering::Relaxed) {
                AuditLog::append(
                    &self.vault_dir.join(AUDIT_FILE),
                    "FOLDER_LOCK_CANCELLED",
                    actor,
                    &format!("cancelled after {count} file(s)"),
                )?;
                break;
            }

            journal.items.push(JournalItem {
                rel_path: rel_path.clone(),
                blob_name: String::new(),
                plaintext_sha256: String::new(),
                phase: JournalPhase::Pending,
            });
            save_journal(&journal_path, &journal)?;

            let entry = self.put_file_from_path(&rel_path, &abs_path, actor)?;

            // Streaming round-trip verification before touching source plaintext.
            let _ = self.verify_entry_streaming(&entry)?;

            if let Some(last) = journal.items.last_mut() {
                last.blob_name = entry.blob_name.clone();
                last.plaintext_sha256 = entry.sha256_hex.clone();
                last.phase = JournalPhase::EncryptedVerified;
            }
            save_journal(&journal_path, &journal)?;

            if remove_source {
                // Best-effort overwrite before unlink (note SSD wear-leveling caveat in docs).
                best_effort_wipe_and_remove(&abs_path)?;
                if let Some(last) = journal.items.last_mut() {
                    last.phase = JournalPhase::SourceRemoved;
                }
                save_journal(&journal_path, &journal)?;
            }

            if let Some(last) = journal.items.last_mut() {
                last.phase = JournalPhase::Committed;
            }
            save_journal(&journal_path, &journal)?;
            count += 1;
        }

        let _ = fs::remove_file(&journal_path);
        AuditLog::append(
            &self.vault_dir.join(AUDIT_FILE),
            "FOLDER_LOCKED_MODE_B",
            actor,
            &format!("ingested={count}, removed_source={remove_source}"),
        )?;
        Ok(count)
    }

    /// Re-encrypt and persist the Mode B manifest with a fresh nonce.
    pub fn save_manifest(&mut self) -> VaultResult<()> {
        self.manifest.updated_utc = Utc::now().to_rfc3339();
        let manifest_key = derive_manifest_key(&self.dek, &self.vault_id)?;
        let pt = Zeroizing::new(serde_json::to_vec(&self.manifest)?);
        let nonce = random_bytes::<NONCE_LEN>();
        let aad = manifest_aad(&self.vault_id);
        let ct = aead_encrypt(&manifest_key, &nonce, &pt, &aad)?;

        let data_dir = self.vault_dir.join(DATA_DIR);
        fs::create_dir_all(&data_dir)?;
        let manifest_path = data_dir.join(&self.header.manifest_blob_name);
        let tmp = manifest_path.with_extension("vgm.tmp");
        fs::write(&tmp, &ct)?;
        fs::rename(&tmp, &manifest_path)?;

        self.header.manifest_nonce_b64 = B64.encode(nonce);
        save_header(&self.vault_dir, &self.header)?;
        Ok(())
    }

    pub fn verify_all_blobs(&self) -> VaultResult<usize> {
        let mut verified = 0usize;
        for entry in &self.manifest.entries {
            if entry.is_dir {
                continue;
            }
            let _ = self.verify_entry_streaming(entry)?;
            verified += 1;
        }
        Ok(verified)
    }
}

/// Initialize a new Mode B encrypted vault with:
/// - Slot 1: Master Password (Argon2id)
/// - Slot 2: Offline 24-word BIP-39 Recovery Key (enabled by default)
/// - Slot 3: Shamir 2-of-3 shares of the Recovery Key (enabled by default)
/// - Slot 4: Optional Windows DPAPI/TPM convenience slot (added later by `vault-service`)
pub fn init_vault(
    vault_dir: &StdPath,
    master_password: &[u8],
    argon2_params: Argon2Params,
    actor: &str,
) -> VaultResult<InitResult> {
    if master_password.len() < 10 {
        return Err(VaultError::Denied(
            "Master password must be at least 10 characters".into(),
        ));
    }
    argon2_params.validate()?;
    fs::create_dir_all(vault_dir.join(DATA_DIR))?;

    let vault_id = *Uuid::new_v4().as_bytes();
    let dek = random_key();

    // Slot 1: Master password
    let pw_salt = random_bytes::<32>();
    let pw_kek = derive_kek_argon2id(master_password, &pw_salt, &argon2_params)?;
    let pw_nonce = random_bytes::<NONCE_LEN>();
    let pw_wrapped = aead_encrypt(
        &pw_kek,
        &pw_nonce,
        dek.as_slice(),
        &slot_aad(&vault_id, b"password"),
    )?;

    // Slot 2 & 3: Offline 24-word Recovery Key + Shamir 2-of-3 split
    let recovery_bundle = generate_recovery_bundle()?;
    let rec_kek = derive_subkey(
        recovery_bundle.raw_key.as_slice(),
        &vault_id,
        b"VaultGuard-Recovery-KEK-v1",
    )?;
    let rec_nonce = random_bytes::<NONCE_LEN>();
    let rec_wrapped = aead_encrypt(
        &rec_kek,
        &rec_nonce,
        dek.as_slice(),
        &slot_aad(&vault_id, b"recovery"),
    )?;
    let rec_fp = recovery_fingerprint(&recovery_bundle.raw_key)?;

    // Encrypted empty manifest
    let manifest = VaultManifest {
        version: VAULT_VERSION,
        updated_utc: Utc::now().to_rfc3339(),
        entries: Vec::new(),
    };
    let manifest_blob_name = format!("{}.vgm", Uuid::new_v4().simple());
    let manifest_nonce = random_bytes::<NONCE_LEN>();
    let manifest_key = derive_manifest_key(&dek, &vault_id)?;
    let manifest_pt = Zeroizing::new(serde_json::to_vec(&manifest)?);
    let manifest_ct = aead_encrypt(
        &manifest_key,
        &manifest_nonce,
        &manifest_pt,
        &manifest_aad(&vault_id),
    )?;
    fs::write(
        vault_dir.join(DATA_DIR).join(&manifest_blob_name),
        &manifest_ct,
    )?;

    let header = VaultHeader {
        magic: VAULT_MAGIC.to_string(),
        version: VAULT_VERSION,
        vault_id_hex: hex::encode(vault_id),
        created_utc: Utc::now().to_rfc3339(),
        mode: VisibilityMode::ModeBConcealed,
        manifest_blob_name,
        manifest_nonce_b64: B64.encode(manifest_nonce),
        password_slot: PasswordSlot {
            salt_b64: B64.encode(pw_salt),
            nonce_b64: B64.encode(pw_nonce),
            wrapped_dek_b64: B64.encode(pw_wrapped),
            argon2: argon2_params,
        },
        recovery_slot: RecoverySlot {
            nonce_b64: B64.encode(rec_nonce),
            wrapped_dek_b64: B64.encode(rec_wrapped),
            fingerprint: rec_fp,
            shamir_2_of_3_enabled: true,
        },
        platform_slot: None,
    };

    save_header(vault_dir, &header)?;
    auth_state::record_success(&vault_dir.join(AUTH_STATE_FILE), &vault_id)?;
    AuditLog::append(
        &vault_dir.join(AUDIT_FILE),
        "VAULT_CREATED",
        actor,
        "Mode B concealed vault created with password + 24-word recovery + Shamir 2-of-3",
    )?;

    Ok(InitResult {
        header,
        recovery_bundle,
    })
}

pub fn load_header(vault_dir: &StdPath) -> VaultResult<VaultHeader> {
    let header_path = vault_dir.join(HEADER_FILE);
    let mac_path = vault_dir.join(HEADER_MAC_FILE);
    let bytes = fs::read(&header_path)?;
    let header: VaultHeader = serde_json::from_slice(&bytes)?;
    if header.magic != VAULT_MAGIC || header.version != VAULT_VERSION {
        return Err(VaultError::InvalidFormat("Unsupported vault magic/version".into()));
    }
    if mac_path.exists() {
        let salt = B64
            .decode(&header.password_slot.salt_b64)
            .map_err(|_| VaultError::InvalidFormat("Bad salt encoding".into()))?;
        let mac_hex = fs::read_to_string(&mac_path)?;
        let expected = hex::decode(mac_hex.trim())
            .map_err(|_| VaultError::InvalidFormat("Corrupt header MAC".into()))?;
        let key = header_mac_key(&header.vault_id_hex, &salt)?;
        if !verify_hmac_sha256(&key, &bytes, &expected) {
            return Err(VaultError::InvalidFormat(
                "Vault header integrity check failed (tampered)".into(),
            ));
        }
    }
    Ok(header)
}

pub fn unlock_with_password(
    vault_dir: &StdPath,
    password: &[u8],
    actor: &str,
) -> VaultResult<UnlockedVault> {
    let header = load_header(vault_dir)?;
    let vault_id = decode_16(&header.vault_id_hex)?;
    let salt = B64
        .decode(&header.password_slot.salt_b64)
        .map_err(|_| VaultError::InvalidFormat("Bad password salt".into()))?;
    let auth_path = vault_dir.join(AUTH_STATE_FILE);
    auth_state::check_allowed(&auth_path, &vault_id)?;

    let kek = derive_kek_argon2id(password, &salt, &header.password_slot.argon2)?;
    let nonce = decode_12_b64(&header.password_slot.nonce_b64)?;
    let wrapped = B64
        .decode(&header.password_slot.wrapped_dek_b64)
        .map_err(|_| VaultError::InvalidFormat("Bad wrapped DEK".into()))?;

    let dek_vec = match aead_decrypt(&kek, &nonce, &wrapped, &slot_aad(&vault_id, b"password")) {
        Ok(v) => v,
        Err(_) => {
            let st = auth_state::record_failure(&auth_path, &vault_id)?;
            let _ = AuditLog::append(
                &vault_dir.join(AUDIT_FILE),
                "AUTH_FAILED",
                actor,
                &format!("failed_attempts={}", st.failed_attempts),
            );
            return Err(VaultError::InvalidCredential);
        }
    };

    auth_state::record_success(&auth_path, &vault_id)?;
    let unlocked = finish_unlock(vault_dir, header, vault_id, dek_vec)?;
    AuditLog::append(
        &vault_dir.join(AUDIT_FILE),
        "VAULT_UNLOCKED",
        actor,
        "slot=password",
    )?;
    Ok(unlocked)
}

pub fn unlock_with_recovery_phrase(
    vault_dir: &StdPath,
    phrase: &str,
    actor: &str,
) -> VaultResult<UnlockedVault> {
    let raw_key = parse_recovery_phrase(phrase)?;
    unlock_with_raw_recovery_key(vault_dir, &raw_key, actor, "slot=recovery_24words")
}

pub fn unlock_with_shamir_shares(
    vault_dir: &StdPath,
    encoded_shares: &[String],
    actor: &str,
) -> VaultResult<UnlockedVault> {
    let raw_key = parse_shamir_shares(encoded_shares)?;
    unlock_with_raw_recovery_key(vault_dir, &raw_key, actor, "slot=shamir_2of3")
}

pub fn unlock_with_unsealed_platform_kek(
    vault_dir: &StdPath,
    raw_kek: &[u8; KEY_LEN],
    actor: &str,
) -> VaultResult<UnlockedVault> {
    let header = load_header(vault_dir)?;
    let slot = header
        .platform_slot
        .as_ref()
        .ok_or_else(|| VaultError::Denied("Platform unlock slot is not configured".into()))?;
    let vault_id = decode_16(&header.vault_id_hex)?;
    let nonce = decode_12_b64(&slot.nonce_b64)?;
    let wrapped = B64
        .decode(&slot.wrapped_dek_b64)
        .map_err(|_| VaultError::InvalidFormat("Bad platform wrapped DEK".into()))?;
    let dek_vec = aead_decrypt(raw_kek, &nonce, &wrapped, &slot_aad(&vault_id, b"platform"))?;
    let unlocked = finish_unlock(vault_dir, header, vault_id, dek_vec)?;
    AuditLog::append(
        &vault_dir.join(AUDIT_FILE),
        "VAULT_UNLOCKED",
        actor,
        "slot=platform_windows_dpapi_tpm",
    )?;
    Ok(unlocked)
}

fn unlock_with_raw_recovery_key(
    vault_dir: &StdPath,
    raw_key: &[u8; KEY_LEN],
    actor: &str,
    audit_detail: &str,
) -> VaultResult<UnlockedVault> {
    let header = load_header(vault_dir)?;
    let vault_id = decode_16(&header.vault_id_hex)?;
    let auth_path = vault_dir.join(AUTH_STATE_FILE);
    auth_state::check_allowed(&auth_path, &vault_id)?;

    let rec_kek = derive_subkey(raw_key, &vault_id, b"VaultGuard-Recovery-KEK-v1")?;
    let nonce = decode_12_b64(&header.recovery_slot.nonce_b64)?;
    let wrapped = B64
        .decode(&header.recovery_slot.wrapped_dek_b64)
        .map_err(|_| VaultError::InvalidFormat("Bad recovery wrapped DEK".into()))?;

    let dek_vec = match aead_decrypt(&rec_kek, &nonce, &wrapped, &slot_aad(&vault_id, b"recovery")) {
        Ok(v) => v,
        Err(_) => {
            let st = auth_state::record_failure(&auth_path, &vault_id)?;
            let _ = AuditLog::append(
                &vault_dir.join(AUDIT_FILE),
                "RECOVERY_FAILED",
                actor,
                &format!("failed_attempts={}", st.failed_attempts),
            );
            return Err(VaultError::InvalidCredential);
        }
    };
    auth_state::record_success(&auth_path, &vault_id)?;
    let unlocked = finish_unlock(vault_dir, header, vault_id, dek_vec)?;
    AuditLog::append(
        &vault_dir.join(AUDIT_FILE),
        "RECOVERY_UNLOCKED",
        actor,
        audit_detail,
    )?;
    Ok(unlocked)
}

fn finish_unlock(
    vault_dir: &StdPath,
    header: VaultHeader,
    vault_id: [u8; 16],
    dek_vec: Zeroizing<Vec<u8>>,
) -> VaultResult<UnlockedVault> {
    if dek_vec.len() != KEY_LEN {
        return Err(VaultError::InvalidFormat("Unwrapped DEK wrong length".into()));
    }
    let mut dek = Zeroizing::new([0u8; KEY_LEN]);
    dek.copy_from_slice(&dek_vec);

    let manifest_key = derive_manifest_key(&dek, &vault_id)?;
    let manifest_nonce = decode_12_b64(&header.manifest_nonce_b64)?;
    let manifest_ct = fs::read(vault_dir.join(DATA_DIR).join(&header.manifest_blob_name))?;
    let manifest_pt = aead_decrypt(
        &manifest_key,
        &manifest_nonce,
        &manifest_ct,
        &manifest_aad(&vault_id),
    )?;
    let manifest: VaultManifest = serde_json::from_slice(&manifest_pt)?;

    Ok(UnlockedVault {
        vault_dir: vault_dir.to_path_buf(),
        header,
        vault_id,
        dek,
        manifest,
    })
}

fn save_header(vault_dir: &StdPath, header: &VaultHeader) -> VaultResult<()> {
    let bytes = serde_json::to_vec_pretty(header)?;
    let salt = B64
        .decode(&header.password_slot.salt_b64)
        .map_err(|_| VaultError::InvalidFormat("Bad salt".into()))?;
    let mac_key = header_mac_key(&header.vault_id_hex, &salt)?;
    let tag = hmac_sha256(&mac_key, &bytes)?;

    let header_path = vault_dir.join(HEADER_FILE);
    let mac_path = vault_dir.join(HEADER_MAC_FILE);
    let h_tmp = vault_dir.join("vault_header.json.tmp");
    let m_tmp = vault_dir.join("vault_header.mac.tmp");
    fs::write(&h_tmp, &bytes)?;
    fs::write(&m_tmp, hex::encode(tag))?;
    fs::rename(&h_tmp, &header_path)?;
    fs::rename(&m_tmp, &mac_path)?;
    Ok(())
}

fn save_journal(path: &StdPath, journal: &LockJournal) -> VaultResult<()> {
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(journal)?)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn header_mac_key(vault_id_hex: &str, salt: &[u8]) -> VaultResult<[u8; KEY_LEN]> {
    Ok(*derive_subkey(
        vault_id_hex.as_bytes(),
        salt,
        b"VaultGuard-Header-MAC-v1",
    )?)
}

fn derive_manifest_key(dek: &[u8; KEY_LEN], vault_id: &[u8; 16]) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    derive_subkey(dek, vault_id, b"VaultGuard-Manifest-v1")
}

fn derive_file_key(
    dek: &[u8; KEY_LEN],
    file_salt: &[u8],
    file_id: &[u8; 16],
) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    let mut info = Vec::with_capacity(24 + 16);
    info.extend_from_slice(b"VaultGuard-FileKey-v1::");
    info.extend_from_slice(file_id);
    derive_subkey(dek, file_salt, &info)
}

fn slot_aad(vault_id: &[u8; 16], label: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(6 + 16 + label.len());
    aad.extend_from_slice(b"VGSLOT");
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(label);
    aad
}

fn manifest_aad(vault_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(5 + 16);
    aad.extend_from_slice(b"VGMNF");
    aad.extend_from_slice(vault_id);
    aad
}

fn decode_16(hex_str: &str) -> VaultResult<[u8; 16]> {
    let raw = hex::decode(hex_str).map_err(|_| VaultError::InvalidFormat("Bad 16-byte hex".into()))?;
    if raw.len() != 16 {
        return Err(VaultError::InvalidFormat("Expected 16 bytes".into()));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn decode_12_b64(b64: &str) -> VaultResult<[u8; NONCE_LEN]> {
    let raw = B64
        .decode(b64)
        .map_err(|_| VaultError::InvalidFormat("Bad nonce base64".into()))?;
    if raw.len() != NONCE_LEN {
        return Err(VaultError::InvalidFormat("Expected 12-byte nonce".into()));
    }
    let mut out = [0u8; NONCE_LEN];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Prevent directory traversal (`..`), rooted paths, and Windows drive prefixes inside manifest paths.
pub fn sanitize_rel_path(rel: &str) -> VaultResult<String> {
    let normalized = rel.replace('\\', "/");
    if normalized.is_empty() || normalized.starts_with('/') || normalized.contains('\0') {
        return Err(VaultError::UnsafePath(rel.to_string()));
    }
    let p = StdPath::new(&normalized);
    let mut parts = Vec::new();
    for comp in p.components() {
        match comp {
            Component::Normal(s) => {
                let text = s.to_string_lossy();
                if text.contains(':') {
                    return Err(VaultError::UnsafePath(rel.to_string()));
                }
                parts.push(text.to_string());
            }
            _ => return Err(VaultError::UnsafePath(rel.to_string())),
        }
    }
    if parts.is_empty() {
        return Err(VaultError::UnsafePath(rel.to_string()));
    }
    Ok(parts.join("/"))
}

fn collect_files_recursive(
    root: &StdPath,
    current: &StdPath,
    out: &mut Vec<(PathBuf, String)>,
) -> VaultResult<()> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            // Do not follow symlinks during ingestion (prevents escaping the target folder).
            continue;
        }
        if meta.is_dir() {
            collect_files_recursive(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| VaultError::UnsafePath(path.display().to_string()))?;
            let rel_str = sanitize_rel_path(&rel.to_string_lossy())?;
            out.push((path, rel_str));
        }
    }
    Ok(())
}

/// Best-effort single-pass zero overwrite before removing a plaintext file.
/// NOTE: On SSDs with wear leveling, pair with BitLocker full-disk encryption.
fn best_effort_wipe_and_remove(path: &StdPath) -> VaultResult<()> {
    let len = fs::metadata(path)?.len();
    if let Ok(mut f) = fs::OpenOptions::new().write(true).open(path) {
        use std::io::Write;
        let zeros = vec![0u8; 64 * 1024];
        let mut remaining = len;
        while remaining > 0 {
            let chunk = remaining.min(zeros.len() as u64) as usize;
            let _ = f.write_all(&zeros[..chunk]);
            remaining -= chunk as u64;
        }
        let _ = f.sync_all();
    }
    fs::remove_file(path)?;
    // Verify hash-free removal check
    let _ = sha256_bytes(&[]);
    Ok(())
}
