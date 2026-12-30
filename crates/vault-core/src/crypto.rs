use crate::error::{VaultError, VaultResult};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const NONCE_PREFIX_LEN: usize = 8;
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;
pub const DEFAULT_ARGON2_MEM_KIB: u32 = 64 * 1024; // 64 MiB default
pub const DEFAULT_ARGON2_TIME: u32 = 3;
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 4;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Argon2Params {
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            mem_kib: DEFAULT_ARGON2_MEM_KIB,
            iterations: DEFAULT_ARGON2_TIME,
            parallelism: DEFAULT_ARGON2_PARALLELISM,
        }
    }
}

impl Argon2Params {
    /// Lower memory parameters strictly for fast automated unit tests.
    pub fn fast_for_tests() -> Self {
        Self {
            mem_kib: 8 * 1024,
            iterations: 1,
            parallelism: 1,
        }
    }

    /// Low-memory / battery-saving profile (32 MiB, t=3, p=2).
    /// Still memory-hard Argon2id while cutting peak RAM & laptop CPU wake time in half.
    pub fn battery_low_ram() -> Self {
        Self {
            mem_kib: 32 * 1024,
            iterations: 3,
            parallelism: 2,
        }
    }

    /// High-security profile for dedicated workstations.
    pub fn high_security() -> Self {
        Self {
            mem_kib: 256 * 1024,
            iterations: 3,
            parallelism: 4,
        }
    }

    pub fn validate(&self) -> VaultResult<()> {
        if self.mem_kib < 8 * 1024 || self.mem_kib > 1024 * 1024 {
            return Err(VaultError::InvalidFormat(format!(
                "Argon2 memory out of safe bounds: {} KiB",
                self.mem_kib
            )));
        }
        if self.iterations == 0 || self.iterations > 20 {
            return Err(VaultError::InvalidFormat(format!(
                "Argon2 iterations out of safe bounds: {}",
                self.iterations
            )));
        }
        if self.parallelism == 0 || self.parallelism > 32 {
            return Err(VaultError::InvalidFormat(format!(
                "Argon2 parallelism out of safe bounds: {}",
                self.parallelism
            )));
        }
        Ok(())
    }
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    OsRng.fill_bytes(&mut buf);
    buf
}

pub fn random_key() -> Zeroizing<[u8; KEY_LEN]> {
    Zeroizing::new(random_bytes::<KEY_LEN>())
}

pub fn derive_kek_argon2id(
    password: &[u8],
    salt: &[u8],
    params: &Argon2Params,
) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    params.validate()?;
    if salt.len() < 16 {
        return Err(VaultError::InvalidFormat("Salt shorter than 16 bytes".into()));
    }
    let a2_params = Params::new(
        params.mem_kib,
        params.iterations,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|e| VaultError::Crypto(format!("Invalid Argon2id params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, a2_params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|e| VaultError::Crypto(format!("Argon2id failed: {e}")))?;
    Ok(out)
}

pub fn derive_subkey(ikm: &[u8], salt: &[u8], info: &[u8]) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(info, okm.as_mut())
        .map_err(|_| VaultError::Crypto("HKDF expand failed".into()))?;
    Ok(okm)
}

pub fn aead_encrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> VaultResult<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| VaultError::Crypto("Invalid AES-256-GCM key length".into()))?;
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::Crypto("AES-256-GCM encryption failed".into()))
}

pub fn aead_decrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> VaultResult<Zeroizing<Vec<u8>>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| VaultError::Crypto("Invalid AES-256-GCM key length".into()))?;
    let pt = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::InvalidCredential)?;
    Ok(Zeroizing::new(pt))
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> VaultResult<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
        .map_err(|_| VaultError::Crypto("Invalid HMAC key".into()))?;
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn verify_hmac_sha256(key: &[u8], data: &[u8], expected_tag: &[u8]) -> bool {
    let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(key) else {
        return false;
    };
    mac.update(data);
    mac.verify_slice(expected_tag).is_ok()
}

/// Build the per-chunk 96-bit nonce: 8-byte random prefix + 4-byte chunk index (big-endian).
pub fn chunk_nonce(prefix: &[u8; NONCE_PREFIX_LEN], chunk_index: u32) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..NONCE_PREFIX_LEN].copy_from_slice(prefix);
    nonce[NONCE_PREFIX_LEN..].copy_from_slice(&chunk_index.to_be_bytes());
    nonce
}

/// Build authenticated additional data binding vault, file, chunk index, and EOF flag.
pub fn chunk_aad(
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    chunk_index: u32,
    is_final: bool,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(5 + 16 + 16 + 4 + 1);
    aad.extend_from_slice(b"VGVT1");
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(file_id);
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.push(u8::from(is_final));
    aad
}

/// Encrypt arbitrary plaintext into framed AES-256-GCM chunks:
/// Each chunk is stored as `[u32_be ciphertext_len][ciphertext_with_16B_tag]`.
pub fn encrypt_chunked(
    file_key: &[u8; KEY_LEN],
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    chunk_size: usize,
    plaintext: &[u8],
) -> VaultResult<(Vec<u8>, u32)> {
    let cs = chunk_size.max(1024);
    let mut out = Vec::with_capacity(plaintext.len() + 64);

    if plaintext.is_empty() {
        let nonce = chunk_nonce(nonce_prefix, 0);
        let aad = chunk_aad(vault_id, file_id, 0, true);
        let ct = aead_encrypt(file_key, &nonce, &[], &aad)?;
        let len = ct.len() as u32;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&ct);
        return Ok((out, 1));
    }

    let chunks: Vec<&[u8]> = plaintext.chunks(cs).collect();
    let total = chunks.len();
    if total > u32::MAX as usize {
        return Err(VaultError::InvalidFormat("File exceeds chunk limit".into()));
    }
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_final = idx + 1 == total;
        let idx_u32 = idx as u32;
        let nonce = chunk_nonce(nonce_prefix, idx_u32);
        let aad = chunk_aad(vault_id, file_id, idx_u32, is_final);
        let ct = aead_encrypt(file_key, &nonce, chunk, &aad)?;
        let len = ct.len() as u32;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&ct);
    }
    Ok((out, total as u32))
}

/// Decrypt framed AES-256-GCM chunks and verify exact chunk count and EOF marker.
pub fn decrypt_chunked(
    file_key: &[u8; KEY_LEN],
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    expected_chunks: u32,
    blob: &[u8],
) -> VaultResult<Zeroizing<Vec<u8>>> {
    let mut cursor = 0usize;
    let mut chunk_idx = 0u32;
    let mut out = Zeroizing::new(Vec::new());

    if expected_chunks == 0 {
        return Err(VaultError::InvalidFormat("Zero expected chunks".into()));
    }

    while cursor < blob.len() {
        if cursor + 4 > blob.len() {
            return Err(VaultError::InvalidFormat("Truncated chunk header".into()));
        }
        let len = u32::from_be_bytes([
            blob[cursor],
            blob[cursor + 1],
            blob[cursor + 2],
            blob[cursor + 3],
        ]) as usize;
        cursor += 4;
        if len < 16 || cursor + len > blob.len() {
            return Err(VaultError::InvalidFormat("Truncated or invalid chunk payload".into()));
        }
        let is_final = chunk_idx + 1 == expected_chunks;
        let nonce = chunk_nonce(nonce_prefix, chunk_idx);
        let aad = chunk_aad(vault_id, file_id, chunk_idx, is_final);
        let pt = aead_decrypt(file_key, &nonce, &blob[cursor..cursor + len], &aad)
            .map_err(|_| VaultError::InvalidFormat(format!("Chunk {chunk_idx} authentication failed")))?;
        out.extend_from_slice(&pt);
        cursor += len;
        chunk_idx = chunk_idx.checked_add(1).ok_or_else(|| {
            VaultError::InvalidFormat("Chunk counter overflow".into())
        })?;
    }

    if chunk_idx != expected_chunks {
        return Err(VaultError::InvalidFormat(format!(
            "Chunk count mismatch: expected {expected_chunks}, got {chunk_idx}"
        )));
    }
    Ok(out)
}

/// Low-memory streaming AES-256-GCM chunked encryption.
/// Processes files using only ~2 * `chunk_size` (128 KiB) of RAM regardless of file size,
/// returning `(total_chunks, plaintext_sha256_hex)`.
pub fn encrypt_chunked_stream<R: std::io::Read, W: std::io::Write>(
    file_key: &[u8; KEY_LEN],
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    chunk_size: usize,
    reader: &mut R,
    writer: &mut W,
) -> VaultResult<(u32, String)> {
    let cs = chunk_size.max(1024);
    let mut buf_curr = Zeroizing::new(vec![0u8; cs]);
    let mut buf_next = Zeroizing::new(vec![0u8; cs]);
    let mut hasher = Sha256::new();

    let mut curr_len = read_full_or_eof(reader, &mut buf_curr)?;
    if curr_len == 0 {
        let nonce = chunk_nonce(nonce_prefix, 0);
        let aad = chunk_aad(vault_id, file_id, 0, true);
        let ct = aead_encrypt(file_key, &nonce, &[], &aad)?;
        let len_u32 = ct.len() as u32;
        writer.write_all(&len_u32.to_be_bytes())?;
        writer.write_all(&ct)?;
        writer.flush()?;
        return Ok((1, hex::encode(hasher.finalize())));
    }

    let mut chunk_idx = 0u32;
    loop {
        let next_len = read_full_or_eof(reader, &mut buf_next)?;
        let is_final = next_len == 0;

        let plain_slice = &buf_curr[..curr_len];
        hasher.update(plain_slice);

        let nonce = chunk_nonce(nonce_prefix, chunk_idx);
        let aad = chunk_aad(vault_id, file_id, chunk_idx, is_final);
        let ct = aead_encrypt(file_key, &nonce, plain_slice, &aad)?;
        let len_u32 = ct.len() as u32;
        writer.write_all(&len_u32.to_be_bytes())?;
        writer.write_all(&ct)?;

        chunk_idx = chunk_idx
            .checked_add(1)
            .ok_or_else(|| VaultError::InvalidFormat("File exceeds chunk limit".into()))?;

        if is_final {
            break;
        }
        std::mem::swap(&mut buf_curr, &mut buf_next);
        curr_len = next_len;
    }

    writer.flush()?;
    Ok((chunk_idx, hex::encode(hasher.finalize())))
}

/// Low-memory streaming AES-256-GCM chunked decryption & SHA-256 verification.
/// Never buffers the whole file in RAM — ideal for large media/archives and battery efficiency.
pub fn decrypt_chunked_stream<R: std::io::Read, W: std::io::Write>(
    file_key: &[u8; KEY_LEN],
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    expected_chunks: u32,
    reader: &mut R,
    writer: &mut W,
) -> VaultResult<(u64, String)> {
    if expected_chunks == 0 {
        return Err(VaultError::InvalidFormat("Zero expected chunks".into()));
    }
    let mut hasher = Sha256::new();
    let mut chunk_idx = 0u32;
    let mut total_bytes = 0u64;
    let mut len_buf = [0u8; 4];

    loop {
        match reader.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(VaultError::Io(e)),
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len < 16 || len > (DEFAULT_CHUNK_SIZE + 1024) * 16 {
            return Err(VaultError::InvalidFormat("Invalid streamed chunk length".into()));
        }
        let mut ct = vec![0u8; len];
        reader.read_exact(&mut ct)?;

        let is_final = chunk_idx + 1 == expected_chunks;
        let nonce = chunk_nonce(nonce_prefix, chunk_idx);
        let aad = chunk_aad(vault_id, file_id, chunk_idx, is_final);
        let pt = aead_decrypt(file_key, &nonce, &ct, &aad)
            .map_err(|_| VaultError::InvalidFormat(format!("Chunk {chunk_idx} authentication failed")))?;
        hasher.update(pt.as_slice());
        writer.write_all(pt.as_slice())?;
        total_bytes = total_bytes.saturating_add(pt.len() as u64);

        chunk_idx = chunk_idx
            .checked_add(1)
            .ok_or_else(|| VaultError::InvalidFormat("Chunk counter overflow".into()))?;
    }

    if chunk_idx != expected_chunks {
        return Err(VaultError::InvalidFormat(format!(
            "Chunk count mismatch: expected {expected_chunks}, got {chunk_idx}"
        )));
    }
    writer.flush()?;
    Ok((total_bytes, hex::encode(hasher.finalize())))
}

fn read_full_or_eof<R: std::io::Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}
