use crate::crypto::{derive_subkey, random_key, KEY_LEN};
use crate::error::{VaultError, VaultResult};
use crate::shamir::{combine_shares, split_secret, ShamirShare};
use bip39::Mnemonic;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct RecoveryBundle {
    pub raw_key: Zeroizing<[u8; KEY_LEN]>,
    pub mnemonic_24_words: Zeroizing<String>,
    pub fingerprint: String,
    pub shamir_2_of_3: Vec<String>,
}

/// Generate a fresh 256-bit offline Recovery Key encoded as a 24-word BIP-39 phrase,
/// plus optional Shamir 2-of-3 split shares so the user has redundant offline recovery.
pub fn generate_recovery_bundle() -> VaultResult<RecoveryBundle> {
    let raw_key = random_key();
    let mnemonic = Mnemonic::from_entropy(raw_key.as_slice())
        .map_err(|e| VaultError::Recovery(format!("Failed to build 24-word phrase: {e}")))?;
    let phrase = Zeroizing::new(mnemonic.words().collect::<Vec<_>>().join(" "));
    let fingerprint = recovery_fingerprint(&raw_key)?;
    let shares = split_secret(raw_key.as_slice(), 2, 3)?;
    let shamir_2_of_3 = shares.into_iter().map(|s| s.to_encoded()).collect();

    Ok(RecoveryBundle {
        raw_key,
        mnemonic_24_words: phrase,
        fingerprint,
        shamir_2_of_3,
    })
}

/// Parse a 24-word BIP-39 recovery phrase back into its exact 32-byte key.
pub fn parse_recovery_phrase(phrase: &str) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    let mnemonic = Mnemonic::parse_normalized(phrase)
        .map_err(|e| VaultError::Recovery(format!("Invalid 24-word recovery phrase: {e}")))?;
    let entropy = Zeroizing::new(mnemonic.to_entropy());
    if entropy.len() != KEY_LEN {
        return Err(VaultError::Recovery(
            "Recovery phrase must encode 256 bits (24 words)".into(),
        ));
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&entropy);
    Ok(key)
}

/// Reconstruct the 32-byte recovery key from encoded Shamir shares (e.g. 2 of 3).
pub fn parse_shamir_shares(encoded_shares: &[String]) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    let parsed: Vec<ShamirShare> = encoded_shares
        .iter()
        .map(|s| ShamirShare::from_encoded(s))
        .collect::<VaultResult<Vec<_>>>()?;
    let combined = combine_shares(&parsed)?;
    if combined.len() != KEY_LEN {
        return Err(VaultError::Shamir("Combined key is not 32 bytes".into()));
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&combined);
    Ok(key)
}

/// Non-reversible short identifier for UX display (domain-separated HKDF digest).
pub fn recovery_fingerprint(raw_key: &[u8; KEY_LEN]) -> VaultResult<String> {
    let fp = derive_subkey(raw_key, b"VaultGuard-Recovery-FP", b"fingerprint-v1")?;
    Ok(hex::encode(&fp[..6]).to_uppercase())
}
