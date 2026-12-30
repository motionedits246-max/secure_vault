//! Shamir's Secret Sharing over GF(2^8) with irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B).
//! Used to split the 32-byte offline Recovery Key into N shares where any K (default 2-of-3) reconstruct it.

use crate::error::{VaultError, VaultResult};
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroizing;

pub const SHARE_PREFIX: &str = "VGS1";

#[derive(Debug, Clone)]
pub struct ShamirShare {
    pub threshold: u8,
    pub index: u8, // 1..=255
    pub bytes: Zeroizing<Vec<u8>>,
}

impl ShamirShare {
    /// Encodes as `VGS1-<threshold>-<index>-<hex_bytes>` for printing / offline backup.
    pub fn to_encoded(&self) -> String {
        format!(
            "{}-{}-{}-{}",
            SHARE_PREFIX,
            self.threshold,
            self.index,
            hex::encode(self.bytes.as_slice())
        )
    }

    pub fn from_encoded(encoded: &str) -> VaultResult<Self> {
        let trimmed = encoded.trim();
        let parts: Vec<&str> = trimmed.split('-').collect();
        if parts.len() != 4 || parts[0] != SHARE_PREFIX {
            return Err(VaultError::Shamir("Invalid share format (expected VGS1-K-I-HEX)".into()));
        }
        let threshold: u8 = parts[1]
            .parse()
            .map_err(|_| VaultError::Shamir("Invalid threshold".into()))?;
        let index: u8 = parts[2]
            .parse()
            .map_err(|_| VaultError::Shamir("Invalid share index".into()))?;
        if threshold < 2 || index == 0 {
            return Err(VaultError::Shamir("Threshold must be >= 2 and index >= 1".into()));
        }
        let raw = hex::decode(parts[3])
            .map_err(|_| VaultError::Shamir("Invalid hex data in share".into()))?;
        if raw.is_empty() {
            return Err(VaultError::Shamir("Empty share payload".into()));
        }
        Ok(Self {
            threshold,
            index,
            bytes: Zeroizing::new(raw),
        })
    }
}

/// Multiply two elements in GF(2^8) modulo 0x11B.
#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1B;
        }
        b >>= 1;
    }
    p
}

/// Multiplicative inverse in GF(2^8) via Fermat's little theorem: a^(254).
#[inline]
fn gf_inv(a: u8) -> VaultResult<u8> {
    if a == 0 {
        return Err(VaultError::Shamir("Division by zero in GF(256)".into()));
    }
    let mut res = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    Ok(res)
}

/// Evaluate polynomial with coefficients `[a0, a1, ..., a_{k-1}]` at `x` in GF(2^8).
#[inline]
fn poly_eval(coeffs: &[u8], x: u8) -> u8 {
    let mut acc = 0u8;
    for &c in coeffs.iter().rev() {
        acc = gf_mul(acc, x) ^ c;
    }
    acc
}

/// Split `secret` into `total_shares` shares where any `threshold` shares reconstruct it.
pub fn split_secret(secret: &[u8], threshold: u8, total_shares: u8) -> VaultResult<Vec<ShamirShare>> {
    if secret.is_empty() {
        return Err(VaultError::Shamir("Secret cannot be empty".into()));
    }
    if threshold < 2 {
        return Err(VaultError::Shamir("Threshold must be at least 2".into()));
    }
    if total_shares < threshold {
        return Err(VaultError::Shamir("Total shares must be >= threshold".into()));
    }

    let mut share_bufs: Vec<Zeroizing<Vec<u8>>> = (0..total_shares)
        .map(|_| Zeroizing::new(Vec::with_capacity(secret.len())))
        .collect();

    let mut coeffs = Zeroizing::new(vec![0u8; threshold as usize]);
    for &byte in secret {
        coeffs[0] = byte;
        OsRng.fill_bytes(&mut coeffs[1..]);
        for s_idx in 0..total_shares {
            let x = s_idx + 1; // 1..=total_shares
            share_bufs[s_idx as usize].push(poly_eval(&coeffs, x));
        }
    }

    Ok(share_bufs
        .into_iter()
        .enumerate()
        .map(|(i, bytes)| ShamirShare {
            threshold,
            index: (i as u8) + 1,
            bytes,
        })
        .collect())
}

/// Reconstruct secret from at least `threshold` distinct shares using Lagrange interpolation at x = 0.
pub fn combine_shares(shares: &[ShamirShare]) -> VaultResult<Zeroizing<Vec<u8>>> {
    if shares.len() < 2 {
        return Err(VaultError::Shamir("At least 2 shares are required".into()));
    }
    let threshold = shares[0].threshold;
    if shares.len() < threshold as usize {
        return Err(VaultError::Shamir(format!(
            "Need at least {threshold} shares, got {}",
            shares.len()
        )));
    }
    let secret_len = shares[0].bytes.len();
    for s in shares {
        if s.threshold != threshold {
            return Err(VaultError::Shamir("Share threshold mismatch".into()));
        }
        if s.bytes.len() != secret_len {
            return Err(VaultError::Shamir("Share length mismatch".into()));
        }
        if s.index == 0 {
            return Err(VaultError::Shamir("Share index cannot be zero".into()));
        }
    }
    // Check uniqueness
    let used = &shares[..threshold as usize];
    for i in 0..used.len() {
        for j in (i + 1)..used.len() {
            if used[i].index == used[j].index {
                return Err(VaultError::Shamir(format!(
                    "Duplicate share index {}",
                    used[i].index
                )));
            }
        }
    }

    // Precompute Lagrange basis coefficients at x = 0: prod_{j != i} x_j / (x_j ^ x_i)
    let mut lambdas = Vec::with_capacity(used.len());
    for (i, si) in used.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, sj) in used.iter().enumerate() {
            if i == j {
                continue;
            }
            num = gf_mul(num, sj.index);
            den = gf_mul(den, sj.index ^ si.index);
        }
        lambdas.push(gf_mul(num, gf_inv(den)?));
    }

    let mut secret = Zeroizing::new(vec![0u8; secret_len]);
    for pos in 0..secret_len {
        let mut acc = 0u8;
        for (i, s) in used.iter().enumerate() {
            acc ^= gf_mul(s.bytes[pos], lambdas[i]);
        }
        secret[pos] = acc;
    }
    Ok(secret)
}
