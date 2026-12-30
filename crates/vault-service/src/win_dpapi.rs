//! Windows Platform Convenience Slot (Slot 4): DPAPI-sealed KEK.
//! Uses `CryptProtectData` / `CryptUnprotectData` with domain-separated entropy.
//! Production Phase 3 can additionally swap the provider to TPM 2.0 CNG (`MS_PLATFORM_CRYPTO_PROVIDER`)
//! and Windows Hello biometric gating using the exact same `PlatformSlot` header schema.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use zeroize::Zeroizing;

#[cfg(windows)]
pub fn seal_platform_kek(raw_kek: &[u8; 32]) -> Result<(String, String), String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let entropy = b"VaultGuard-Platform-Slot-v1";
    let mut in_buf = raw_kek.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: in_buf.len() as u32,
        pbData: in_buf.as_mut_ptr(),
    };
    let mut ent_buf = entropy.to_vec();
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: ent_buf.len() as u32,
        pbData: ent_buf.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    let desc: Vec<u16> = "VaultGuard Platform KEK\0".encode_utf16().collect();
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            desc.as_ptr(),
            &ent_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err("CryptProtectData failed".into());
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let encoded = B64.encode(slice);
    unsafe {
        LocalFree(out_blob.pbData.cast());
    }
    Ok(("windows_dpapi".to_string(), encoded))
}

#[cfg(windows)]
pub fn unseal_platform_kek(sealed_b64: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut sealed = B64
        .decode(sealed_b64)
        .map_err(|_| "Invalid base64 in platform slot".to_string())?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: sealed.len() as u32,
        pbData: sealed.as_mut_ptr(),
    };
    let entropy = b"VaultGuard-Platform-Slot-v1";
    let mut ent_buf = entropy.to_vec();
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: ent_buf.len() as u32,
        pbData: ent_buf.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            &ent_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err("CryptUnprotectData failed (wrong user/machine context)".into());
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let res = if slice.len() == 32 {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(slice);
        Ok(out)
    } else {
        Err("Unsealed platform KEK length invalid".into())
    };
    unsafe {
        LocalFree(out_blob.pbData.cast());
    }
    res
}

#[cfg(not(windows))]
pub fn seal_platform_kek(_raw_kek: &[u8; 32]) -> Result<(String, String), String> {
    let _ = B64;
    Err("Windows DPAPI platform slot unavailable on non-Windows host".into())
}

#[cfg(not(windows))]
pub fn unseal_platform_kek(_sealed_b64: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    Err("Windows DPAPI platform slot unavailable on non-Windows host".into())
}
