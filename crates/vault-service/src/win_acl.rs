//! Hardened Win32 security helpers: elevation verification, Process DACL hardening,
//! SCM Service DACL hardening, and TrustedInstaller-style NTFS folder DACL protection.

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        CheckTokenMembership, CreateWellKnownSid, GetSecurityDescriptorDacl, GetTokenInformation,
        TokenElevation, WinBuiltinAdministratorsSid, ACL, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE,
        TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
    };

    /// SDDL for the hardened VaultGuard process DACL:
    /// - SYSTEM (`SY`): full control
    /// - Administrators (`BA`): only SYNCHRONIZE (0x00100000) | QUERY_LIMITED_INFO (0x00001000)
    ///   Strips PROCESS_TERMINATE, PROCESS_SUSPEND_RESUME, PROCESS_VM_WRITE, WRITE_DAC, WRITE_OWNER.
    ///   NOTE: A local Admin with SeDebugPrivilege requires Phase 2 ObRegisterCallbacks to fully stop.
    pub const PROCESS_HARDEN_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x00101000;;;BA)";

    /// SDDL for the SCM service object:
    /// - SYSTEM (`SY`): full control
    /// - Administrators (`BA`) & Interactive Users (`IU`): query/status/start/read only.
    ///   Strips SERVICE_STOP, SERVICE_PAUSE_CONTINUE, SERVICE_CHANGE_CONFIG, DELETE, WRITE_DAC, WRITE_OWNER.
    pub const SERVICE_HARDEN_SDDL: &str = "D:P(A;;GA;;;SY)(A;;CCLCSWRPLORC;;;BA)(A;;CCLCSWRPLORC;;;IU)";

    /// SDDL for a locked vault directory when running as Session-0 LocalSystem service:
    /// - SYSTEM (`SY`): full control (inherited to children) so VaultGuardSvc operates cleanly.
    /// - Explicit Deny on Interactive Users (`IU`), Built-in Users (`BU`), Administrators (`BA`), Anonymous (`AN`).
    ///   NOTE: NEVER deny `WD` (Everyone), because `WD` includes `SYSTEM`!
    pub const VAULT_LOCK_NTFS_SDDL: &str =
        "D:P(D;OICI;FA;;;IU)(D;OICI;FA;;;BU)(D;OICI;FA;;;BA)(D;OICI;FA;;;AN)(A;OICI;FA;;;SY)";

    /// Safe SDDL when running in foreground/tray mode under an elevated Admin token:
    /// - Protected DACL (`D:P`) strips inheritance and grants ONLY `SYSTEM` (`SY`) and `Administrators` (`BA`).
    /// - Standard non-admin users have zero Allow ACEs -> Access Denied, WITHOUT locking out
    ///   the foreground Admin service itself (whose token also contains `BU`).
    pub const VAULT_LOCK_FOREGROUND_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    /// SDDL used when restoring a folder after authorized unlock/uninstall.
    pub const VAULT_UNLOCK_NTFS_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    /// SDDL for the Named Pipe (`\\.\pipe\VaultGuardSvc`):
    /// Local interactive users & admins may connect to request scans or submit password challenges;
    /// privileged operations additionally check elevation + password inside the service!
    /// Network logon (`NU`) is explicitly denied (defense-in-depth alongside PIPE_REJECT_REMOTE_CLIENTS).
    pub const PIPE_SDDL: &str = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GRGW;;;BA)(A;;GRGW;;;IU)";

    pub fn to_wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn is_token_elevated_admin(token: *mut c_void) -> bool {
        unsafe {
            let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elev as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            if ok == 0 || elev.TokenIsElevated == 0 {
                return false;
            }
            let mut sid_buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
            let mut sid_size = sid_buf.len() as u32;
            if CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                std::ptr::null_mut(),
                sid_buf.as_mut_ptr().cast(),
                &mut sid_size,
            ) == 0
            {
                return false;
            }
            let mut is_member = 0i32;
            CheckTokenMembership(token, sid_buf.as_mut_ptr().cast(), &mut is_member) != 0
                && is_member != 0
        }
    }

    pub fn is_current_process_elevated_admin() -> bool {
        unsafe {
            let mut token: *mut c_void = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let res = is_token_elevated_admin(token);
            CloseHandle(token);
            res
        }
    }

    pub fn is_current_thread_elevated_admin() -> bool {
        unsafe {
            let mut token: *mut c_void = std::ptr::null_mut();
            if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) == 0 {
                return false;
            }
            let res = is_token_elevated_admin(token);
            CloseHandle(token);
            res
        }
    }

    pub fn parse_sddl(sddl: &str) -> Result<PSECURITY_DESCRIPTOR, String> {
        let wide = to_wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let mut sd_size = 0u32;
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                &mut sd_size,
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(format!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed for SDDL: {sddl}"));
        }
        Ok(sd)
    }

    pub fn harden_current_process_dacl() -> Result<(), String> {
        unsafe {
            let sd = parse_sddl(PROCESS_HARDEN_SDDL)?;
            let mut present = 0i32;
            let mut defaulted = 0i32;
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let got = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
            if got == 0 || present == 0 || dacl.is_null() {
                LocalFree(sd);
                return Err("Failed to extract DACL from process hardening SDDL".into());
            }
            let err = SetSecurityInfo(
                GetCurrentProcess(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            );
            LocalFree(sd);
            if err != ERROR_SUCCESS {
                return Err(format!("SetSecurityInfo(process) returned Win32 error {err}"));
            }
            Ok(())
        }
    }

    pub fn apply_folder_sddl(path: &Path, sddl: &str) -> Result<(), String> {
        let wide_path = to_wide(&path.to_string_lossy());
        unsafe {
            let sd = parse_sddl(sddl)?;
            let mut present = 0i32;
            let mut defaulted = 0i32;
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let got = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
            if got == 0 || present == 0 || dacl.is_null() {
                LocalFree(sd);
                return Err("Failed to extract DACL from folder SDDL".into());
            }
            let err = SetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            );
            LocalFree(sd);
            if err != ERROR_SUCCESS {
                return Err(format!("SetNamedSecurityInfoW failed with Win32 error {err}"));
            }
            Ok(())
        }
    }

    pub fn lock_folder_ntfs(path: &Path, running_as_system_service: bool) -> Result<(), String> {
        let sddl = if running_as_system_service {
            VAULT_LOCK_NTFS_SDDL
        } else {
            VAULT_LOCK_FOREGROUND_SDDL
        };
        apply_folder_sddl(path, sddl)
    }

    pub fn unlock_folder_ntfs(path: &Path) -> Result<(), String> {
        apply_folder_sddl(path, VAULT_UNLOCK_NTFS_SDDL)
    }
}

#[cfg(windows)]
pub use imp::*;

#[cfg(not(windows))]
pub fn is_current_process_elevated_admin() -> bool {
    false
}
#[cfg(not(windows))]
pub fn is_current_thread_elevated_admin() -> bool {
    false
}
#[cfg(not(windows))]
pub fn harden_current_process_dacl() -> Result<(), String> {
    Ok(())
}
#[cfg(not(windows))]
pub fn lock_folder_ntfs(_path: &std::path::Path, _running_as_system_service: bool) -> Result<(), String> {
    Ok(())
}
#[cfg(not(windows))]
pub fn unlock_folder_ntfs(_path: &std::path::Path) -> Result<(), String> {
    Ok(())
}
