//! Security Posture Scanner & Windows OS / TrustedInstaller Safety Blocklist.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub code: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderScanReport {
    pub target_path: String,
    pub blocked_system_path: bool,
    pub block_reason: Option<String>,
    pub files_scanned: usize,
    pub dirs_scanned: usize,
    pub total_bytes: u64,
    pub symlinks_found: usize,
    pub hardlinks_found: usize,
    pub ads_streams_found: usize,
    pub cloud_sync_detected: Option<String>,
    #[serde(default)]
    pub cancelled: bool,
    pub risk_score: u8, // 0 (low risk) .. 100 (critical risk)
    pub findings: Vec<SecurityFinding>,
}

/// Checks if a path is a critical OS / TrustedInstaller / boot / root directory
/// that MUST NEVER be locked so Windows servicing and recovery remain intact.
pub fn check_system_folder_blocklist(path: &Path) -> Option<String> {
    let raw = path.to_string_lossy();
    let norm = raw.replace('/', "\\").trim_end_matches('\\').to_ascii_lowercase();

    if norm.is_empty() {
        return Some("Empty path is not permitted".into());
    }

    // Refuse Windows drive roots (e.g., "c:", "d:")
    if norm.len() == 2 && norm.as_bytes()[1] == b':' {
        return Some("Locking an entire drive root is blocked for system safety".into());
    }
    // Refuse UNC roots or POSIX root
    if norm == "/" || norm.starts_with("\\\\") && norm.matches('\\').count() <= 3 {
        return Some("Locking a filesystem or UNC share root is blocked".into());
    }

    // Critical Windows OS directories (protects TrustedInstaller, Windows Update, boot)
    let critical_prefixes = [
        "c:\\windows",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\programdata\\microsoft",
        "c:\\recovery",
        "c:\\boot",
        "c:\\efi",
        "c:\\perflogs",
        "c:\\system volume information",
        "c:\\$recycle.bin",
    ];
    for prefix in critical_prefixes {
        if norm == prefix || norm.starts_with(&format!("{prefix}\\")) {
            return Some(format!(
                "Protected Windows/TrustedInstaller system path ({prefix}) cannot be locked"
            ));
        }
    }

    // Any drive's System Volume Information / $Recycle.Bin / Windows / WinSxS
    let dangerous_segments = [
        "\\system volume information",
        "\\$recycle.bin",
        "\\windows\\system32",
        "\\windows\\winsxs",
        "\\windows\\syswow64",
    ];
    for seg in dangerous_segments {
        if norm.ends_with(seg) || norm.contains(&format!("{seg}\\")) {
            return Some(format!(
                "Protected OS/system directory segment ({seg}) cannot be locked"
            ));
        }
    }

    // Refuse locking the exact user profile root (e.g., C:\Users\Alice)
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        let p_norm = profile
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if !p_norm.is_empty() && norm == p_norm {
            return Some("Locking the entire USERPROFILE root breaks Windows logon; lock a subfolder instead".into());
        }
    }

    // Refuse locking C:\Users itself
    if norm == "c:\\users" || norm == "c:\\programdata" {
        return Some("Locking top-level C:\\Users or C:\\ProgramData is blocked".into());
    }

    None
}

pub fn detect_cloud_sync(path: &Path) -> Option<String> {
    let lower = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    for (marker, label) in [
        ("\\onedrive", "OneDrive"),
        ("\\dropbox", "Dropbox"),
        ("\\google drive", "Google Drive"),
        ("\\googledrive", "Google Drive"),
        ("\\icloud drive", "iCloud Drive"),
        ("\\iclouddrive", "iCloud Drive"),
    ] {
        if lower.contains(marker) {
            return Some(label.to_string());
        }
    }
    None
}

pub fn scan_folder(path: &Path) -> FolderScanReport {
    let never = AtomicBool::new(false);
    scan_folder_cancellable(path, &never)
}

pub fn scan_folder_cancellable(path: &Path, cancel: &AtomicBool) -> FolderScanReport {
    let target_path = path.display().to_string();
    let mut findings = Vec::new();
    let block_reason = check_system_folder_blocklist(path);
    let blocked_system_path = block_reason.is_some();
    let mut cancelled = false;

    if let Some(reason) = &block_reason {
        findings.push(SecurityFinding {
            code: "SYS_PATH_BLOCKED".into(),
            severity: Severity::Critical,
            title: "Critical Windows / TrustedInstaller Path".into(),
            detail: reason.clone(),
            remediation: "Select a user data subfolder (for example D:\\Secrets\\Project) instead of an OS directory.".into(),
        });
    }

    let cloud_sync_detected = detect_cloud_sync(path);
    if let Some(cloud) = &cloud_sync_detected {
        findings.push(SecurityFinding {
            code: "CLOUD_SYNC_EXPOSURE".into(),
            severity: Severity::High,
            title: format!("Folder is synced by {cloud}"),
            detail: format!("Plaintext copies or version history may already reside on {cloud} servers."),
            remediation: format!("Move data out of {cloud} before locking and purge cloud version history."),
        });
    }

    let mut files_scanned = 0usize;
    let mut dirs_scanned = 0usize;
    let mut total_bytes = 0u64;
    let mut symlinks_found = 0usize;
    let mut hardlinks_found = 0usize;
    let mut ads_streams_found = 0usize;

    if path.exists() && path.is_dir() && !blocked_system_path {
        let mut stack: Vec<PathBuf> = vec![path.to_path_buf()];
        'outer: while let Some(dir) = stack.pop() {
            if cancel.load(Ordering::Relaxed) {
                cancelled = true;
                break;
            }
            dirs_scanned += 1;
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    if cancel.load(Ordering::Relaxed) {
                        cancelled = true;
                        break 'outer;
                    }
                    let p = entry.path();
                    let Ok(meta) = fs::symlink_metadata(&p) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() || is_reparse_point(&p) {
                        symlinks_found += 1;
                        continue;
                    }
                    if meta.is_dir() {
                        stack.push(p);
                    } else if meta.is_file() {
                        files_scanned += 1;
                        total_bytes = total_bytes.saturating_add(meta.len());
                        if count_hardlinks(&p) > 1 {
                            hardlinks_found += 1;
                        }
                        if count_alternate_data_streams(&p) > 0 {
                            ads_streams_found += 1;
                        }
                    }
                }
            }
        }
    } else if !path.exists() {
        findings.push(SecurityFinding {
            code: "PATH_NOT_FOUND".into(),
            severity: Severity::Medium,
            title: "Folder does not exist yet".into(),
            detail: format!("{target_path} was not found on disk."),
            remediation: "Verify the path or create the folder before locking.".into(),
        });
    }

    if symlinks_found > 0 {
        findings.push(SecurityFinding {
            code: "SYMLINK_REPARSE".into(),
            severity: Severity::High,
            title: format!("{symlinks_found} symlink(s) or reparse point(s) detected"),
            detail: "Symlinks/junctions can redirect reads outside the locked folder and are skipped during encryption.".into(),
            remediation: "Review and remove unnecessary symlinks/junctions before locking.".into(),
        });
    }

    if hardlinks_found > 0 {
        findings.push(SecurityFinding {
            code: "HARDLINK_EXPOSURE".into(),
            severity: Severity::Critical,
            title: format!("{hardlinks_found} hardlinked file(s) detected"),
            detail: "A hardlink exposes the same NTFS file data at another path outside this folder, bypassing path-based ACL locks.".into(),
            remediation: "Copy and break hardlinks before locking; inspect link targets with `fsutil hardlink list`.".into(),
        });
    }

    if ads_streams_found > 0 {
        findings.push(SecurityFinding {
            code: "ADS_DETECTED".into(),
            severity: Severity::Medium,
            title: format!("{ads_streams_found} file(s) contain Alternate Data Streams (ADS)"),
            detail: "Hidden NTFS streams (file:stream) are not ingested into the primary file payload.".into(),
            remediation: "Inspect NTFS streams with `Get-Item -Stream *` before deleting source files.".into(),
        });
    }

    // Check Windows-specific ACL inheritance / hibernation posture hints
    append_platform_findings(path, &mut findings);

    // Baseline reminders for plaintext folders
    findings.push(SecurityFinding {
        code: "VSS_HISTORY_REMINDER".into(),
        severity: Severity::Low,
        title: "Verify Volume Shadow Copies (VSS) & Search Index".into(),
        detail: "Pre-existing shadow copies or Windows Search index entries may retain metadata or old plaintext snapshots.".into(),
        remediation: "Exclude the vault folder from Windows Search Indexing and pair with BitLocker.".into(),
    });

    let mut score: u16 = 0;
    for f in &findings {
        score = score.saturating_add(match f.severity {
            Severity::Critical => 40,
            Severity::High => 22,
            Severity::Medium => 12,
            Severity::Low => 5,
            Severity::Info => 0,
        });
    }
    if cancelled {
        findings.push(SecurityFinding {
            code: "SCAN_CANCELLED".into(),
            severity: Severity::Info,
            title: "Scan stopped early by user".into(),
            detail: format!("Partial results shown ({files_scanned} file(s) scanned before stop)."),
            remediation: "Re-run Scan Security to complete the full audit before locking.".into(),
        });
    }

    let risk_score = score.min(100) as u8;

    FolderScanReport {
        target_path,
        blocked_system_path,
        block_reason,
        files_scanned,
        dirs_scanned,
        total_bytes,
        symlinks_found,
        hardlinks_found,
        ads_streams_found,
        cloud_sync_detected,
        cancelled,
        risk_score,
        findings,
    }
}

#[cfg(windows)]
fn is_reparse_point(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES};
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_path: &Path) -> bool {
    false
}

#[cfg(windows)]
fn count_hardlinks(path: &Path) -> u32 {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return 1;
        }
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        let ok = GetFileInformationByHandle(handle, &mut info);
        CloseHandle(handle);
        if ok != 0 {
            info.nNumberOfLinks
        } else {
            1
        }
    }
}

#[cfg(not(windows))]
fn count_hardlinks(_path: &Path) -> u32 {
    1
}

#[cfg(windows)]
fn count_alternate_data_streams(path: &Path) -> usize {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard,
        WIN32_FIND_STREAM_DATA,
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut count = 0usize;
    unsafe {
        let mut data: WIN32_FIND_STREAM_DATA = std::mem::zeroed();
        let h = FindFirstStreamW(
            wide.as_ptr(),
            FindStreamInfoStandard,
            (&mut data as *mut WIN32_FIND_STREAM_DATA).cast(),
            0,
        );
        if h == INVALID_HANDLE_VALUE {
            return 0;
        }
        loop {
            let end = data
                .cStreamName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(data.cStreamName.len());
            let name = String::from_utf16_lossy(&data.cStreamName[..end]);
            if !name.is_empty() && !name.eq_ignore_ascii_case("::$DATA") {
                count += 1;
            }
            if FindNextStreamW(h, (&mut data as *mut WIN32_FIND_STREAM_DATA).cast()) == 0 {
                break;
            }
        }
        FindClose(h);
    }
    count
}

#[cfg(not(windows))]
fn count_alternate_data_streams(_path: &Path) -> usize {
    0
}

#[cfg(windows)]
fn append_platform_findings(path: &Path, findings: &mut Vec<SecurityFinding>) {
    // Check if hiberfil.sys exists (hibernation writes unlocked RAM keys unless auto-lock triggers).
    if Path::new("C:\\hiberfil.sys").exists() {
        findings.push(SecurityFinding {
            code: "HIBERNATION_PRESENT".into(),
            severity: Severity::Medium,
            title: "Windows Hibernation (hiberfil.sys) detected".into(),
            detail: "Unlocked memory could theoretically be written to disk during hibernate if not zeroized first.".into(),
            remediation: "VaultGuard auto-locks and zeroizes keys on sleep/hibernate; BitLocker adds full-disk protection.".into(),
        });
    }

    // Basic NTFS DACL inheritance notice
    if path.exists() {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::{
            GetSecurityDescriptorControl, DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED,
        };
        use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};

        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        unsafe {
            let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
            let err = GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            );
            if err == 0 && !sd.is_null() {
                let mut control: u16 = 0;
                let mut revision: u32 = 0;
                if GetSecurityDescriptorControl(sd, &mut control, &mut revision) != 0
                    && (control & SE_DACL_PROTECTED) == 0
                {
                    findings.push(SecurityFinding {
                        code: "NTFS_INHERITANCE_ENABLED".into(),
                        severity: Severity::High,
                        title: "NTFS ACL inheritance is currently enabled".into(),
                        detail: "Parent directory permissions (such as Users or Administrators) flow into this folder.".into(),
                        remediation: "Locking with VaultGuard sets SE_DACL_PROTECTED and applies explicit Deny ACEs.".into(),
                    });
                }
                LocalFree(sd);
            }
        }
    }
}

#[cfg(not(windows))]
fn append_platform_findings(_path: &Path, _findings: &mut Vec<SecurityFinding>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocklist_protects_trusted_installer_and_os_roots() {
        assert!(check_system_folder_blocklist(Path::new("C:\\Windows")).is_some());
        assert!(check_system_folder_blocklist(Path::new("C:\\Windows\\System32\\drivers")).is_some());
        assert!(check_system_folder_blocklist(Path::new("C:\\Program Files\\Common Files")).is_some());
        assert!(check_system_folder_blocklist(Path::new("C:\\ProgramData\\Microsoft\\Windows")).is_some());
        assert!(check_system_folder_blocklist(Path::new("C:\\")).is_some());
        assert!(check_system_folder_blocklist(Path::new("D:\\")).is_some());
        assert!(check_system_folder_blocklist(Path::new("D:\\MyPrivateVault")).is_none());
        assert!(check_system_folder_blocklist(Path::new("C:\\ProgramData\\VaultGuard\\VaultStore")).is_none());
    }

    #[test]
    fn cloud_sync_detection_flags_onedrive_and_dropbox() {
        assert_eq!(
            detect_cloud_sync(Path::new("C:\\Users\\Alice\\OneDrive\\Taxes")),
            Some("OneDrive".to_string())
        );
        assert_eq!(
            detect_cloud_sync(Path::new("D:\\Work\\Dropbox\\Secrets")),
            Some("Dropbox".to_string())
        );
        assert!(detect_cloud_sync(Path::new("D:\\OfflineVault\\Data")).is_none());
    }

    #[test]
    fn cancellable_scan_stops_immediately() {
        let cancel = AtomicBool::new(true);
        let report = scan_folder_cancellable(Path::new("."), &cancel);
        assert!(report.cancelled);
        assert_eq!(report.files_scanned, 0);
    }
}
