# VaultGuard Honest Threat Model & Residual Limitations

## Protected Against (Phase 1 + Phase 2 Combined)

| Threat / Scenario | Phase 1 (User-Mode EXEs) | Phase 2 (+ Signed Kernel Driver) |
|---|---|---|
| Standard user browsing Explorer / PowerShell / CMD | **Protected** (Mode B encryption + NTFS Deny) | **Protected** (Mode B + Minifilter) |
| Standard user killing service via Task Manager / `Stop-Process` | **Protected** (Session 0 + Process/SCM DACL) | **Protected** (`ObRegisterCallbacks`) |
| Elevated Admin script without Lock Password | **Protected** (Service requires Admin **AND** Password/Recovery) | **Protected** |
| Elevated Admin `taskkill /F`, `Stop-Process -Force`, `sc stop`, `reg delete` | Partial (Admin has `SeDebugPrivilege`) | **Protected** (`ObRegisterCallbacks` + `CmRegisterCallbackEx`) |
| Elevated Admin `takeown` / `icacls` / `Set-Acl` | Partial (contents stay AES-256-GCM ciphertext) | **Protected** (`IRP_MJ_SET_SECURITY` denied) |
| Arbitrary `NT AUTHORITY\SYSTEM` (`psexec -s`) | Partial (ciphertext only) | **Protected** (Minifilter caller PID verification) |
| Offline disk theft / Live USB / WinRE / dual-boot | **Protected** (AES-256-GCM + encrypted filenames) | **Protected** |
| Ransomware (user-mode) | **Protected** (encrypted vault + ACLs) | **Protected** |
| Audit log edits / deletions | **Detected** (SHA-256 hash chain) | **Protected + Detected** |

## Platform Limits & Trade-Offs

- **Zero-credential bypass is intentionally impossible**: forgetting *both* your Master Password and your Offline 24-word Recovery Key (or 2-of-3 Shamir shares) makes encrypted data mathematically unrecoverable.
- **Availability vs. Confidentiality offline**: a physical attacker with a Live USB cannot *read* Mode B encrypted blobs, though they can *delete/corrupt* the disk. Maintain encrypted offline backups.
- **Evil-maid / Kernel Exploit / BYOVD**: pair VaultGuard with **Secure Boot**, **BitLocker**, **Windows HVCI / Memory Integrity**, and the **Microsoft Vulnerable Driver Blocklist**.
- **SSD Wear Leveling**: best-effort single-pass zero overwriting before unlinking cannot guarantee clearing old NAND flash blocks on SSDs—enable **BitLocker** for full-disk coverage.
- **Driver Signing**: production Windows 10/11 requires **EV Code Signing + Microsoft WHQL/Attestation signing** and an official minifilter altitude.
- **Network Surface**: VaultGuard opens **zero listening TCP/UDP ports**. All IPC uses local Named Pipes (`PIPE_REJECT_REMOTE_CLIENTS`) and `FltCreateCommunicationPort`.
