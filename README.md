# VaultGuard (`secure_vault`)

High-security Windows 10/11 (x64) folder locking, security posture scanning, and anti-tamper architecture implemented in **Rust** (user-mode engine, Session-0 service, CLI, native GUI) and **C / WDK** (kernel-mode minifilter and anti-tamper callbacks).

## Security Guarantees & Design Choices

- **Mode B (Concealed / Opaque) Default**: File contents *and* original filenames/directory trees are encrypted with **chunked AES-256-GCM** using per-file **HKDF-SHA256** keys derived from a random 256-bit **DEK** wrapped via **Argon2id**. On disk, only opaque `<uuid>.vgb` blobs exist.
- **Built-in Encrypted Vault Browser**: Unlocked files are inspected and exported exclusively inside VaultGuard's GUI without granting `explorer.exe`, PowerShell, or CMD access.
- **Dual Authorization for Scripts & Privileged Ops**: Privileged CLI/service actions (`unlock`, `lock`, `export`, `reset-password`, `authorized-exit`, `uninstall`) require **both** an elevated Administrator token **and** the Vault Lock Password (or a valid cryptographic recovery factor). Plaintext `--password` CLI arguments are rejected so passwords do not leak into shell history or process logs.
- **Zero Open Network Ports**: No HTTP servers or TCP/UDP sockets. All IPC uses strictly local **Windows Named Pipes** (`PIPE_REJECT_REMOTE_CLIENTS`) and **`FltCreateCommunicationPort`**.
- **Safe Recovery Slots (No Zero-Credential Bypass)**:
  1. **Master Password** (Argon2id -> KEK -> DEK)
  2. **Offline 24-word Recovery Key** (independent AES-256-GCM wrap of the DEK)
  3. **Optional Shamir 2-of-3 Split Recovery** (GF(256) split of the Recovery Key)
  4. **Optional Windows Platform Slot** (DPAPI-sealed convenience slot bound to user/machine; Recovery Key still required across hardware changes)
- **TrustedInstaller & OS Coexistence**: A built-in System Folder Safety Blocklist refuses to lock `C:\Windows`, `System32`, `WinSxS`, `Program Files`, `ProgramData\Microsoft`, boot partitions, or user-profile roots—so Windows servicing keeps working while vault contents remain encrypted from every account (including `TrustedInstaller`).
- **Tamper-Evident Audit Log**: Hash-chained (`SHA-256(prev || entry)`) append-only log verifying every scan, lock, unlock, recovery event, failed auth, and exit authorization.

## Repository Layout

```text
crates/
  vault-core/      # Pure cross-platform crypto, Mode B store, Shamir 2-of-3,
                   #   24-word BIP-39 recovery key, crash-safe journal, audit chain
  vault-scanner/   # Security Posture Scanner + OS/TrustedInstaller safety blocklist
  vault-ipc/       # Framed zero-port Named Pipe protocol & dual-auth schemas
  vault-service/   # Windows Session-0 Service (NT SERVICE\VaultGuardSvc),
                   #   hardened Process/SCM/NTFS DACLs, lock/unlock daemon
  vault-cli/       # Dual-authorized CLI (masked prompt, rejects plaintext flags)
  vault-gui/       # Fast native Rust GUI (egui/eframe) + Encrypted Vault Browser
driver/
  vault_guard.h             # Shared user/kernel protocol contract
  vault_minifilter/         # FltMgr Mode B minifilter (C / WDK)
  vault_guard_ob/           # ObRegisterCallbacks + CmRegisterCallbackEx (C / WDK)
  vault_guard.inf           # Dev/VM INF manifest (placeholder altitude!)
  build_driver.ps1          # WDK build script for Windows CI / isolated VM
docs/
  threat_model.md           # Honest Windows threat model & residual limitations
  vm_test_checklist.md      # Safe isolated Windows VM driver testing & rollback
.github/workflows/ci.yml    # GitHub Actions Windows CI: test, build EXEs, WDK compile, release artifacts
```

## Important Note on GitHub Actions & Kernel Drivers

- **User-mode binaries** (`vault-service.exe`, `vault-cli.exe`, `vault-gui.exe`) are compiled, unit-tested, and integration-tested directly on GitHub Actions `windows-latest` runners and uploaded as build artifacts / releases.
- **Kernel-mode drivers** (`driver/*.c`) are compiled and statically validated on `windows-latest` when WDK is provisioned, **but GitHub-hosted runners cannot reboot to enable Test Signing and load unsigned/test-signed `.sys` drivers into their live kernel**. Always test loading `.sys` drivers inside an **isolated local Windows VM with snapshots** (see `docs/vm_test_checklist.md`). Production deployment on standard Windows 10/11 requires an **EV Code Signing Certificate + Microsoft WHQL/Attestation signing** and an officially assigned minifilter altitude.
- Never disable Windows Defender, Secure Boot, UAC, DSE, or enable Test Signing on your primary Windows machine.
