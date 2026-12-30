# Isolated Windows VM Testing Checklist (Never Risk Host Windows)

GitHub Actions compiles and tests all user-mode binaries (`vault-service.exe`, `vault-cli.exe`, `vault-gui.exe`) and compiles the WDK `.sys` driver binaries. Live *loading* of unsigned/test-signed `.sys` kernel drivers requires a **rebootable, isolated Windows VM** (never your primary PC).

## 1. Create a Safe VM
1. Use Hyper-V, VirtualBox, or VMware with a fresh **Windows 10/11 Evaluation ISO**.
2. Disconnect network (Host-Only or None) during kernel tests.
3. Take a clean baseline **Snapshot (`00-Clean-Windows`)** before any changes.

## 2. Test Phase 1 (User-Mode — No Test Signing Needed)
1. Copy `vault-service.exe`, `vault-cli.exe`, `vault-gui.exe`, and `SHA256SUMS.txt` into the VM.
2. Verify SHA-256 checksums (`Get-FileHash`).
3. Confirm **zero listening ports** while `vault-service.exe --foreground` runs (`Get-NetTCPConnection -State Listen`).
4. Run `vault-cli.exe scan C:\Windows\System32` -> verify **blocked** (exit code 3).
5. Run `vault-cli.exe init D:\TestVault` from a **non-admin** prompt -> verify **denied** (exit code 5).
6. Run `vault-cli.exe init D:\TestVault --password test` -> verify **rejected** (exit code 2).
7. From an **elevated** prompt, create a vault, save the 24-word Recovery Key + Shamir 2-of-3 shares, lock a disposable `D:\SampleSecrets` folder, confirm `data\` contains only `.vgb` UUID blobs, unlock via Password, Recovery Key, and Shamir 2-of-3, then verify `audit.log` hash chain.

## 3. Test Phase 2 (Kernel Driver — Inside VM Only)
1. Inside the VM **only**, enable test signing (`bcdedit /set testsigning on`) and reboot.
2. Take snapshot **`01-Before-Driver`**.
3. Run `verifier /standard /driver vault_minifilter.sys vault_guard_ob.sys` for stress verification.
4. Test-sign the dev `.sys` files with a local VM test cert, install via INF, confirm:
   - Unauthorized `dir` / `type` / `icacls` / `takeown` return `Access Denied`.
   - Unauthorized `taskkill /F` / `Stop-Process -Force` / `sc stop` fail while locked.
   - OS shutdown/reboot completes cleanly without hanging.
   - Authorized teardown releases locks cleanly.
5. Roll back to `00-Clean-Windows` whenever finished.
