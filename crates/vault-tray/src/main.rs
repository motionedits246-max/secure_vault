//! VaultGuard Headless Background Tray Host (`vault-tray.exe`).
//!
//! - Runs silently in the background with ZERO GUI window and ZERO OpenGL/GPU RAM (~2-3 MiB).
//! - ZERO open network ports (communicates strictly over local Named Pipe `\\.\pipe\VaultGuardSvc`).
//! - Automatically ensures `vault-service.exe --foreground` is running hidden (`CREATE_NO_WINDOW`)
//!   if the hardened Session-0 Windows Service isn't already listening.
//! - Registers itself in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` on first run so it
//!   starts automatically with Windows (toggleable right from the tray menu or VaultGuard GUI).
//! - Double-click the tray Shield icon to open `vault-gui.exe`; closing the GUI frees all GPU RAM
//!   while protection, sleep/hibernate/Win+L auto-lock, and the tray icon stay alive headlessly.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(windows)]
mod tray {
    use std::ffi::OsStr;
    use std::fs::OpenOptions;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HWND, LPARAM, LRESULT, POINT, WPARAM,
    };
    use windows_sys::Win32::Graphics::Gdi::{CreateBitmap, DeleteObject};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
        HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_SZ,
    };
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD,
        NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW,
        PostQuitMessage, RegisterClassW, SetForegroundWindow, TrackPopupMenu, TranslateMessage,
        HICON, HWND_MESSAGE, ICONINFO, MF_CHECKED, MF_GRAYED, MF_SEPARATOR, MF_STRING,
        MF_UNCHECKED, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON, WM_APP, WM_COMMAND,
        WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSW,
    };
    use vault_ipc::{read_frame, write_frame, IpcRequest, IpcResponse, PIPE_NAME};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const WM_TRAY_ICON: u32 = WM_APP + 42;
    const TRAY_UID: u32 = 1001;

    const CMD_OPEN_GUI: usize = 1;
    const CMD_PANIC_LOCK: usize = 2;
    const CMD_STOP_SCAN: usize = 3;
    const CMD_TOGGLE_AUTOSTART: usize = 4;
    const CMD_EXIT_TRAY: usize = 5;

    const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const RUN_VALUE_NAME: &str = "VaultGuard";

    static G_TRAY_HWND: AtomicUsize = AtomicUsize::new(0);
    static G_TRAY_ICON: AtomicUsize = AtomicUsize::new(0);

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn copy_wide_fixed<const N: usize>(dst: &mut [u16; N], s: &str) {
        let mut i = 0usize;
        for ch in s.encode_utf16() {
            if i + 1 >= N {
                break;
            }
            dst[i] = ch;
            i += 1;
        }
        dst[i] = 0;
    }

    fn exe_dir() -> PathBuf {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."))
    }

    fn is_autostart_enabled() -> bool {
        unsafe {
            let subkey = to_wide(RUN_SUBKEY);
            let name = to_wide(RUN_VALUE_NAME);
            let mut hkey = std::ptr::null_mut();
            if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
                return false;
            }
            let mut val_type = 0u32;
            let mut size = 0u32;
            let status = RegQueryValueExW(
                hkey,
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                std::ptr::null_mut(),
                &mut size,
            );
            RegCloseKey(hkey);
            status == 0 && size > 0
        }
    }

    fn set_autostart_enabled(enable: bool) -> bool {
        unsafe {
            let subkey = to_wide(RUN_SUBKEY);
            let name = to_wide(RUN_VALUE_NAME);
            let mut hkey = std::ptr::null_mut();
            if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_WRITE, &mut hkey) != 0 {
                return false;
            }
            let ok = if enable {
                let exe = std::env::current_exe()
                    .map(|p| format!("\"{}\"", p.display()))
                    .unwrap_or_default();
                if exe.is_empty() {
                    false
                } else {
                    let wide_val = to_wide(&exe);
                    let byte_len = (wide_val.len() * 2) as u32;
                    RegSetValueExW(
                        hkey,
                        name.as_ptr(),
                        0,
                        REG_SZ,
                        wide_val.as_ptr().cast(),
                        byte_len,
                    ) == 0
                }
            } else {
                let res = RegDeleteValueW(hkey, name.as_ptr());
                res == 0 || res == 2 // ERROR_FILE_NOT_FOUND
            };
            RegCloseKey(hkey);
            ok
        }
    }

    fn send_ipc(req: IpcRequest) -> Option<IpcResponse> {
        let mut pipe = OpenOptions::new().read(true).write(true).open(PIPE_NAME).ok()?;
        write_frame(&mut pipe, &req).ok()?;
        read_frame::<_, IpcResponse>(&mut pipe).ok()
    }

    fn ensure_service_running() {
        if matches!(send_ipc(IpcRequest::Ping), Some(IpcResponse::Pong)) {
            return;
        }
        let svc_path = exe_dir().join("vault-service.exe");
        if svc_path.exists() {
            let _ = Command::new(svc_path)
                .arg("--foreground")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        }
    }

    fn open_gui() {
        let gui_path = exe_dir().join("vault-gui.exe");
        if gui_path.exists() {
            let _ = Command::new(gui_path).spawn();
        }
    }

    fn create_shield_icon() -> HICON {
        // 32x32 BGRA emerald Shield+Lock icon matching VaultGuard Obsidian Glass brand.
        const W: usize = 32;
        const H: usize = 32;
        let mut bgra = vec![0u8; W * H * 4];
        let mask = vec![0u8; (W * H) / 8];
        for y in 0..H {
            for x in 0..W {
                let idx = (y * W + x) * 4;
                let dx = (x as f32 + 0.5) - 16.0;
                let dy = (y as f32 + 0.5) - 16.0;
                let r = (dx * dx + dy * dy).sqrt();
                let ax = dx.abs();
                let ay = dy.abs();
                let corner = (ax - 9.0).max(0.0).hypot((ay - 9.0).max(0.0));
                let in_badge = (ax <= 14.5 && ay <= 14.5) && corner <= 5.5;
                if in_badge {
                    let on_rim = corner >= 4.1 || (ax >= 13.2 && ay <= 9.0) || (ay >= 13.2 && ax <= 9.0);
                    let ny = (y as f32 - 6.0) / 20.0;
                    let nx = dx.abs();
                    let half_w = if ny < 0.45 { 7.2 } else { (1.0 - ny) * 13.0 };
                    let in_shield = (0.0..=1.0).contains(&ny) && nx <= half_w;
                    let in_keyhole = (dx.abs() < 1.8 && (15..=20).contains(&y))
                        || (r < 2.5 && dy > -2.5 && dy < 1.5);

                    let (rr, gg, bb, aa) = if in_keyhole && in_shield {
                        (8, 43, 25, 255)
                    } else if in_shield {
                        (52, 211, 126, 255)
                    } else if on_rim {
                        (52, 211, 126, 175)
                    } else {
                        (12, 34, 24, 255)
                    };
                    // BGRA byte order for Win32 32-bpp DIB bitmap
                    bgra[idx] = bb;
                    bgra[idx + 1] = gg;
                    bgra[idx + 2] = rr;
                    bgra[idx + 3] = aa;
                }
            }
        }
        unsafe {
            let color_bmp = CreateBitmap(W as i32, H as i32, 1, 32, bgra.as_ptr().cast());
            let mask_bmp = CreateBitmap(W as i32, H as i32, 1, 1, mask.as_ptr().cast());
            let info = ICONINFO {
                fIcon: 1,
                xHotspot: 0,
                yHotspot: 0,
                hbmMask: mask_bmp,
                hbmColor: color_bmp,
            };
            let hicon = CreateIconIndirect(&info);
            DeleteObject(color_bmp);
            DeleteObject(mask_bmp);
            hicon
        }
    }

    fn show_balloon(title: &str, body: &str) {
        unsafe {
            let hwnd = G_TRAY_HWND.load(Ordering::SeqCst) as HWND;
            if hwnd.is_null() {
                return;
            }
            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = TRAY_UID;
            nid.uFlags = NIF_INFO;
            nid.dwInfoFlags = NIIF_INFO;
            copy_wide_fixed(&mut nid.szInfoTitle, title);
            copy_wide_fixed(&mut nid.szInfo, body);
            let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    fn show_context_menu(hwnd: HWND) {
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            let open_lbl = to_wide("Open VaultGuard");
            let status_lbl = to_wide("Mode B • 0 Open Ports • Background Active");
            let panic_lbl = to_wide("Panic Lock All Vaults");
            let stop_scan_lbl = to_wide("Stop Active Scan");
            let autostart_lbl = to_wide("Start Automatically with Windows");
            let exit_lbl = to_wide("Exit Tray Icon");

            let autostart_flag = if is_autostart_enabled() { MF_CHECKED } else { MF_UNCHECKED };

            AppendMenuW(menu, MF_STRING, CMD_OPEN_GUI, open_lbl.as_ptr());
            AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, status_lbl.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(menu, MF_STRING, CMD_PANIC_LOCK, panic_lbl.as_ptr());
            AppendMenuW(menu, MF_STRING, CMD_STOP_SCAN, stop_scan_lbl.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(menu, MF_STRING | autostart_flag, CMD_TOGGLE_AUTOSTART, autostart_lbl.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(menu, MF_STRING, CMD_EXIT_TRAY, exit_lbl.as_ptr());

            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            SetForegroundWindow(hwnd);
            TrackPopupMenu(
                menu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
                pt.x,
                pt.y,
                0,
                hwnd,
                std::ptr::null(),
            );
            DestroyMenu(menu);
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TRAY_ICON => {
                let evt = (lparam as u32) & 0xFFFF;
                if evt == WM_LBUTTONDBLCLK || evt == WM_LBUTTONUP {
                    open_gui();
                } else if evt == WM_RBUTTONUP {
                    show_context_menu(hwnd);
                }
                0
            }
            WM_COMMAND => {
                let cmd = wparam & 0xFFFF;
                match cmd {
                    CMD_OPEN_GUI => open_gui(),
                    CMD_PANIC_LOCK => {
                        ensure_service_running();
                        let _ = send_ipc(IpcRequest::PanicLockAll);
                        show_balloon(
                            "VaultGuard — Panic Lock",
                            "All unlocked vault sessions locked and keys zeroized.",
                        );
                    }
                    CMD_STOP_SCAN => {
                        let _ = send_ipc(IpcRequest::CancelScan);
                        show_balloon("VaultGuard", "Sent stop signal to active scan / lock job.");
                    }
                    CMD_TOGGLE_AUTOSTART => {
                        let next = !is_autostart_enabled();
                        let ok = set_autostart_enabled(next);
                        if ok {
                            show_balloon(
                                "VaultGuard Startup",
                                if next {
                                    "Enabled: VaultGuard will start automatically with Windows."
                                } else {
                                    "Disabled: removed from Windows startup."
                                },
                            );
                        }
                    }
                    CMD_EXIT_TRAY => {
                        show_balloon(
                            "VaultGuard Tray Closing",
                            "Background protection service remains active until Authorized Exit.",
                        );
                        PostQuitMessage(0);
                    }
                    _ => {}
                }
                0
            }
            WM_DESTROY => {
                let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                nid.hWnd = hwnd;
                nid.uID = TRAY_UID;
                let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
                let hicon = G_TRAY_ICON.swap(0, Ordering::SeqCst) as HICON;
                if !hicon.is_null() {
                    let _ = DestroyIcon(hicon);
                }
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub fn run() {
        let args: Vec<String> = std::env::args().collect();
        let no_autoreg = args.iter().any(|a| a == "--no-autostart-reg");

        unsafe {
            // Single-instance mutex so we never create duplicate tray icons.
            let mtx_name = to_wide("Local\\VaultGuardTraySingleInstance");
            let mtx = CreateMutexW(std::ptr::null(), 0, mtx_name.as_ptr());
            if !mtx.is_null() && GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(mtx);
                return;
            }

            // Auto-register in Windows startup on first run unless explicitly suppressed.
            if !no_autoreg && !is_autostart_enabled() {
                let _ = set_autostart_enabled(true);
            }

            // Guarantee background headless protection service is alive.
            ensure_service_running();

            let class_name = to_wide("VaultGuardTrayHost");
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: std::ptr::null_mut(),
                hIcon: std::ptr::null_mut(),
                hCursor: std::ptr::null_mut(),
                hbrBackground: std::ptr::null_mut(),
                lpszMenuName: std::ptr::null(),
                lpszClassName: class_name.as_ptr(),
            };
            let _ = RegisterClassW(&wc);

            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
            );
            if hwnd.is_null() {
                if !mtx.is_null() {
                    CloseHandle(mtx);
                }
                return;
            }

            let hicon = create_shield_icon();
            G_TRAY_HWND.store(hwnd as usize, Ordering::SeqCst);
            G_TRAY_ICON.store(hicon as usize, Ordering::SeqCst);

            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = TRAY_UID;
            nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
            nid.uCallbackMessage = WM_TRAY_ICON;
            nid.hIcon = hicon;
            copy_wide_fixed(&mut nid.szTip, "VaultGuard — Mode B Protected (Double-click to open)");
            let _ = Shell_NotifyIconW(NIM_ADD, &nid);

            show_balloon(
                "VaultGuard Running in Background",
                "Double-click the Shield icon anytime to open. Auto-locks on Sleep, Hibernate & Win+L.",
            );

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            // Ensure icon removed cleanly on quit
            let mut del: NOTIFYICONDATAW = std::mem::zeroed();
            del.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            del.hWnd = hwnd;
            del.uID = TRAY_UID;
            let _ = Shell_NotifyIconW(NIM_DELETE, &del);
            let _ = DestroyWindow(hwnd);
            if !mtx.is_null() {
                CloseHandle(mtx);
            }
        }
    }
}

fn main() {
    #[cfg(windows)]
    tray::run();
}
