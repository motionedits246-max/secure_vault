//! Battery/power telemetry, working-set RAM trimming, and zero-polling Win32
//! Sleep / Hibernate / Windows Lock (`Win+L`) / Logoff watcher.

#[cfg(windows)]
mod imp {
    use crate::dispatcher::ServiceState;
    use crate::win_acl;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::Memory::SetProcessWorkingSetSizeEx;
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
        NOTIFY_FOR_THIS_SESSION,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        RegisterClassW, TranslateMessage, HWND_MESSAGE, MSG, WM_POWERBROADCAST,
        WM_WTSSESSION_CHANGE, WNDCLASSW,
    };

    pub const PBT_APMSUSPEND: usize = 0x0004;
    pub const WTS_CONSOLE_DISCONNECT: usize = 0x02;
    pub const WTS_REMOTE_DISCONNECT: usize = 0x04;
    pub const WTS_SESSION_LOGOFF: usize = 0x06;
    pub const WTS_SESSION_LOCK: usize = 0x07;

    static WATCHER_STATE: OnceLock<ServiceState> = OnceLock::new();

    /// Returns `(on_battery, battery_percent)` via Win32 `GetSystemPowerStatus`.
    pub fn current_power_status() -> (Option<bool>, Option<u8>) {
        unsafe {
            let mut sps: SYSTEM_POWER_STATUS = std::mem::zeroed();
            if GetSystemPowerStatus(&mut sps) == 0 {
                return (None, None);
            }
            let on_battery = match sps.ACLineStatus {
                0 => Some(true),
                1 => Some(false),
                _ => None,
            };
            let pct = if sps.BatteryLifePercent <= 100 {
                Some(sps.BatteryLifePercent)
            } else {
                None
            };
            (on_battery, pct)
        }
    }

    /// Returns current resident working-set memory in KiB.
    pub fn current_working_set_kb() -> u64 {
        unsafe {
            let mut pmc: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
            pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
            if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) == 0 {
                return 0;
            }
            (pmc.WorkingSetSize as u64) / 1024
        }
    }

    /// Hint Windows to reclaim unused/zeroized heap pages immediately (reduces RAM footprint).
    pub fn trim_working_set() {
        unsafe {
            let _ = SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0);
        }
    }

    /// Spawns a passive message-only window (`HWND_MESSAGE`) thread that consumes 0% CPU
    /// while waiting for Sleep, Hibernate, Windows Lock (`Win+L`), Logoff, or Disconnect events.
    pub fn spawn_power_and_session_watcher(state: ServiceState) {
        let _ = WATCHER_STATE.set(state);
        let _ = std::thread::Builder::new()
            .name("vg-power-watch".into())
            .stack_size(128 * 1024)
            .spawn(move || unsafe {
                let class_name = win_acl::to_wide("VaultGuardPowerWatch");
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
                    return;
                }
                let _ = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                let _ = WTSUnRegisterSessionNotification(hwnd);
                let _ = DestroyWindow(hwnd);
            });
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if let Some(state) = WATCHER_STATE.get() {
            match msg {
                WM_POWERBROADCAST => {
                    if wparam == PBT_APMSUSPEND {
                        state.handle_power_suspend();
                    }
                }
                WM_WTSSESSION_CHANGE => {
                    if wparam == WTS_SESSION_LOCK
                        || wparam == WTS_SESSION_LOGOFF
                        || wparam == WTS_CONSOLE_DISCONNECT
                        || wparam == WTS_REMOTE_DISCONNECT
                    {
                        state.handle_session_lock();
                    }
                }
                _ => {}
            }
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }
}

#[cfg(windows)]
pub use imp::*;

#[cfg(not(windows))]
pub fn current_power_status() -> (Option<bool>, Option<u8>) {
    (None, None)
}
#[cfg(not(windows))]
pub fn current_working_set_kb() -> u64 {
    0
}
#[cfg(not(windows))]
pub fn trim_working_set() {}
#[cfg(not(windows))]
pub fn spawn_power_and_session_watcher(_state: crate::dispatcher::ServiceState) {}
