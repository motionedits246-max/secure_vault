//! Windows Service Control Manager (SCM) lifecycle, hardened Service DACL,
//! stop-rejection without authorized exit, and clean shutdown key zeroization.

#[cfg(windows)]
pub mod scm {
    use crate::dispatcher::ServiceState;
    use crate::win_acl;
    use crate::win_pipe;
    use crate::win_power;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_ACCESS_DENIED, ERROR_SUCCESS};
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, CreateServiceW, OpenSCManagerW, OpenServiceW,
        RegisterServiceCtrlHandlerExW, SetServiceObjectSecurity, SetServiceStatus,
        StartServiceCtrlDispatcherW, SC_HANDLE, SC_MANAGER_ALL_ACCESS,
        SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
        SERVICE_AUTO_START, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_PRESHUTDOWN,
        SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL,
        SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE,
        SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };
    use vault_ipc::{SERVICE_DISPLAY_NAME, SERVICE_NAME};

    const SERVICE_ACCEPT_POWEREVENT: u32 = 0x0000_0040;
    const SERVICE_ACCEPT_SESSIONCHANGE: u32 = 0x0000_0080;
    const SERVICE_CONTROL_POWEREVENT: u32 = 0x0000_000D;
    const SERVICE_CONTROL_SESSIONCHANGE: u32 = 0x0000_000E;

    static GLOBAL_STATE: OnceLock<ServiceState> = OnceLock::new();
    static STATUS_HANDLE: OnceLock<usize> = OnceLock::new();

    pub fn install_service(exe_path: &str) -> Result<(), String> {
        let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
        if scm.is_null() {
            return Err("OpenSCManagerW failed (run as Administrator)".into());
        }
        let svc_name = win_acl::to_wide(SERVICE_NAME);
        let display = win_acl::to_wide(SERVICE_DISPLAY_NAME);
        let bin_path = win_acl::to_wide(&format!("\"{exe_path}\" --service"));

        let svc: SC_HANDLE = unsafe {
            CreateServiceW(
                scm,
                svc_name.as_ptr(),
                display.as_ptr(),
                0x000F_01FF, // SERVICE_ALL_ACCESS
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                bin_path.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(), // LocalSystem for Session 0 isolation & NTFS management
                std::ptr::null(),
            )
        };
        if svc.is_null() {
            unsafe {
                CloseServiceHandle(scm);
            }
            return Err("CreateServiceW failed (service may already exist or access denied)".into());
        }

        // Harden Service DACL so users/standard admins cannot stop, pause, delete, or change config.
        if let Ok(sd) = win_acl::parse_sddl(win_acl::SERVICE_HARDEN_SDDL) {
            unsafe {
                let _ = SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, sd);
                LocalFree(sd);
            }
        }
        unsafe {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        Ok(())
    }

    pub fn uninstall_service_authorized() -> Result<(), String> {
        use windows_sys::Win32::System::Services::DeleteService;
        let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
        if scm.is_null() {
            return Err("OpenSCManagerW failed (run as Administrator)".into());
        }
        let svc_name = win_acl::to_wide(SERVICE_NAME);
        let svc = unsafe { OpenServiceW(scm, svc_name.as_ptr(), 0x0001_0000 /* DELETE */) };
        if svc.is_null() {
            unsafe {
                CloseServiceHandle(scm);
            }
            return Err("OpenServiceW failed (service DACL blocks deletion unless authorized)".into());
        }
        let ok = unsafe { DeleteService(svc) };
        unsafe {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        if ok == 0 {
            return Err("DeleteService failed".into());
        }
        Ok(())
    }

    pub fn run_as_windows_service() -> Result<(), String> {
        let name = win_acl::to_wide(SERVICE_NAME);
        let mut table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name.as_ptr() as *mut u16,
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: std::ptr::null_mut(),
                lpServiceProc: None,
            },
        ];
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 {
            return Err("StartServiceCtrlDispatcherW failed (launch via SCM, or use --foreground)".into());
        }
        Ok(())
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let state = ServiceState::new(true);
        let _ = GLOBAL_STATE.set(state.clone());

        let svc_name = win_acl::to_wide(SERVICE_NAME);
        let h = RegisterServiceCtrlHandlerExW(
            svc_name.as_ptr(),
            Some(ctrl_handler),
            std::ptr::null_mut(),
        );
        if h.is_null() {
            return;
        }
        let _ = STATUS_HANDLE.set(h as usize);
        report_status(SERVICE_START_PENDING, 0, 1);

        // Harden Process DACL against non-authorized terminate/suspend/inject
        let _ = win_acl::harden_current_process_dacl();

        report_status(
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP
                | SERVICE_ACCEPT_SHUTDOWN
                | SERVICE_ACCEPT_PRESHUTDOWN
                | SERVICE_ACCEPT_POWEREVENT
                | SERVICE_ACCEPT_SESSIONCHANGE,
            2,
        );

        state.spawn_idle_and_battery_reaper();
        win_pipe::server::run_pipe_loop(state);
        report_status(SERVICE_STOPPED, 0, 3);
    }

    unsafe extern "system" fn ctrl_handler(
        dw_control: u32,
        dw_event_type: u32,
        _lp_event_data: *mut core::ffi::c_void,
        _lp_context: *mut core::ffi::c_void,
    ) -> u32 {
        let Some(state) = GLOBAL_STATE.get() else {
            return ERROR_ACCESS_DENIED;
        };
        match dw_control {
            SERVICE_CONTROL_INTERROGATE => ERROR_SUCCESS,
            SERVICE_CONTROL_POWEREVENT => {
                if dw_event_type as usize == win_power::PBT_APMSUSPEND {
                    state.handle_power_suspend();
                }
                ERROR_SUCCESS
            }
            SERVICE_CONTROL_SESSIONCHANGE => {
                let evt = dw_event_type as usize;
                if evt == win_power::WTS_SESSION_LOCK
                    || evt == win_power::WTS_SESSION_LOGOFF
                    || evt == win_power::WTS_CONSOLE_DISCONNECT
                    || evt == win_power::WTS_REMOTE_DISCONNECT
                {
                    state.handle_session_lock();
                }
                ERROR_SUCCESS
            }
            SERVICE_CONTROL_STOP => {
                // Reject `sc stop` / Task Manager Stop unless password-authorized exit is armed!
                if state.is_exit_authorized() {
                    state.panic_lock_all();
                    report_status(SERVICE_STOPPED, 0, 4);
                    ERROR_SUCCESS
                } else {
                    ERROR_ACCESS_DENIED
                }
            }
            SERVICE_CONTROL_PRESHUTDOWN | SERVICE_CONTROL_SHUTDOWN => {
                // Always allow clean OS shutdown/reboot while wiping active DEKs from RAM.
                state.panic_lock_all();
                report_status(SERVICE_STOPPED, 0, 5);
                ERROR_SUCCESS
            }
            _ => ERROR_SUCCESS,
        }
    }

    fn report_status(state: u32, controls: u32, checkpoint: u32) {
        if let Some(&raw) = STATUS_HANDLE.get() {
            let status = SERVICE_STATUS {
                dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState: state,
                dwControlsAccepted: controls,
                dwWin32ExitCode: 0,
                dwServiceSpecificExitCode: 0,
                dwCheckPoint: checkpoint,
                dwWaitHint: 0,
            };
            unsafe {
                SetServiceStatus(raw as SERVICE_STATUS_HANDLE, &status);
            }
        }
    }
}
