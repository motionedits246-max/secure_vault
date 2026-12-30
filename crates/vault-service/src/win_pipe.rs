//! Local Named Pipe Server (`\\.\pipe\VaultGuardSvc`).
//! Enforces `PIPE_REJECT_REMOTE_CLIENTS` + restricted SDDL + impersonation elevation check.
//! ZERO TCP/UDP listening ports.

#[cfg(windows)]
pub mod server {
    use crate::dispatcher::ServiceState;
    use crate::win_acl;
    use std::io::{self, Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::{RevertToSelf, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{FlushFileBuffers, ReadFile, WriteFile};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        ImpersonateNamedPipeClient, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use vault_ipc::{read_frame, write_frame, IpcRequest, PIPE_NAME};

    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const MAX_CONCURRENT_CLIENTS: usize = 16;
    const WORKER_STACK_BYTES: usize = 256 * 1024; // 75% smaller than default 1 MiB stack

    struct PipeHandle(HANDLE);

    impl Read for PipeHandle {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut read = 0u32;
            let ok = unsafe {
                ReadFile(
                    self.0,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(read as usize)
        }
    }

    impl Write for PipeHandle {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut written = 0u32;
            let ok = unsafe {
                WriteFile(
                    self.0,
                    buf.as_ptr(),
                    buf.len() as u32,
                    &mut written,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(written as usize)
        }

        fn flush(&mut self) -> io::Result<()> {
            unsafe {
                FlushFileBuffers(self.0);
            }
            Ok(())
        }
    }

    pub fn run_pipe_loop(state: ServiceState) {
        let pipe_name = win_acl::to_wide(PIPE_NAME);
        let active_clients = Arc::new(AtomicUsize::new(0));
        let mut consecutive_denied = 0u32;
        while !state.is_exit_authorized() {
            let sd = match win_acl::parse_sddl(win_acl::PIPE_SDDL) {
                Ok(sd) => sd,
                Err(e) => {
                    eprintln!("[VaultGuard] Pipe SDDL error: {e}");
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    continue;
                }
            };
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };

            let handle = unsafe {
                CreateNamedPipeW(
                    pipe_name.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE
                        | PIPE_READMODE_BYTE
                        | PIPE_WAIT
                        | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    64 * 1024,
                    64 * 1024,
                    0,
                    &sa,
                )
            };
            unsafe {
                LocalFree(sd);
            }

            if handle == INVALID_HANDLE_VALUE {
                let err_code = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                // If another VaultGuardSvc already owns the pipe with strict ACL, exit cleanly
                // instead of spinning in the background.
                if err_code == 5 /* ERROR_ACCESS_DENIED */ {
                    consecutive_denied += 1;
                    if consecutive_denied >= 3 {
                        return;
                    }
                }
                let _ = writeln!(io::stderr(), "[VaultGuard] CreateNamedPipeW failed: err={err_code}");
                std::thread::sleep(std::time::Duration::from_millis(500));
                continue;
            }
            consecutive_denied = 0;

            let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
            let last_err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if connected == 0 && last_err != 535 /* ERROR_PIPE_CONNECTED */ {
                unsafe {
                    CloseHandle(handle);
                }
                continue;
            }

            if active_clients.load(Ordering::Relaxed) >= MAX_CONCURRENT_CLIENTS {
                unsafe {
                    DisconnectNamedPipe(handle);
                    CloseHandle(handle);
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
                continue;
            }
            active_clients.fetch_add(1, Ordering::Relaxed);
            let counter = active_clients.clone();
            let raw_handle = handle as usize;
            let st = state.clone();
            let _ = std::thread::Builder::new()
                .name("vg-pipe-client".into())
                .stack_size(WORKER_STACK_BYTES)
                .spawn(move || {
                    handle_client(raw_handle as HANDLE, st);
                    counter.fetch_sub(1, Ordering::Relaxed);
                });
        }
    }

    fn handle_client(handle: HANDLE, state: ServiceState) {
        let mut client_pid = 0u32;
        unsafe {
            GetNamedPipeClientProcessId(handle, &mut client_pid);
        }
        let actor = format!("pipe-pid:{client_pid}");

        // Peek elevation safely by impersonating the connected pipe client.
        let mut io_pipe = PipeHandle(handle);
        let Ok(req) = read_frame::<_, IpcRequest>(&mut io_pipe) else {
            unsafe {
                DisconnectNamedPipe(handle);
                CloseHandle(handle);
            }
            return;
        };

        let mut is_elevated = false;
        unsafe {
            if ImpersonateNamedPipeClient(handle) != 0 {
                is_elevated = win_acl::is_current_thread_elevated_admin();
                RevertToSelf();
            }
        }

        let resp = state.handle_request(req, is_elevated, &actor);
        let _ = write_frame(&mut io_pipe, &resp);
        unsafe {
            FlushFileBuffers(handle);
            DisconnectNamedPipe(handle);
            CloseHandle(handle);
        }
    }
}
