#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod dwm;
mod icons;
mod theme;
mod widgets;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use eframe::egui::{
    self, pos2, Align, Align2, Area, Color32, Frame, Key, KeyboardShortcut, Layout, Margin,
    Modifiers, Order, Rect, RichText, Rounding, ScrollArea, Sense, Stroke, TextEdit, Vec2,
};
use icons::LucideIcon;
use std::fs::OpenOptions;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use theme::Palette;
use vault_core::AuditEntry;
use vault_ipc::{
    read_frame, write_frame, Argon2Profile, AuthProof, IpcRequest, IpcResponse, PowerPolicy,
    ServiceStatus, VaultEntrySummary, PIPE_NAME,
};
use vault_scanner::{scan_folder_cancellable, FolderScanReport, Severity};
use widgets::{
    circle_icon_button, glass_card, glass_input, glass_toggle, lerp_color, paint_icon_badge,
    pill_button, segmented_tabs, skeleton_shimmer_list, status_hero_card, status_pill, PillStyle,
};
use zeroize::Zeroize;

const PANIC_SHORTCUT: KeyboardShortcut = KeyboardShortcut::new(
    Modifiers {
        alt: true,
        ctrl: true,
        shift: false,
        mac_cmd: false,
        command: false,
    },
    Key::L,
);

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Dashboard,
    Setup,
    Browser,
    PowerAuditExit,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum UnlockMethod {
    Password,
    Recovery24Words,
    Shamir2Of3,
    PlatformSlot,
}

struct ToastState {
    message: String,
    is_error: bool,
    expires_at: f64,
}

struct VaultGuardApp {
    tab: Tab,
    dwm_applied: bool,
    auto_connected: bool,
    status: Option<ServiceStatus>,
    last_error: Option<String>,
    toast: Option<ToastState>,

    // Shared paths
    vault_dir: String,
    target_folder: String,

    // Cancellable background scan
    scan_report: Option<FolderScanReport>,
    scan_running: bool,
    scan_cancel: Arc<AtomicBool>,
    scan_rx: Option<Receiver<FolderScanReport>>,

    // Lock card
    remove_source: bool,
    apply_ntfs_acl: bool,
    lock_password: String,
    reveal_lock_pw: bool,

    // Setup
    setup_password: String,
    setup_confirm: String,
    reveal_setup_pw: bool,
    setup_enable_platform: bool,
    setup_argon2_profile: Argon2Profile,
    created_vault_id: Option<String>,
    created_recovery_fp: Option<String>,
    created_recovery_words: Option<String>,
    created_shamir_shares: Vec<String>,
    recovery_saved_ack: bool,

    // Browser
    unlock_method: UnlockMethod,
    unlock_password: String,
    reveal_unlock_pw: bool,
    unlock_recovery_phrase: String,
    unlock_shamir_1: String,
    unlock_shamir_2: String,
    session_token: Option<String>,
    session_entries: Vec<VaultEntrySummary>,
    browser_filter: String,
    preview_title: String,
    preview_content: String,
    add_src_path: String,
    add_rel_path: String,
    export_dest_path: String,
    action_password: String,
    reveal_action_pw: bool,
    integrity_msg: Option<(bool, String)>,

    // Power & Audit & Exit
    power_policy: PowerPolicy,
    audit_entries: Vec<AuditEntry>,
    audit_verified_count: Option<Result<usize, String>>,
    rotate_current_pw: String,
    rotate_new_pw: String,
    exit_password: String,
    reveal_exit_pw: bool,
}

impl Default for VaultGuardApp {
    fn default() -> Self {
        Self {
            tab: Tab::Dashboard,
            dwm_applied: false,
            auto_connected: false,
            status: None,
            last_error: None,
            toast: None,

            vault_dir: vault_ipc::default_vault_dir(),
            target_folder: String::new(),

            scan_report: None,
            scan_running: false,
            scan_cancel: Arc::new(AtomicBool::new(false)),
            scan_rx: None,

            remove_source: false,
            apply_ntfs_acl: true,
            lock_password: String::new(),
            reveal_lock_pw: false,

            setup_password: String::new(),
            setup_confirm: String::new(),
            reveal_setup_pw: false,
            setup_enable_platform: true,
            setup_argon2_profile: Argon2Profile::BatteryLowRam,
            created_vault_id: None,
            created_recovery_fp: None,
            created_recovery_words: None,
            created_shamir_shares: Vec::new(),
            recovery_saved_ack: false,

            unlock_method: UnlockMethod::Password,
            unlock_password: String::new(),
            reveal_unlock_pw: false,
            unlock_recovery_phrase: String::new(),
            unlock_shamir_1: String::new(),
            unlock_shamir_2: String::new(),
            session_token: None,
            session_entries: Vec::new(),
            browser_filter: String::new(),
            preview_title: String::new(),
            preview_content: String::new(),
            add_src_path: String::new(),
            add_rel_path: String::new(),
            export_dest_path: String::new(),
            action_password: String::new(),
            reveal_action_pw: false,
            integrity_msg: None,

            power_policy: PowerPolicy::default(),
            audit_entries: Vec::new(),
            audit_verified_count: None,
            rotate_current_pw: String::new(),
            rotate_new_pw: String::new(),
            exit_password: String::new(),
            reveal_exit_pw: false,
        }
    }
}

impl VaultGuardApp {
    fn show_toast(&mut self, ctx: &egui::Context, message: impl Into<String>, is_error: bool) {
        let now = ctx.input(|i| i.time);
        self.toast = Some(ToastState {
            message: message.into(),
            is_error,
            expires_at: now + 3.8,
        });
        ctx.request_repaint();
    }

    fn copy_secret(&mut self, ctx: &egui::Context, text: &str, label: &str) {
        ctx.output_mut(|o| o.copied_text = text.to_string());
        self.show_toast(ctx, format!("Copied {label} to clipboard"), false);
    }

    fn ensure_service_running_hidden() {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            if let Ok(exe) = std::env::current_exe() {
                if let Some(dir) = exe.parent() {
                    let svc = dir.join("vault-service.exe");
                    if svc.exists() {
                        let _ = std::process::Command::new(svc)
                            .arg("--foreground")
                            .stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .creation_flags(CREATE_NO_WINDOW)
                            .spawn();
                    }
                }
            }
        }
    }

    fn restart_as_admin() {
        #[cfg(windows)]
        {
            use std::ffi::OsStr;
            use std::os::windows::ffi::OsStrExt;
            #[link(name = "shell32")]
            extern "system" {
                fn ShellExecuteW(
                    hwnd: *mut core::ffi::c_void,
                    lp_operation: *const u16,
                    lp_file: *const u16,
                    lp_parameters: *const u16,
                    lp_directory: *const u16,
                    n_show_cmd: i32,
                ) -> *mut core::ffi::c_void;
            }
            let wide = |s: &str| -> Vec<u16> {
                OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
            };
            if let Ok(exe) = std::env::current_exe() {
                let verb = wide("runas");
                let file = wide(&exe.to_string_lossy());
                let res = unsafe {
                    ShellExecuteW(
                        std::ptr::null_mut(),
                        verb.as_ptr(),
                        file.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null(),
                        1, // SW_SHOWNORMAL
                    )
                };
                if (res as isize) > 32 {
                    std::process::exit(0);
                }
            }
        }
    }

    fn open_pipe_with_autostart() -> std::io::Result<std::fs::File> {
        match OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
            Ok(p) => return Ok(p),
            Err(e) => {
                let raw = e.raw_os_error().unwrap_or(0);
                if raw != 2 && raw != 231 {
                    return Err(e);
                }
            }
        }
        // Pipe missing (os error 2) or momentarily busy (231): spawn background service & retry!
        Self::ensure_service_running_hidden();
        let mut last_err = std::io::Error::new(std::io::ErrorKind::NotFound, "Service pipe starting");
        for _ in 0..12 {
            std::thread::sleep(std::time::Duration::from_millis(180));
            match OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
                Ok(p) => return Ok(p),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    fn send(&mut self, ctx: &egui::Context, req: IpcRequest) -> Option<IpcResponse> {
        let mut pipe = match Self::open_pipe_with_autostart() {
            Ok(p) => p,
            Err(e) => {
                let msg = format!(
                    "Service pipe offline: {e}. Make sure vault-service.exe is in the same folder as vault-gui.exe."
                );
                self.last_error = Some(msg.clone());
                self.show_toast(ctx, msg, true);
                return None;
            }
        };
        if let Err(e) = write_frame(&mut pipe, &req) {
            let msg = format!("IPC write failed: {e}");
            self.last_error = Some(msg.clone());
            self.show_toast(ctx, msg, true);
            return None;
        }
        match read_frame::<_, IpcResponse>(&mut pipe) {
            Ok(resp) => {
                if let IpcResponse::Error { code, message } = &resp {
                    let full = format!("[{code}] {message}");
                    self.last_error = Some(full.clone());
                    self.show_toast(ctx, full, true);
                } else {
                    self.last_error = None;
                }
                Some(resp)
            }
            Err(e) => {
                let msg = format!("IPC read failed: {e}");
                self.last_error = Some(msg.clone());
                self.show_toast(ctx, msg, true);
                None
            }
        }
    }

    fn refresh_status(&mut self, ctx: &egui::Context) {
        if let Some(IpcResponse::Status(s)) = self.send(ctx, IpcRequest::GetStatus) {
            self.power_policy = s.power_policy.clone();
            self.status = Some(s);
            self.show_toast(ctx, "Connected to local Named Pipe (0 ports)", false);
        }
    }

    fn start_scan_async(&mut self, ctx: &egui::Context) {
        if self.scan_running {
            return;
        }
        self.scan_cancel.store(false, Ordering::Relaxed);
        let cancel = self.scan_cancel.clone();
        let target = self.target_folder.clone();
        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();

        self.scan_running = true;
        self.scan_rx = Some(rx);
        self.scan_report = None;
        let _ = std::thread::Builder::new()
            .name("vg-gui-scan".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let report = scan_folder_cancellable(std::path::Path::new(&target), &cancel);
                let _ = tx.send(report);
                repaint_ctx.request_repaint();
            });
    }

    fn stop_scan(&mut self, ctx: &egui::Context) {
        self.scan_cancel.store(true, Ordering::Relaxed);
        let _ = self.send(ctx, IpcRequest::CancelScan);
        self.show_toast(ctx, "Stop signal sent to scanner / active lock job", false);
    }

    fn clear_sensitive_ui_buffers(&mut self) {
        self.session_token = None;
        self.session_entries.clear();
        self.session_entries.shrink_to_fit();
        self.preview_title.clear();
        self.preview_content.zeroize();
        self.preview_content.shrink_to_fit();
        self.action_password.zeroize();
        self.lock_password.zeroize();
        self.unlock_password.zeroize();
        self.unlock_recovery_phrase.zeroize();
        self.unlock_shamir_1.zeroize();
        self.unlock_shamir_2.zeroize();
    }

    fn panic_lock(&mut self, ctx: &egui::Context) {
        self.scan_cancel.store(true, Ordering::Relaxed);
        let _ = self.send(ctx, IpcRequest::PanicLockAll);
        self.clear_sensitive_ui_buffers();
        self.show_toast(ctx, "PANIC LOCK executed — DEKs zeroized & RAM trimmed", false);
    }

    fn password_strength(pw: &str) -> (f32, &'static str, Color32) {
        if pw.is_empty() {
            return (0.0, "Enter at least 10 characters (16+ recommended)", Palette::TEXT_MUTED);
        }
        let len = pw.len();
        let classes = pw.chars().any(|c| c.is_ascii_uppercase()) as u8
            + pw.chars().any(|c| c.is_ascii_lowercase()) as u8
            + pw.chars().any(|c| c.is_ascii_digit()) as u8
            + pw.chars().any(|c| !c.is_ascii_alphanumeric()) as u8;
        if len >= 16 && classes >= 3 {
            (1.0, "Strong", Palette::GREEN_FG)
        } else if len >= 12 && classes >= 2 {
            (0.66, "Moderate", Palette::AMBER_FG)
        } else if len >= 10 {
            (0.40, "Fair — add symbols & length", Palette::AMBER_FG)
        } else {
            ((len as f32 / 10.0) * 0.25, "Too short (min 10 chars)", Palette::RED_FG)
        }
    }
}

impl eframe::App for VaultGuardApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.dwm_applied {
            dwm::apply_window_glass_attributes();
            self.dwm_applied = true;
        }
        if !self.auto_connected {
            self.auto_connected = true;
            self.refresh_status(ctx);
        }

        if ctx.input_mut(|i| i.consume_shortcut(&PANIC_SHORTCUT)) {
            self.panic_lock(ctx);
        }

        if let Some(rx) = &self.scan_rx {
            if let Ok(report) = rx.try_recv() {
                self.scan_running = false;
                let msg = if report.cancelled {
                    format!("Scan stopped early ({} files)", report.files_scanned)
                } else {
                    format!("Scan finished — Risk {}/100", report.risk_score)
                };
                self.scan_report = Some(report);
                self.scan_rx = None;
                self.show_toast(ctx, msg, false);
            }
        }

        // Layered obsidian glass ambient glow canvas
        theme::paint_ambient_backdrop(ctx);

        // Top translucent header & floating pill navigation bar
        egui::TopBottomPanel::top("vg_header")
            .frame(
                Frame::none()
                    .fill(Palette::BG_TOP_BAR)
                    .inner_margin(Margin::symmetric(24.0, 14.0)),
            )
            .show(ctx, |ui| {
                self.render_header(ui, ctx);
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    segmented_tabs(
                        ui,
                        "main_nav",
                        &[
                            (Tab::Dashboard, LucideIcon::Scan, "Scan & Lock"),
                            (Tab::Setup, LucideIcon::KeyRound, "Vault Setup"),
                            (Tab::Browser, LucideIcon::FolderLock, "Vault Browser"),
                            (Tab::PowerAuditExit, LucideIcon::Sliders, "Power & Audit"),
                        ],
                        &mut self.tab,
                    );
                });
                ui.add_space(4.0);
                let line = ui.max_rect();
                ui.painter().line_segment(
                    [pos2(line.left() - 24.0, line.bottom() + 10.0), pos2(line.right() + 24.0, line.bottom() + 10.0)],
                    Stroke::new(1.0, Palette::BORDER_SUBTLE),
                );
            });

        // Main content area with generous obsidian spacing (+ bottom toast clearance)
        egui::CentralPanel::default()
            .frame(Frame::none().fill(Color32::TRANSPARENT).inner_margin(Margin::symmetric(24.0, 18.0)))
            .show(ctx, |ui| {
                ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
                    match self.tab {
                        Tab::Dashboard => self.render_dashboard(ui, ctx),
                        Tab::Setup => self.render_setup(ui, ctx),
                        Tab::Browser => self.render_browser(ui, ctx),
                        Tab::PowerAuditExit => self.render_power_audit_exit(ui, ctx),
                    }
                    ui.add_space(76.0);
                });
            });

        // Floating glass toast notification (stops repainting once expired -> 0% idle CPU)
        self.render_toast(ctx);
    }
}

impl VaultGuardApp {
    fn render_header(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            // Circular VaultGuard emblem + live verified dot (matching ref channel header!)
            let (emblem_rect, _) = ui.allocate_exact_size(Vec2::splat(46.0), Sense::hover());
            let p = ui.painter();
            p.circle_filled(emblem_rect.center(), 22.0, Palette::GREEN_BG);
            p.circle_stroke(
                emblem_rect.center(),
                22.0,
                Stroke::new(1.2, Color32::from_rgba_unmultiplied(52, 211, 126, 90)),
            );
            icons::draw(p, emblem_rect.center(), 22.0, LucideIcon::ShieldCheck, Palette::GREEN_FG);
            let dot_c = pos2(emblem_rect.right() - 5.0, emblem_rect.bottom() - 5.0);
            let dot_col = if self.status.is_some() { Palette::GREEN_FG } else { Palette::TEXT_MUTED };
            p.circle_filled(dot_c, 6.0, Palette::BG_BASE);
            p.circle_filled(dot_c, 4.2, dot_col);

            ui.add_space(4.0);
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("VaultGuard")
                            .size(20.0)
                            .strong()
                            .color(Palette::TEXT_PRIMARY),
                    );
                    status_pill(ui, Some(LucideIcon::Lock), "Mode B", Palette::BLUE_FG, Palette::BLUE_BG);
                    status_pill(ui, Some(LucideIcon::ShieldCheck), "0 Open Ports", Palette::GREEN_FG, Palette::GREEN_BG);
                });
                let sub = if let Some(s) = &self.status {
                    let ram_mb = (s.working_set_kb as f64) / 1024.0;
                    let bat = match (s.on_battery, s.battery_percent) {
                        (Some(true), Some(pct)) => format!("Battery {pct}%"),
                        (Some(false), Some(pct)) => format!("AC {pct}%"),
                        (Some(false), None) => "AC Power".into(),
                        _ => "Power OK".into(),
                    };
                    format!(
                        "v{} • {ram_mb:.1} MiB RAM • {bat} • Admin: {} • Unlocked: {} • Auto-Locks: {}",
                        s.service_version,
                        if s.caller_is_elevated { "Yes" } else { "No" },
                        s.active_unlocked_sessions,
                        s.auto_locks_triggered
                    )
                } else {
                    "v0.4.2 • Headless tray active • Linking local Named Pipe...".into()
                };
                ui.label(RichText::new(sub).size(12.0).color(Palette::TEXT_SECONDARY));
            });

            // Right pill action cluster (matching ref image 2 + 3!)
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if pill_button(ui, Some(LucideIcon::Zap), "Panic Lock", PillStyle::Danger, true)
                    .on_hover_text("Ctrl+Alt+L — lock all vaults, wipe keys, trim RAM")
                    .clicked()
                {
                    self.panic_lock(ctx);
                }
                if circle_icon_button(ui, LucideIcon::RefreshCw, "Refresh service & RAM/battery telemetry", false)
                    .clicked()
                {
                    self.refresh_status(ctx);
                }
                if self.status.as_ref().is_some_and(|s| !s.caller_is_elevated)
                    && pill_button(ui, Some(LucideIcon::ShieldAlert), "Run as Admin", PillStyle::Glass, true)
                        .on_hover_text("Restart VaultGuard elevated via Windows UAC for Lock/Unlock actions")
                        .clicked()
                {
                    Self::restart_as_admin();
                }
            });
        });
    }

    fn render_dashboard(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        glass_card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                paint_icon_badge(ui, LucideIcon::Scan, Palette::BLUE_FG, Palette::BLUE_BG, 40.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("Security Posture Scanner").size(16.0).strong().color(Palette::TEXT_PRIMARY));
                    ui.label(
                        RichText::new("Audits ACLs, OS/TrustedInstaller blocklist, hardlinks, ADS streams, and cloud-sync exposure.")
                            .size(12.5)
                            .color(Palette::TEXT_SECONDARY),
                    );
                });
            });
            ui.add_space(10.0);

            let input_w = (ui.available_width() - 140.0).clamp(240.0, 560.0);
            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(Vec2::new(118.0, 32.0), Layout::left_to_right(Align::Center), |ui| {
                    ui.label(RichText::new("Vault Storage").size(13.0).color(Palette::TEXT_SECONDARY));
                });
                glass_input(ui, LucideIcon::FolderLock, &mut self.vault_dir, r"C:\ProgramData\VaultGuard\VaultStore", input_w - 135.0, false, None);
                if pill_button(ui, Some(LucideIcon::ShieldCheck), "Default (C:)", PillStyle::Glass, true)
                    .on_hover_text("Use VaultGuard's secured default storage on C:\\ProgramData\\VaultGuard\\VaultStore")
                    .clicked()
                {
                    self.vault_dir = vault_ipc::default_vault_dir();
                }
            });
            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(Vec2::new(118.0, 32.0), Layout::left_to_right(Align::Center), |ui| {
                    ui.label(RichText::new("Target Folder").size(13.0).color(Palette::TEXT_SECONDARY));
                });
                glass_input(ui, LucideIcon::Search, &mut self.target_folder, r"D:\PrivateDocs", input_w, false, None);
            });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if pill_button(
                    ui,
                    Some(LucideIcon::Scan),
                    if self.scan_running { "Scanning..." } else { "Scan Security" },
                    PillStyle::PrimaryWhite,
                    !self.scan_running,
                )
                .clicked()
                {
                    self.start_scan_async(ctx);
                }
                if pill_button(
                    ui,
                    Some(LucideIcon::StopSquare),
                    "Stop Scan",
                    if self.scan_running { PillStyle::Danger } else { PillStyle::Glass },
                    self.scan_running,
                )
                .clicked()
                {
                    self.stop_scan(ctx);
                }
            });
        });

        ui.add_space(14.0);

        if self.scan_running {
            skeleton_shimmer_list(ui, 3);
            ui.add_space(14.0);
        } else if let Some(report) = &self.scan_report {
            if report.blocked_system_path {
                status_hero_card(
                    ui,
                    LucideIcon::ShieldAlert,
                    Palette::RED_FG,
                    Palette::RED_BG,
                    "Protected System Path Blocked",
                    report.block_reason.as_deref().unwrap_or("Critical OS/TrustedInstaller directory cannot be locked."),
                );
            } else if report.risk_score < 30 && !report.cancelled {
                status_hero_card(
                    ui,
                    LucideIcon::Check,
                    Palette::GREEN_FG,
                    Palette::GREEN_BG,
                    &format!("Security check complete! Risk Score {}/100", report.risk_score),
                    &format!(
                        "{} file(s) • {} folder(s) • {} hardlink(s) • {} symlink(s) • {} ADS stream(s)",
                        report.files_scanned,
                        report.dirs_scanned,
                        report.hardlinks_found,
                        report.symlinks_found,
                        report.ads_streams_found
                    ),
                );
            } else {
                let (ic, fg, bg) = if report.cancelled {
                    (LucideIcon::StopSquare, Palette::BLUE_FG, Palette::BLUE_BG)
                } else if report.risk_score >= 60 {
                    (LucideIcon::AlertTriangle, Palette::RED_FG, Palette::RED_BG)
                } else {
                    (LucideIcon::AlertTriangle, Palette::AMBER_FG, Palette::AMBER_BG)
                };
                status_hero_card(
                    ui,
                    ic,
                    fg,
                    bg,
                    if report.cancelled {
                        "Scan stopped by user"
                    } else {
                        "Review findings before locking"
                    },
                    &format!(
                        "Risk Score {}/100 • {} file(s) • {} hardlink(s) • {} symlink(s) • {} ADS",
                        report.risk_score,
                        report.files_scanned,
                        report.hardlinks_found,
                        report.symlinks_found,
                        report.ads_streams_found
                    ),
                );
            }
            ui.add_space(10.0);
            if !report.findings.is_empty() {
                glass_card(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    for (idx, f) in report.findings.iter().enumerate() {
                        let (fg, bg, lbl) = match f.severity {
                            Severity::Critical => (Palette::RED_FG, Palette::RED_BG, "CRITICAL"),
                            Severity::High => (Palette::AMBER_FG, Palette::AMBER_BG, "HIGH"),
                            Severity::Medium => (Palette::AMBER_FG, Palette::AMBER_BG, "MEDIUM"),
                            Severity::Low => (Palette::BLUE_FG, Palette::BLUE_BG, "LOW"),
                            Severity::Info => (Palette::TEXT_SECONDARY, Palette::PILL_BG, "INFO"),
                        };
                        ui.horizontal(|ui| {
                            status_pill(ui, None, lbl, fg, bg);
                            ui.label(RichText::new(&f.title).size(13.5).strong().color(Palette::TEXT_PRIMARY));
                        });
                        ui.label(
                            RichText::new(format!("{} — {}", f.detail, f.remediation))
                                .size(12.0)
                                .color(Palette::TEXT_SECONDARY),
                        );
                        if idx + 1 < report.findings.len() {
                            ui.add_space(4.0);
                            let r = ui.max_rect();
                            ui.painter().line_segment(
                                [pos2(r.left(), ui.cursor().top()), pos2(r.right(), ui.cursor().top())],
                                Stroke::new(1.0, Palette::BORDER_SUBTLE),
                            );
                            ui.add_space(4.0);
                        }
                    }
                });
                ui.add_space(14.0);
            }
        }

        glass_card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                paint_icon_badge(ui, LucideIcon::Lock, Palette::GREEN_FG, Palette::GREEN_BG, 40.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("Lock Target Folder (Mode B)").size(16.0).strong().color(Palette::TEXT_PRIMARY));
                    ui.label(
                        RichText::new("Dual-authorized: requires elevated Admin + Lock Password. Streams files in 64 KiB chunks.")
                            .size(12.5)
                            .color(Palette::TEXT_SECONDARY),
                    );
                });
            });
            ui.add_space(8.0);
            if !self.vault_dir.trim().is_empty()
                && !std::path::Path::new(&self.vault_dir)
                    .join(vault_core::HEADER_FILE)
                    .exists()
            {
                Frame::none()
                    .fill(Palette::AMBER_BG)
                    .stroke(Stroke::new(1.0, Color32::from_rgba_unmultiplied(251, 191, 36, 75)))
                    .rounding(Rounding::same(14.0))
                    .inner_margin(Margin::symmetric(14.0, 10.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let (ir, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                            icons::draw(ui.painter(), ir.center(), 15.0, LucideIcon::AlertTriangle, Palette::AMBER_FG);
                            ui.label(
                                RichText::new("No vault exists at this folder yet — create it first to set your password & Recovery Key.")
                                    .size(12.5)
                                    .color(Palette::AMBER_FG),
                            );
                            if pill_button(ui, Some(LucideIcon::KeyRound), "Go to Vault Setup", PillStyle::Glass, true).clicked() {
                                self.tab = Tab::Setup;
                            }
                        });
                    });
                ui.add_space(6.0);
            }
            glass_toggle(ui, &mut self.remove_source, "Best-effort wipe & remove original plaintext after SHA-256 verification");
            glass_toggle(ui, &mut self.apply_ntfs_acl, "Apply hardened NTFS Deny DACL on vault container (SYSTEM only)");
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                glass_input(
                    ui,
                    LucideIcon::KeyRound,
                    &mut self.lock_password,
                    "Vault Lock Password",
                    300.0,
                    true,
                    Some(&mut self.reveal_lock_pw),
                );
                if pill_button(ui, Some(LucideIcon::Lock), "Lock Folder", PillStyle::PrimaryWhite, true).clicked() {
                    let pw = std::mem::take(&mut self.lock_password);
                    if let Some(IpcResponse::FolderLocked { files_encrypted, ntfs_acl_applied }) =
                        self.send(
                            ctx,
                            IpcRequest::LockFolder {
                                vault_dir: self.vault_dir.clone(),
                                source_dir: self.target_folder.clone(),
                                remove_source: self.remove_source,
                                apply_ntfs_acl: self.apply_ntfs_acl,
                                auth: AuthProof::Password(pw),
                            },
                        )
                    {
                        self.show_toast(
                            ctx,
                            format!("Locked {files_encrypted} file(s) • NTFS ACL: {ntfs_acl_applied}"),
                            false,
                        );
                    }
                }
                if pill_button(ui, Some(LucideIcon::StopSquare), "Stop Job", PillStyle::Glass, true).clicked() {
                    self.stop_scan(ctx);
                }
            });
        });
    }

    fn render_setup(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        glass_card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                paint_icon_badge(ui, LucideIcon::KeyRound, Palette::GREEN_FG, Palette::GREEN_BG, 40.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("Initialize Mode B Encrypted Vault").size(16.0).strong().color(Palette::TEXT_PRIMARY));
                    ui.label(
                        RichText::new("Argon2id + AES-256-GCM envelope • 24-word Recovery Key • Shamir 2-of-3 shares")
                            .size(12.5)
                            .color(Palette::TEXT_SECONDARY),
                    );
                });
            });
            ui.add_space(10.0);

            glass_input(ui, LucideIcon::FolderLock, &mut self.vault_dir, r"C:\ProgramData\VaultGuard\VaultStore", 440.0, false, None);
            ui.label(
                RichText::new("Auto-secured default on C: (protected NTFS ACL applied immediately on creation).")
                    .size(11.5)
                    .color(Palette::TEXT_MUTED),
            );
            ui.add_space(4.0);
            ui.label(RichText::new("Memory & Battery Profile (Argon2id)").size(12.5).color(Palette::TEXT_SECONDARY));
            segmented_tabs(
                ui,
                "argon2_prof",
                &[
                    (Argon2Profile::BatteryLowRam, LucideIcon::Battery, "Battery 32 MiB"),
                    (Argon2Profile::Balanced, LucideIcon::Cpu, "Balanced 64 MiB"),
                    (Argon2Profile::HighSecurity, LucideIcon::Shield, "Max 256 MiB"),
                ],
                &mut self.setup_argon2_profile,
            );
            ui.add_space(6.0);

            glass_input(
                ui,
                LucideIcon::Lock,
                &mut self.setup_password,
                "Master Password (min 10 chars)",
                360.0,
                true,
                Some(&mut self.reveal_setup_pw),
            );
            let (frac, lbl, col) = Self::password_strength(&self.setup_password);
            let anim_frac = ui.ctx().animate_value_with_time(egui::Id::new("pw_strength"), frac, 0.16);
            let (bar, _) = ui.allocate_exact_size(Vec2::new(360.0, 5.0), Sense::hover());
            ui.painter().rect_filled(bar, Rounding::same(999.0), Palette::SKELETON_BASE);
            let fill = Rect::from_min_size(bar.min, Vec2::new(bar.width() * anim_frac, bar.height()));
            ui.painter().rect_filled(fill, Rounding::same(999.0), col);
            ui.label(RichText::new(lbl).size(11.5).color(col));

            glass_input(ui, LucideIcon::Lock, &mut self.setup_confirm, "Confirm Master Password", 360.0, true, None);
            glass_toggle(ui, &mut self.setup_enable_platform, "Enable Windows DPAPI convenience slot (this user/PC)");

            ui.add_space(6.0);
            if pill_button(ui, Some(LucideIcon::ShieldCheck), "Create Mode B Vault", PillStyle::PrimaryWhite, true).clicked() {
                if self.setup_password != self.setup_confirm {
                    self.show_toast(ctx, "Passwords do not match", true);
                } else if self.setup_password.len() < 10 {
                    self.show_toast(ctx, "Password must be at least 10 characters", true);
                } else {
                    let pw = std::mem::take(&mut self.setup_password);
                    self.setup_confirm.zeroize();
                    if let Some(IpcResponse::VaultInitialized {
                        vault_id_hex,
                        recovery_fingerprint,
                        recovery_24_words,
                        shamir_2_of_3,
                        platform_slot_enabled,
                    }) = self.send(
                        ctx,
                        IpcRequest::InitVault {
                            vault_dir: self.vault_dir.clone(),
                            password: pw,
                            enable_platform_slot: self.setup_enable_platform,
                            argon2_profile: self.setup_argon2_profile,
                        },
                    ) {
                        self.created_vault_id = Some(vault_id_hex);
                        self.created_recovery_fp = Some(recovery_fingerprint);
                        self.created_recovery_words = Some(recovery_24_words);
                        self.created_shamir_shares = shamir_2_of_3;
                        self.recovery_saved_ack = false;
                        self.show_toast(
                            ctx,
                            format!("Vault created! Platform slot: {platform_slot_enabled}"),
                            false,
                        );
                    }
                }
            }
        });

        let mut clear_recovery = false;
        let mut copy_req: Option<(String, &'static str)> = None;
        if let Some(mut words) = self.created_recovery_words.clone() {
            ui.add_space(14.0);
            status_hero_card(
                ui,
                LucideIcon::Check,
                Palette::GREEN_FG,
                Palette::GREEN_BG,
                "Vault created successfully!",
                &format!(
                    "Save your recovery key offline now — Fingerprint: {} • ID: {}",
                    self.created_recovery_fp.as_deref().unwrap_or("-"),
                    self.created_vault_id.as_deref().unwrap_or("-")
                ),
            );
            ui.add_space(10.0);
            glass_card(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new("24-Word Offline Recovery Key").size(14.5).strong());
                    if pill_button(ui, Some(LucideIcon::Copy), "Copy Phrase", PillStyle::Glass, true).clicked() {
                        copy_req = Some((words.clone(), "24-word recovery key"));
                    }
                });
                ui.code(&words);
                ui.add_space(8.0);
                ui.label(RichText::new("Shamir 2-of-3 Split Shares (any 2 unlock your vault)").size(14.5).strong());
                for (i, s) in self.created_shamir_shares.iter().enumerate() {
                    ui.horizontal(|ui| {
                        status_pill(ui, Some(LucideIcon::Layers), &format!("Share {}", i + 1), Palette::BLUE_FG, Palette::BLUE_BG);
                        if circle_icon_button(ui, LucideIcon::Copy, "Copy share", false).clicked() {
                            copy_req = Some((s.clone(), "Shamir share"));
                        }
                    });
                    ui.code(s);
                }
                ui.add_space(6.0);
                glass_toggle(ui, &mut self.recovery_saved_ack, "I have saved my recovery key safely offline (not inside this PC)");
                if pill_button(ui, Some(LucideIcon::Trash2), "Clear Recovery Key From Screen", PillStyle::Danger, self.recovery_saved_ack).clicked() {
                    clear_recovery = true;
                }
            });
            words.zeroize();
        }
        if let Some((txt, lbl)) = copy_req {
            self.copy_secret(ctx, &txt, lbl);
        }
        if clear_recovery {
            if let Some(mut w) = self.created_recovery_words.take() {
                w.zeroize();
            }
            for s in &mut self.created_shamir_shares {
                s.zeroize();
            }
            self.created_shamir_shares.clear();
            self.created_shamir_shares.shrink_to_fit();
        }
    }

    fn render_browser(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        glass_card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                paint_icon_badge(
                    ui,
                    if self.session_token.is_some() { LucideIcon::Unlock } else { LucideIcon::FolderLock },
                    if self.session_token.is_some() { Palette::GREEN_FG } else { Palette::BLUE_FG },
                    if self.session_token.is_some() { Palette::GREEN_BG } else { Palette::BLUE_BG },
                    40.0,
                );
                ui.vertical(|ui| {
                    ui.label(RichText::new("Built-in Encrypted Vault Browser").size(16.0).strong());
                    ui.label(
                        RichText::new("Explorer, PowerShell, and CMD remain locked out. Auto-locks on Sleep, Hibernate, Win+L, and low battery.")
                            .size(12.5)
                            .color(Palette::TEXT_SECONDARY),
                    );
                });
            });
            ui.add_space(10.0);

            glass_input(ui, LucideIcon::FolderLock, &mut self.vault_dir, r"C:\ProgramData\VaultGuard\VaultStore", 440.0, false, None);
            segmented_tabs(
                ui,
                "unlock_method",
                &[
                    (UnlockMethod::Password, LucideIcon::KeyRound, "Password"),
                    (UnlockMethod::Recovery24Words, LucideIcon::ShieldCheck, "24-Word Key"),
                    (UnlockMethod::Shamir2Of3, LucideIcon::Layers, "Shamir 2-of-3"),
                    (UnlockMethod::PlatformSlot, LucideIcon::Monitor, "Win Slot"),
                ],
                &mut self.unlock_method,
            );

            match self.unlock_method {
                UnlockMethod::Password => {
                    glass_input(
                        ui,
                        LucideIcon::Lock,
                        &mut self.unlock_password,
                        "Vault Lock Password",
                        340.0,
                        true,
                        Some(&mut self.reveal_unlock_pw),
                    );
                }
                UnlockMethod::Recovery24Words => {
                    Frame::none()
                        .fill(Palette::GLASS_INPUT)
                        .stroke(Stroke::new(1.0, Palette::BORDER_SUBTLE))
                        .rounding(Rounding::same(Palette::INPUT_ROUNDING))
                        .inner_margin(Margin::same(10.0))
                        .show(ui, |ui| {
                            ui.add(
                                TextEdit::multiline(&mut self.unlock_recovery_phrase)
                                    .desired_rows(2)
                                    .desired_width(480.0)
                                    .frame(false)
                                    .hint_text("Enter 24-word offline recovery phrase..."),
                            );
                        });
                }
                UnlockMethod::Shamir2Of3 => {
                    glass_input(ui, LucideIcon::Layers, &mut self.unlock_shamir_1, "Share 1 (VGS1-2-...)", 480.0, false, None);
                    glass_input(ui, LucideIcon::Layers, &mut self.unlock_shamir_2, "Share 2 (VGS1-2-...)", 480.0, false, None);
                }
                UnlockMethod::PlatformSlot => {
                    ui.label(RichText::new("Uses this Windows user/PC's DPAPI-sealed convenience slot (still requires elevated Admin).").size(12.5).color(Palette::TEXT_SECONDARY));
                }
            }

            ui.horizontal(|ui| {
                if pill_button(ui, Some(LucideIcon::Unlock), "Unlock Vault", PillStyle::PrimaryWhite, true).clicked() {
                    let auth = match self.unlock_method {
                        UnlockMethod::Password => AuthProof::Password(std::mem::take(&mut self.unlock_password)),
                        UnlockMethod::Recovery24Words => AuthProof::RecoveryPhrase24Words(std::mem::take(&mut self.unlock_recovery_phrase)),
                        UnlockMethod::Shamir2Of3 => AuthProof::ShamirShares(vec![
                            std::mem::take(&mut self.unlock_shamir_1),
                            std::mem::take(&mut self.unlock_shamir_2),
                        ]),
                        UnlockMethod::PlatformSlot => AuthProof::PlatformSealedSlot,
                    };
                    if let Some(IpcResponse::VaultUnlocked {
                        session_token,
                        expires_in_secs,
                        entries,
                    }) = self.send(
                        ctx,
                        IpcRequest::UnlockVault {
                            vault_dir: self.vault_dir.clone(),
                            auth,
                        },
                    ) {
                        self.session_token = Some(session_token);
                        self.session_entries = entries;
                        self.integrity_msg = None;
                        self.show_toast(ctx, format!("Unlocked — auto-locks in {expires_in_secs}s idle"), false);
                    }
                }
                if let Some(tok) = self.session_token.clone() {
                    if pill_button(ui, Some(LucideIcon::Lock), "Lock & Trim RAM", PillStyle::Glass, true).clicked() {
                        let _ = self.send(ctx, IpcRequest::LockSession { session_token: tok.clone() });
                        self.clear_sensitive_ui_buffers();
                        self.show_toast(ctx, "Vault locked & memory trimmed", false);
                    } else if pill_button(ui, Some(LucideIcon::ShieldCheck), "Verify SHA-256", PillStyle::Success, true).clicked() {
                        if let Some(IpcResponse::IntegrityVerified { blobs_verified }) =
                            self.send(ctx, IpcRequest::VerifyVaultIntegrity { session_token: tok })
                        {
                            self.integrity_msg = Some((true, format!("All {blobs_verified} encrypted blob(s) verified cleanly.")));
                        } else {
                            self.integrity_msg = Some((false, "Integrity verification failed!".into()));
                        }
                    }
                }
            });
        });

        if let Some((ok, msg)) = &self.integrity_msg {
            ui.add_space(12.0);
            status_hero_card(
                ui,
                if *ok { LucideIcon::Check } else { LucideIcon::ShieldAlert },
                if *ok { Palette::GREEN_FG } else { Palette::RED_FG },
                if *ok { Palette::GREEN_BG } else { Palette::RED_BG },
                if *ok { "Verification complete!" } else { "Integrity warning" },
                msg,
            );
        }

        if let Some(tok) = self.session_token.clone() {
            ui.add_space(12.0);
            glass_card(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    glass_input(ui, LucideIcon::Search, &mut self.browser_filter, "Filter encrypted files...", 260.0, false, None);
                    status_pill(ui, Some(LucideIcon::FileText), &format!("{} items", self.session_entries.len()), Palette::TEXT_PRIMARY, Palette::PILL_BG);
                });
                ui.horizontal(|ui| {
                    glass_input(ui, LucideIcon::FilePlus, &mut self.add_src_path, "Source file on disk", 240.0, false, None);
                    glass_input(ui, LucideIcon::FolderLock, &mut self.add_rel_path, "Vault path (notes/a.txt)", 210.0, false, None);
                    if pill_button(ui, Some(LucideIcon::FilePlus), "Add File", PillStyle::Glass, true).clicked() {
                        let src = self.add_src_path.clone();
                        let rel = self.add_rel_path.clone();
                        if let Some(IpcResponse::Ok { message }) = self.send(
                            ctx,
                            IpcRequest::AddSingleFile {
                                session_token: tok.clone(),
                                src_path: src,
                                rel_path: rel,
                            },
                        ) {
                            self.show_toast(ctx, message, false);
                        }
                    }
                });

                ui.add_space(6.0);
                let fl = self.browser_filter.to_ascii_lowercase();
                let entries: Vec<VaultEntrySummary> = self
                    .session_entries
                    .iter()
                    .filter(|e| fl.is_empty() || e.rel_path.to_ascii_lowercase().contains(&fl))
                    .cloned()
                    .collect();

                for entry in entries {
                    Frame::none()
                        .fill(Palette::GLASS_CARD_SOFT)
                        .stroke(Stroke::new(1.0, Palette::BORDER_SUBTLE))
                        .rounding(Rounding::same(14.0))
                        .inner_margin(Margin::symmetric(12.0, 8.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                paint_icon_badge(ui, LucideIcon::FileText, Palette::BLUE_FG, Palette::BLUE_BG, 34.0);
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(&entry.rel_path).size(13.5).strong().color(Palette::TEXT_PRIMARY));
                                    ui.label(
                                        RichText::new(format!("{} bytes • disk blob: {}", entry.plaintext_size, entry.blob_name))
                                            .size(11.5)
                                            .color(Palette::TEXT_MUTED),
                                    );
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if circle_icon_button(ui, LucideIcon::Eye, "Preview safely in RAM (1 MiB cap)", false).clicked() {
                                        if let Some(IpcResponse::EntryBytes { rel_path, bytes_b64 }) =
                                            self.send(ctx, IpcRequest::ReadEntry { session_token: tok.clone(), rel_path: entry.rel_path.clone() })
                                        {
                                            self.preview_title = rel_path;
                                            if let Ok(raw) = B64.decode(bytes_b64) {
                                                self.preview_content = String::from_utf8(raw)
                                                    .unwrap_or_else(|e| format!("[Binary file — {} bytes]", e.into_bytes().len()));
                                            }
                                        }
                                    }
                                });
                            });
                        });
                }
            });

            if !self.preview_title.is_empty() {
                ui.add_space(12.0);
                glass_card(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        status_pill(ui, Some(LucideIcon::Eye), "RAM Preview", Palette::GREEN_FG, Palette::GREEN_BG);
                        ui.label(RichText::new(&self.preview_title).size(14.5).strong());
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if pill_button(ui, Some(LucideIcon::Trash2), "Zeroize & Close", PillStyle::Glass, true).clicked() {
                                self.preview_title.clear();
                                self.preview_content.zeroize();
                                self.preview_content.shrink_to_fit();
                            }
                        });
                    });
                    if !self.preview_title.is_empty() {
                        ui.code(&self.preview_content);
                        ui.horizontal(|ui| {
                            glass_input(ui, LucideIcon::Download, &mut self.export_dest_path, "Export destination path", 230.0, false, None);
                            glass_input(
                                ui,
                                LucideIcon::KeyRound,
                                &mut self.action_password,
                                "Lock password",
                                200.0,
                                true,
                                Some(&mut self.reveal_action_pw),
                            );
                            if circle_icon_button(ui, LucideIcon::Download, "Export (Admin + Password)", false).clicked() {
                                let pw = std::mem::take(&mut self.action_password);
                                if let Some(IpcResponse::EntryExported { bytes_written, .. }) = self.send(
                                    ctx,
                                    IpcRequest::ExportEntry {
                                        session_token: tok.clone(),
                                        rel_path: self.preview_title.clone(),
                                        dest_path: self.export_dest_path.clone(),
                                        auth: AuthProof::Password(pw),
                                    },
                                ) {
                                    self.show_toast(ctx, format!("Exported {bytes_written} bytes"), false);
                                }
                            }
                            if circle_icon_button(ui, LucideIcon::Trash2, "Delete entry (Admin + Password)", true).clicked() {
                                let pw = std::mem::take(&mut self.action_password);
                                let target = self.preview_title.clone();
                                if let Some(IpcResponse::Ok { message }) = self.send(
                                    ctx,
                                    IpcRequest::RemoveEntry {
                                        session_token: tok.clone(),
                                        rel_path: target.clone(),
                                        auth: AuthProof::Password(pw),
                                    },
                                ) {
                                    self.session_entries.retain(|e| e.rel_path != target);
                                    self.preview_title.clear();
                                    self.preview_content.zeroize();
                                    self.show_toast(ctx, message, false);
                                }
                            }
                        });
                    }
                });
            }
        }
    }

    fn render_power_audit_exit(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        glass_card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                paint_icon_badge(ui, LucideIcon::Moon, Palette::BLUE_FG, Palette::BLUE_BG, 40.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("Auto-Lock, Sleep, Hibernate & Battery Policy").size(16.0).strong());
                    ui.label(RichText::new("Event-driven 0% CPU watchers immediately zeroize keys on suspend or Win+L.").size(12.5).color(Palette::TEXT_SECONDARY));
                });
            });
            ui.add_space(8.0);
            glass_toggle(ui, &mut self.power_policy.lock_on_sleep_hibernate, "Lock everything on Sleep / Hibernate");
            glass_toggle(ui, &mut self.power_policy.lock_on_session_lock, "Lock everything on Windows Lock (Win+L) / Logoff / Disconnect");
            glass_toggle(ui, &mut self.power_policy.lock_on_low_battery, "Lock everything on low battery");
            ui.horizontal(|ui| {
                ui.label(RichText::new("Low-Battery Threshold:").size(13.0).color(Palette::TEXT_SECONDARY));
                ui.add(egui::Slider::new(&mut self.power_policy.low_battery_threshold_pct, 5..=40).suffix("%"));
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new("Idle Auto-Lock Timeout:").size(13.0).color(Palette::TEXT_SECONDARY));
                ui.add(egui::Slider::new(&mut self.power_policy.idle_timeout_secs, 30..=1800).suffix("s"));
            });
            if pill_button(ui, Some(LucideIcon::Check), "Apply Power Policy", PillStyle::PrimaryWhite, true).clicked() {
                let pol = self.power_policy.clone();
                if let Some(IpcResponse::PowerPolicy(saved)) = self.send(ctx, IpcRequest::SetPowerPolicy { policy: pol }) {
                    self.power_policy = saved;
                    self.show_toast(ctx, "Power & hibernate auto-lock policy saved", false);
                }
            }
        });

        ui.add_space(12.0);
        if let Some(res) = &self.audit_verified_count {
            match res {
                Ok(n) => status_hero_card(
                    ui,
                    LucideIcon::Check,
                    Palette::GREEN_FG,
                    Palette::GREEN_BG,
                    "Audit chain verified!",
                    &format!("{n} SHA-256 hash-chained entries intact — zero tampering detected."),
                ),
                Err(msg) => status_hero_card(
                    ui,
                    LucideIcon::ShieldAlert,
                    Palette::RED_FG,
                    Palette::RED_BG,
                    "Audit integrity warning",
                    msg,
                ),
            }
            ui.add_space(10.0);
        }

        glass_card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                paint_icon_badge(ui, LucideIcon::History, Palette::GREEN_FG, Palette::GREEN_BG, 38.0);
                ui.label(RichText::new("Tamper-Evident Audit Log").size(15.5).strong());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if pill_button(ui, Some(LucideIcon::ShieldCheck), "Verify & Load", PillStyle::Glass, true).clicked() {
                        match self.send(ctx, IpcRequest::VerifyAudit { vault_dir: self.vault_dir.clone() }) {
                            Some(IpcResponse::AuditVerified { entry_count }) => {
                                self.audit_verified_count = Some(Ok(entry_count));
                            }
                            _ => {
                                self.audit_verified_count = Some(Err("Chain verification failed or vault unreadable.".into()));
                            }
                        }
                        if let Some(IpcResponse::AuditEntries { entries }) =
                            self.send(ctx, IpcRequest::ReadAudit { vault_dir: self.vault_dir.clone() })
                        {
                            self.audit_entries = entries;
                        }
                    }
                });
            });
            for e in self.audit_entries.iter().rev().take(20) {
                ui.label(
                    RichText::new(format!("#{}  [{}]  {}  ({})  —  {}", e.seq, e.timestamp_utc, e.event_type, e.actor, e.detail))
                        .monospace()
                        .size(11.5)
                        .color(Palette::TEXT_SECONDARY),
                );
            }
        });

        ui.add_space(12.0);
        glass_card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                paint_icon_badge(ui, LucideIcon::Power, Palette::RED_FG, Palette::RED_BG, 38.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("Rotate Password & Authorized Service Exit").size(15.5).strong());
                    ui.label(RichText::new("Both actions require elevated Admin rights + valid Lock Password.").size(12.0).color(Palette::TEXT_SECONDARY));
                });
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                glass_input(ui, LucideIcon::KeyRound, &mut self.rotate_current_pw, "Current password", 200.0, true, None);
                glass_input(ui, LucideIcon::Lock, &mut self.rotate_new_pw, "New password (10+)", 200.0, true, None);
                if pill_button(ui, Some(LucideIcon::RefreshCw), "Rotate Password", PillStyle::Glass, true).clicked() {
                    let cur = std::mem::take(&mut self.rotate_current_pw);
                    let newp = std::mem::take(&mut self.rotate_new_pw);
                    if let Some(IpcResponse::Ok { message }) = self.send(
                        ctx,
                        IpcRequest::ChangePassword {
                            vault_dir: self.vault_dir.clone(),
                            new_password: newp,
                            auth: AuthProof::Password(cur),
                        },
                    ) {
                        self.show_toast(ctx, message, false);
                    }
                }
            });
            ui.horizontal(|ui| {
                glass_input(
                    ui,
                    LucideIcon::Power,
                    &mut self.exit_password,
                    "Vault Lock Password to authorize exit",
                    300.0,
                    true,
                    Some(&mut self.reveal_exit_pw),
                );
                if pill_button(ui, Some(LucideIcon::Power), "Authorize Clean Exit", PillStyle::Danger, true).clicked() {
                    let pw = std::mem::take(&mut self.exit_password);
                    if let Some(IpcResponse::ExitAuthorized { message }) = self.send(
                        ctx,
                        IpcRequest::AuthorizeExit {
                            vault_dir: self.vault_dir.clone(),
                            auth: AuthProof::Password(pw),
                        },
                    ) {
                        self.show_toast(ctx, message, false);
                    }
                }
            });
        });
    }

    fn render_toast(&mut self, ctx: &egui::Context) {
        let now = ctx.input(|i| i.time);
        let expired = self.toast.as_ref().is_some_and(|t| now >= t.expires_at);
        if expired {
            self.toast = None;
            return;
        }
        let mut dismiss = false;
        if let Some(toast) = &self.toast {
            let remaining = (toast.expires_at - now) as f32;
            let alpha = (remaining / 0.45).clamp(0.0, 1.0);
            let fg = if toast.is_error { Palette::RED_FG } else { Palette::GREEN_FG };
            let bg = lerp_color(
                Color32::TRANSPARENT,
                if toast.is_error { Palette::RED_BG } else { Palette::GREEN_BG },
                alpha,
            );
            let border = Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), (70.0 * alpha) as u8);

            Area::new(egui::Id::new("vg_toast"))
                .order(Order::Foreground)
                .anchor(Align2::RIGHT_BOTTOM, Vec2::new(-22.0, -22.0))
                .show(ctx, |ui| {
                    let resp = Frame::none()
                        .fill(bg)
                        .stroke(Stroke::new(1.0, border))
                        .rounding(Rounding::same(Palette::PILL_ROUNDING))
                        .inner_margin(Margin::symmetric(16.0, 10.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let (ir, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                                icons::draw(
                                    ui.painter(),
                                    ir.center(),
                                    14.5,
                                    if toast.is_error { LucideIcon::AlertTriangle } else { LucideIcon::Check },
                                    fg,
                                );
                                ui.label(
                                    RichText::new(&toast.message)
                                        .size(12.5)
                                        .color(Color32::from_rgba_unmultiplied(244, 245, 247, (255.0 * alpha) as u8)),
                                );
                            });
                        })
                        .response
                        .interact(Sense::click())
                        .on_hover_text("Click to dismiss");
                    if resp.clicked() {
                        dismiss = true;
                    }
                });
            // Only repaint while fading out / waiting to dismiss, then stop (0% idle CPU)
            ctx.request_repaint_after(std::time::Duration::from_millis(if remaining < 0.5 { 33 } else { 250 }));
        }
        if dismiss {
            self.toast = None;
        }
    }
}

fn ensure_background_tray_running() {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let tray = dir.join("vault-tray.exe");
                if tray.exists() {
                    let _ = std::process::Command::new(tray)
                        .creation_flags(CREATE_NO_WINDOW)
                        .spawn();
                }
            }
        }
    }
}

fn main() -> eframe::Result<()> {
    // Ensure headless tray + auto-start + background protection service are alive.
    // Closing this GUI window frees 100% of GPU/OpenGL RAM while VaultGuard stays running in the tray.
    ensure_background_tray_running();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1020.0, 740.0])
            .with_min_inner_size([840.0, 600.0])
            .with_icon(theme::build_app_icon())
            .with_title("VaultGuard v0.4.2"),
        ..Default::default()
    };
    eframe::run_native(
        "VaultGuard",
        options,
        Box::new(|cc| {
            theme::apply_theme(&cc.egui_ctx);
            Ok(Box::new(VaultGuardApp::default()))
        }),
    )
}
