#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use eframe::egui::{self, Color32, Key, KeyboardShortcut, Modifiers, RichText, ScrollArea, TextEdit};
use std::fs::OpenOptions;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use vault_core::AuditEntry;
use vault_ipc::{
    read_frame, write_frame, Argon2Profile, AuthProof, IpcRequest, IpcResponse, PowerPolicy,
    ServiceStatus, VaultEntrySummary, PIPE_NAME,
};
use vault_scanner::{scan_folder_cancellable, FolderScanReport, Severity};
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

struct VaultGuardApp {
    tab: Tab,
    status: Option<ServiceStatus>,
    status_banner: String,
    last_error: Option<String>,

    // Shared paths
    vault_dir: String,
    target_folder: String,

    // Cancellable background scan (battery & UI responsive)
    scan_report: Option<FolderScanReport>,
    scan_running: bool,
    scan_cancel: Arc<AtomicBool>,
    scan_rx: Option<Receiver<FolderScanReport>>,

    // Lock options
    remove_source: bool,
    apply_ntfs_acl: bool,
    lock_password: String,

    // Setup
    setup_password: String,
    setup_confirm: String,
    setup_enable_platform: bool,
    setup_argon2_profile: Argon2Profile,
    created_recovery_fp: Option<String>,
    created_recovery_words: Option<String>,
    created_shamir_shares: Vec<String>,
    recovery_saved_ack: bool,

    // Vault Browser
    unlock_method: UnlockMethod,
    unlock_password: String,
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
    integrity_msg: String,

    // Power / Hibernate / Lock policy
    power_policy: PowerPolicy,

    // Audit & Maintenance
    audit_entries: Vec<AuditEntry>,
    audit_verify_msg: String,
    rotate_current_pw: String,
    rotate_new_pw: String,
    exit_password: String,
}

impl Default for VaultGuardApp {
    fn default() -> Self {
        Self {
            tab: Tab::Dashboard,
            status: None,
            status_banner: "Idle (0% CPU). Click 'Refresh Service' to connect to local Named Pipe.".into(),
            last_error: None,

            vault_dir: r"D:\VaultStore".into(),
            target_folder: r"D:\PrivateDocs".into(),

            scan_report: None,
            scan_running: false,
            scan_cancel: Arc::new(AtomicBool::new(false)),
            scan_rx: None,

            remove_source: false,
            apply_ntfs_acl: true,
            lock_password: String::new(),

            setup_password: String::new(),
            setup_confirm: String::new(),
            setup_enable_platform: true,
            setup_argon2_profile: Argon2Profile::BatteryLowRam,
            created_recovery_fp: None,
            created_recovery_words: None,
            created_shamir_shares: Vec::new(),
            recovery_saved_ack: false,

            unlock_method: UnlockMethod::Password,
            unlock_password: String::new(),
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
            integrity_msg: String::new(),

            power_policy: PowerPolicy::default(),

            audit_entries: Vec::new(),
            audit_verify_msg: "Not verified yet.".into(),
            rotate_current_pw: String::new(),
            rotate_new_pw: String::new(),
            exit_password: String::new(),
        }
    }
}

impl VaultGuardApp {
    fn send(&mut self, req: IpcRequest) -> Option<IpcResponse> {
        let mut pipe = match OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
            Ok(p) => p,
            Err(e) => {
                self.last_error = Some(format!("Named Pipe {PIPE_NAME} unreachable: {e}"));
                return None;
            }
        };
        if let Err(e) = write_frame(&mut pipe, &req) {
            self.last_error = Some(format!("IPC write failed: {e}"));
            return None;
        }
        match read_frame::<_, IpcResponse>(&mut pipe) {
            Ok(resp) => {
                if let IpcResponse::Error { code, message } = &resp {
                    self.last_error = Some(format!("[{code}] {message}"));
                } else {
                    self.last_error = None;
                }
                Some(resp)
            }
            Err(e) => {
                self.last_error = Some(format!("IPC read failed: {e}"));
                None
            }
        }
    }

    fn refresh_status(&mut self) {
        if let Some(IpcResponse::Status(s)) = self.send(IpcRequest::GetStatus) {
            let ram_mb = (s.working_set_kb as f64) / 1024.0;
            let power_str = match (s.on_battery, s.battery_percent) {
                (Some(true), Some(pct)) => format!("Battery {pct}%"),
                (Some(false), Some(pct)) => format!("AC {pct}%"),
                (Some(false), None) => "AC Power".into(),
                _ => "Power N/A".into(),
            };
            self.status_banner = format!(
                "v{} | RAM: {ram_mb:.1} MiB | {power_str} | Zero Ports: {} | Admin: {} | Unlocked: {} | Auto-Locks: {}",
                s.service_version,
                s.zero_network_ports,
                if s.caller_is_elevated { "YES" } else { "NO" },
                s.active_unlocked_sessions,
                s.auto_locks_triggered,
            );
            self.power_policy = s.power_policy.clone();
            self.status = Some(s);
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
        self.status_banner = format!("Scanning {target}... (click Stop Scan anytime)");
        let _ = std::thread::Builder::new()
            .name("vg-gui-scan".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let report = scan_folder_cancellable(std::path::Path::new(&target), &cancel);
                let _ = tx.send(report);
                repaint_ctx.request_repaint(); // Wake UI only once when finished/cancelled!
            });
    }

    fn stop_scan(&mut self) {
        self.scan_cancel.store(true, Ordering::Relaxed);
        let _ = self.send(IpcRequest::CancelScan);
        self.last_error = None;
        self.status_banner = "Stopping scan / lock job immediately...".into();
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

    fn panic_lock(&mut self) {
        self.stop_scan();
        let _ = self.send(IpcRequest::PanicLockAll);
        self.clear_sensitive_ui_buffers();
        self.status_banner = "PANIC LOCK executed — keys zeroized, buffers reclaimed, scan stopped.".into();
    }

    fn password_strength(pw: &str) -> (&'static str, Color32) {
        let len = pw.len();
        let classes = pw.chars().any(|c| c.is_ascii_uppercase()) as u8
            + pw.chars().any(|c| c.is_ascii_lowercase()) as u8
            + pw.chars().any(|c| c.is_ascii_digit()) as u8
            + pw.chars().any(|c| !c.is_ascii_alphanumeric()) as u8;
        if len >= 16 && classes >= 3 {
            ("Strong", Color32::from_rgb(72, 200, 120))
        } else if len >= 12 && classes >= 2 {
            ("Moderate", Color32::from_rgb(240, 190, 65))
        } else {
            ("Weak (min 10 chars, aim 16+)", Color32::from_rgb(235, 90, 90))
        }
    }
}

impl eframe::App for VaultGuardApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Check global in-app Panic Lock hotkey (Ctrl+Alt+L)
        if ctx.input_mut(|i| i.consume_shortcut(&PANIC_SHORTCUT)) {
            self.panic_lock();
        }

        // Collect finished background scan result without polling!
        if let Some(rx) = &self.scan_rx {
            if let Ok(report) = rx.try_recv() {
                self.scan_running = false;
                self.status_banner = if report.cancelled {
                    format!("Scan stopped early ({} file(s) inspected).", report.files_scanned)
                } else {
                    format!(
                        "Scan complete: {} file(s), Risk Score {}/100.",
                        report.files_scanned, report.risk_score
                    )
                };
                self.scan_report = Some(report);
                self.scan_rx = None;
            }
        }

        egui::TopBottomPanel::top("top_bar").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.heading(
                    RichText::new("VaultGuard v0.2")
                        .color(Color32::from_rgb(96, 185, 255))
                        .strong(),
                );
                ui.label(
                    RichText::new("MODE B | ZERO PORTS | LOW-RAM STREAMING | AUTO-LOCK")
                        .small()
                        .color(Color32::from_rgb(140, 220, 175)),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .button(RichText::new("PANIC LOCK (Ctrl+Alt+L)").color(Color32::WHITE).strong())
                        .clicked()
                    {
                        self.panic_lock();
                    }
                    if ui.button("Refresh Service").clicked() {
                        self.refresh_status();
                    }
                });
            });
            ui.label(RichText::new(&self.status_banner).small().color(Color32::LIGHT_GRAY));
            if let Some(err) = &self.last_error {
                ui.label(RichText::new(err).color(Color32::from_rgb(255, 110, 110)).small());
            }
            ui.separator();
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Dashboard, "1. Scan & Lock");
                ui.selectable_value(&mut self.tab, Tab::Setup, "2. New Vault & Recovery");
                ui.selectable_value(&mut self.tab, Tab::Browser, "3. Vault Browser");
                ui.selectable_value(&mut self.tab, Tab::PowerAuditExit, "4. Power, Audit & Exit");
            });
            ui.add_space(4.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            ScrollArea::vertical().show(ui, |ui| match self.tab {
                Tab::Dashboard => self.render_dashboard(ui, ctx),
                Tab::Setup => self.render_setup(ui),
                Tab::Browser => self.render_browser(ui),
                Tab::PowerAuditExit => self.render_power_audit_exit(ui),
            });
        });
    }
}

impl VaultGuardApp {
    fn render_dashboard(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("Security Posture Scanner & Mode B Folder Lock");
        ui.label("Runs off the UI thread with streaming encryption (~128 KiB peak RAM) and instant Stop Scan control.");
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.label("Vault Container:");
            ui.add(TextEdit::singleline(&mut self.vault_dir).desired_width(360.0));
        });
        ui.horizontal(|ui| {
            ui.label("Target Folder:  ");
            ui.add(TextEdit::singleline(&mut self.target_folder).desired_width(360.0));
            if ui.add_enabled(!self.scan_running, egui::Button::new("Scan Security")).clicked() {
                self.start_scan_async(ctx);
            }
            if ui
                .add_enabled(
                    self.scan_running,
                    egui::Button::new(RichText::new("STOP SCAN").color(Color32::from_rgb(255, 130, 130)).strong()),
                )
                .clicked()
            {
                self.stop_scan();
            }
        });

        if self.scan_running {
            ui.label(RichText::new("Scanning in background thread...").color(Color32::from_rgb(245, 200, 80)).small());
        }

        if let Some(report) = &self.scan_report {
            ui.add_space(8.0);
            ui.group(|ui| {
                let score_color = if report.blocked_system_path || report.risk_score >= 60 {
                    Color32::from_rgb(255, 95, 95)
                } else if report.risk_score >= 30 {
                    Color32::from_rgb(245, 195, 70)
                } else {
                    Color32::from_rgb(80, 210, 125)
                };
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("Risk Score: {}/100", report.risk_score))
                            .color(score_color)
                            .strong(),
                    );
                    ui.label(format!(
                        "| Files: {} | Dirs: {} | Hardlinks: {} | Symlinks: {} | ADS: {}{}",
                        report.files_scanned,
                        report.dirs_scanned,
                        report.hardlinks_found,
                        report.symlinks_found,
                        report.ads_streams_found,
                        if report.cancelled { " [STOPPED EARLY]" } else { "" }
                    ));
                });
                if report.blocked_system_path {
                    ui.label(
                        RichText::new(format!(
                            "BLOCKED OS/TRUSTEDINSTALLER PATH: {}",
                            report.block_reason.as_deref().unwrap_or("System path")
                        ))
                        .color(Color32::from_rgb(255, 90, 90))
                        .strong(),
                    );
                }
                for f in &report.findings {
                    let c = match f.severity {
                        Severity::Critical => Color32::from_rgb(255, 90, 90),
                        Severity::High => Color32::from_rgb(255, 150, 70),
                        Severity::Medium => Color32::from_rgb(245, 210, 80),
                        Severity::Low => Color32::from_rgb(130, 190, 255),
                        Severity::Info => Color32::LIGHT_GRAY,
                    };
                    ui.label(RichText::new(format!("[{:?}] {}", f.severity, f.title)).color(c).strong());
                    ui.label(RichText::new(format!("  {} -> {}", f.detail, f.remediation)).small());
                }
            });
        }

        ui.add_space(10.0);
        ui.group(|ui| {
            ui.label(RichText::new("Lock Target Folder (Dual Auth: Admin + Password)").strong());
            ui.checkbox(&mut self.remove_source, "Best-effort wipe & remove original plaintext files after SHA-256 verified encryption");
            ui.checkbox(&mut self.apply_ntfs_acl, "Apply hardened NTFS Deny DACL on Vault Container (SYSTEM only)");
            ui.horizontal(|ui| {
                ui.label("Vault Password:");
                ui.add(TextEdit::singleline(&mut self.lock_password).password(true).desired_width(250.0));
                if ui.button("Lock Folder (Mode B)").clicked() {
                    let pw = std::mem::take(&mut self.lock_password);
                    let req = IpcRequest::LockFolder {
                        vault_dir: self.vault_dir.clone(),
                        source_dir: self.target_folder.clone(),
                        remove_source: self.remove_source,
                        apply_ntfs_acl: self.apply_ntfs_acl,
                        auth: AuthProof::Password(pw),
                    };
                    if let Some(IpcResponse::FolderLocked { files_encrypted, ntfs_acl_applied }) =
                        self.send(req)
                    {
                        self.status_banner = format!(
                            "Locked {files_encrypted} file(s) via streaming Mode B encryption. NTFS ACL: {ntfs_acl_applied}"
                        );
                    }
                }
                if ui.button("Stop Active Job").clicked() {
                    self.stop_scan();
                }
            });
        });
    }

    fn render_setup(&mut self, ui: &mut egui::Ui) {
        ui.heading("Initialize New Mode B Encrypted Vault");
        ui.label("Select RAM/Battery profile for Argon2id, then save your offline 24-word Recovery Key and Shamir 2-of-3 shares.");
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.label("Vault Directory:");
            ui.add(TextEdit::singleline(&mut self.vault_dir).desired_width(360.0));
        });
        ui.horizontal(|ui| {
            ui.label("RAM / Battery Profile:");
            ui.selectable_value(&mut self.setup_argon2_profile, Argon2Profile::BatteryLowRam, "Battery / Low-RAM (32 MiB)");
            ui.selectable_value(&mut self.setup_argon2_profile, Argon2Profile::Balanced, "Balanced (64 MiB)");
            ui.selectable_value(&mut self.setup_argon2_profile, Argon2Profile::HighSecurity, "Max Security (256 MiB)");
        });
        ui.horizontal(|ui| {
            ui.label("Master Password:");
            ui.add(TextEdit::singleline(&mut self.setup_password).password(true).desired_width(250.0));
            let (label, color) = Self::password_strength(&self.setup_password);
            ui.label(RichText::new(label).color(color).small());
        });
        ui.horizontal(|ui| {
            ui.label("Confirm Password:");
            ui.add(TextEdit::singleline(&mut self.setup_confirm).password(true).desired_width(250.0));
        });
        ui.checkbox(
            &mut self.setup_enable_platform,
            "Enable optional Windows DPAPI / Platform convenience unlock slot (tied to this Windows user/PC)",
        );

        if ui.button("Create Mode B Vault").clicked() {
            if self.setup_password != self.setup_confirm {
                self.last_error = Some("Passwords do not match.".into());
            } else if self.setup_password.len() < 10 {
                self.last_error = Some("Master password must be at least 10 characters.".into());
            } else {
                let pw = std::mem::take(&mut self.setup_password);
                self.setup_confirm.zeroize();
                let req = IpcRequest::InitVault {
                    vault_dir: self.vault_dir.clone(),
                    password: pw,
                    enable_platform_slot: self.setup_enable_platform,
                    argon2_profile: self.setup_argon2_profile,
                };
                if let Some(IpcResponse::VaultInitialized {
                    vault_id_hex,
                    recovery_fingerprint,
                    recovery_24_words,
                    shamir_2_of_3,
                    platform_slot_enabled,
                }) = self.send(req)
                {
                    self.created_recovery_fp = Some(recovery_fingerprint);
                    self.created_recovery_words = Some(recovery_24_words);
                    self.created_shamir_shares = shamir_2_of_3;
                    self.recovery_saved_ack = false;
                    self.status_banner = format!(
                        "Vault {vault_id_hex} created! Platform slot enabled: {platform_slot_enabled}"
                    );
                }
            }
        }

        let mut clear_recovery = false;
        if let Some(mut words) = self.created_recovery_words.clone() {
            ui.add_space(10.0);
            ui.group(|ui| {
                ui.label(
                    RichText::new("SAVE THIS OFFLINE — DO NOT STORE INSIDE THIS PC")
                        .color(Color32::from_rgb(255, 190, 70))
                        .strong(),
                );
                if let Some(fp) = &self.created_recovery_fp {
                    ui.label(format!("Recovery Key Fingerprint: {fp}"));
                }
                ui.label(RichText::new("24-Word Offline Recovery Key:").strong());
                ui.code(&words);
                ui.add_space(6.0);
                ui.label(RichText::new("Shamir 2-of-3 Split Shares (any 2 unlock the vault):").strong());
                for (i, s) in self.created_shamir_shares.iter().enumerate() {
                    ui.label(format!("Share {}:", i + 1));
                    ui.code(s);
                }
                ui.checkbox(&mut self.recovery_saved_ack, "I have saved my recovery key safely offline.");
                if ui
                    .add_enabled(self.recovery_saved_ack, egui::Button::new("Clear Recovery Key From Screen"))
                    .clicked()
                {
                    clear_recovery = true;
                }
            });
            words.zeroize();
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

    fn render_browser(&mut self, ui: &mut egui::Ui) {
        ui.heading("Built-in Encrypted Vault Browser");
        ui.label("Auto-locks on sleep, hibernate, Windows Lock (Win+L), low battery, or idle. Previews capped at 1 MiB RAM.");
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.label("Vault Directory:");
            ui.add(TextEdit::singleline(&mut self.vault_dir).desired_width(360.0));
        });
        ui.horizontal(|ui| {
            ui.label("Unlock Factor:");
            ui.selectable_value(&mut self.unlock_method, UnlockMethod::Password, "Password");
            ui.selectable_value(&mut self.unlock_method, UnlockMethod::Recovery24Words, "24-Word Key");
            ui.selectable_value(&mut self.unlock_method, UnlockMethod::Shamir2Of3, "Shamir 2-of-3");
            ui.selectable_value(&mut self.unlock_method, UnlockMethod::PlatformSlot, "Windows DPAPI/TPM");
        });

        match self.unlock_method {
            UnlockMethod::Password => {
                ui.horizontal(|ui| {
                    ui.label("Lock Password:");
                    ui.add(TextEdit::singleline(&mut self.unlock_password).password(true).desired_width(250.0));
                });
            }
            UnlockMethod::Recovery24Words => {
                ui.add(TextEdit::multiline(&mut self.unlock_recovery_phrase).desired_rows(2).hint_text("Enter 24-word recovery phrase..."));
            }
            UnlockMethod::Shamir2Of3 => {
                ui.add(TextEdit::singleline(&mut self.unlock_shamir_1).hint_text("Share 1 (VGS1-2-...)"));
                ui.add(TextEdit::singleline(&mut self.unlock_shamir_2).hint_text("Share 2 (VGS1-2-...)"));
            }
            UnlockMethod::PlatformSlot => {
                ui.label(RichText::new("Uses this Windows user/machine's DPAPI-sealed convenience slot (still requires elevated Admin caller).").small());
            }
        }

        ui.horizontal(|ui| {
            if ui.button("Unlock Vault").clicked() {
                let auth = match self.unlock_method {
                    UnlockMethod::Password => AuthProof::Password(std::mem::take(&mut self.unlock_password)),
                    UnlockMethod::Recovery24Words => {
                        AuthProof::RecoveryPhrase24Words(std::mem::take(&mut self.unlock_recovery_phrase))
                    }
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
                }) = self.send(IpcRequest::UnlockVault {
                    vault_dir: self.vault_dir.clone(),
                    auth,
                }) {
                    self.session_token = Some(session_token);
                    self.session_entries = entries;
                    self.status_banner = format!("Vault unlocked (auto-locks after {expires_in_secs}s idle, sleep, hibernate, or Win+L).");
                }
            }
            if let Some(tok) = self.session_token.clone() {
                if ui.button("Lock Now & Trim RAM").clicked() {
                    let _ = self.send(IpcRequest::LockSession { session_token: tok });
                    self.clear_sensitive_ui_buffers();
                } else if ui.button("Verify All Blobs (SHA-256)").clicked() {
                    if let Some(IpcResponse::IntegrityVerified { blobs_verified }) =
                        self.send(IpcRequest::VerifyVaultIntegrity { session_token: tok })
                    {
                        self.integrity_msg = format!("OK — {blobs_verified} encrypted blob(s) verified via streaming SHA-256.");
                    } else {
                        self.integrity_msg = "INTEGRITY CHECK FAILED!".into();
                    }
                }
            }
        });
        if !self.integrity_msg.is_empty() {
            ui.label(RichText::new(&self.integrity_msg).small().color(Color32::from_rgb(120, 220, 150)));
        }

        ui.separator();
        if let Some(tok) = self.session_token.clone() {
            ui.horizontal(|ui| {
                ui.label("Search / Filter:");
                ui.add(TextEdit::singleline(&mut self.browser_filter).desired_width(220.0));
                ui.label(format!("Entries: {}", self.session_entries.len()));
            });

            // Quick streaming add-single-file bar
            ui.horizontal(|ui| {
                ui.add(TextEdit::singleline(&mut self.add_src_path).hint_text("Source file on disk").desired_width(220.0));
                ui.add(TextEdit::singleline(&mut self.add_rel_path).hint_text("Vault path (e.g. notes/a.txt)").desired_width(190.0));
                if ui.button("Add File (Stream)").clicked() {
                    let src = self.add_src_path.clone();
                    let rel = self.add_rel_path.clone();
                    if let Some(IpcResponse::Ok { message }) = self.send(IpcRequest::AddSingleFile {
                        session_token: tok.clone(),
                        src_path: src,
                        rel_path: rel,
                    }) {
                        self.status_banner = message;
                    }
                }
            });

            let filter_lower = self.browser_filter.to_ascii_lowercase();
            let entries: Vec<VaultEntrySummary> = self
                .session_entries
                .iter()
                .filter(|e| filter_lower.is_empty() || e.rel_path.to_ascii_lowercase().contains(&filter_lower))
                .cloned()
                .collect();

            for entry in entries {
                ui.horizontal(|ui| {
                    ui.label(format!("{}  ({} B)  [{}]", entry.rel_path, entry.plaintext_size, entry.blob_name));
                    if ui.button("Preview").clicked() {
                        if let Some(IpcResponse::EntryBytes { rel_path, bytes_b64 }) =
                            self.send(IpcRequest::ReadEntry {
                                session_token: tok.clone(),
                                rel_path: entry.rel_path.clone(),
                            })
                        {
                            self.preview_title = rel_path;
                            if let Ok(raw) = B64.decode(bytes_b64) {
                                self.preview_content = String::from_utf8(raw)
                                    .unwrap_or_else(|e| format!("[Binary file — {} bytes]", e.into_bytes().len()));
                            }
                        }
                    }
                });
            }
            if !self.preview_title.is_empty() {
                ui.add_space(8.0);
                ui.group(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("Preview (RAM only): {}", self.preview_title)).strong());
                        if ui.button("Zeroize & Close").clicked() {
                            self.preview_title.clear();
                            self.preview_content.zeroize();
                            self.preview_content.shrink_to_fit();
                        }
                    });
                    if !self.preview_title.is_empty() {
                        ui.code(&self.preview_content);
                        ui.horizontal(|ui| {
                            ui.add(TextEdit::singleline(&mut self.export_dest_path).hint_text("Export path"));
                            ui.add(TextEdit::singleline(&mut self.action_password).password(true).hint_text("Lock password"));
                            if ui.button("Export (Admin+PW)").clicked() {
                                let pw = std::mem::take(&mut self.action_password);
                                let _ = self.send(IpcRequest::ExportEntry {
                                    session_token: tok.clone(),
                                    rel_path: self.preview_title.clone(),
                                    dest_path: self.export_dest_path.clone(),
                                    auth: AuthProof::Password(pw),
                                });
                            }
                            if ui.button("Delete (Admin+PW)").clicked() {
                                let pw = std::mem::take(&mut self.action_password);
                                let target = self.preview_title.clone();
                                if let Some(IpcResponse::Ok { message }) = self.send(IpcRequest::RemoveEntry {
                                    session_token: tok.clone(),
                                    rel_path: target.clone(),
                                    auth: AuthProof::Password(pw),
                                }) {
                                    self.session_entries.retain(|e| e.rel_path != target);
                                    self.preview_title.clear();
                                    self.preview_content.zeroize();
                                    self.status_banner = message;
                                }
                            }
                        });
                    }
                });
            }
        }
    }

    fn render_power_audit_exit(&mut self, ui: &mut egui::Ui) {
        ui.heading("Hibernate / Lock Auto-Lock Policy, Audit Log & Protected Exit");

        ui.group(|ui| {
            ui.label(RichText::new("Automatic Lock & Battery Efficiency Policy").strong());
            ui.checkbox(
                &mut self.power_policy.lock_on_sleep_hibernate,
                "Auto-lock EVERYTHING & zeroize keys immediately on Sleep / Hibernate",
            );
            ui.checkbox(
                &mut self.power_policy.lock_on_session_lock,
                "Auto-lock EVERYTHING & zeroize keys immediately on Windows Lock (Win+L) / Logoff / Disconnect",
            );
            ui.checkbox(
                &mut self.power_policy.lock_on_low_battery,
                "Auto-lock EVERYTHING when running on low battery",
            );
            ui.horizontal(|ui| {
                ui.label("Low-Battery Threshold (%):");
                ui.add(egui::Slider::new(&mut self.power_policy.low_battery_threshold_pct, 5..=40));
            });
            ui.horizontal(|ui| {
                ui.label("Idle Auto-Lock Timeout (seconds):");
                ui.add(egui::Slider::new(&mut self.power_policy.idle_timeout_secs, 30..=1800));
            });
            if ui.button("Apply Power Policy (Admin)").clicked() {
                let pol = self.power_policy.clone();
                if let Some(IpcResponse::PowerPolicy(saved)) =
                    self.send(IpcRequest::SetPowerPolicy { policy: pol })
                {
                    self.power_policy = saved;
                    self.status_banner = "Power/Hibernate/Lock auto-lock policy updated.".into();
                }
            }
            if let Some(s) = &self.status {
                if let Some(reason) = &s.last_auto_lock_reason {
                    ui.label(RichText::new(format!("Last Auto-Lock Reason: {reason}")).small().color(Color32::from_rgb(140, 210, 255)));
                }
            }
        });

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label("Vault Directory:");
            ui.add(TextEdit::singleline(&mut self.vault_dir).desired_width(340.0));
            if ui.button("Verify Hash Chain & Load").clicked() {
                if let Some(IpcResponse::AuditVerified { entry_count }) =
                    self.send(IpcRequest::VerifyAudit {
                        vault_dir: self.vault_dir.clone(),
                    })
                {
                    self.audit_verify_msg = format!("VALID — {entry_count} chained entries verified.");
                } else {
                    self.audit_verify_msg = "INTEGRITY CHECK FAILED or unavailable.".into();
                }
                if let Some(IpcResponse::AuditEntries { entries }) =
                    self.send(IpcRequest::ReadAudit {
                        vault_dir: self.vault_dir.clone(),
                    })
                {
                    self.audit_entries = entries;
                }
            }
        });
        ui.label(RichText::new(&self.audit_verify_msg).small());
        for e in self.audit_entries.iter().rev().take(25) {
            ui.label(
                RichText::new(format!("#{} [{}] {} ({}) — {}", e.seq, e.timestamp_utc, e.event_type, e.actor, e.detail))
                    .monospace()
                    .small(),
            );
        }

        ui.separator();
        ui.group(|ui| {
            ui.label(RichText::new("Rotate Master Password (instant DEK re-wrap)").strong());
            ui.horizontal(|ui| {
                ui.add(TextEdit::singleline(&mut self.rotate_current_pw).password(true).hint_text("Current password"));
                ui.add(TextEdit::singleline(&mut self.rotate_new_pw).password(true).hint_text("New password (10+)"));
                if ui.button("Rotate Password").clicked() {
                    let cur = std::mem::take(&mut self.rotate_current_pw);
                    let newp = std::mem::take(&mut self.rotate_new_pw);
                    if let Some(IpcResponse::Ok { message }) = self.send(IpcRequest::ChangePassword {
                        vault_dir: self.vault_dir.clone(),
                        new_password: newp,
                        auth: AuthProof::Password(cur),
                    }) {
                        self.status_banner = message;
                    }
                }
            });
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.label(
                RichText::new("Authorize Service Stop / Exit (Dual Auth: Admin + Lock Password)")
                    .color(Color32::from_rgb(255, 165, 90))
                    .strong(),
            );
            ui.horizontal(|ui| {
                ui.add(TextEdit::singleline(&mut self.exit_password).password(true).hint_text("Vault Lock Password"));
                if ui.button("Authorize Clean Exit").clicked() {
                    let pw = std::mem::take(&mut self.exit_password);
                    if let Some(IpcResponse::ExitAuthorized { message }) =
                        self.send(IpcRequest::AuthorizeExit {
                            vault_dir: self.vault_dir.clone(),
                            auth: AuthProof::Password(pw),
                        })
                    {
                        self.status_banner = message;
                    }
                }
            });
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([960.0, 720.0])
            .with_title("VaultGuard v0.2.0 — Low-RAM Mode B Encrypted Folder Protection"),
        ..Default::default()
    };
    eframe::run_native(
        "VaultGuard",
        options,
        Box::new(|cc| {
            // Set theme ONCE at startup (saves per-frame allocation & CPU/battery)
            let mut visuals = egui::Visuals::dark();
            visuals.panel_fill = Color32::from_rgb(16, 20, 28);
            visuals.window_fill = Color32::from_rgb(22, 28, 38);
            cc.egui_ctx.set_visuals(visuals);
            Ok(Box::new(VaultGuardApp::default()))
        }),
    )
}
