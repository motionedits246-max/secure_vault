#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use eframe::egui::{self, Color32, RichText, ScrollArea, TextEdit};
use std::fs::OpenOptions;
use vault_core::AuditEntry;
use vault_ipc::{
    read_frame, write_frame, AuthProof, IpcRequest, IpcResponse, ServiceStatus, VaultEntrySummary,
    PIPE_NAME,
};
use vault_scanner::{FolderScanReport, Severity};
use zeroize::Zeroize;

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Dashboard,
    Setup,
    Browser,
    AuditAndExit,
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

    // Scan & Lock
    scan_report: Option<FolderScanReport>,
    remove_source: bool,
    apply_ntfs_acl: bool,
    lock_password: String,

    // Setup
    setup_password: String,
    setup_confirm: String,
    setup_enable_platform: bool,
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
    preview_title: String,
    preview_content: String,
    export_dest_path: String,
    export_password: String,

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
            status_banner: "Disconnected from local Named Pipe. Start vault-service.exe.".into(),
            last_error: None,

            vault_dir: r"D:\VaultStore".into(),
            target_folder: r"D:\PrivateDocs".into(),

            scan_report: None,
            remove_source: false,
            apply_ntfs_acl: true,
            lock_password: String::new(),

            setup_password: String::new(),
            setup_confirm: String::new(),
            setup_enable_platform: true,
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
            preview_title: String::new(),
            preview_content: String::new(),
            export_dest_path: String::new(),
            export_password: String::new(),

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
            self.status_banner = format!(
                "Connected | v{} | Zero Ports: {} | Admin Caller: {} | Kernel Guard: {} | Unlocked: {}",
                s.service_version,
                s.zero_network_ports,
                if s.caller_is_elevated { "YES" } else { "NO" },
                if s.kernel_driver_connected { "ACTIVE" } else { "PHASE-1 USER MODE" },
                s.active_unlocked_sessions
            );
            self.status = Some(s);
        }
    }

    fn panic_lock(&mut self) {
        let _ = self.send(IpcRequest::PanicLockAll);
        self.session_token = None;
        self.session_entries.clear();
        self.preview_title.clear();
        self.preview_content.zeroize();
        self.status_banner = "PANIC LOCK executed — all active vault keys zeroized.".into();
    }

    fn password_strength(pw: &str) -> (&'static str, Color32) {
        let len = pw.len();
        let has_upper = pw.chars().any(|c| c.is_ascii_uppercase());
        let has_lower = pw.chars().any(|c| c.is_ascii_lowercase());
        let has_digit = pw.chars().any(|c| c.is_ascii_digit());
        let has_sym = pw.chars().any(|c| !c.is_ascii_alphanumeric());
        let classes = has_upper as u8 + has_lower as u8 + has_digit as u8 + has_sym as u8;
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
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = Color32::from_rgb(16, 20, 28);
        visuals.window_fill = Color32::from_rgb(22, 28, 38);
        ctx.set_visuals(visuals);

        // Top security status bar
        egui::TopBottomPanel::top("top_bar").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.heading(
                    RichText::new("VaultGuard")
                        .color(Color32::from_rgb(96, 185, 255))
                        .strong(),
                );
                ui.label(
                    RichText::new("MODE B: CONCEALED & ENCRYPTED | ZERO NETWORK PORTS")
                        .small()
                        .color(Color32::from_rgb(140, 220, 175)),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .button(
                            RichText::new("PANIC LOCK ALL")
                                .color(Color32::WHITE)
                                .strong(),
                        )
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
                ui.selectable_value(&mut self.tab, Tab::AuditAndExit, "4. Audit & Exit");
            });
            ui.add_space(4.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            ScrollArea::vertical().show(ui, |ui| match self.tab {
                Tab::Dashboard => self.render_dashboard(ui),
                Tab::Setup => self.render_setup(ui),
                Tab::Browser => self.render_browser(ui),
                Tab::AuditAndExit => self.render_audit_exit(ui),
            });
        });
    }
}

impl VaultGuardApp {
    fn render_dashboard(&mut self, ui: &mut egui::Ui) {
        ui.heading("Security Posture Scanner & Mode B Folder Lock");
        ui.label("Scans permissions, OS/TrustedInstaller safety blocklist, hardlinks, symlinks, ADS streams, and cloud-sync exposure before locking.");
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.label("Vault Container:");
            ui.add(TextEdit::singleline(&mut self.vault_dir).desired_width(380.0));
        });
        ui.horizontal(|ui| {
            ui.label("Target Folder:  ");
            ui.add(TextEdit::singleline(&mut self.target_folder).desired_width(380.0));
            if ui.button("Scan Security").clicked() {
                let target = self.target_folder.clone();
                if let Some(IpcResponse::ScanReport(report)) =
                    self.send(IpcRequest::ScanFolder { path: target.clone() })
                {
                    self.scan_report = Some(report);
                } else {
                    // Fallback local scan even if service isn't started yet
                    self.scan_report = Some(vault_scanner::scan_folder(std::path::Path::new(&target)));
                    self.last_error = None;
                }
            }
        });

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
                        "| Files: {} | Dirs: {} | Hardlinks: {} | Symlinks: {} | ADS: {}",
                        report.files_scanned,
                        report.dirs_scanned,
                        report.hardlinks_found,
                        report.symlinks_found,
                        report.ads_streams_found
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
                ui.add(TextEdit::singleline(&mut self.lock_password).password(true).desired_width(260.0));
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
                            "Locked {files_encrypted} file(s) in Mode B (opaque blobs). NTFS Deny ACL applied: {ntfs_acl_applied}"
                        );
                    }
                }
            });
        });
    }

    fn render_setup(&mut self, ui: &mut egui::Ui) {
        ui.heading("Initialize New Mode B Encrypted Vault");
        ui.label("Creates Master Password (Argon2id), 24-word Offline Recovery Key, Shamir 2-of-3 shares, and optional Windows DPAPI/TPM convenience slot.");
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.label("Vault Directory:");
            ui.add(TextEdit::singleline(&mut self.vault_dir).desired_width(380.0));
        });
        ui.horizontal(|ui| {
            ui.label("Master Password:");
            ui.add(TextEdit::singleline(&mut self.setup_password).password(true).desired_width(260.0));
            let (label, color) = Self::password_strength(&self.setup_password);
            ui.label(RichText::new(label).color(color).small());
        });
        ui.horizontal(|ui| {
            ui.label("Confirm Password:");
            ui.add(TextEdit::singleline(&mut self.setup_confirm).password(true).desired_width(260.0));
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
        }
    }

    fn render_browser(&mut self, ui: &mut egui::Ui) {
        ui.heading("Built-in Encrypted Vault Browser");
        ui.label("Files decrypt on demand into memory inside this viewer only. Explorer, PowerShell, and CMD remain locked out.");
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
                    ui.add(TextEdit::singleline(&mut self.unlock_password).password(true).desired_width(260.0));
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
                    self.status_banner = format!("Vault unlocked (auto-locks after {expires_in_secs}s idle).");
                }
            }
            if self.session_token.is_some() && ui.button("Lock Now").clicked() {
                if let Some(tok) = self.session_token.take() {
                    let _ = self.send(IpcRequest::LockSession { session_token: tok });
                }
                self.session_entries.clear();
                self.preview_content.zeroize();
            }
        });

        ui.separator();
        if let Some(tok) = self.session_token.clone() {
            ui.label(RichText::new(format!("Encrypted Entries ({})", self.session_entries.len())).strong());
            let entries = self.session_entries.clone();
            for entry in entries {
                ui.horizontal(|ui| {
                    ui.label(format!("{}  ({} bytes)  [disk: {}]", entry.rel_path, entry.plaintext_size, entry.blob_name));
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
                    ui.label(RichText::new(format!("Preview (RAM only): {}", self.preview_title)).strong());
                    ui.code(&self.preview_content);
                    ui.horizontal(|ui| {
                        ui.add(TextEdit::singleline(&mut self.export_dest_path).hint_text("Export path (optional)"));
                        ui.add(TextEdit::singleline(&mut self.export_password).password(true).hint_text("Re-enter password"));
                        if ui.button("Export (Admin+PW)").clicked() {
                            let pw = std::mem::take(&mut self.export_password);
                            let _ = self.send(IpcRequest::ExportEntry {
                                session_token: tok.clone(),
                                rel_path: self.preview_title.clone(),
                                dest_path: self.export_dest_path.clone(),
                                auth: AuthProof::Password(pw),
                            });
                        }
                    });
                });
            }
        }
    }

    fn render_audit_exit(&mut self, ui: &mut egui::Ui) {
        ui.heading("Tamper-Evident Audit Log, Password Rotation & Protected Exit");
        ui.horizontal(|ui| {
            ui.label("Vault Directory:");
            ui.add(TextEdit::singleline(&mut self.vault_dir).desired_width(360.0));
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
            .with_inner_size([920.0, 680.0])
            .with_title("VaultGuard — Mode B Encrypted Folder Protection"),
        ..Default::default()
    };
    eframe::run_native(
        "VaultGuard",
        options,
        Box::new(|_cc| Ok(Box::new(VaultGuardApp::default()))),
    )
}
