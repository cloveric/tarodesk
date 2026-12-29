//! Main Pure-Rust Native Desktop GUI (`eframe` + `egui` + `wgpu` Metal/DX12/Vulkan).
//!
//! Brings together:
//! - Home & Quick Connect (with 9-digit ID, 6-digit Code, LAN/Tailscale QR, Readiness check)
//! - Devices & Address Book (Favorites, LAN Auto-Discovery, Trusted Devices)
//! - Multi-Device Live Screen Wall (QuickDesk / CrossDesk DeskHub inspired)
//! - Full Interactive Remote Session (GPU canvas, floating HUD, shortcuts, File Browser, Remote Terminal)
//! - Complete Categorized Settings (General, Security, Display, Network/Doctor, AI/MCP, About)

use crate::i18n::{format_bitrate, format_bytes, tr};
use crate::keymap::{cursor_shape_to_egui, egui_key_to_code};
use crate::theme::{Palette, apply_theme, card_frame, install_system_fonts, pill_badge};
use egui::{
    Color32, ColorImage, CornerRadius, Margin, RichText, Stroke, TextureHandle, TextureOptions,
    Vec2,
};
use image::{ImageBuffer, Rgba};
use qrcode::QrCode;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tarodesk_core::{
    AccessCodeRotation, ApprovalDecision, CodecPreference, ConfigStore, ConnectOptions,
    HostService, HostSnapshot, Language, LocalTakeoverMode, RemoteSession, SavedDevice,
    SessionStateKind, ThemeMode, TransportMode, TrustedDevice,
};
use tarodesk_platform::now_unix_ms;
use tarodesk_protocol::keys::target_shortcuts;
use tarodesk_protocol::session::MouseButton;
use tarodesk_protocol::{
    AccessPermission, AuthMode, ControllerPlatform, InputEvent, KeyCode, ModifierMode,
    QualityPreset, SessionMode, TargetPlatform, VideoCodec,
};
use tarodesk_transport::{DiagnosticReport, pem_cert_fingerprint256, run_diagnostics};
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
enum NavTab {
    Home,
    Devices,
    Wall,
    Session(Uuid),
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SettingsTab {
    General,
    Security,
    Display,
    Network,
    Mcp,
    About,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionSubView {
    Desktop,
    Files,
    Terminal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeviceFilter {
    All,
    Favorites,
    Nearby,
    Trusted,
}

struct SessionUi {
    session: Arc<RemoteSession>,
    texture: Option<TextureHandle>,
    uploaded_version: u64,
    sub_view: SessionSubView,
    show_hud: bool,
    fit_to_window: bool,
    local_dir: PathBuf,
    new_folder_name: String,
    terminal_input: String,
    text_send_buf: String,
    last_sent_mods: (bool, bool, bool, bool),
    last_click: Option<(MouseButton, std::time::Instant, egui::Pos2, u8)>,
    dragging_buttons: Vec<MouseButton>,
    was_focused: bool,
}

pub struct TaroDeskGui {
    egui_ctx: egui::Context,
    rt: Handle,
    store: ConfigStore,
    host: Arc<HostService>,
    trusted_rx: mpsc::UnboundedReceiver<TrustedDevice>,

    nav: NavTab,
    settings_tab: SettingsTab,
    device_filter: DeviceFilter,
    device_search: String,

    // Quick connect form
    target_input: String,
    code_input: String,
    connect_mode: SessionMode,
    connect_auth: AuthMode,
    request_trust_on_connect: bool,

    // Home UI toggles
    reveal_access_code: bool,
    show_qr_modal: bool,
    qr_texture: Option<TextureHandle>,
    qr_payload: String,

    // Active sessions (for tabs + Screen Wall)
    sessions: Vec<SessionUi>,
    wall_columns: usize,

    // Add device form
    add_dev_name: String,
    add_dev_target: String,

    // Network diagnostics
    doctor_running: Arc<Mutex<bool>>,
    doctor_report: Arc<Mutex<Option<DiagnosticReport>>>,

    // Toast feedback banner
    toast: Option<(String, std::time::Instant)>,
    cached_host_snapshot: HostSnapshot,
    last_snapshot_at: std::time::Instant,
}

impl TaroDeskGui {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        rt: Handle,
        store: ConfigStore,
        host: Arc<HostService>,
        trusted_rx: mpsc::UnboundedReceiver<TrustedDevice>,
        initial_connect: Option<ConnectOptions>,
    ) -> Self {
        install_system_fonts(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx, store.config.theme);

        let snap = host.snapshot();
        let mut gui = Self {
            egui_ctx: cc.egui_ctx.clone(),
            rt,
            store,
            host,
            trusted_rx,
            nav: NavTab::Home,
            settings_tab: SettingsTab::General,
            device_filter: DeviceFilter::All,
            device_search: String::new(),
            target_input: String::new(),
            code_input: String::new(),
            connect_mode: SessionMode::Control,
            connect_auth: AuthMode::AccessCode,
            request_trust_on_connect: false,
            reveal_access_code: true,
            show_qr_modal: false,
            qr_texture: None,
            qr_payload: String::new(),
            sessions: Vec::new(),
            wall_columns: 2,
            add_dev_name: String::new(),
            add_dev_target: String::new(),
            doctor_running: Arc::new(Mutex::new(false)),
            doctor_report: Arc::new(Mutex::new(None)),
            toast: None,
            cached_host_snapshot: snap,
            last_snapshot_at: std::time::Instant::now(),
        };

        if let Some(opts) = initial_connect {
            gui.open_session(opts);
        }
        gui
    }

    fn zh(&self) -> bool {
        self.store.config.language.is_zh()
    }

    fn set_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), std::time::Instant::now()));
    }

    fn persist_config(&mut self) {
        self.host.update_config(self.store.config.clone());
        let _ = self.store.save();
    }

    fn open_session(&mut self, opts: ConnectOptions) {
        let _guard = self.rt.enter();
        let session = RemoteSession::connect(
            self.store.identity.clone(),
            self.store.pkcs8.clone(),
            opts.clone(),
        );
        let ctx_cb = self.egui_ctx.clone();
        session.set_repaint_callback(Arc::new(move || ctx_cb.request_repaint()));
        let id = session.id;
        let sub_view = match opts.mode {
            SessionMode::FilesOnly => SessionSubView::Files,
            SessionMode::Terminal => SessionSubView::Terminal,
            _ => SessionSubView::Desktop,
        };
        let local_dir = directories::UserDirs::new()
            .map(|u| u.home_dir().to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));

        self.sessions.push(SessionUi {
            session,
            texture: None,
            uploaded_version: 0,
            sub_view,
            show_hud: self.store.config.display.show_hud_by_default,
            fit_to_window: true,
            local_dir,
            new_folder_name: String::new(),
            terminal_input: String::new(),
            text_send_buf: String::new(),
            last_sent_mods: (false, false, false, false),
            last_click: None,
            dragging_buttons: Vec::new(),
            was_focused: true,
        });

        self.store.upsert_saved_device(SavedDevice {
            id: Uuid::new_v4().to_string(),
            name: opts.target.clone(),
            target: opts.target.clone(),
            device_id: None,
            platform: TargetPlatform::current(),
            favorite: false,
            tags: vec![],
            last_connected_ms: now_unix_ms(),
            preferred_quality: opts.quality,
            access_code: None,
            notes: String::new(),
        });
        let my_id = self.store.identity.device_id.clone();
        self.store.push_audit(
            "connect",
            &opts.target,
            &my_id,
            &format!("mode={:?} transport={:?}", opts.mode, opts.transport_mode),
        );
        self.nav = NavTab::Session(id);
    }

    fn connect_from_form(
        &mut self,
        target: String,
        access_code: Option<String>,
        mode: SessionMode,
    ) {
        let target = target.trim().to_string();
        if target.is_empty() {
            self.set_toast(tr(
                self.zh(),
                "请输入远程设备 ID 或局域网 IP:端口",
                "Enter a Device ID or LAN IP:Port",
            ));
            return;
        }
        // Check if target matches a LAN discovered peer's 9-digit Device ID
        let digits = tarodesk_protocol::session::normalize_device_id(&target);
        let mut resolved_target = target.clone();
        let mut expected_fp = None;
        if digits.len() == 9
            && let Some(peer) = self
                .host
                .discovered_peers()
                .into_iter()
                .find(|p| p.device_id == digits)
        {
            resolved_target = peer.addr.to_string();
            if !peer.fingerprint.is_empty() {
                expected_fp = Some(peer.fingerprint);
            }
        }
        let auth_mode = if access_code.as_deref().is_none_or(|s| s.trim().is_empty()) {
            AuthMode::InteractiveApproval
        } else {
            self.connect_auth
        };
        let relay = (!self.store.config.network.relay_server.trim().is_empty())
            .then(|| self.store.config.network.relay_server.clone());
        self.open_session(ConnectOptions {
            target: resolved_target,
            access_code: access_code.filter(|s| !s.trim().is_empty()),
            mode,
            auth_mode,
            quality: self.store.config.display.default_quality,
            preferred_codec: self.store.config.display.preferred_codec.to_wire(),
            max_fps: self.store.config.display.max_fps,
            adaptive_resolution: self.store.config.display.adaptive_resolution,
            request_trust: self.request_trust_on_connect,
            transport_mode: self.store.config.network.transport_mode,
            relay_server: relay,
            expected_fingerprint: expected_fp,
        });
    }

    fn connect_uri(&self) -> String {
        let snap = &self.cached_host_snapshot;
        if snap.tarobird_relay.connected
            && let Some(pub_uri) = &snap.tarobird_relay.public_uri
        {
            let sep = if pub_uri.contains('?') { '&' } else { '?' };
            return format!("{pub_uri}{sep}code={}", snap.access_code);
        }
        let port = snap
            .listen_addr
            .map(|a| a.port())
            .unwrap_or(self.store.config.network.listen_port);
        let host_ip = snap
            .network
            .tailscale_ip
            .or(snap.network.primary_lan_ip)
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "127.0.0.1".into());
        format!("tarodesk://{host_ip}:{port}?code={}", snap.access_code)
    }

    fn ensure_qr_texture(&mut self, ctx: &egui::Context) {
        let uri = self.connect_uri();
        if self.qr_payload == uri && self.qr_texture.is_some() {
            return;
        }
        if let Ok(code) = QrCode::new(uri.as_bytes()) {
            let quiet = 2usize;
            let scale = 6usize;
            let width = code.width();
            let dim = (width + quiet * 2) * scale;
            let mut pixels = vec![Color32::WHITE; dim * dim];
            for y in 0..width {
                for x in 0..width {
                    if code[(x, y)] == qrcode::Color::Dark {
                        let bx = (x + quiet) * scale;
                        let by = (y + quiet) * scale;
                        for dy in 0..scale {
                            for dx in 0..scale {
                                pixels[(by + dy) * dim + (bx + dx)] = Color32::from_rgb(15, 23, 42);
                            }
                        }
                    }
                }
            }
            let image = ColorImage {
                size: [dim, dim],
                pixels,
            };
            self.qr_texture = Some(ctx.load_texture("tarodesk-qr", image, TextureOptions::NEAREST));
            self.qr_payload = uri;
        }
    }

    fn trigger_doctor(&self) {
        if *self.doctor_running.lock().unwrap() {
            return;
        }
        *self.doctor_running.lock().unwrap() = true;
        let running = self.doctor_running.clone();
        let report_slot = self.doctor_report.clone();
        let port = self.store.config.network.listen_port;
        let relay = (!self.store.config.network.relay_server.trim().is_empty())
            .then(|| self.store.config.network.relay_server.clone());
        self.rt.spawn(async move {
            let report = run_diagnostics(port, relay.as_deref()).await;
            *report_slot.lock().unwrap() = Some(report);
            *running.lock().unwrap() = false;
        });
    }

    fn sync_background_state(&mut self) {
        while let Ok(trusted) = self.trusted_rx.try_recv() {
            let exists = self
                .store
                .config
                .security
                .trusted_devices
                .iter()
                .any(|d| d.device_id == trusted.device_id);
            if !exists {
                self.store
                    .config
                    .security
                    .trusted_devices
                    .push(trusted.clone());
                self.store.push_audit(
                    "trusted_added",
                    &trusted.name,
                    &trusted.device_id,
                    "Added to trusted devices",
                );
                self.persist_config();
            }
        }
        if self.last_snapshot_at.elapsed() >= std::time::Duration::from_millis(250) {
            self.cached_host_snapshot = self.host.snapshot();
            self.last_snapshot_at = std::time::Instant::now();
        }
        if let Some((_, at)) = &self.toast
            && at.elapsed() > std::time::Duration::from_secs(4)
        {
            self.toast = None;
        }
    }
}

impl eframe::App for TaroDeskGui {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.sync_background_state();
        let pal = apply_theme(ctx, self.store.config.theme);
        let zh = self.zh();

        // Event-driven video repaints are pushed immediately via `set_repaint_callback`;
        // keep a lightweight 250ms housekeeping tick for approvals, host snapshot, and toasts.
        ctx.request_repaint_after(std::time::Duration::from_millis(250));

        // Left navigation rail
        egui::SidePanel::left("tarodesk-rail")
            .resizable(false)
            .exact_width(218.0)
            .frame(
                egui::Frame::new()
                    .fill(pal.rail_bg)
                    .stroke(Stroke::new(1.0_f32, pal.border))
                    .inner_margin(Margin::symmetric(14, 16)),
            )
            .show(ctx, |ui| {
                self.render_sidebar(ui, pal, zh);
            });

        // Main content surface
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(pal.bg)
                    .inner_margin(Margin::same(20)),
            )
            .show(ctx, |ui| {
                // Global incoming connection approval banner
                self.render_approval_banners(ui, pal, zh);

                // Toast feedback banner
                if let Some((msg, _)) = self.toast.clone() {
                    egui::Frame::new()
                        .fill(pal.accent_soft)
                        .stroke(Stroke::new(1.0_f32, pal.accent))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(msg).color(pal.text_primary).strong());
                            });
                        });
                    ui.add_space(10.0);
                }

                match self.nav.clone() {
                    NavTab::Home => self.render_home(ui, ctx, pal, zh),
                    NavTab::Devices => self.render_devices(ui, pal, zh),
                    NavTab::Wall => self.render_wall(ui, ctx, pal, zh),
                    NavTab::Session(sid) => self.render_session_view(ui, ctx, sid, pal, zh),
                    NavTab::Settings => self.render_settings(ui, ctx, pal, zh),
                }
            });

        // QR Code Pairing Modal
        if self.show_qr_modal {
            self.ensure_qr_texture(ctx);
            let mut open = true;
            egui::Window::new(tr(zh, "扫码 / 链接直连", "Quick Connect QR & URI"))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.vertical_centered(|ui| {
                        if let Some(tex) = &self.qr_texture {
                            ui.image((tex.id(), Vec2::splat(220.0)));
                        }
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(&self.qr_payload)
                                .monospace()
                                .size(12.0)
                                .color(pal.text_secondary),
                        );
                        ui.add_space(8.0);
                        if ui
                            .button(tr(zh, "复制连接链接", "Copy Connection URI"))
                            .clicked()
                        {
                            ctx.copy_text(self.qr_payload.clone());
                            self.set_toast(tr(zh, "已复制连接链接", "Connection URI copied"));
                        }
                    });
                });
            if !open {
                self.show_qr_modal = false;
            }
        }
    }
}

impl TaroDeskGui {
    fn render_sidebar(&mut self, ui: &mut egui::Ui, pal: Palette, zh: bool) {
        // Brand header
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(28.0), egui::Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(rect, CornerRadius::same(8), pal.accent);
            painter.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                "TD",
                egui::FontId::proportional(13.0),
                Color32::WHITE,
            );
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.label(RichText::new("TaroDesk").size(16.0).strong());
                ui.label(
                    RichText::new("Pure Rust · TaroBird")
                        .size(10.5)
                        .color(pal.text_muted),
                );
            });
        });

        ui.add_space(16.0);
        let nearby_count = self.host.discovered_peers().len();
        let wall_count = self.sessions.len();

        let nav_button =
            |ui: &mut egui::Ui, active: bool, label: &str, badge: Option<String>| -> bool {
                let fill = if active {
                    pal.accent_soft
                } else {
                    Color32::TRANSPARENT
                };
                let text_col = if active { pal.accent } else { pal.text_primary };
                let resp = egui::Frame::new()
                    .fill(fill)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(label).size(13.5).strong().color(text_col));
                            if let Some(b) = badge {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        pill_badge(ui, &b, pal.accent, pal.card_elevated);
                                    },
                                );
                            }
                        });
                    })
                    .response
                    .interact(egui::Sense::click());
                resp.clicked()
            };

        if nav_button(
            ui,
            self.nav == NavTab::Home,
            tr(zh, "主页与连接", "Home & Connect"),
            None,
        ) {
            self.nav = NavTab::Home;
        }
        if nav_button(
            ui,
            self.nav == NavTab::Devices,
            tr(zh, "设备列表", "Devices"),
            (nearby_count > 0).then(|| format!("{nearby_count}")),
        ) {
            self.nav = NavTab::Devices;
        }
        if nav_button(
            ui,
            self.nav == NavTab::Wall,
            tr(zh, "多机屏幕墙", "Screen Wall"),
            (wall_count > 0).then(|| format!("{wall_count}")),
        ) {
            self.nav = NavTab::Wall;
        }
        if nav_button(
            ui,
            self.nav == NavTab::Settings,
            tr(zh, "设置中心", "Settings"),
            None,
        ) {
            self.nav = NavTab::Settings;
        }

        // Active Remote Sessions section
        if !self.sessions.is_empty() {
            ui.add_space(14.0);
            ui.label(
                RichText::new(tr(zh, "当前远程会话", "ACTIVE SESSIONS"))
                    .size(11.0)
                    .strong()
                    .color(pal.text_muted),
            );
            ui.add_space(4.0);
            let mut close_idx = None;
            for (idx, sess_ui) in self.sessions.iter().enumerate() {
                let snap = sess_ui.session.snapshot();
                let active = self.nav == NavTab::Session(sess_ui.session.id);
                let fill = if active {
                    pal.accent_soft
                } else {
                    pal.card_elevated
                };
                egui::Frame::new()
                    .fill(fill)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(8, 6))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let dot_color = match snap.status {
                                SessionStateKind::Connected => pal.success,
                                SessionStateKind::Connecting
                                | SessionStateKind::WaitingApproval(_) => pal.warning,
                                _ => pal.danger,
                            };
                            let (dot_rect, _) =
                                ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                            ui.painter()
                                .circle_filled(dot_rect.center(), 4.0, dot_color);

                            let name = if snap.host_name.chars().count() > 14 {
                                let prefix: String = snap.host_name.chars().take(13).collect();
                                format!("{prefix}…")
                            } else {
                                snap.host_name.clone()
                            };
                            if ui
                                .add(
                                    egui::Label::new(RichText::new(name).size(12.5).strong())
                                        .sense(egui::Sense::click()),
                                )
                                .clicked()
                            {
                                self.nav = NavTab::Session(sess_ui.session.id);
                            }
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("×").clicked() {
                                        close_idx = Some(idx);
                                    }
                                    if snap.metrics.fps > 0 {
                                        ui.label(
                                            RichText::new(format!("{}fps", snap.metrics.fps))
                                                .size(10.5)
                                                .color(pal.text_muted),
                                        );
                                    }
                                },
                            );
                        });
                    });
            }
            if let Some(idx) = close_idx {
                let removed = self.sessions.remove(idx);
                removed.session.disconnect();
                if self.nav == NavTab::Session(removed.session.id) {
                    self.nav = NavTab::Home;
                }
            }
        }

        // Bottom Host status pill + theme/lang switches
        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.horizontal(|ui| {
                let theme_label = match self.store.config.theme {
                    ThemeMode::Dark => tr(zh, "浅色", "Light"),
                    _ => tr(zh, "深色", "Dark"),
                };
                if ui.small_button(theme_label).clicked() {
                    self.store.config.theme = match self.store.config.theme {
                        ThemeMode::Dark => ThemeMode::Light,
                        _ => ThemeMode::Dark,
                    };
                    self.persist_config();
                }
                if ui.small_button(if zh { "EN" } else { "中文" }).clicked() {
                    self.store.config.language = if zh { Language::En } else { Language::ZhCn };
                    self.persist_config();
                }
            });
            ui.add_space(6.0);
            egui::Frame::new()
                .fill(pal.card_elevated)
                .stroke(Stroke::new(1.0_f32, pal.border))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let hosting = self.cached_host_snapshot.running
                        && self.store.config.security.host_enabled;
                    ui.horizontal(|ui| {
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                        ui.painter().circle_filled(
                            r.center(),
                            4.0,
                            if hosting { pal.success } else { pal.text_muted },
                        );
                        ui.label(
                            RichText::new(if hosting {
                                tr(zh, "本机可被连接", "Host Ready")
                            } else {
                                tr(zh, "共享已暂停", "Host Paused")
                            })
                            .size(12.0)
                            .strong(),
                        );
                    });
                    ui.label(
                        RichText::new(self.store.identity.formatted_id())
                            .monospace()
                            .size(12.0)
                            .color(pal.text_secondary),
                    );
                });
        });
    }

    fn render_approval_banners(&mut self, ui: &mut egui::Ui, pal: Palette, zh: bool) {
        let pending = self.cached_host_snapshot.pending_approvals.clone();
        for req in pending {
            egui::Frame::new()
                .fill(pal.warning_soft)
                .stroke(Stroke::new(1.5_f32, pal.warning))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} {} ({}) · {}",
                                tr(zh, "远程连接请求：", "Incoming request:"),
                                req.controller.display_name,
                                req.controller.device_id,
                                req.remote_addr
                            ))
                            .strong()
                            .color(pal.text_primary),
                        );
                        ui.add_space(10.0);
                        if ui.button(tr(zh, "允许控制", "Allow Control")).clicked() {
                            self.host.resolve_approval(
                                req.request_id,
                                ApprovalDecision::AllowOnce(AccessPermission::Control),
                            );
                        }
                        if ui.button(tr(zh, "仅查看", "View Only")).clicked() {
                            self.host.resolve_approval(
                                req.request_id,
                                ApprovalDecision::AllowOnce(AccessPermission::ViewOnly),
                            );
                        }
                        if ui.button(tr(zh, "允许并信任", "Allow & Trust")).clicked() {
                            self.host.resolve_approval(
                                req.request_id,
                                ApprovalDecision::AllowAndTrust(AccessPermission::Control),
                            );
                        }
                        if ui.button(tr(zh, "拒绝", "Deny")).clicked() {
                            self.host
                                .resolve_approval(req.request_id, ApprovalDecision::Deny);
                        }
                    });
                });
            ui.add_space(10.0);
        }
    }

    fn render_home(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: Palette, zh: bool) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(
                    RichText::new(tr(zh, "远程桌面控制台", "Remote Desktop"))
                        .size(22.0)
                        .strong(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .button(tr(zh, "本机自测回路", "Self-Test Loopback"))
                        .clicked()
                    {
                        let port = self
                            .cached_host_snapshot
                            .listen_addr
                            .map(|a| a.port())
                            .unwrap_or(self.store.config.network.listen_port);
                        let code = self.cached_host_snapshot.access_code.clone();
                        self.connect_from_form(
                            format!("127.0.0.1:{port}"),
                            Some(code),
                            SessionMode::Control,
                        );
                    }
                });
            });
            ui.label(
                RichText::new(tr(
                    zh,
                    "源自 TaroBird 远控核心 · 100% 纯 Rust · TaroBird Relay mTLS 远程中转 · 局域网 QUIC BBR 端到端加密",
                    "Powered by TaroBird's remote control core · 100% Pure Rust · TaroBird Relay mTLS & Direct QUIC BBR E2E Encrypted",
                ))
                .size(12.5)
                .color(pal.text_secondary),
            );
            ui.add_space(16.0);

            // Two-column hero cards
            ui.columns(2, |cols| {
                // LEFT CARD: THIS COMPUTER (Host)
                card_frame(pal).show(&mut cols[0], |ui| {
                    ui.set_min_height(280.0);
                    let snap = self.cached_host_snapshot.clone();
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(tr(zh, "本机设备", "This Computer"))
                                .size(15.5)
                                .strong(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let mut enabled = self.store.config.security.host_enabled;
                            if ui
                                .checkbox(&mut enabled, tr(zh, "允许远程接入", "Accept Connections"))
                                .changed()
                            {
                                self.store.config.security.host_enabled = enabled;
                                self.persist_config();
                                if enabled && !snap.running {
                                    let _guard = self.rt.enter();
                                    let _ = self.host.start(None);
                                } else if !enabled {
                                    self.host.kick_all_sessions();
                                }
                            }
                        });
                    });
                    ui.add_space(12.0);

                    // 9-Digit Device ID
                    ui.label(
                        RichText::new(tr(zh, "设备 ID", "DEVICE ID"))
                            .size(11.0)
                            .strong()
                            .color(pal.text_muted),
                    );
                    ui.horizontal(|ui| {
                        let id_str = self.store.identity.formatted_id();
                        ui.label(
                            RichText::new(&id_str)
                                .monospace()
                                .size(26.0)
                                .strong()
                                .color(pal.accent),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button(tr(zh, "复制", "Copy")).clicked() {
                                ctx.copy_text(self.store.identity.device_id.clone());
                                self.set_toast(tr(zh, "已复制设备 ID", "Device ID copied"));
                            }
                        });
                    });

                    ui.add_space(10.0);
                    // 6-Digit Access Code
                    ui.label(
                        RichText::new(tr(zh, "临时访问码", "ACCESS CODE"))
                            .size(11.0)
                            .strong()
                            .color(pal.text_muted),
                    );
                    ui.horizontal(|ui| {
                        let shown = if self.reveal_access_code {
                            format!("{} {}", &snap.access_code[..3], &snap.access_code[3..])
                        } else {
                            "••• •••".into()
                        };
                        ui.label(RichText::new(shown).monospace().size(22.0).strong());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button(tr(zh, "刷新", "Rotate")).clicked() {
                                self.host.rotate_access_code();
                                self.cached_host_snapshot = self.host.snapshot();
                                self.set_toast(tr(zh, "已更新临时访问码", "Access code rotated"));
                            }
                            if ui.button(tr(zh, "复制", "Copy")).clicked() {
                                ctx.copy_text(snap.access_code.clone());
                                self.set_toast(tr(zh, "已复制访问码", "Access code copied"));
                            }
                            if ui
                                .button(if self.reveal_access_code {
                                    tr(zh, "隐藏", "Hide")
                                } else {
                                    tr(zh, "显示", "Show")
                                })
                                .clicked()
                            {
                                self.reveal_access_code = !self.reveal_access_code;
                            }
                        });
                    });

                    ui.add_space(12.0);
                    ui.separator();
            ui.add_space(8.0);

                    // Direct LAN / Tailscale Addresses & QR Code
                    let port = snap
                        .listen_addr
                        .map(|a| a.port())
                        .unwrap_or(self.store.config.network.listen_port);
                    ui.horizontal_wrapped(|ui| {
                        if let Some(lan) = snap.network.primary_lan_ip {
                            let addr = format!("{lan}:{port}");
                            pill_badge(
                                ui,
                                &format!("LAN {addr}"),
                                pal.success,
                                pal.success_soft,
                            );
                            if ui.small_button(tr(zh, "复制地址", "Copy")).clicked() {
                                ctx.copy_text(addr);
                                self.set_toast(tr(zh, "已复制局域网地址", "LAN address copied"));
                            }
                        }
                        if let Some(ts) = snap.network.tailscale_ip {
                            let addr = format!("{ts}:{port}");
                            pill_badge(
                                ui,
                                &format!("Tailscale {addr}"),
                                pal.accent,
                                pal.accent_soft,
                            );
                        }
                        if snap.tarobird_relay.connected {
                            let pool = snap.tarobird_relay.standby_pool_count;
                            pill_badge(
                                ui,
                                &format!("TaroBird Relay · Pool {pool}"),
                                pal.success,
                                pal.success_soft,
                            );
                            if let Some(uri) = &snap.tarobird_relay.public_uri
                                && ui.small_button(tr(zh, "复制中转链接", "Copy Relay URI")).clicked()
                            {
                                ctx.copy_text(uri.clone());
                                self.set_toast(tr(zh, "已复制 TaroBird 中转地址", "TaroBird Relay URI copied"));
                            }
                        } else if snap.relay_connected {
                            pill_badge(
                                ui,
                                tr(zh, "中转在线", "Relay Online"),
                                pal.success,
                                pal.success_soft,
                            );
                        }
                        if ui.small_button(tr(zh, "二维码", "QR Code")).clicked() {
                            self.show_qr_modal = true;
                        }
                    });

                    // macOS / OS Permissions Readiness Strip (TaroBird-derived)
                    ui.add_space(10.0);
                    let perms = &snap.permissions;
                    ui.horizontal_wrapped(|ui| {
                        let badge_perm = |ui: &mut egui::Ui, label: &str, ok: bool| {
                            pill_badge(
                                ui,
                                &format!("{} {}", if ok { "●" } else { "!" }, label),
                                if ok { pal.success } else { pal.warning },
                                if ok { pal.success_soft } else { pal.warning_soft },
                            );
                        };
                        badge_perm(ui, tr(zh, "屏幕录制", "Screen Capture"), perms.screen_capture);
                        badge_perm(ui, tr(zh, "辅助控制", "Accessibility"), perms.accessibility);
                        badge_perm(
                            ui,
                            tr(zh, "防抢占监控", "Takeover Guard"),
                            perms.input_monitoring,
                        );
                        if (!perms.screen_capture || !perms.accessibility || !perms.input_monitoring)
                            && perms.platform == TargetPlatform::Macos
                            && ui.small_button(tr(zh, "前往授权", "Grant…")).clicked()
                        {
                            let kind = if !perms.screen_capture {
                                "capture"
                            } else if !perms.accessibility {
                                "accessibility"
                            } else {
                                "input-monitoring"
                            };
                            let _ = tarodesk_platform::open_permission_settings(kind);
                        }
                    });

                    // Active Incoming Sessions on this Host
                    if !snap.active_sessions.is_empty() {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new(tr(zh, "当前接入的远控会话", "Active Incoming Sessions"))
                                .size(12.0)
                                .strong()
                                .color(pal.warning),
                        );
                        for active in &snap.active_sessions {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "{} · {} ({})",
                                        active.peer_name,
                                        active.display_name,
                                        if active.controlling {
                                            tr(zh, "控制中", "Controlling")
                                        } else {
                                            tr(zh, "查看中", "Viewing")
                                        }
                                    ))
                                    .size(12.0),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button(tr(zh, "断开", "Kick")).clicked() {
                                            self.host.kick_session(active.session_id);
                                        }
                                    },
                                );
                            });
                        }
                    }
                });

                // RIGHT CARD: CONNECT TO REMOTE (Controller)
                card_frame(pal).show(&mut cols[1], |ui| {
                    ui.set_min_height(280.0);
                    ui.label(
                        RichText::new(tr(zh, "控制远程电脑", "Connect to Remote"))
                            .size(15.5)
                            .strong(),
                    );
                    ui.add_space(12.0);

                    ui.label(
                        RichText::new(tr(
                            zh,
                            "TaroBird 中转地址 / 9位设备 ID / 局域网 IP:端口",
                            "TAROBIRD RELAY URI / DEVICE ID / IP:PORT",
                        ))
                        .size(11.0)
                        .strong()
                        .color(pal.text_muted),
                    );
                    let target_resp = ui.add_sized(
                        [ui.available_width(), 34.0],
                        egui::TextEdit::singleline(&mut self.target_input)
                            .hint_text("tarobird://relay:443 · 192.168.1.20:47820 · 123 456 789"),
                    );

                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(tr(
                            zh,
                            "访问码 / 固定密码（留空则向对方发起确认请求）",
                            "ACCESS CODE OR PASSWORD (LEAVE BLANK TO REQUEST APPROVAL)",
                        ))
                        .size(11.0)
                        .strong()
                        .color(pal.text_muted),
                    );
                    let code_resp = ui.add_sized(
                        [ui.available_width(), 34.0],
                        egui::TextEdit::singleline(&mut self.code_input)
                            .password(false)
                            .hint_text(tr(zh, "6 位访问码或固定密码", "6-digit code or password")),
                    );

                    ui.add_space(10.0);
                    ui.label(
                        RichText::new(tr(zh, "连接模式", "SESSION MODE"))
                            .size(11.0)
                            .strong()
                            .color(pal.text_muted),
                    );
                    ui.horizontal_wrapped(|ui| {
                        for (mode, l_zh, l_en) in [
                            (SessionMode::Control, "远程控制", "Control"),
                            (SessionMode::ViewOnly, "仅查看", "View Only"),
                            (SessionMode::FilesOnly, "仅传文件", "Files Only"),
                            (SessionMode::Terminal, "远程终端", "Terminal"),
                        ] {
                            ui.selectable_value(&mut self.connect_mode, mode, tr(zh, l_zh, l_en));
                        }
                    });

                    ui.add_space(6.0);
                    ui.checkbox(
                        &mut self.request_trust_on_connect,
                        tr(zh, "配对后记住为受信任设备", "Request trust after pairing"),
                    );

                    ui.add_space(14.0);
                    let submit = ui
                        .add_sized(
                            [ui.available_width(), 38.0],
                            egui::Button::new(
                                RichText::new(tr(zh, "立即连接", "Connect"))
                                    .size(14.5)
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(pal.accent),
                        )
                        .clicked()
                        || ((target_resp.lost_focus() || code_resp.lost_focus())
                            && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                    if submit {
                        let t = self.target_input.clone();
                        let c = (!self.code_input.trim().is_empty())
                            .then(|| self.code_input.trim().to_string());
                        self.connect_from_form(t, c, self.connect_mode);
                    }
                });
            });

            // BOTTOM SECTION: Nearby LAN Auto-Discovered Devices
            ui.add_space(18.0);
            let peers = self.host.discovered_peers();
            card_frame(pal).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(tr(zh, "局域网自动发现", "Nearby LAN & Tailscale Devices"))
                            .size(15.0)
                            .strong(),
                    );
                    pill_badge(
                        ui,
                        &format!("{}", peers.len()),
                        pal.accent,
                        pal.accent_soft,
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(tr(
                                zh,
                                "同一局域网免账号自动发现，点击即连",
                                "Zero-config LAN discovery · No account required",
                            ))
                            .size(12.0)
                            .color(pal.text_muted),
                        );
                    });
                });
                ui.add_space(10.0);
                if peers.is_empty() {
                    ui.label(
                        RichText::new(tr(
                            zh,
                            "暂未发现附近正在运行的 TaroDesk 设备。在另一台同局域网电脑上启动 TaroDesk 后将自动显示在这里。",
                            "No nearby TaroDesk devices discovered yet. Launch TaroDesk on another computer on the same LAN to see it here automatically.",
                        ))
                        .color(pal.text_secondary),
                    );
                } else {
                    for peer in peers {
                        egui::Frame::new()
                            .fill(pal.card_elevated)
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(12, 10))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "{}  ({})",
                                                peer.host_name,
                                                peer.platform.display_name()
                                            ))
                                            .strong(),
                                        );
                                        ui.label(
                                            RichText::new(format!(
                                                "ID {} · {} · {} displays",
                                                peer.device_id, peer.addr, peer.display_count
                                            ))
                                            .size(11.5)
                                            .color(pal.text_secondary),
                                        );
                                    });
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.button(tr(zh, "控制", "Control")).clicked() {
                                                self.connect_from_form(
                                                    peer.addr.to_string(),
                                                    (!self.code_input.trim().is_empty())
                                                        .then(|| self.code_input.clone()),
                                                    SessionMode::Control,
                                                );
                                            }
                                            if ui.button(tr(zh, "仅查看", "View")).clicked() {
                                                self.connect_from_form(
                                                    peer.addr.to_string(),
                                                    (!self.code_input.trim().is_empty())
                                                        .then(|| self.code_input.clone()),
                                                    SessionMode::ViewOnly,
                                                );
                                            }
                                            if ui.button(tr(zh, "文件", "Files")).clicked() {
                                                self.connect_from_form(
                                                    peer.addr.to_string(),
                                                    (!self.code_input.trim().is_empty())
                                                        .then(|| self.code_input.clone()),
                                                    SessionMode::FilesOnly,
                                                );
                                            }
                                            if ui.button(tr(zh, "终端", "Terminal")).clicked() {
                                                self.connect_from_form(
                                                    peer.addr.to_string(),
                                                    (!self.code_input.trim().is_empty())
                                                        .then(|| self.code_input.clone()),
                                                    SessionMode::Terminal,
                                                );
                                            }
                                        },
                                    );
                                });
                            });
                    }
                }
            });
        });
    }

    fn render_devices(&mut self, ui: &mut egui::Ui, pal: Palette, zh: bool) {
        ui.horizontal(|ui| {
            ui.heading(
                RichText::new(tr(zh, "设备与地址簿", "Devices & Address Book"))
                    .size(22.0)
                    .strong(),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_sized(
                    [220.0, 28.0],
                    egui::TextEdit::singleline(&mut self.device_search).hint_text(tr(
                        zh,
                        "搜索设备名称或地址…",
                        "Search devices…",
                    )),
                );
            });
        });
        ui.add_space(10.0);

        ui.horizontal(|ui| {
            for (f, l_zh, l_en) in [
                (DeviceFilter::All, "全部", "All"),
                (DeviceFilter::Favorites, "收藏 ★", "Favorites ★"),
                (DeviceFilter::Nearby, "局域网", "Nearby LAN"),
                (DeviceFilter::Trusted, "已信任", "Trusted"),
            ] {
                ui.selectable_value(&mut self.device_filter, f, tr(zh, l_zh, l_en));
            }
        });
        ui.add_space(12.0);

        // Quick Add Device Bar
        card_frame(pal).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(tr(zh, "添加设备：", "Add device:")).strong());
                ui.add_sized(
                    [160.0, 28.0],
                    egui::TextEdit::singleline(&mut self.add_dev_name).hint_text(tr(
                        zh,
                        "备注名",
                        "Nickname",
                    )),
                );
                ui.add_sized(
                    [220.0, 28.0],
                    egui::TextEdit::singleline(&mut self.add_dev_target)
                        .hint_text("192.168.1.20:47820 or ID"),
                );
                if ui.button(tr(zh, "保存", "Save")).clicked()
                    && !self.add_dev_target.trim().is_empty()
                {
                    let name = if self.add_dev_name.trim().is_empty() {
                        self.add_dev_target.trim().to_string()
                    } else {
                        self.add_dev_name.trim().to_string()
                    };
                    self.store.upsert_saved_device(SavedDevice {
                        id: Uuid::new_v4().to_string(),
                        name,
                        target: self.add_dev_target.trim().to_string(),
                        device_id: None,
                        platform: TargetPlatform::current(),
                        favorite: true,
                        tags: vec![],
                        last_connected_ms: 0,
                        preferred_quality: self.store.config.display.default_quality,
                        access_code: None,
                        notes: String::new(),
                    });
                    self.add_dev_name.clear();
                    self.add_dev_target.clear();
                    self.set_toast(tr(zh, "已保存到设备列表", "Saved to address book"));
                }
            });
        });

        ui.add_space(12.0);
        egui::ScrollArea::vertical().show(ui, |ui| {
            let query = self.device_search.to_ascii_lowercase();
            match self.device_filter {
                DeviceFilter::Nearby => {
                    let peers = self.host.discovered_peers();
                    if peers.is_empty() {
                        ui.label(
                            RichText::new(tr(zh, "未发现局域网设备", "No nearby LAN devices"))
                                .color(pal.text_secondary),
                        );
                    }
                    for peer in peers {
                        card_frame(pal).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&peer.host_name).strong());
                                pill_badge(
                                    ui,
                                    peer.platform.display_name(),
                                    pal.accent,
                                    pal.accent_soft,
                                );
                                ui.label(
                                    RichText::new(format!("{} · ID {}", peer.addr, peer.device_id))
                                        .color(pal.text_secondary),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.button(tr(zh, "控制", "Control")).clicked() {
                                            self.connect_from_form(
                                                peer.addr.to_string(),
                                                None,
                                                SessionMode::Control,
                                            );
                                        }
                                    },
                                );
                            });
                        });
                    }
                }
                DeviceFilter::Trusted => {
                    let mut revoke_id = None;
                    let list = self.store.config.security.trusted_devices.clone();
                    if list.is_empty() {
                        ui.label(
                            RichText::new(tr(
                                zh,
                                "暂无受信任设备。可在接受远控请求时选择“允许并信任”。",
                                "No trusted devices yet. Click 'Allow & Trust' when approving a device.",
                            ))
                            .color(pal.text_secondary),
                        );
                    }
                    for td in list {
                        card_frame(pal).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(&td.name).strong());
                                    ui.label(
                                        RichText::new(format!(
                                            "ID {} · Ed25519 {}",
                                            td.device_id, td.fingerprint
                                        ))
                                        .monospace()
                                        .size(11.0)
                                        .color(pal.text_secondary),
                                    );
                                });
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.button(tr(zh, "撤销信任", "Revoke")).clicked() {
                                            revoke_id = Some(td.device_id.clone());
                                        }
                                    },
                                );
                            });
                        });
                    }
                    if let Some(id) = revoke_id {
                        self.store
                            .config
                            .security
                            .trusted_devices
                            .retain(|d| d.device_id != id);
                        self.persist_config();
                    }
                }
                DeviceFilter::All | DeviceFilter::Favorites => {
                    let mut connect_action = None;
                    let mut remove_id = None;
                    let mut changed = false;
                    for dev in &mut self.store.config.saved_devices {
                        if self.device_filter == DeviceFilter::Favorites && !dev.favorite {
                            continue;
                        }
                        if !query.is_empty()
                            && !dev.name.to_ascii_lowercase().contains(&query)
                            && !dev.target.to_ascii_lowercase().contains(&query)
                        {
                            continue;
                        }
                        card_frame(pal).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                if ui
                                    .button(if dev.favorite { "★" } else { "☆" })
                                    .clicked()
                                {
                                    dev.favorite = !dev.favorite;
                                    changed = true;
                                }
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(&dev.name).strong().size(14.0));
                                    ui.label(
                                        RichText::new(format!(
                                            "{} · {}",
                                            dev.target,
                                            dev.platform.display_name()
                                        ))
                                        .size(11.5)
                                        .color(pal.text_secondary),
                                    );
                                });
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button(tr(zh, "删除", "Remove")).clicked() {
                                            remove_id = Some(dev.id.clone());
                                        }
                                        if ui.button(tr(zh, "终端", "Terminal")).clicked() {
                                            connect_action = Some((
                                                dev.target.clone(),
                                                dev.access_code.clone(),
                                                SessionMode::Terminal,
                                            ));
                                        }
                                        if ui.button(tr(zh, "文件", "Files")).clicked() {
                                            connect_action = Some((
                                                dev.target.clone(),
                                                dev.access_code.clone(),
                                                SessionMode::FilesOnly,
                                            ));
                                        }
                                        if ui.button(tr(zh, "连接", "Connect")).clicked() {
                                            connect_action = Some((
                                                dev.target.clone(),
                                                dev.access_code.clone(),
                                                SessionMode::Control,
                                            ));
                                        }
                                    },
                                );
                            });
                        });
                        ui.add_space(6.0);
                    }
                    if let Some(id) = remove_id {
                        self.store.config.saved_devices.retain(|d| d.id != id);
                        changed = true;
                    }
                    if changed {
                        self.persist_config();
                    }
                    if let Some((t, c, m)) = connect_action {
                        self.connect_from_form(t, c, m);
                    }
                }
            }
        });
    }

    fn render_wall(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: Palette, zh: bool) {
        ui.horizontal(|ui| {
            ui.heading(
                RichText::new(tr(zh, "多机屏幕墙", "Multi-Device Screen Wall"))
                    .size(22.0)
                    .strong(),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.selectable_value(&mut self.wall_columns, 3, "3×3");
                ui.selectable_value(&mut self.wall_columns, 2, "2×2");
                ui.selectable_value(&mut self.wall_columns, 1, "1×1");
                ui.label(RichText::new(tr(zh, "布局：", "Grid:")).color(pal.text_secondary));
            });
        });
        ui.add_space(12.0);

        if self.sessions.is_empty() {
            card_frame(pal).show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(32.0);
                    ui.label(
                        RichText::new(tr(
                            zh,
                            "当前没有活跃的远程会话",
                            "No active remote sessions in the Screen Wall",
                        ))
                        .size(16.0)
                        .strong(),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(tr(
                            zh,
                            "连接多台设备后，所有实时画面将同步展示在这里，点击任意画面即可放大接管。",
                            "Connect to one or more devices to monitor live streams side by side. Click any tile to expand and take control.",
                        ))
                        .color(pal.text_secondary),
                    );
                    ui.add_space(14.0);
                    if ui.button(tr(zh, "去连接设备", "Go to Home")).clicked() {
                        self.nav = NavTab::Home;
                    }
                    ui.add_space(32.0);
                });
            });
            return;
        }

        let cols = self.wall_columns.max(1);
        let mut focus_sid = None;
        let mut close_sid = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            let total_w = ui.available_width();
            let tile_w = ((total_w - (cols as f32 - 1.0) * 12.0) / cols as f32).max(240.0);
            let tile_h = tile_w * 9.0 / 16.0;

            egui::Grid::new("tarodesk-wall-grid")
                .num_columns(cols)
                .spacing([12.0, 12.0])
                .show(ui, |ui| {
                    for (idx, sess_ui) in self.sessions.iter_mut().enumerate() {
                        let snap = sess_ui.session.snapshot();
                        if snap.frame_version != sess_ui.uploaded_version
                            && let Some(frame) = &snap.latest_frame
                        {
                            let img = ColorImage::from_rgba_unmultiplied(
                                [frame.width as usize, frame.height as usize],
                                &frame.data,
                            );
                            match &mut sess_ui.texture {
                                Some(tex) => tex.set(img, TextureOptions::LINEAR),
                                None => {
                                    sess_ui.texture = Some(ctx.load_texture(
                                        format!("wall-{}", sess_ui.session.id),
                                        img,
                                        TextureOptions::LINEAR,
                                    ));
                                }
                            }
                            sess_ui.uploaded_version = snap.frame_version;
                        }

                        card_frame(pal).show(ui, |ui| {
                            ui.set_width(tile_w - 36.0);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&snap.host_name).strong());
                                pill_badge(
                                    ui,
                                    &format!(
                                        "{} fps · {} ms",
                                        snap.metrics.fps,
                                        snap.metrics.latency_ms.unwrap_or(0)
                                    ),
                                    pal.success,
                                    pal.success_soft,
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("×").clicked() {
                                            close_sid = Some(sess_ui.session.id);
                                        }
                                        if ui.small_button(tr(zh, "放大", "Open")).clicked() {
                                            focus_sid = Some(sess_ui.session.id);
                                        }
                                    },
                                );
                            });
                            ui.add_space(6.0);
                            if let Some(tex) = &sess_ui.texture {
                                let resp = ui.add(
                                    egui::Image::new((tex.id(), Vec2::new(tile_w - 36.0, tile_h)))
                                        .sense(egui::Sense::click()),
                                );
                                if resp.clicked() {
                                    focus_sid = Some(sess_ui.session.id);
                                }
                            } else {
                                let (rect, _) = ui.allocate_exact_size(
                                    Vec2::new(tile_w - 36.0, tile_h),
                                    egui::Sense::click(),
                                );
                                ui.painter().rect_filled(
                                    rect,
                                    CornerRadius::same(6),
                                    Color32::from_rgb(10, 14, 22),
                                );
                                ui.painter().text(
                                    rect.center(),
                                    egui::Align2::CENTER_CENTER,
                                    tr(zh, "正在等待画面…", "Waiting for video stream…"),
                                    egui::FontId::proportional(13.0),
                                    pal.text_muted,
                                );
                            }
                        });

                        if (idx + 1) % cols == 0 {
                            ui.end_row();
                        }
                    }
                });
        });

        if let Some(sid) = focus_sid {
            self.nav = NavTab::Session(sid);
        }
        if let Some(sid) = close_sid
            && let Some(pos) = self.sessions.iter().position(|s| s.session.id == sid)
        {
            let removed = self.sessions.remove(pos);
            removed.session.disconnect();
        }
    }

    fn render_session_view(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        sid: Uuid,
        pal: Palette,
        zh: bool,
    ) {
        let Some(pos) = self.sessions.iter().position(|s| s.session.id == sid) else {
            self.nav = NavTab::Home;
            return;
        };

        let modifier_mode = self.store.config.display.modifier_mode;
        let max_fps = self.store.config.display.max_fps;
        let adaptive_res = self.store.config.display.adaptive_resolution;
        let sync_cursor = self.store.config.display.sync_cursor_shape;

        let mut disconnect_now = false;
        let mut toast_msg: Option<String> = None;

        {
            let sess_ui = &mut self.sessions[pos];
            let snap = sess_ui.session.snapshot();

            // Upload newly decoded frame to GPU texture (zero wasted uploads)
            if snap.frame_version != sess_ui.uploaded_version
                && let Some(frame) = &snap.latest_frame
            {
                let img = ColorImage::from_rgba_unmultiplied(
                    [frame.width as usize, frame.height as usize],
                    &frame.data,
                );
                match &mut sess_ui.texture {
                    Some(tex) => tex.set(img, TextureOptions::LINEAR),
                    None => {
                        sess_ui.texture = Some(ctx.load_texture(
                            format!("sess-{}", sess_ui.session.id),
                            img,
                            TextureOptions::LINEAR,
                        ));
                    }
                }
                sess_ui.uploaded_version = snap.frame_version;
            }

            // Floating Session Control Bar
            egui::Frame::new()
                .fill(pal.card_bg)
                .stroke(Stroke::new(1.0_f32, pal.border))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(&snap.host_name).strong().size(14.0));
                        pill_badge(
                            ui,
                            if zh {
                                snap.metrics.route.label_zh()
                            } else {
                                snap.metrics.route.label_en()
                            },
                            pal.accent,
                            pal.accent_soft,
                        );
                        let live_stats = format!(
                            "{} fps · {} ms · {}",
                            snap.metrics.fps,
                            snap.metrics.latency_ms.or(snap.metrics.rtt_ms).unwrap_or(0),
                            format_bitrate(snap.metrics.bitrate_kbps)
                        );
                        pill_badge(ui, &live_stats, pal.success, pal.success_soft);

                        // Control / View Only toggle
                        if snap.controlling {
                            if ui
                                .button(
                                    RichText::new(tr(
                                        zh,
                                        "● 控制中（释放）",
                                        "● Controlling (Release)",
                                    ))
                                    .color(pal.success),
                                )
                                .clicked()
                            {
                                sess_ui.session.release_control();
                            }
                        } else if snap.granted_permission == AccessPermission::Control {
                            if ui.button(tr(zh, "请求控制", "Take Control")).clicked() {
                                sess_ui.session.request_control();
                            }
                        } else {
                            pill_badge(
                                ui,
                                tr(zh, "仅查看", "View Only"),
                                pal.text_secondary,
                                pal.card_elevated,
                            );
                        }

                        // Sub-view switcher (Desktop / Files / Terminal)
                        ui.separator();
                        ui.selectable_value(
                            &mut sess_ui.sub_view,
                            SessionSubView::Desktop,
                            tr(zh, "桌面", "Desktop"),
                        );
                        if ui
                            .selectable_value(
                                &mut sess_ui.sub_view,
                                SessionSubView::Files,
                                tr(zh, "文件", "Files"),
                            )
                            .clicked()
                            && snap.remote_dir.is_empty()
                        {
                            sess_ui.session.list_remote_files(None);
                        }
                        if ui
                            .selectable_value(
                                &mut sess_ui.sub_view,
                                SessionSubView::Terminal,
                                tr(zh, "终端", "Terminal"),
                            )
                            .clicked()
                            && snap.terminal_id.is_none()
                        {
                            sess_ui.session.open_terminal(120, 34);
                        }

                        // Display switcher (Multi-monitor)
                        if snap.displays.len() > 1 {
                            ui.separator();
                            egui::ComboBox::from_id_salt(("disp-sel", sid))
                                .selected_text(
                                    snap.displays
                                        .iter()
                                        .find(|d| d.id == snap.active_display_id)
                                        .map(|d| d.name.as_str())
                                        .unwrap_or("Display"),
                                )
                                .show_ui(ui, |ui| {
                                    for d in &snap.displays {
                                        if ui
                                            .selectable_label(
                                                d.id == snap.active_display_id,
                                                format!("{} ({}×{})", d.name, d.width, d.height),
                                            )
                                            .clicked()
                                        {
                                            sess_ui.session.select_display(d.id.clone());
                                        }
                                    }
                                });
                        }

                        // Quality & Codec selector
                        ui.separator();
                        egui::ComboBox::from_id_salt(("qual-sel", sid))
                            .selected_text(if zh {
                                snap.quality.label_zh()
                            } else {
                                snap.quality.label_en()
                            })
                            .show_ui(ui, |ui| {
                                for q in QualityPreset::ALL {
                                    if ui
                                        .selectable_label(
                                            q == snap.quality,
                                            if zh { q.label_zh() } else { q.label_en() },
                                        )
                                        .clicked()
                                    {
                                        sess_ui.session.set_quality(
                                            q,
                                            Some(snap.active_codec),
                                            max_fps,
                                            adaptive_res,
                                        );
                                    }
                                }
                                ui.separator();
                                for codec in [VideoCodec::TileLz4, VideoCodec::H264] {
                                    if ui
                                        .selectable_label(
                                            codec == snap.active_codec,
                                            codec.display_name(),
                                        )
                                        .clicked()
                                    {
                                        sess_ui.session.set_quality(
                                            snap.quality,
                                            Some(codec),
                                            max_fps,
                                            adaptive_res,
                                        );
                                    }
                                }
                            });

                        // Target-OS Shortcuts menu (TaroBird shortcut palettes!)
                        let target_os = snap
                            .capabilities
                            .as_ref()
                            .map(|c| c.platform)
                            .unwrap_or(TargetPlatform::Macos);
                        ui.menu_button(tr(zh, "快捷键 ▾", "Shortcuts ▾"), |ui| {
                            for sc in target_shortcuts(target_os) {
                                let lbl = if zh { sc.label_zh } else { sc.label_en };
                                if ui.button(lbl).clicked() {
                                    sess_ui.session.send_input(InputEvent::Shortcut {
                                        codes: sc.codes.to_vec(),
                                    });
                                    ui.close_menu();
                                }
                            }
                            ui.separator();
                            if ui
                                .button(tr(zh, "锁定远程屏幕", "Lock Remote Screen"))
                                .clicked()
                            {
                                sess_ui.session.lock_remote_screen();
                                ui.close_menu();
                            }
                        });

                        // Audio Input / Clipboard / Privacy (only when OS supports it) / HUD / Fit / Fullscreen / Shot
                        if ui
                            .selectable_label(snap.audio_active, tr(zh, "音频输入", "Audio In"))
                            .clicked()
                        {
                            sess_ui.session.set_audio(!snap.audio_active);
                        }
                        if ui
                            .selectable_label(snap.clipboard_sync, tr(zh, "剪贴板", "Clip"))
                            .clicked()
                        {
                            let mut st = sess_ui.session.state.lock().unwrap();
                            st.clipboard_sync = !st.clipboard_sync;
                        }
                        if snap
                            .capabilities
                            .as_ref()
                            .is_some_and(|c| c.privacy_mode_supported)
                            && ui
                                .selectable_label(snap.privacy_active, tr(zh, "隐私屏", "Privacy"))
                                .clicked()
                        {
                            sess_ui.session.set_privacy_mode(!snap.privacy_active);
                        }
                        if ui
                            .selectable_label(sess_ui.show_hud, tr(zh, "性能", "HUD"))
                            .clicked()
                        {
                            sess_ui.show_hud = !sess_ui.show_hud;
                        }
                        if ui
                            .selectable_label(
                                sess_ui.fit_to_window,
                                if sess_ui.fit_to_window { "Fit" } else { "1:1" },
                            )
                            .clicked()
                        {
                            sess_ui.fit_to_window = !sess_ui.fit_to_window;
                        }
                        if ui.button(tr(zh, "全屏", "Full")).clicked() {
                            let is_fs = ctx.input(|i| i.viewport().fullscreen.unwrap_or(false));
                            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(!is_fs));
                        }
                        if ui.button(tr(zh, "截图", "Shot")).clicked()
                            && let Some(frame) = &snap.latest_frame
                            && let Some(img) = ImageBuffer::<Rgba<u8>, _>::from_raw(
                                frame.width,
                                frame.height,
                                frame.data.clone(),
                            )
                        {
                            let out = directories::UserDirs::new()
                                .and_then(|u| u.desktop_dir().map(|d| d.to_path_buf()))
                                .unwrap_or_else(|| PathBuf::from("."))
                                .join(format!("tarodesk-{}.png", now_unix_ms()));
                            if img.save(&out).is_ok() {
                                toast_msg = Some(format!(
                                    "{} {}",
                                    tr(zh, "截图已保存：", "Screenshot saved:"),
                                    out.display()
                                ));
                            }
                        }

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .button(
                                    RichText::new(tr(zh, "断开", "Disconnect")).color(pal.danger),
                                )
                                .clicked()
                            {
                                disconnect_now = true;
                            }
                        });
                    });
                });

            // Auto-revoke notice (TaroBird local-takeover feedback!)
            if let Some(reason) = &snap.last_auto_revoke {
                ui.add_space(6.0);
                egui::Frame::new()
                    .fill(pal.warning_soft)
                    .stroke(Stroke::new(1.0_f32, pal.warning))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let label = if reason == "local_takeover" {
                                tr(
                                    zh,
                                    "远程电脑本机有鼠标/键盘操作，已自动暂停远程控制权（防抢占保护）。",
                                    "Control paused automatically: local physical mouse/keyboard activity detected on the host.",
                                )
                            } else {
                                reason.as_str()
                            };
                            ui.label(RichText::new(label).color(pal.warning).strong());
                            if ui.small_button(tr(zh, "恢复控制", "Resume Control")).clicked() {
                                sess_ui.session.request_control();
                            }
                        });
                    });
            }

            // Host Notice banner (e.g., local-takeover 3s pause, audio notice, etc.)
            if let Some(notice) = &snap.notice {
                ui.add_space(6.0);
                egui::Frame::new()
                    .fill(pal.accent_soft)
                    .stroke(Stroke::new(1.0_f32, pal.accent))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(notice).color(pal.text_primary));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("×").clicked() {
                                        sess_ui.session.state.lock().unwrap().notice = None;
                                    }
                                },
                            );
                        });
                    });
            }

            ui.add_space(8.0);

            match sess_ui.sub_view {
                SessionSubView::Desktop => {
                    render_desktop_canvas(
                        ui,
                        ctx,
                        sess_ui,
                        &snap,
                        pal,
                        zh,
                        modifier_mode,
                        sync_cursor,
                    );
                }
                SessionSubView::Files => {
                    render_file_browser(ui, sess_ui, &snap, pal, zh);
                }
                SessionSubView::Terminal => {
                    render_remote_terminal(ui, sess_ui, &snap, pal, zh);
                }
            }
        }

        if let Some(msg) = toast_msg {
            self.set_toast(msg);
        }
        if disconnect_now {
            let removed = self.sessions.remove(pos);
            removed.session.disconnect();
            self.nav = NavTab::Home;
        }
    }

    fn render_settings(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: Palette, zh: bool) {
        ui.heading(
            RichText::new(tr(zh, "设置中心", "Settings"))
                .size(22.0)
                .strong(),
        );
        ui.add_space(10.0);

        ui.horizontal_wrapped(|ui| {
            for (tab, l_zh, l_en) in [
                (SettingsTab::General, "常规", "General"),
                (SettingsTab::Security, "安全与权限", "Security & Access"),
                (SettingsTab::Display, "画面与操控", "Display & Input"),
                (SettingsTab::Network, "网络与中转", "Network & Relay"),
                (SettingsTab::Mcp, "AI / MCP 与 CLI", "AI / MCP & CLI"),
                (SettingsTab::About, "关于与诊断", "About & Diagnostics"),
            ] {
                ui.selectable_value(&mut self.settings_tab, tab, tr(zh, l_zh, l_en));
            }
        });
        ui.add_space(12.0);

        let mut dirty = false;
        egui::ScrollArea::vertical().show(ui, |ui| match self.settings_tab {
            SettingsTab::General => {
                card_frame(pal).show(ui, |ui| {
                    ui.label(RichText::new(tr(zh, "常规设置", "General Preferences")).size(15.0).strong());
                    ui.add_space(10.0);
                    egui::Grid::new("settings-general-grid")
                        .num_columns(2)
                        .spacing([20.0, 10.0])
                        .show(ui, |ui| {
                            ui.label(tr(zh, "设备名称", "Device Name"));
                            if ui
                                .add_sized(
                                    [260.0, 28.0],
                                    egui::TextEdit::singleline(&mut self.store.config.device_name),
                                )
                                .changed()
                            {
                                dirty = true;
                            }
                            ui.end_row();

                            ui.label(tr(zh, "界面语言", "Language"));
                            ui.horizontal(|ui| {
                                dirty |= ui
                                    .selectable_value(
                                        &mut self.store.config.language,
                                        Language::Auto,
                                        tr(zh, "跟随系统", "Auto"),
                                    )
                                    .changed();
                                dirty |= ui
                                    .selectable_value(
                                        &mut self.store.config.language,
                                        Language::ZhCn,
                                        "简体中文",
                                    )
                                    .changed();
                                dirty |= ui
                                    .selectable_value(
                                        &mut self.store.config.language,
                                        Language::En,
                                        "English",
                                    )
                                    .changed();
                            });
                            ui.end_row();

                            ui.label(tr(zh, "外观主题", "Theme"));
                            ui.horizontal(|ui| {
                                dirty |= ui
                                    .selectable_value(
                                        &mut self.store.config.theme,
                                        ThemeMode::Dark,
                                        tr(zh, "深色", "Dark"),
                                    )
                                    .changed();
                                dirty |= ui
                                    .selectable_value(
                                        &mut self.store.config.theme,
                                        ThemeMode::Light,
                                        tr(zh, "浅色", "Light"),
                                    )
                                    .changed();
                                dirty |= ui
                                    .selectable_value(
                                        &mut self.store.config.theme,
                                        ThemeMode::System,
                                        tr(zh, "跟随系统", "System"),
                                    )
                                    .changed();
                            });
                            ui.end_row();

                            ui.label(tr(zh, "启动行为", "Startup"));
                            dirty |= ui
                                .checkbox(
                                    &mut self.store.config.start_host_on_launch,
                                    tr(zh, "启动时自动开启本机共享服务", "Start Host service automatically on launch"),
                                )
                                .changed();
                            ui.end_row();
                        });
                });
            }
            SettingsTab::Security => {
                card_frame(pal).show(ui, |ui| {
                    ui.label(
                        RichText::new(tr(zh, "访问控制与安全策略", "Access Control & Security"))
                            .size(15.0)
                            .strong(),
                    );
                    ui.add_space(10.0);
                    let sec = &mut self.store.config.security;
                    dirty |= ui
                        .checkbox(
                            &mut sec.host_enabled,
                            tr(zh, "允许远程连接本机（总开关）", "Enable incoming remote connections"),
                        )
                        .changed();
                    dirty |= ui
                        .checkbox(
                            &mut sec.ask_before_allowing,
                            tr(
                                zh,
                                "每次连接前都要求本机弹窗确认",
                                "Always ask before allowing remote access",
                            ),
                        )
                        .changed();
                    dirty |= ui
                        .checkbox(
                            &mut sec.allow_unattended,
                            tr(zh, "启用无人值守固定密码", "Allow unattended access with permanent password"),
                        )
                        .changed();
                    if sec.allow_unattended {
                        ui.horizontal(|ui| {
                            ui.label(tr(zh, "固定密码：", "Permanent password:"));
                            dirty |= ui
                                .add_sized(
                                    [220.0, 26.0],
                                    egui::TextEdit::singleline(&mut sec.permanent_password)
                                        .password(true),
                                )
                                .changed();
                        });
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label(tr(zh, "临时访问码轮换：", "Access code rotation:"));
                        dirty |= ui
                            .selectable_value(
                                &mut sec.access_code_rotation,
                                AccessCodeRotation::AfterSession,
                                tr(zh, "会话结束后", "After session"),
                            )
                            .changed();
                        dirty |= ui
                            .selectable_value(
                                &mut sec.access_code_rotation,
                                AccessCodeRotation::Every24h,
                                tr(zh, "每 24 小时", "Every 24h"),
                            )
                            .changed();
                        dirty |= ui
                            .selectable_value(
                                &mut sec.access_code_rotation,
                                AccessCodeRotation::Manual,
                                tr(zh, "仅手动", "Manual"),
                            )
                            .changed();
                    });

                    ui.add_space(10.0);
                    ui.separator();
            ui.add_space(8.0);
                    ui.label(RichText::new(tr(zh, "本机防抢占保护（源自 TaroBird）", "Local Takeover Protection (TaroBird Engine)")).strong());
                    ui.horizontal(|ui| {
                        dirty |= ui
                            .selectable_value(
                                &mut sec.local_takeover_mode,
                                LocalTakeoverMode::Immediate,
                                tr(zh, "立即交还本机控制", "Immediate Yield"),
                            )
                            .changed();
                        dirty |= ui
                            .selectable_value(
                                &mut sec.local_takeover_mode,
                                LocalTakeoverMode::Pause3s,
                                tr(zh, "暂停 3 秒", "Pause 3s"),
                            )
                            .changed();
                        dirty |= ui
                            .selectable_value(
                                &mut sec.local_takeover_mode,
                                LocalTakeoverMode::Off,
                                tr(zh, "关闭", "Off"),
                            )
                            .changed();
                    });
                    dirty |= ui
                        .checkbox(
                            &mut sec.lock_on_disconnect,
                            tr(zh, "远控断开后自动锁定本机屏幕", "Automatically lock screen when remote session ends"),
                        )
                        .changed();

                    ui.add_space(10.0);
                    ui.separator();
            ui.add_space(8.0);
                    ui.label(RichText::new(tr(zh, "功能权限细粒度开关", "Feature Permissions")).strong());
                    ui.horizontal_wrapped(|ui| {
                        dirty |= ui.checkbox(&mut sec.allow_control, tr(zh, "键鼠控制", "Mouse & Keyboard")).changed();
                        dirty |= ui.checkbox(&mut sec.allow_clipboard, tr(zh, "剪贴板同步", "Clipboard Sync")).changed();
                        dirty |= ui.checkbox(&mut sec.allow_file_transfer, tr(zh, "文件传输", "File Transfer")).changed();
                        dirty |= ui.checkbox(&mut sec.allow_audio, tr(zh, "音频输入共享 (麦克风/回环)", "Audio Input (Mic / Loopback)")).changed();
                        dirty |= ui.checkbox(&mut sec.allow_terminal, tr(zh, "远程终端 PTY", "Remote Terminal")).changed();
                    });
                });

                // macOS System Permissions card
                if self.cached_host_snapshot.permissions.platform == TargetPlatform::Macos {
                    ui.add_space(12.0);
                    card_frame(pal).show(ui, |ui| {
                        ui.label(RichText::new(tr(zh, "macOS 系统权限状态", "macOS System Permissions")).size(15.0).strong());
            ui.add_space(8.0);
                        let p = &self.cached_host_snapshot.permissions;
                        for (name_zh, name_en, ok, kind) in [
                            ("屏幕录制", "Screen Recording", p.screen_capture, "capture"),
                            ("辅助功能", "Accessibility", p.accessibility, "accessibility"),
                            ("输入监控", "Input Monitoring", p.input_monitoring, "input-monitoring"),
                        ] {
                            ui.horizontal(|ui| {
                                ui.label(tr(zh, name_zh, name_en));
                                pill_badge(
                                    ui,
                                    if ok { tr(zh, "已授权", "Granted") } else { tr(zh, "未授权", "Missing") },
                                    if ok { pal.success } else { pal.warning },
                                    if ok { pal.success_soft } else { pal.warning_soft },
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.button(tr(zh, "打开系统设置", "Open Settings")).clicked() {
                                        let _ = tarodesk_platform::open_permission_settings(kind);
                                    }
                                });
                            });
                        }
                    });
                }

                // Trusted Devices & Connection Audit Log inline in Security Settings
                ui.add_space(12.0);
                card_frame(pal).show(ui, |ui| {
                    ui.label(
                        RichText::new(tr(zh, "已信任设备 (Ed25519 公钥固定)", "Trusted Devices (Ed25519 Pinned)"))
                            .size(15.0)
                            .strong(),
                    );
                    ui.add_space(6.0);
                    let mut revoke_id = None;
                    if self.store.config.security.trusted_devices.is_empty() {
                        ui.label(
                            RichText::new(tr(zh, "暂无已信任设备。", "No trusted devices yet."))
                                .color(pal.text_secondary),
                        );
                    } else {
                        for td in &self.store.config.security.trusted_devices {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&td.name).strong());
                                ui.label(
                                    RichText::new(format!("ID {} · {}", td.device_id, td.fingerprint))
                                        .monospace()
                                        .size(11.0)
                                        .color(pal.text_secondary),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.small_button(tr(zh, "撤销", "Revoke")).clicked() {
                                        revoke_id = Some(td.device_id.clone());
                                    }
                                });
                            });
                        }
                    }
                    if let Some(id) = revoke_id {
                        self.store.config.security.trusted_devices.retain(|d| d.device_id != id);
                        dirty = true;
                    }
                });

                ui.add_space(12.0);
                card_frame(pal).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(tr(zh, "安全审计日志", "Connection Audit Log"))
                                .size(15.0)
                                .strong(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if !self.store.config.audit_log.is_empty()
                                && ui.small_button(tr(zh, "清空", "Clear")).clicked()
                            {
                                self.store.config.audit_log.clear();
                                dirty = true;
                            }
                        });
                    });
                    ui.add_space(6.0);
                    if self.store.config.audit_log.is_empty() {
                        ui.label(
                            RichText::new(tr(zh, "暂无审计记录。", "No audit events recorded yet."))
                                .color(pal.text_secondary),
                        );
                    } else {
                        for entry in self.store.config.audit_log.iter().take(10) {
                            ui.horizontal(|ui| {
                                pill_badge(ui, &entry.event, pal.accent, pal.accent_soft);
                                ui.label(RichText::new(&entry.peer_name).strong());
                                ui.label(
                                    RichText::new(format!("({}) · {}", entry.peer_id, entry.detail))
                                        .size(11.5)
                                        .color(pal.text_secondary),
                                );
                            });
                        }
                    }
                });
            }
            SettingsTab::Display => {
                card_frame(pal).show(ui, |ui| {
                    ui.label(RichText::new(tr(zh, "画面质量、编解码与键位", "Display, Codec & Input")).size(15.0).strong());
                    ui.add_space(10.0);
                    let disp = &mut self.store.config.display;
                    egui::Grid::new("settings-disp-grid")
                        .num_columns(2)
                        .spacing([20.0, 10.0])
                        .show(ui, |ui| {
                            ui.label(tr(zh, "默认画质档位", "Default Quality"));
                            egui::ComboBox::from_id_salt("set-def-qual")
                                .selected_text(if zh { disp.default_quality.label_zh() } else { disp.default_quality.label_en() })
                                .show_ui(ui, |ui| {
                                    for q in QualityPreset::ALL {
                                        dirty |= ui
                                            .selectable_value(
                                                &mut disp.default_quality,
                                                q,
                                                if zh { q.label_zh() } else { q.label_en() },
                                            )
                                            .changed();
                                    }
                                });
                            ui.end_row();

                            ui.label(tr(zh, "首选编码器", "Preferred Codec"));
                            ui.horizontal(|ui| {
                                dirty |= ui.selectable_value(&mut disp.preferred_codec, CodecPreference::Auto, tr(zh, "自动", "Auto")).changed();
                                dirty |= ui.selectable_value(&mut disp.preferred_codec, CodecPreference::TileLz4, "TaroTile 4:4:4").changed();
                                dirty |= ui.selectable_value(&mut disp.preferred_codec, CodecPreference::H264, "H.264 HW").changed();
                            });
                            ui.end_row();

                            ui.label(tr(zh, "帧率上限", "Max FPS"));
                            ui.horizontal(|ui| {
                                for fps in [30u32, 60, 120] {
                                    dirty |= ui.selectable_value(&mut disp.max_fps, fps, format!("{fps} fps")).changed();
                                }
                            });
                            ui.end_row();

                            ui.label(tr(zh, "跨平台修饰键映射", "Cross-OS Modifiers"));
                            ui.horizontal(|ui| {
                                dirty |= ui.selectable_value(&mut disp.modifier_mode, ModifierMode::Command, tr(zh, "智能映射 (⌘ ↔ Ctrl)", "Smart Command (⌘ ↔ Ctrl)")).changed();
                                dirty |= ui.selectable_value(&mut disp.modifier_mode, ModifierMode::Physical, tr(zh, "物理键位", "Physical")).changed();
                            });
                            ui.end_row();
                        });
            ui.add_space(8.0);
                    dirty |= ui.checkbox(&mut disp.adaptive_resolution, tr(zh, "弱网分辨率优先自适应降档", "Resolution-first adaptive fallback on weak networks")).changed();
                    dirty |= ui.checkbox(&mut disp.fullscreen_shortcuts, tr(zh, "全屏捕获系统快捷键（Ctrl+Alt+Shift+Esc 退出）", "Capture OS shortcuts in fullscreen (Ctrl+Alt+Shift+Esc escape hatch)")).changed();
                    dirty |= ui.checkbox(&mut disp.sync_cursor_shape, tr(zh, "同步远程鼠标指针形态（零延迟本地光标）", "Sync remote cursor shape locally")).changed();
                    dirty |= ui.checkbox(&mut disp.show_hud_by_default, tr(zh, "默认显示性能遥测覆盖层 (FPS/延迟/链路)", "Show live telemetry HUD overlay by default")).changed();
                });
            }
            SettingsTab::Network => {
                // Card 1: Native TaroBird Relay (mTLS Reverse Tunnel + SNI Passthrough)
                let tb_snap = self.cached_host_snapshot.tarobird_relay.clone();
                card_frame(pal).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(tr(
                                zh,
                                "TaroBird Relay 远程中转（原生 mTLS 兼容）",
                                "TaroBird Relay (Native mTLS Reverse Tunnel)",
                            ))
                            .size(15.0)
                            .strong(),
                        );
                        if tb_snap.connected {
                            pill_badge(
                                ui,
                                &format!(
                                    "{} · Pool {}/{}",
                                    tb_snap.negotiated_alpn.as_deref().unwrap_or("v4"),
                                    tb_snap.standby_pool_count,
                                    tb_snap.standby_max_idle
                                ),
                                pal.success,
                                pal.success_soft,
                            );
                        } else if self.store.config.network.tarobird_relay.enabled {
                            pill_badge(
                                ui,
                                tr(zh, "未连接 / 重试中", "Connecting / Offline"),
                                pal.warning,
                                pal.warning_soft,
                            );
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button(tr(zh, "重连中转", "Reconnect")).clicked() {
                                let _g = self.rt.enter();
                                self.host.restart_relays();
                                self.set_toast(tr(zh, "正在重连中转服务器…", "Reconnecting relays…"));
                            }
                        });
                    });
                    ui.label(
                        RichText::new(tr(
                            zh,
                            "直接接入你已部署在 VPS 上的 cloveric/tarobird-relay（外层 mTLS 双向认证，内层端到端 TLS 1.3，中转不解密）。",
                            "Connect directly to your existing cloveric/tarobird-relay VPS (outer mTLS control-v4/pool-v1/data-v1, inner E2E TLS 1.3 passthrough).",
                        ))
                        .size(12.0)
                        .color(pal.text_secondary),
                    );
                    ui.add_space(10.0);

                    let tb = &mut self.store.config.network.tarobird_relay;
                    dirty |= ui
                        .checkbox(
                            &mut tb.enabled,
                            tr(zh, "启用 TaroBird Relay 远程接入通道", "Enable TaroBird Relay reverse tunnel"),
                        )
                        .changed();
                    ui.add_space(6.0);
                    egui::Grid::new("settings-tarobird-relay-grid")
                        .num_columns(2)
                        .spacing([20.0, 8.0])
                        .show(ui, |ui| {
                            ui.label(tr(zh, "中转服务器地址 (Host)", "Relay Host"));
                            dirty |= ui
                                .add_sized(
                                    [300.0, 26.0],
                                    egui::TextEdit::singleline(&mut tb.host)
                                        .hint_text("relay.example.com"),
                                )
                                .changed();
                            ui.end_row();

                            ui.label(tr(zh, "隧道端口 / 公网端口", "Tunnel Port / Public Port"));
                            ui.horizontal(|ui| {
                                ui.label("mTLS:");
                                dirty |= ui
                                    .add(egui::DragValue::new(&mut tb.tunnel_port).range(1..=65535))
                                    .changed();
                                ui.add_space(12.0);
                                ui.label("Public TLS:");
                                dirty |= ui
                                    .add(egui::DragValue::new(&mut tb.public_port).range(1..=65535))
                                    .changed();
                            });
                            ui.end_row();

                            ui.label(tr(zh, "TLS SNI (serverName)", "TLS SNI (serverName)"));
                            dirty |= ui
                                .add_sized(
                                    [300.0, 26.0],
                                    egui::TextEdit::singleline(&mut tb.server_name)
                                        .hint_text("relay.example.com (leave blank = Host)"),
                                )
                                .changed();
                            ui.end_row();

                            ui.label(tr(zh, "隧道 CA 证书 (ca.pem)", "Tunnel CA (ca.pem)"));
                            dirty |= ui
                                .add_sized(
                                    [300.0, 26.0],
                                    egui::TextEdit::singleline(&mut tb.ca_cert_path)
                                        .hint_text("/etc/tarocub-relay/ca.pem"),
                                )
                                .changed();
                            ui.end_row();

                            ui.label(tr(zh, "客户端证书 (client.pem)", "Client Cert (client.pem)"));
                            dirty |= ui
                                .add_sized(
                                    [300.0, 26.0],
                                    egui::TextEdit::singleline(&mut tb.client_cert_path)
                                        .hint_text("/path/to/client.pem"),
                                )
                                .changed();
                            ui.end_row();

                            ui.label(tr(zh, "客户端私钥 (client.key)", "Client Key (client.key)"));
                            dirty |= ui
                                .add_sized(
                                    [300.0, 26.0],
                                    egui::TextEdit::singleline(&mut tb.client_key_path)
                                        .hint_text("/path/to/client.key"),
                                )
                                .changed();
                            ui.end_row();
                        });

                    ui.add_space(6.0);
                    dirty |= ui
                        .checkbox(
                            &mut tb.enable_screen_udp,
                            tr(
                                zh,
                                "协商 screenUdp（STUN/TURN UDP 屏幕加速通道）",
                                "Negotiate screenUdp (STUN/TURN UDP screen relay channel)",
                            ),
                        )
                        .changed();

                    if !tb.client_cert_path.trim().is_empty()
                        && let Ok(fp) = pem_cert_fingerprint256(tb.client_cert_path.trim())
                    {
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new("clientFingerprint256:")
                                    .size(11.5)
                                    .strong()
                                    .color(pal.text_secondary),
                            );
                            ui.label(RichText::new(&fp).monospace().size(11.0));
                            if ui.small_button(tr(zh, "复制指纹", "Copy")).clicked() {
                                ctx.copy_text(fp);
                                self.set_toast(tr(
                                    zh,
                                    "已复制 clientFingerprint256（可粘贴到 relay.json）",
                                    "Copied clientFingerprint256 for relay.json",
                                ));
                            }
                        });
                    }
                    if let Some(err) = &tb_snap.last_error {
                        ui.add_space(4.0);
                        ui.label(RichText::new(format!("Relay status: {err}")).color(pal.warning).size(11.5));
                    }
                });

                ui.add_space(12.0);
                // Card 2: Direct QUIC + Zero-Config TaroDesk Rendezvous Relay
                card_frame(pal).show(ui, |ui| {
                    ui.label(
                        RichText::new(tr(
                            zh,
                            "直连 QUIC 与 TaroDesk 设备 ID 零配置中转",
                            "Direct QUIC & Zero-Config TaroDesk Relay",
                        ))
                        .size(15.0)
                        .strong(),
                    );
                    ui.add_space(10.0);
                    let net = &mut self.store.config.network;
                    egui::Grid::new("settings-net-grid")
                        .num_columns(2)
                        .spacing([20.0, 10.0])
                        .show(ui, |ui| {
                            ui.label(tr(zh, "QUIC 监听端口 (UDP)", "QUIC Listen Port (UDP)"));
                            dirty |= ui.add(egui::DragValue::new(&mut net.listen_port).range(1024..=65535)).changed();
                            ui.end_row();

                            ui.label(tr(zh, "局域网自动发现", "LAN Auto-Discovery"));
                            dirty |= ui.checkbox(&mut net.lan_discovery, tr(zh, "启用 UDP 局域网广播发现", "Broadcast & listen for nearby TaroDesk peers")).changed();
                            ui.end_row();

                            ui.label(tr(zh, "连接策略", "Transport Mode"));
                            ui.horizontal(|ui| {
                                dirty |= ui.selectable_value(&mut net.transport_mode, TransportMode::Auto, tr(zh, "直连优先（失败自动中转）", "Auto (Direct + Relay Fallback)")).changed();
                                dirty |= ui.selectable_value(&mut net.transport_mode, TransportMode::DirectOnly, tr(zh, "仅直连", "Direct Only")).changed();
                                dirty |= ui.selectable_value(&mut net.transport_mode, TransportMode::RelayOnly, tr(zh, "强制走中转", "Relay Only")).changed();
                            });
                            ui.end_row();

                            ui.label(tr(zh, "TaroDesk 中转服务器", "TaroDesk Relay Server"));
                            dirty |= ui.add_sized([280.0, 28.0], egui::TextEdit::singleline(&mut net.relay_server).hint_text("relay.example.com:7443")).changed();
                            ui.end_row();

                            ui.label(tr(zh, "中转证书指纹固定", "Relay Cert SHA-256 Pin"));
                            dirty |= ui.add_sized([280.0, 28.0], egui::TextEdit::singleline(&mut net.relay_cert_fingerprint).hint_text("AB:CD:...")).changed();
                            ui.end_row();
                        });
                });

                ui.add_space(12.0);
                card_frame(pal).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(tr(zh, "一键网络与能力诊断 (Doctor)", "One-Click Network Diagnostics")).size(15.0).strong());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let running = *self.doctor_running.lock().unwrap();
                            if ui.add_enabled(!running, egui::Button::new(if running { tr(zh, "诊断中…", "Running…") } else { tr(zh, "开始诊断", "Run Diagnostics") })).clicked() {
                                self.trigger_doctor();
                            }
                        });
                    });
                    if let Some(report) = self.doctor_report.lock().unwrap().clone() {
                        ui.add_space(10.0);
                        for chk in &report.checks {
                            ui.horizontal(|ui| {
                                pill_badge(
                                    ui,
                                    if chk.ok { "PASS" } else { "WARN" },
                                    if chk.ok { pal.success } else { pal.warning },
                                    if chk.ok { pal.success_soft } else { pal.warning_soft },
                                );
                                ui.label(RichText::new(&chk.name).strong());
                                ui.label(RichText::new(&chk.summary).color(pal.text_secondary));
                            });
                        }
                    }
                });
            }
            SettingsTab::Mcp => {
                card_frame(pal).show(ui, |ui| {
                    ui.label(RichText::new(tr(zh, "AI 原生控制 (MCP Server) 与命令行", "AI-Native MCP Server & CLI")).size(15.0).strong());
            ui.add_space(8.0);
                    dirty |= ui.checkbox(&mut self.store.config.security.mcp_enabled, tr(zh, "允许 AI Agent 通过 MCP 控制已授权设备", "Enable built-in MCP server for Claude Code / Codex / Antigravity")).changed();
                    ui.add_space(10.0);
                    let snippet = serde_json::json!({
                        "mcpServers": {
                            "tarodesk": {
                                "command": "tarodesk",
                                "args": ["mcp"]
                            }
                        }
                    })
                    .to_string();
                    ui.label(RichText::new(tr(zh, "Claude Code / Codex / Antigravity MCP 配置：", "MCP Client Configuration:")).strong());
                    ui.code(&snippet);
                    ui.add_space(10.0);
                    ui.label(RichText::new(tr(zh, "常用 CLI 命令：", "CLI Commands:")).strong());
                    ui.code("tarodesk host --port 47820\ntarodesk connect 192.168.1.20:47820 --code 123456\ntarodesk doctor\ntarodesk mcp\ntarodesk-relay --listen 0.0.0.0:7443 --udp-listen 0.0.0.0:7443");
                });
            }
            SettingsTab::About => {
                card_frame(pal).show(ui, |ui| {
                    ui.label(RichText::new(format!("TaroDesk v{}", env!("CARGO_PKG_VERSION"))).size(18.0).strong());
                    ui.add_space(6.0);
                    ui.label(tr(
                        zh,
                        "纯 Rust 独立开源远程桌面，核心协议、跨平台键鼠注入、防抢占监控、质量档位、遥测与自建中转引擎均提炼自 TaroBird 项目。",
                        "Pure-Rust standalone open-source remote desktop extracted from TaroBird's remote control, native input, takeover guard, adaptive quality, telemetry, and relay engines.",
                    ));
            ui.add_space(8.0);
                    ui.label("License: AGPL-3.0-only  ·  Repository: https://github.com/cloveric/tarodesk".to_string());
                    ui.label(format!("Config file: {}", self.store.path().display()));
                    ui.label(format!("Ed25519 Fingerprint: {}", self.store.identity.fingerprint));
                    ui.add_space(10.0);
                    if ui.button(tr(zh, "复制脱敏诊断报告", "Copy Redacted Diagnostic Report")).clicked() {
                        let snap = &self.cached_host_snapshot;
                        let report = serde_json::json!({
                            "version": env!("CARGO_PKG_VERSION"),
                            "platform": snap.permissions.platform.display_name(),
                            "device_id": self.store.identity.formatted_id(),
                            "permissions": snap.permissions,
                            "displays": snap.displays.len(),
                            "codecs": tarodesk_codec::supported_codecs(),
                            "tarobird_relay_connected": snap.tarobird_relay.connected,
                            "tarobird_relay_alpn": snap.tarobird_relay.negotiated_alpn,
                            "tarodesk_relay_connected": snap.relay_connected,
                            "lan_ips": snap.network.lan_ips.len(),
                            "tailscale": snap.network.tailscale_ip.is_some(),
                        });
                        if let Ok(text) = serde_json::to_string_pretty(&report) {
                            ctx.copy_text(text);
                            self.set_toast(tr(zh, "已复制诊断报告到剪贴板", "Diagnostic report copied to clipboard"));
                        }
                    }
                });
            }
        });

        if dirty {
            self.persist_config();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_desktop_canvas(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    sess_ui: &mut SessionUi,
    snap: &tarodesk_core::SessionViewState,
    pal: Palette,
    zh: bool,
    modifier_mode: ModifierMode,
    sync_cursor: bool,
) {
    let avail = ui.available_size();
    let canvas_size = Vec2::new(avail.x.max(320.0), (avail.y - 36.0).max(200.0));
    let (frame_rect, resp) = ui.allocate_exact_size(canvas_size, egui::Sense::click_and_drag());

    ui.painter().rect_filled(
        frame_rect,
        CornerRadius::same(8),
        Color32::from_rgb(8, 11, 17),
    );

    let mut image_rect = frame_rect;
    if let Some(tex) = &sess_ui.texture {
        let tex_size = tex.size_vec2();
        let draw_size = if sess_ui.fit_to_window {
            let scale = (frame_rect.width() / tex_size.x).min(frame_rect.height() / tex_size.y);
            tex_size * scale
        } else {
            tex_size
        };
        image_rect = egui::Rect::from_center_size(frame_rect.center(), draw_size);
        ui.painter().image(
            tex.id(),
            image_rect,
            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            Color32::WHITE,
        );
    } else {
        let status_msg = match &snap.status {
            SessionStateKind::Connecting => tr(
                zh,
                "正在建立 QUIC 加密连接…",
                "Establishing QUIC TLS 1.3 session…",
            ),
            SessionStateKind::WaitingApproval(m) => m.as_str(),
            SessionStateKind::Connected => tr(
                zh,
                "已连接，正在接收第一帧画面…",
                "Connected · awaiting first frame…",
            ),
            SessionStateKind::Disconnected(r) => r.as_str(),
            SessionStateKind::Error(e) => e.as_str(),
        };
        ui.painter().text(
            frame_rect.center(),
            egui::Align2::CENTER_CENTER,
            status_msg,
            egui::FontId::proportional(15.0),
            pal.text_secondary,
        );
    }

    // Apply synced remote cursor shape when hovering over active desktop
    if sync_cursor && resp.hovered() && snap.controlling {
        ctx.set_cursor_icon(cursor_shape_to_egui(snap.cursor_shape));
    }

    // Forward mouse / wheel / keyboard / copy-cut-paste input when controlling
    if snap.controlling && image_rect.width() > 1.0 && image_rect.height() > 1.0 {
        let to_norm = |pos: egui::Pos2| -> Option<(f64, f64)> {
            if !image_rect.contains(pos) {
                return None;
            }
            let nx = ((pos.x - image_rect.left()) / image_rect.width()).clamp(0.0, 1.0) as f64;
            let ny = ((pos.y - image_rect.top()) / image_rect.height()).clamp(0.0, 1.0) as f64;
            Some((nx, ny))
        };
        let to_norm_clamped = |pos: egui::Pos2| -> (f64, f64) {
            let nx = ((pos.x - image_rect.left()) / image_rect.width()).clamp(0.0, 1.0) as f64;
            let ny = ((pos.y - image_rect.top()) / image_rect.height()).clamp(0.0, 1.0) as f64;
            (nx, ny)
        };

        let target_os = snap
            .capabilities
            .as_ref()
            .map(|c| c.platform)
            .unwrap_or(TargetPlatform::Macos);

        let release_held_inputs = |sess_ui: &mut SessionUi| {
            let prev = sess_ui.last_sent_mods;
            for (held, raw_code) in [
                (prev.0, KeyCode::ControlLeft),
                (prev.1, KeyCode::AltLeft),
                (prev.2, KeyCode::ShiftLeft),
                (prev.3, KeyCode::MetaLeft),
            ] {
                if held {
                    let mapped = raw_code.map_for_target(
                        ControllerPlatform::current(),
                        target_os,
                        modifier_mode,
                    );
                    sess_ui.session.send_input(InputEvent::Key {
                        code: mapped,
                        down: false,
                        repeat: false,
                    });
                }
            }
            sess_ui.last_sent_mods = (false, false, false, false);
            for btn in sess_ui.dragging_buttons.drain(..) {
                sess_ui.session.send_input(InputEvent::MouseButton {
                    nx: 0.5,
                    ny: 0.5,
                    button: btn,
                    down: false,
                    clicks: 1,
                });
            }
        };

        ctx.input(|input| {
            // Release stuck modifiers & mouse buttons immediately on window focus loss!
            if sess_ui.was_focused && !input.focused {
                release_held_inputs(sess_ui);
            }
            sess_ui.was_focused = input.focused;

            // Pointer move (also continue reporting while dragging even near canvas edges)
            if (resp.hovered() || !sess_ui.dragging_buttons.is_empty())
                && let Some(pos) = input.pointer.latest_pos()
                && input.pointer.delta() != Vec2::ZERO
            {
                let norm = if !sess_ui.dragging_buttons.is_empty() {
                    Some(to_norm_clamped(pos))
                } else {
                    to_norm(pos)
                };
                if let Some((nx, ny)) = norm {
                    sess_ui.session.send_input(InputEvent::MouseMove { nx, ny });
                }
            }

            // Mouse buttons, raw wheel, Copy/Cut/Paste, and Keyboard events
            for ev in &input.events {
                match ev {
                    egui::Event::MouseWheel { unit, delta, .. } if resp.hovered() => {
                        if let Some(pos) = input.pointer.hover_pos()
                            && let Some((nx, ny)) = to_norm(pos)
                        {
                            let scale = match unit {
                                egui::MouseWheelUnit::Point => 1.0,
                                egui::MouseWheelUnit::Line => 36.0,
                                egui::MouseWheelUnit::Page => 240.0,
                            };
                            let dx = -(delta.x * scale) as f64;
                            let dy = -(delta.y * scale) as f64;
                            if dx.abs() > 0.1 || dy.abs() > 0.1 {
                                sess_ui.session.send_input(InputEvent::MouseWheel {
                                    nx,
                                    ny,
                                    dx,
                                    dy,
                                });
                            }
                        }
                    }
                    egui::Event::PointerButton {
                        pos,
                        button,
                        pressed,
                        ..
                    } => {
                        let btn = match button {
                            egui::PointerButton::Primary => MouseButton::Left,
                            egui::PointerButton::Secondary => MouseButton::Right,
                            egui::PointerButton::Middle => MouseButton::Middle,
                            _ => continue,
                        };
                        if *pressed {
                            if let Some((nx, ny)) = to_norm(*pos) {
                                let now = std::time::Instant::now();
                                let clicks = match sess_ui.last_click {
                                    Some((prev_btn, prev_t, prev_pos, prev_cnt))
                                        if prev_btn == btn
                                            && now.duration_since(prev_t)
                                                <= std::time::Duration::from_millis(450)
                                            && prev_pos.distance(*pos) <= 6.0 =>
                                    {
                                        (prev_cnt % 3) + 1
                                    }
                                    _ => 1,
                                };
                                sess_ui.last_click = Some((btn, now, *pos, clicks));
                                if !sess_ui.dragging_buttons.contains(&btn) {
                                    sess_ui.dragging_buttons.push(btn);
                                }
                                sess_ui.session.send_input(InputEvent::MouseButton {
                                    nx,
                                    ny,
                                    button: btn,
                                    down: true,
                                    clicks,
                                });
                            }
                        } else if let Some((nx, ny)) = to_norm(*pos).or_else(|| {
                            sess_ui
                                .dragging_buttons
                                .contains(&btn)
                                .then(|| to_norm_clamped(*pos))
                        }) {
                            let clicks = sess_ui
                                .last_click
                                .filter(|(b, _, _, _)| *b == btn)
                                .map(|(_, _, _, c)| c)
                                .unwrap_or(1);
                            sess_ui.dragging_buttons.retain(|b| *b != btn);
                            sess_ui.session.send_input(InputEvent::MouseButton {
                                nx,
                                ny,
                                button: btn,
                                down: false,
                                clicks,
                            });
                        }
                    }
                    // egui intercepts Cmd/Ctrl + C/X/V into semantic Copy/Cut/Paste events
                    // instead of Event::Key — forward them directly as mapped remote shortcuts!
                    egui::Event::Copy if resp.hovered() => {
                        let mod_key = if target_os == TargetPlatform::Macos {
                            KeyCode::MetaLeft
                        } else {
                            KeyCode::ControlLeft
                        };
                        sess_ui.session.send_input(InputEvent::Shortcut {
                            codes: vec![mod_key, KeyCode::KeyC],
                        });
                    }
                    egui::Event::Cut if resp.hovered() => {
                        let mod_key = if target_os == TargetPlatform::Macos {
                            KeyCode::MetaLeft
                        } else {
                            KeyCode::ControlLeft
                        };
                        sess_ui.session.send_input(InputEvent::Shortcut {
                            codes: vec![mod_key, KeyCode::KeyX],
                        });
                    }
                    egui::Event::Paste(_) if resp.hovered() => {
                        let mod_key = if target_os == TargetPlatform::Macos {
                            KeyCode::MetaLeft
                        } else {
                            KeyCode::ControlLeft
                        };
                        sess_ui.session.send_input(InputEvent::Shortcut {
                            codes: vec![mod_key, KeyCode::KeyV],
                        });
                    }
                    egui::Event::Key {
                        key,
                        pressed,
                        repeat,
                        modifiers,
                        ..
                    } if resp.hovered() => {
                        // Sync modifier key state changes cleanly (use mac_cmd only for Meta so Windows/Linux Ctrl isn't doubled!)
                        let cur_mods = (
                            modifiers.ctrl,
                            modifiers.alt,
                            modifiers.shift,
                            modifiers.mac_cmd,
                        );
                        let prev = sess_ui.last_sent_mods;
                        for (c_flag, p_flag, raw_code) in [
                            (cur_mods.0, prev.0, KeyCode::ControlLeft),
                            (cur_mods.1, prev.1, KeyCode::AltLeft),
                            (cur_mods.2, prev.2, KeyCode::ShiftLeft),
                            (cur_mods.3, prev.3, KeyCode::MetaLeft),
                        ] {
                            if c_flag != p_flag {
                                let mapped = raw_code.map_for_target(
                                    ControllerPlatform::current(),
                                    target_os,
                                    modifier_mode,
                                );
                                sess_ui.session.send_input(InputEvent::Key {
                                    code: mapped,
                                    down: c_flag,
                                    repeat: false,
                                });
                            }
                        }
                        sess_ui.last_sent_mods = cur_mods;

                        if let Some(code) = egui_key_to_code(*key) {
                            let mapped = code.map_for_target(
                                ControllerPlatform::current(),
                                target_os,
                                modifier_mode,
                            );
                            sess_ui.session.send_input(InputEvent::Key {
                                code: mapped,
                                down: *pressed,
                                repeat: *repeat,
                            });
                        }
                    }
                    _ => {}
                }
            }
        });
    }

    // Live TaroBird Telemetry HUD Overlay (top-right inside canvas)
    if sess_ui.show_hud {
        let m = &snap.metrics;
        let hud_rect = egui::Rect::from_min_size(
            egui::pos2(frame_rect.right() - 256.0, frame_rect.top() + 12.0),
            Vec2::new(244.0, 118.0),
        );
        ui.painter().rect_filled(
            hud_rect,
            CornerRadius::same(8),
            Color32::from_rgba_unmultiplied(11, 15, 24, 215),
        );
        ui.painter().rect_stroke(
            hud_rect,
            CornerRadius::same(8),
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(80, 100, 130, 140)),
            egui::StrokeKind::Inside,
        );
        let lat_str = match (m.latency_ms, m.p95_latency_ms) {
            (Some(l), Some(p95)) => format!("{l} ms (p95 {p95})"),
            (Some(l), None) => format!("{l} ms"),
            _ => "—".into(),
        };
        let lines = [
            format!("FPS: {} fps   RTT: {} ms", m.fps, m.rtt_ms.unwrap_or(0)),
            format!("E2E: {lat_str}"),
            format!(
                "{} · {}×{}",
                format_bitrate(m.bitrate_kbps),
                m.width,
                m.height
            ),
            format!(
                "Codec: {}",
                m.codec.map(|c| c.display_name()).unwrap_or("—")
            ),
            format!("Drop/Skip: {} / {}", m.dropped_frames, m.skipped_frames),
        ];
        for (i, line) in lines.iter().enumerate() {
            ui.painter().text(
                egui::pos2(
                    hud_rect.left() + 10.0,
                    hud_rect.top() + 12.0 + i as f32 * 19.0,
                ),
                egui::Align2::LEFT_TOP,
                line,
                egui::FontId::monospace(11.5),
                Color32::from_rgb(226, 232, 240),
            );
        }
    }

    // Bottom Unicode Text / IME Injector Strip (great for Chinese IME input across OSes!)
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(tr(zh, "输入文字（支持中文/IME）：", "Send Unicode text:"))
                .size(12.0)
                .color(pal.text_secondary),
        );
        let edit = ui.add_sized(
            [(ui.available_width() - 90.0).max(160.0), 26.0],
            egui::TextEdit::singleline(&mut sess_ui.text_send_buf),
        );
        let send = ui.button(tr(zh, "发送", "Send")).clicked()
            || (edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
        if send && !sess_ui.text_send_buf.is_empty() {
            let text = std::mem::take(&mut sess_ui.text_send_buf);
            sess_ui.session.send_input(InputEvent::Text { text });
        }
    });
}

fn render_file_browser(
    ui: &mut egui::Ui,
    sess_ui: &mut SessionUi,
    snap: &tarodesk_core::SessionViewState,
    pal: Palette,
    zh: bool,
) {
    ui.columns(2, |cols| {
        // LOCAL PANE
        card_frame(pal).show(&mut cols[0], |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(tr(zh, "本地文件", "Local Computer")).strong());
                if ui.small_button("↑").clicked()
                    && let Some(p) = sess_ui.local_dir.parent()
                {
                    sess_ui.local_dir = p.to_path_buf();
                }
            });
            ui.label(
                RichText::new(sess_ui.local_dir.display().to_string())
                    .monospace()
                    .size(11.0)
                    .color(pal.text_secondary),
            );
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("local-files-scroll")
                .max_height(360.0)
                .show(ui, |ui| {
                    let mut entries = Vec::new();
                    if let Ok(rd) = std::fs::read_dir(&sess_ui.local_dir) {
                        for e in rd.flatten() {
                            if let Ok(meta) = e.metadata() {
                                entries.push((
                                    e.file_name().to_string_lossy().into_owned(),
                                    e.path(),
                                    meta.is_dir(),
                                    meta.len(),
                                ));
                            }
                        }
                    }
                    entries.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
                    for (name, path, is_dir, size) in entries {
                        ui.horizontal(|ui| {
                            let icon = if is_dir { "[DIR]" } else { "  ·  " };
                            if ui
                                .add(
                                    egui::Label::new(format!("{icon} {name}"))
                                        .sense(egui::Sense::click()),
                                )
                                .clicked()
                                && is_dir
                            {
                                sess_ui.local_dir = path.clone();
                            }
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if !is_dir && !snap.remote_dir.is_empty() {
                                        if ui.small_button(tr(zh, "上传 →", "Upload →")).clicked()
                                        {
                                            let dest = PathBuf::from(&snap.remote_dir)
                                                .join(&name)
                                                .to_string_lossy()
                                                .into_owned();
                                            sess_ui.session.upload_file(path, dest);
                                        }
                                        ui.label(
                                            RichText::new(format_bytes(size))
                                                .size(11.0)
                                                .color(pal.text_muted),
                                        );
                                    }
                                },
                            );
                        });
                    }
                });
        });

        // REMOTE PANE
        card_frame(pal).show(&mut cols[1], |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(tr(zh, "远程文件", "Remote Host")).strong());
                if ui.small_button("↑").clicked()
                    && let Some(p) = PathBuf::from(&snap.remote_dir).parent()
                {
                    sess_ui
                        .session
                        .list_remote_files(Some(p.to_string_lossy().into_owned()));
                }
                if ui.small_button(tr(zh, "刷新", "Refresh")).clicked() {
                    sess_ui.session.list_remote_files(
                        (!snap.remote_dir.is_empty()).then(|| snap.remote_dir.clone()),
                    );
                }
                ui.add_sized(
                    [110.0, 22.0],
                    egui::TextEdit::singleline(&mut sess_ui.new_folder_name).hint_text(tr(
                        zh,
                        "新文件夹名",
                        "New folder",
                    )),
                );
                if ui.small_button("+").clicked()
                    && !sess_ui.new_folder_name.trim().is_empty()
                    && !snap.remote_dir.is_empty()
                {
                    let target = PathBuf::from(&snap.remote_dir)
                        .join(sess_ui.new_folder_name.trim())
                        .to_string_lossy()
                        .into_owned();
                    sess_ui
                        .session
                        .send(tarodesk_protocol::ControlMessage::File(
                            tarodesk_protocol::FileOp::Mkdir { path: target },
                        ));
                    sess_ui.new_folder_name.clear();
                    sess_ui
                        .session
                        .list_remote_files(Some(snap.remote_dir.clone()));
                }
            });
            ui.label(
                RichText::new(&snap.remote_dir)
                    .monospace()
                    .size(11.0)
                    .color(pal.text_secondary),
            );
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("remote-files-scroll")
                .max_height(360.0)
                .show(ui, |ui| {
                    for entry in &snap.remote_files {
                        ui.horizontal(|ui| {
                            let icon = if entry.is_dir { "[DIR]" } else { "  ·  " };
                            if ui
                                .add(
                                    egui::Label::new(format!("{icon} {}", entry.name))
                                        .sense(egui::Sense::click()),
                                )
                                .clicked()
                                && entry.is_dir
                            {
                                sess_ui.session.list_remote_files(Some(entry.path.clone()));
                            }
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if !entry.is_dir {
                                        if ui.small_button(tr(zh, "← 下载", "← Download")).clicked()
                                        {
                                            let dest = sess_ui.local_dir.join(&entry.name);
                                            sess_ui.session.download_file(entry.path.clone(), dest);
                                        }
                                        ui.label(
                                            RichText::new(format_bytes(entry.size))
                                                .size(11.0)
                                                .color(pal.text_muted),
                                        );
                                    }
                                },
                            );
                        });
                    }
                });
        });
    });

    if !snap.transfers.is_empty() {
        ui.add_space(10.0);
        card_frame(pal).show(ui, |ui| {
            ui.label(RichText::new(tr(zh, "传输队列", "Transfers")).strong());
            for t in snap.transfers.iter().take(5) {
                let pct = if t.total_bytes > 0 {
                    (t.transferred_bytes as f32 / t.total_bytes as f32).clamp(0.0, 1.0)
                } else if t.done {
                    1.0
                } else {
                    0.0
                };
                ui.horizontal(|ui| {
                    ui.label(format!("[{}] {}", t.direction, t.file_name));
                    ui.add(
                        egui::ProgressBar::new(pct)
                            .desired_width(180.0)
                            .show_percentage(),
                    );
                    if t.done {
                        pill_badge(ui, tr(zh, "完成", "Done"), pal.success, pal.success_soft);
                    } else if let Some(err) = &t.error {
                        pill_badge(ui, err, pal.danger, pal.danger_soft);
                    }
                });
            }
        });
    }
}

fn render_remote_terminal(
    ui: &mut egui::Ui,
    sess_ui: &mut SessionUi,
    snap: &tarodesk_core::SessionViewState,
    pal: Palette,
    zh: bool,
) {
    card_frame(pal).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(tr(
                    zh,
                    "远程交互式终端 (PTY)",
                    "Remote Interactive Terminal (PTY)",
                ))
                .strong(),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Ctrl+C").clicked() {
                    sess_ui.session.send_terminal_input("\x03");
                }
                if ui.small_button(tr(zh, "重启终端", "New Shell")).clicked() {
                    sess_ui.session.open_terminal(120, 34);
                }
            });
        });
        ui.add_space(6.0);
        egui::Frame::new()
            .fill(Color32::from_rgb(10, 13, 19))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .max_height((ui.available_height() - 56.0).max(200.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(
                            egui::Label::new(
                                RichText::new(&snap.terminal_output)
                                    .monospace()
                                    .size(12.5)
                                    .color(Color32::from_rgb(209, 250, 229)),
                            )
                            .selectable(true),
                        );
                    });
            });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let resp = ui.add_sized(
                [(ui.available_width() - 80.0).max(200.0), 30.0],
                egui::TextEdit::singleline(&mut sess_ui.terminal_input)
                    .font(egui::TextStyle::Monospace)
                    .hint_text(tr(
                        zh,
                        "输入命令后按回车发送…",
                        "Type command and press Enter…",
                    )),
            );
            let run = ui.button(tr(zh, "执行", "Run")).clicked()
                || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
            if run {
                let mut cmd = std::mem::take(&mut sess_ui.terminal_input);
                cmd.push('\n');
                sess_ui.session.send_terminal_input(&cmd);
                resp.request_focus();
            }
        });
    });
}

pub fn launch_gui(
    rt: Handle,
    store: ConfigStore,
    host: Arc<HostService>,
    trusted_rx: mpsc::UnboundedReceiver<TrustedDevice>,
    initial_connect: Option<ConnectOptions>,
) -> anyhow::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("TaroDesk")
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([880.0, 580.0]),
        ..Default::default()
    };
    eframe::run_native(
        "TaroDesk",
        options,
        Box::new(move |cc| {
            Ok(Box::new(TaroDeskGui::new(
                cc,
                rt,
                store,
                host,
                trusted_rx,
                initial_connect,
            )))
        }),
    )
    .map_err(|e| anyhow::anyhow!("eframe_error: {e}"))
}
