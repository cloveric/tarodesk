//! TaroDesk Host service:
//! - Direct QUIC (TLS 1.3 + BBR) listener for LAN / Tailscale / P2P
//! - Native `cloveric/tarobird-relay` mTLS reverse tunnel (`control-v4` /
//!   `pool-v1` / `data-v1` + End-to-End TLS 1.3 inside the tunnel)
//! - Zero-config `tarodesk-relay` Device ID registration & NAT-traversing
//!   `AttachBridge` End-to-End TLS 1.3 acceptor
//! - Ed25519 + Access Code / Approval / Trusted authentication, live screen
//!   capture + hybrid codec streaming, TaroBird control lease + local-takeover
//!   guard (`Immediate` / `Pause3s` / `Off`), clipboard sync, file server,
//!   audio, and remote PTY.

use crate::config::{
    AccessCodeRotation, AppConfig, LocalTakeoverMode, TrustedDevice, generate_access_code,
};
use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tarodesk_codec::{
    RgbaFrame, VideoEncoder, audio::encode_audio_f32, scaler::scale_rgba, supported_codecs,
};
use tarodesk_platform::clipboard::ClipboardSync;
use tarodesk_platform::terminal::RemoteShell;
use tarodesk_platform::{
    InputInjector, SessionState, SystemPermissions, check_permissions, cursor_shape, list_displays,
    lock_host_screen, now_unix_ms, open_capturer, session_state, takeover_monitor_poll,
    takeover_monitor_start, takeover_monitor_stop,
};
use tarodesk_protocol::quality::{
    LanGuardReport, LanGuardState, RouteMode, adaptive_resolution_ladder, bitrate_budget,
};
use tarodesk_protocol::session::{auth_transcript, derive_device_id, sign_ed25519, verify_ed25519};
use tarodesk_protocol::{
    AccessPermission, AudioFrameHeader, AuthMode, ControlLease, ControlMessage, CursorShape,
    DeviceIdentity, DiscoveryBeacon, DisplayInfo, FileEntry, FileOp, FlightController,
    HostCapabilities, HostEvent, PROTOCOL_VERSION, QualityPreset, RouteKind, ScreenFrameHeader,
    SessionMode, TargetPlatform, TerminalOp, VideoCodec,
};
use tarodesk_transport::{
    ControlSender, LanDiscovery, LocalNetworkInfo, QuicServer, SessionTransport,
    TaroBirdRelayStatus, TaroBirdRelayTunnel, TlsIdentity, accept_e2e_tls, attach_relay_bridge,
    detect_local_network, register_host_on_relay,
};
use tokio::sync::{mpsc, oneshot, watch};
use uuid::Uuid;

const TWENTY_FOUR_HOURS_MS: u64 = 24 * 3600 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    AllowOnce(AccessPermission),
    AllowAndTrust(AccessPermission),
    Deny,
}

#[derive(Debug, Clone)]
pub struct PendingApproval {
    pub request_id: Uuid,
    pub controller: DeviceIdentity,
    pub requested_mode: SessionMode,
    pub remote_addr: String,
    pub requested_at_ms: u64,
}

#[derive(Debug, Clone)]
pub struct ActiveHostSession {
    pub session_id: Uuid,
    pub peer_name: String,
    pub peer_id: String,
    pub remote_addr: String,
    pub route: RouteKind,
    pub permission: AccessPermission,
    pub controlling: bool,
    pub display_name: String,
    pub codec: VideoCodec,
    pub connected_at_ms: u64,
}

#[derive(Debug, Clone)]
pub struct HostSnapshot {
    pub running: bool,
    pub listen_addr: Option<SocketAddr>,
    pub tls_fingerprint: String,
    pub access_code: String,
    pub network: LocalNetworkInfo,
    /// Status of `tarodesk-relay` rendezvous registration (if configured).
    pub relay_connected: bool,
    pub relay_observed_addr: Option<String>,
    /// Live status of native `cloveric/tarobird-relay` mTLS reverse tunnel.
    pub tarobird_relay: TaroBirdRelayStatus,
    pub displays: Vec<DisplayInfo>,
    pub permissions: SystemPermissions,
    pub session_state: SessionState,
    pub active_sessions: Vec<ActiveHostSession>,
    pub pending_approvals: Vec<PendingApproval>,
    pub last_error: Option<String>,
}

#[derive(Default)]
struct AuthRateLimiter {
    per_ip: HashMap<String, (u32, u64)>,
    consecutive_global_fails: u32,
}

impl AuthRateLimiter {
    fn check_allowed(&self, ip: &str, now_ms: u64) -> Option<u64> {
        let &(_, locked_until) = self.per_ip.get(ip)?;
        if now_ms < locked_until {
            Some(locked_until - now_ms)
        } else {
            None
        }
    }

    /// Record a failed credential attempt. Returns `true` when global brute-force
    /// threshold is hit and the temporary access code should be auto-rotated.
    fn record_failure(&mut self, ip: &str, now_ms: u64) -> bool {
        let entry = self.per_ip.entry(ip.to_string()).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        let cooldown_ms = match entry.0 {
            0..=4 => 0,
            5..=6 => 5_000,
            7..=8 => 15_000,
            _ => 60_000,
        };
        if cooldown_ms > 0 {
            entry.1 = now_ms.saturating_add(cooldown_ms);
        }
        self.consecutive_global_fails = self.consecutive_global_fails.saturating_add(1);
        if self.consecutive_global_fails >= 8 {
            self.consecutive_global_fails = 0;
            return true;
        }
        false
    }

    fn record_success(&mut self, ip: &str) {
        self.per_ip.remove(ip);
        self.consecutive_global_fails = 0;
    }
}

fn peer_ip_key(remote_addr: &str) -> String {
    if let Ok(sa) = remote_addr.parse::<SocketAddr>() {
        return sa.ip().to_string();
    }
    remote_addr
        .rsplit_once(':')
        .map(|(h, _)| h.to_string())
        .unwrap_or_else(|| remote_addr.to_string())
}

struct HostInner {
    identity: DeviceIdentity,
    pkcs8: Vec<u8>,
    config: Mutex<AppConfig>,
    access_code: Mutex<(String, u64)>,
    auth_limiter: Mutex<AuthRateLimiter>,
    active_controller_session: Mutex<Option<Uuid>>,
    running: Mutex<bool>,
    listen_addr: Mutex<Option<SocketAddr>>,
    tls_identity: Mutex<Option<TlsIdentity>>,
    tls_fingerprint: Mutex<String>,
    relay_status: Mutex<(bool, Option<String>)>,
    tarobird_status: Mutex<TaroBirdRelayStatus>,
    last_error: Mutex<Option<String>>,
    active_sessions: Mutex<HashMap<Uuid, (ActiveHostSession, watch::Sender<bool>)>>,
    pending_approvals: Mutex<HashMap<Uuid, (PendingApproval, oneshot::Sender<ApprovalDecision>)>>,
    trusted_tx: Mutex<Option<mpsc::UnboundedSender<TrustedDevice>>>,
    allow_synthetic_capture: bool,
}

impl HostInner {
    fn current_access_code(&self) -> String {
        let rotate_24h = self.config.lock().unwrap().security.access_code_rotation
            == AccessCodeRotation::Every24h;
        let mut guard = self.access_code.lock().unwrap();
        let now = now_unix_ms();
        if rotate_24h && now.saturating_sub(guard.1) >= TWENTY_FOUR_HOURS_MS {
            *guard = (generate_access_code(), now);
        }
        guard.0.clone()
    }

    fn rotate_code(&self) -> String {
        let next = generate_access_code();
        *self.access_code.lock().unwrap() = (next.clone(), now_unix_ms());
        next
    }
}

pub struct HostService {
    inner: Arc<HostInner>,
    stop_tx: Mutex<Option<watch::Sender<bool>>>,
    relay_stop_tx: Mutex<Option<watch::Sender<bool>>>,
    discovery: Mutex<Option<LanDiscovery>>,
}

impl HostService {
    pub fn new(
        identity: DeviceIdentity,
        pkcs8: Vec<u8>,
        config: AppConfig,
        allow_synthetic_capture: bool,
    ) -> Self {
        Self {
            inner: Arc::new(HostInner {
                identity,
                pkcs8,
                config: Mutex::new(config),
                access_code: Mutex::new((generate_access_code(), now_unix_ms())),
                auth_limiter: Mutex::new(AuthRateLimiter::default()),
                active_controller_session: Mutex::new(None),
                running: Mutex::new(false),
                listen_addr: Mutex::new(None),
                tls_identity: Mutex::new(None),
                tls_fingerprint: Mutex::new(String::new()),
                relay_status: Mutex::new((false, None)),
                tarobird_status: Mutex::new(TaroBirdRelayStatus::default()),
                last_error: Mutex::new(None),
                active_sessions: Mutex::new(HashMap::new()),
                pending_approvals: Mutex::new(HashMap::new()),
                trusted_tx: Mutex::new(None),
                allow_synthetic_capture,
            }),
            stop_tx: Mutex::new(None),
            relay_stop_tx: Mutex::new(None),
            discovery: Mutex::new(None),
        }
    }

    pub fn set_trusted_device_callback(&self, tx: mpsc::UnboundedSender<TrustedDevice>) {
        *self.inner.trusted_tx.lock().unwrap() = Some(tx);
    }

    pub fn update_config(&self, config: AppConfig) {
        let relay_changed = {
            let old = self.inner.config.lock().unwrap();
            old.network.relay_server != config.network.relay_server
                || old.network.tarobird_relay.enabled != config.network.tarobird_relay.enabled
                || old.network.tarobird_relay.host != config.network.tarobird_relay.host
                || old.network.tarobird_relay.tunnel_port
                    != config.network.tarobird_relay.tunnel_port
                || old.network.tarobird_relay.public_port
                    != config.network.tarobird_relay.public_port
                || old.network.tarobird_relay.server_name
                    != config.network.tarobird_relay.server_name
                || old.network.tarobird_relay.ca_cert_path
                    != config.network.tarobird_relay.ca_cert_path
                || old.network.tarobird_relay.client_cert_path
                    != config.network.tarobird_relay.client_cert_path
                || old.network.tarobird_relay.client_key_path
                    != config.network.tarobird_relay.client_key_path
                || old.network.tarobird_relay.enable_screen_udp
                    != config.network.tarobird_relay.enable_screen_udp
        };
        *self.inner.config.lock().unwrap() = config;
        if relay_changed && *self.inner.running.lock().unwrap() {
            self.restart_relays();
        }
    }

    pub fn access_code(&self) -> String {
        self.inner.current_access_code()
    }

    pub fn set_access_code(&self, code: String) {
        *self.inner.access_code.lock().unwrap() = (code, now_unix_ms());
    }

    pub fn rotate_access_code(&self) -> String {
        self.inner.rotate_code()
    }

    pub fn resolve_approval(&self, request_id: Uuid, decision: ApprovalDecision) {
        if let Some((_, tx)) = self
            .inner
            .pending_approvals
            .lock()
            .unwrap()
            .remove(&request_id)
        {
            let _ = tx.send(decision);
        }
    }

    pub fn kick_session(&self, session_id: Uuid) {
        if let Some((_, stop)) = self
            .inner
            .active_sessions
            .lock()
            .unwrap()
            .remove(&session_id)
        {
            let _ = stop.send(true);
        }
    }

    pub fn kick_all_sessions(&self) {
        let sessions: Vec<_> = self.inner.active_sessions.lock().unwrap().drain().collect();
        for (_, (_, stop)) in sessions {
            let _ = stop.send(true);
        }
    }

    pub fn discovered_peers(&self) -> Vec<tarodesk_transport::DiscoveredPeer> {
        self.discovery
            .lock()
            .unwrap()
            .as_ref()
            .map(|d| d.snapshot())
            .unwrap_or_default()
    }

    pub fn snapshot(&self) -> HostSnapshot {
        let relay = self.inner.relay_status.lock().unwrap().clone();
        let tarobird_relay = self.inner.tarobird_status.lock().unwrap().clone();
        HostSnapshot {
            running: *self.inner.running.lock().unwrap(),
            listen_addr: *self.inner.listen_addr.lock().unwrap(),
            tls_fingerprint: self.inner.tls_fingerprint.lock().unwrap().clone(),
            access_code: self.inner.current_access_code(),
            network: detect_local_network(),
            relay_connected: relay.0,
            relay_observed_addr: relay.1,
            tarobird_relay,
            displays: list_displays(),
            permissions: check_permissions(false),
            session_state: session_state(),
            active_sessions: self
                .inner
                .active_sessions
                .lock()
                .unwrap()
                .values()
                .map(|(s, _)| s.clone())
                .collect(),
            pending_approvals: self
                .inner
                .pending_approvals
                .lock()
                .unwrap()
                .values()
                .map(|(p, _)| p.clone())
                .collect(),
            last_error: self.inner.last_error.lock().unwrap().clone(),
        }
    }

    /// Start LAN discovery regardless of whether hosting is enabled.
    pub fn ensure_discovery_started(&self) {
        let mut guard = self.discovery.lock().unwrap();
        if guard.is_some() {
            return;
        }
        let inner = self.inner.clone();
        let self_id = inner.identity.device_id.clone();
        let discovery = LanDiscovery::start(
            self_id,
            Arc::new(move || {
                let cfg = inner.config.lock().unwrap().clone();
                if !cfg.network.lan_discovery {
                    return None;
                }
                let hosting = *inner.running.lock().unwrap() && cfg.security.host_enabled;
                let port = inner
                    .listen_addr
                    .lock()
                    .unwrap()
                    .map(|a| a.port())
                    .unwrap_or(cfg.network.listen_port);
                Some(DiscoveryBeacon {
                    magic: DiscoveryBeacon::MAGIC.into(),
                    protocol_version: PROTOCOL_VERSION,
                    device_id: inner.identity.device_id.clone(),
                    host_name: cfg.device_name,
                    platform: TargetPlatform::current(),
                    quic_port: port,
                    fingerprint: inner.tls_fingerprint.lock().unwrap().clone(),
                    hosting,
                    display_count: list_displays().len(),
                })
            }),
        );
        *guard = Some(discovery);
    }

    pub fn start(&self, bind_port_override: Option<u16>) -> Result<SocketAddr> {
        self.ensure_discovery_started();
        if *self.inner.running.lock().unwrap()
            && let Some(addr) = *self.inner.listen_addr.lock().unwrap()
        {
            return Ok(addr);
        }
        let cfg = self.inner.config.lock().unwrap().clone();
        let port = bind_port_override.unwrap_or(cfg.network.listen_port);
        let tls = TlsIdentity::generate(&self.inner.identity.device_id)?;
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
        let server = match QuicServer::bind(bind_addr, &tls) {
            Ok(s) => s,
            Err(_) if bind_port_override.is_none() => {
                QuicServer::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0), &tls)?
            }
            Err(e) => {
                *self.inner.last_error.lock().unwrap() = Some(e.to_string());
                return Err(e);
            }
        };
        let actual_addr = server.local_addr();
        *self.inner.listen_addr.lock().unwrap() = Some(actual_addr);
        *self.inner.tls_fingerprint.lock().unwrap() = server.fingerprint().to_string();
        *self.inner.tls_identity.lock().unwrap() = Some(tls);
        *self.inner.running.lock().unwrap() = true;
        *self.inner.last_error.lock().unwrap() = None;

        let (stop_tx, mut stop_rx) = watch::channel(false);
        *self.stop_tx.lock().unwrap() = Some(stop_tx);

        // Spawn direct QUIC accept loop
        let inner = self.inner.clone();
        tokio::spawn(async move {
            tracing::info!("TaroDesk host listening on QUIC {actual_addr}");
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        server.close();
                        break;
                    }
                    incoming = server.accept() => {
                        let Some(inc) = incoming else { break; };
                        let session_inner = inner.clone();
                        tokio::spawn(async move {
                            match inc.await {
                                Ok(conn) => {
                                    let remote = conn.remote_address();
                                    let route = RouteKind::classify_direct_ip(remote.ip());
                                    match conn.open_bi().await {
                                        Ok((ctrl_send, ctrl_recv)) => {
                                            let transport = SessionTransport::from_quic(conn, ctrl_send, ctrl_recv);
                                            if let Err(err) = handle_session(
                                                session_inner,
                                                transport,
                                                remote.to_string(),
                                                route,
                                            )
                                            .await
                                            {
                                                tracing::debug!("host QUIC session ended: {err}");
                                            }
                                        }
                                        Err(err) => tracing::debug!("incoming QUIC control stream failed: {err}"),
                                    }
                                }
                                Err(err) => tracing::debug!("incoming QUIC handshake failed: {err}"),
                            }
                        });
                    }
                }
            }
            *inner.running.lock().unwrap() = false;
        });

        // Start configured relay connectors (TaroBird mTLS Relay &/or TaroDesk Rendezvous Relay)
        self.restart_relays();

        Ok(actual_addr)
    }

    /// Reconnects configured relay tunnels cleanly (called on start & when
    /// relay settings are changed live in the UI).
    pub fn restart_relays(&self) {
        if let Some(old_stop) = self.relay_stop_tx.lock().unwrap().take() {
            let _ = old_stop.send(true);
        }
        *self.inner.relay_status.lock().unwrap() = (false, None);
        *self.inner.tarobird_status.lock().unwrap() = TaroBirdRelayStatus::default();

        if !*self.inner.running.lock().unwrap() {
            return;
        }

        let (relay_stop_tx, _) = watch::channel(false);
        *self.relay_stop_tx.lock().unwrap() = Some(relay_stop_tx.clone());

        let cfg = self.inner.config.lock().unwrap().clone();
        let actual_port = self
            .inner
            .listen_addr
            .lock()
            .unwrap()
            .map(|a| a.port())
            .unwrap_or(cfg.network.listen_port);

        // 1. Native `cloveric/tarobird-relay` mTLS reverse tunnel
        if cfg.network.tarobird_relay.is_configured() {
            let tb_cfg = cfg.network.tarobird_relay.clone();
            let tb_inner = self.inner.clone();
            let mut tb_stop = relay_stop_tx.subscribe();
            tokio::spawn(async move {
                match TaroBirdRelayTunnel::start(tb_cfg.clone()) {
                    Ok((tunnel, mut incoming_rx)) => {
                        let mut status_tick = tokio::time::interval(Duration::from_millis(400));
                        loop {
                            tokio::select! {
                                _ = tb_stop.changed() => {
                                    tunnel.stop();
                                    break;
                                }
                                _ = status_tick.tick() => {
                                    *tb_inner.tarobird_status.lock().unwrap() = tunnel.status();
                                }
                                Some(incoming) = incoming_rx.recv() => {
                                    let sess_inner = tb_inner.clone();
                                    let tls_id = tb_inner.tls_identity.lock().unwrap().clone();
                                    tokio::spawn(async move {
                                        let Some(tls_id) = tls_id else { return; };
                                        let peer_label = incoming
                                            .source_ip
                                            .unwrap_or_else(|| "tarobird-relay".into());
                                        match accept_e2e_tls(incoming.stream, &tls_id).await {
                                            Ok(transport) => {
                                                if let Err(err) = handle_session(
                                                    sess_inner,
                                                    transport,
                                                    peer_label,
                                                    RouteKind::TaroBirdRelay,
                                                )
                                                .await
                                                {
                                                    tracing::debug!("tarobird-relay session ended: {err}");
                                                }
                                            }
                                            Err(err) => {
                                                tracing::debug!("tarobird-relay inner TLS failed: {err}");
                                            }
                                        }
                                    });
                                }
                            }
                        }
                        *tb_inner.tarobird_status.lock().unwrap() = TaroBirdRelayStatus::default();
                    }
                    Err(err) => {
                        tracing::warn!("tarobird-relay config failed: {err}");
                        *tb_inner.tarobird_status.lock().unwrap() = TaroBirdRelayStatus {
                            connected: false,
                            public_uri: tb_cfg.public_connect_uri(),
                            last_error: Some(err.to_string()),
                            ..Default::default()
                        };
                    }
                }
            });
        }

        // 2. Zero-config `tarodesk-relay` Device ID registration + NAT-to-NAT `AttachBridge`
        if !cfg.network.relay_server.trim().is_empty() {
            let relay_addr = cfg.network.relay_server.clone();
            let relay_inner = self.inner.clone();
            let mut relay_stop = relay_stop_tx.subscribe();
            tokio::spawn(async move {
                loop {
                    if *relay_stop.borrow() {
                        break;
                    }
                    let net = detect_local_network();
                    let mut addrs: Vec<String> = net
                        .lan_ips
                        .iter()
                        .map(|ip| format!("{ip}:{actual_port}"))
                        .collect();
                    if let Some(ts) = net.tailscale_ip {
                        addrs.push(format!("{ts}:{actual_port}"));
                    }
                    match register_host_on_relay(
                        &relay_addr,
                        &relay_inner.identity,
                        &relay_inner.pkcs8,
                        addrs,
                    )
                    .await
                    {
                        Ok((mut bridge_rx, bg_handle, reg)) => {
                            *relay_inner.relay_status.lock().unwrap() =
                                (true, Some(reg.observed_addr));
                            loop {
                                tokio::select! {
                                    _ = relay_stop.changed() => {
                                        bg_handle.abort();
                                        *relay_inner.relay_status.lock().unwrap() = (false, None);
                                        return;
                                    }
                                    req = bridge_rx.recv() => {
                                        let Some(req) = req else {
                                            // Control socket dropped; reconnect!
                                            break;
                                        };
                                        let r_addr = relay_addr.clone();
                                        let s_inner = relay_inner.clone();
                                        tokio::spawn(async move {
                                            let Some(tls_id) = s_inner.tls_identity.lock().unwrap().clone() else {
                                                return;
                                            };
                                            match attach_relay_bridge(
                                                &r_addr,
                                                &req.session_token,
                                                "host",
                                            )
                                            .await
                                            {
                                                Ok(tcp) => match accept_e2e_tls(tcp, &tls_id).await {
                                                    Ok(transport) => {
                                                        if let Err(err) = handle_session(
                                                            s_inner,
                                                            transport,
                                                            req.controller_addr,
                                                            RouteKind::TaroDeskRelay,
                                                        )
                                                        .await
                                                        {
                                                            tracing::debug!("tarodesk-relay bridge session ended: {err}");
                                                        }
                                                    }
                                                    Err(err) => tracing::debug!("relay bridge E2E TLS failed: {err}"),
                                                },
                                                Err(err) => tracing::debug!("attach_relay_bridge failed: {err}"),
                                            }
                                        });
                                    }
                                }
                            }
                            bg_handle.abort();
                            *relay_inner.relay_status.lock().unwrap() = (false, None);
                        }
                        Err(err) => {
                            *relay_inner.relay_status.lock().unwrap() = (false, None);
                            tracing::debug!("relay register retry ({relay_addr}): {err}");
                        }
                    }

                    tokio::select! {
                        _ = relay_stop.changed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                    }
                }
                *relay_inner.relay_status.lock().unwrap() = (false, None);
            });
        }
    }

    pub fn stop(&self) {
        self.kick_all_sessions();
        if let Some(tx) = self.relay_stop_tx.lock().unwrap().take() {
            let _ = tx.send(true);
        }
        if let Some(tx) = self.stop_tx.lock().unwrap().take() {
            let _ = tx.send(true);
        }
        *self.inner.running.lock().unwrap() = false;
        *self.inner.relay_status.lock().unwrap() = (false, None);
        *self.inner.tarobird_status.lock().unwrap() = TaroBirdRelayStatus::default();
    }
}

fn negotiate_codec(preferred: Option<VideoCodec>, ctrl_supported: &[VideoCodec]) -> VideoCodec {
    let host_supported = supported_codecs();
    let peer_supported: Vec<VideoCodec> = if ctrl_supported.is_empty() {
        vec![VideoCodec::TileLz4]
    } else {
        ctrl_supported.to_vec()
    };
    if let Some(c) = preferred
        && host_supported.contains(&c)
        && peer_supported.contains(&c)
    {
        return c;
    }
    // Auto mode: prefer the highest-priority codec supported by BOTH peers
    // (VideoToolbox HW H.264 on macOS<->macOS, TaroTile 4:4:4 cross-platform).
    for c in &host_supported {
        if peer_supported.contains(c) {
            return *c;
        }
    }
    VideoCodec::TileLz4
}

async fn deny_and_close(
    ctrl_tx: &mut ControlSender,
    closer: tarodesk_transport::SessionCloser,
    reason: &str,
) {
    let _ = ctrl_tx
        .send_json(&HostEvent::AuthDenied {
            reason: reason.to_string(),
        })
        .await;
    ctrl_tx.flush_before_close().await;
    closer.close();
}

async fn handle_session(
    inner: Arc<HostInner>,
    transport: SessionTransport,
    remote_addr: String,
    route: RouteKind,
) -> Result<()> {
    let SessionTransport {
        mut ctrl_tx,
        mut ctrl_rx,
        media_tx,
        media_rx: _unused_host_media_rx,
        tls_binding,
        closer,
    } = transport;

    // 1. Send fresh ServerChallenge immediately so Controller's Ed25519 signature
    //    is cryptographically bound to THIS host identity, TLS 1.3 channel binding,
    //    fresh nonces, session mode, and trust flag (prevents replay & mode tampering).
    let host_nonce = Uuid::new_v4().to_string();
    ctrl_tx
        .send_json(&HostEvent::ServerChallenge {
            protocol_version: PROTOCOL_VERSION,
            host_device_id: inner.identity.device_id.clone(),
            host_public_key_b64: inner.identity.public_key_b64.clone(),
            host_nonce: host_nonce.clone(),
        })
        .await?;

    let first: ControlMessage =
        tokio::time::timeout(Duration::from_secs(10), ctrl_rx.recv_json()).await??;
    let ControlMessage::Hello {
        protocol_version,
        controller,
        mode,
        auth_mode,
        access_code,
        nonce,
        signature,
        supported_codecs: ctrl_supported_codecs,
        preferred_codec,
        quality,
        max_fps,
        flight_capacity,
        adaptive_resolution,
        request_trust,
    } = first
    else {
        deny_and_close(&mut ctrl_tx, closer, "expected_hello").await;
        return Ok(());
    };

    if protocol_version != PROTOCOL_VERSION {
        deny_and_close(&mut ctrl_tx, closer, "protocol_version_mismatch").await;
        return Ok(());
    }

    // Verify controller.device_id matches deterministic SHA-256 derivation of its Ed25519 key
    if derive_device_id(&controller.public_key_b64).ok().as_deref()
        != Some(controller.device_id.as_str())
    {
        deny_and_close(&mut ctrl_tx, closer, "invalid_device_id").await;
        return Ok(());
    }

    // Verify controller's Ed25519 signature over full TLS-channel-bound transcript
    let client_transcript = auth_transcript(
        "client",
        &inner.identity.public_key_b64,
        &controller.public_key_b64,
        &tls_binding,
        &host_nonce,
        &nonce,
        mode,
        request_trust,
    );
    if !verify_ed25519(&controller.public_key_b64, &client_transcript, &signature) {
        deny_and_close(&mut ctrl_tx, closer, "invalid_identity_signature").await;
        return Ok(());
    }

    let cfg = inner.config.lock().unwrap().clone();
    if !cfg.security.host_enabled {
        deny_and_close(&mut ctrl_tx, closer, "host_sharing_disabled").await;
        return Ok(());
    }

    // Authenticate via TrustedDevice, rate-limited AccessCode/Password, or Interactive Approval
    let granted_perm = authenticate_controller(
        &inner,
        &cfg,
        &controller,
        mode,
        auth_mode,
        access_code.as_deref(),
        &remote_addr,
        request_trust,
        &mut ctrl_tx,
    )
    .await?;

    let Some(granted_permission) = granted_perm else {
        ctrl_tx.flush_before_close().await;
        closer.close();
        return Ok(());
    };

    let displays = list_displays();
    let active_display = displays
        .iter()
        .find(|d| d.is_primary)
        .cloned()
        .unwrap_or_else(|| displays[0].clone());

    let negotiated_codec = negotiate_codec(preferred_codec, &ctrl_supported_codecs);
    let active_quality = quality;
    let active_fps = max_fps.clamp(5, 120);
    let session_id = Uuid::new_v4();

    let (kick_tx, mut kick_rx) = watch::channel(false);
    let active_record = ActiveHostSession {
        session_id,
        peer_name: controller.display_name.clone(),
        peer_id: controller.device_id.clone(),
        remote_addr: remote_addr.clone(),
        route,
        permission: granted_permission,
        controlling: false,
        display_name: active_display.name.clone(),
        codec: negotiated_codec,
        connected_at_ms: now_unix_ms(),
    };
    inner
        .active_sessions
        .lock()
        .unwrap()
        .insert(session_id, (active_record, kick_tx));

    let capabilities = HostCapabilities {
        protocol_version: PROTOCOL_VERSION,
        device_id: inner.identity.device_id.clone(),
        host_name: cfg.device_name.clone(),
        platform: TargetPlatform::current(),
        displays: displays.clone(),
        supported_codecs: supported_codecs(),
        audio_supported: cfg.security.allow_audio,
        file_transfer_supported: cfg.security.allow_file_transfer,
        terminal_supported: cfg.security.allow_terminal,
        privacy_mode_supported: false,
        locked: session_state().locked,
        server_time_ms: now_unix_ms(),
    };

    let encoder_probe = VideoEncoder::new(negotiated_codec, active_quality, active_fps);
    let encoder_impl = encoder_probe.implementation_name().to_string();

    let host_transcript = auth_transcript(
        "host",
        &inner.identity.public_key_b64,
        &controller.public_key_b64,
        &tls_binding,
        &host_nonce,
        &nonce,
        mode,
        request_trust,
    );
    let host_signature = sign_ed25519(&inner.pkcs8, &host_transcript)?;

    ctrl_tx
        .send_json(&HostEvent::Welcome {
            session_id,
            capabilities,
            granted_permission,
            active_display_id: active_display.id.clone(),
            active_codec: negotiated_codec,
            quality: active_quality,
            encoder_impl,
            host_signature,
        })
        .await?;

    // Channel for sending HostEvents safely from multiple tasks
    let (evt_tx, mut evt_rx) = mpsc::unbounded_channel::<HostEvent>();
    let writer_task = tokio::spawn(async move {
        while let Some(ev) = evt_rx.recv().await {
            if ctrl_tx.send_json(&ev).await.is_err() {
                break;
            }
        }
    });

    // Shared stream settings between control loop & video capture task
    struct StreamControl {
        display: DisplayInfo,
        quality: QualityPreset,
        codec: VideoCodec,
        peer_supported_codecs: Vec<VideoCodec>,
        fps: u32,
        adaptive_resolution: bool,
        generation: u32,
        force_key: bool,
        reconfigure: bool,
        flight: FlightController,
        last_keyframe_req_ms: u64,
        last_frame_seq: u32,
        last_frame_at_ms: u64,
    }

    let is_direct = !route.is_relayed();
    let stream_state = Arc::new(Mutex::new(StreamControl {
        display: active_display.clone(),
        quality: active_quality,
        codec: negotiated_codec,
        peer_supported_codecs: ctrl_supported_codecs,
        fps: active_fps,
        adaptive_resolution,
        generation: 1,
        force_key: true,
        reconfigure: true,
        flight: FlightController::new(flight_capacity, active_fps, is_direct, now_unix_ms()),
        last_keyframe_req_ms: 0,
        last_frame_seq: 0,
        last_frame_at_ms: now_unix_ms(),
    }));

    let (video_stop_tx, video_stop_rx) = watch::channel(false);

    // Spawn dedicated OS thread for capture + scale + encode so Tokio async I/O workers
    // NEVER stall on ScreenCaptureKit condvars or CPU encoding (sub-ms input responsiveness!).
    if matches!(mode, SessionMode::Control | SessionMode::ViewOnly) {
        let media_v = media_tx.clone();
        let st_v = stream_state.clone();
        let evt_v = evt_tx.clone();
        let allow_synth = inner.allow_synthetic_capture;
        let rt_handle = tokio::runtime::Handle::current();
        let route_mode = match route {
            RouteKind::QuicLanDirect => RouteMode::Lan,
            RouteKind::QuicTailscaleDirect => RouteMode::Tailscale,
            RouteKind::QuicP2pDirect => RouteMode::P2p,
            _ => RouteMode::Relay,
        };
        let _ = std::thread::Builder::new()
            .name("tarodesk-video-tx".into())
            .spawn(move || {
                let _rt_guard = rt_handle.enter();
                let stop_v = video_stop_rx;
                let mut capturer = None;
                let mut encoder: Option<VideoEncoder> = None;
                // Latest captured frame awaiting flight credit — NEVER dropped on congestion!
                let mut pending_frame: Option<tarodesk_platform::CapturedFrame> = None;
                // Last sent frame kept for instant keyframe re-emission on static desktops.
                let mut last_sent_capture: Option<tarodesk_platform::CapturedFrame> = None;
                let mut seq: u32 = 0;
                let mut last_sent_ms: u64 = 0;
                let mut target_w: u32 = 1280;
                let mut target_h: u32 = 720;
                let mut ladder = adaptive_resolution_ladder(target_w, target_h);
                let mut rung_idx: usize = 0;
                let mut last_rung_change_ms: u64 = 0;
                let mut last_adapt_tick_ms: u64 = now_unix_ms();
                let mut cur_bitrate: u32 = 2_500_000;
                let mut lan_guard = LanGuardState::default();
                let mut interval_sent_bytes: u64 = 0;
                let mut interval_dropped: u32 = 0;
                let mut interval_frames: u32 = 0;

                loop {
                    if *stop_v.borrow() {
                        break;
                    }
                    let (need_reconf, disp, quality, codec, fps, adaptive_res, generation) = {
                        let mut s = st_v.lock().unwrap();
                        let r = s.reconfigure;
                        s.reconfigure = false;
                        (
                            r,
                            s.display.clone(),
                            s.quality,
                            s.codec,
                            s.fps,
                            s.adaptive_resolution,
                            s.generation,
                        )
                    };

                    let budget = bitrate_budget(quality, route_mode);

                    if need_reconf || capturer.is_none() || encoder.is_none() {
                        let base_sz = disp.encode_size(quality.profile());
                        ladder = adaptive_resolution_ladder(base_sz.width, base_sz.height);
                        rung_idx = 0;
                        target_w = ladder[0].width;
                        target_h = ladder[0].height;
                        cur_bitrate = budget.start_kbps * 1000;
                        lan_guard = LanGuardState::default();
                        last_rung_change_ms = now_unix_ms();
                        match open_capturer(&disp, target_w, target_h, fps, allow_synth) {
                            Ok(cap) => {
                                let mut enc = VideoEncoder::new(codec, quality, fps);
                                enc.set_bitrate(cur_bitrate);
                                {
                                    let mut s = st_v.lock().unwrap();
                                    s.flight.reconfigure(generation);
                                    s.flight.set_rate_bytes_per_sec(
                                        ((cur_bitrate / 8) as f64 * 2.0).max(425_000.0),
                                        now_unix_ms(),
                                    );
                                }
                                let _ = evt_v.send(HostEvent::StreamInfo {
                                    stream_generation: generation,
                                    geometry_revision: disp.revision,
                                    display_id: disp.id.clone(),
                                    codec: enc.active_codec(),
                                    width: target_w,
                                    height: target_h,
                                    encoder_impl: format!(
                                        "{} · {}",
                                        enc.implementation_name(),
                                        cap.backend_name()
                                    ),
                                });
                                capturer = Some(cap);
                                encoder = Some(enc);
                                pending_frame = None;
                                last_sent_capture = None;
                                seq = 0;
                            }
                            Err(err) => {
                                let _ = evt_v.send(HostEvent::Notice {
                                    code: "capture_unavailable".into(),
                                    message: format!("Screen capture error: {err}"),
                                });
                                std::thread::sleep(Duration::from_millis(500));
                                continue;
                            }
                        }
                    }

                    let frame_interval_ms = (1000 / fps.clamp(5, 120)) as u64;
                    let loop_start = now_unix_ms();

                    // 1. Capture newest frame into `pending_frame` slot (never discard final static frame!)
                    let captured = {
                        let cap = capturer.as_mut().unwrap();
                        cap.next_frame()
                    };
                    match captured {
                        Ok(Some(raw)) => {
                            pending_frame = Some(raw);
                        }
                        Ok(None) => {}
                        Err(_) => {
                            capturer = None;
                            continue;
                        }
                    }

                    let now_ms = now_unix_ms();

                    // 2. Stale in-flight recovery (1.8s -> 3.6s -> 7.2s) & static keyframe probe
                    {
                        let mut s = st_v.lock().unwrap();
                        if s.flight.reclaim_stale(now_ms) {
                            s.force_key = true;
                        }
                        if pending_frame.is_none()
                            && s.force_key
                            && let Some(mut cached) = last_sent_capture.clone()
                        {
                            cached.capture_ms = now_ms;
                            pending_frame = Some(cached);
                        }
                    }

                    // 3. 1-second Adaptive Bitrate + Resolution-First Ladder (TaroBird LanGuard)
                    if now_ms.saturating_sub(last_adapt_tick_ms) >= 1000 {
                        let dt_secs =
                            (now_ms.saturating_sub(last_adapt_tick_ms) as f64 / 1000.0).max(0.5);
                        let (delivery, oldest) = {
                            let s = st_v.lock().unwrap();
                            (s.flight.delivery_ms(), s.flight.oldest_inflight_ms(now_ms))
                        };
                        let sent_bps = (interval_sent_bytes as f64 * 8.0) / dt_secs;
                        let drop_frac = if interval_frames + interval_dropped > 0 {
                            Some(
                                interval_dropped as f64
                                    / (interval_frames + interval_dropped) as f64,
                            )
                        } else {
                            None
                        };
                        lan_guard = lan_guard.step(
                            LanGuardReport {
                                fraction_lost: drop_frac,
                                round_trip_time_ms: delivery.map(|d| d as f64),
                                sent_bps: Some(sent_bps),
                                resent_bps: None,
                            },
                            budget,
                        );
                        let congested = oldest >= 550
                            || delivery.unwrap_or(0) >= 650
                            || interval_dropped > 0
                            || lan_guard.tripped;
                        let healthy = !congested && oldest < 200 && delivery.unwrap_or(0) <= 180;
                        let min_bps = budget.min_kbps * 1000;
                        let max_bps = if lan_guard.tripped {
                            (budget.max_bitrate / 2).max(min_bps)
                        } else {
                            budget.max_bitrate
                        };

                        if congested {
                            cur_bitrate = ((cur_bitrate as f64 * 0.75) as u32).max(min_bps);
                            if let Some(enc) = encoder.as_mut() {
                                enc.set_bitrate(cur_bitrate);
                            }
                            if adaptive_res
                                && cur_bitrate <= (min_bps as f64 * 1.2) as u32
                                && rung_idx + 1 < ladder.len()
                                && now_ms.saturating_sub(last_rung_change_ms) >= 2_000
                            {
                                rung_idx += 1;
                                target_w = ladder[rung_idx].width;
                                target_h = ladder[rung_idx].height;
                                last_rung_change_ms = now_ms;
                                st_v.lock().unwrap().force_key = true;
                                if let Some(enc) = encoder.as_ref() {
                                    let _ = evt_v.send(HostEvent::StreamInfo {
                                        stream_generation: generation,
                                        geometry_revision: disp.revision,
                                        display_id: disp.id.clone(),
                                        codec: enc.active_codec(),
                                        width: target_w,
                                        height: target_h,
                                        encoder_impl: enc.implementation_name().to_string(),
                                    });
                                }
                            }
                        } else if healthy {
                            cur_bitrate = ((cur_bitrate as f64 * 1.15) as u32).min(max_bps);
                            if let Some(enc) = encoder.as_mut() {
                                enc.set_bitrate(cur_bitrate);
                            }
                            if adaptive_res
                                && rung_idx > 0
                                && now_ms.saturating_sub(last_rung_change_ms) >= 6_000
                            {
                                rung_idx -= 1;
                                target_w = ladder[rung_idx].width;
                                target_h = ladder[rung_idx].height;
                                last_rung_change_ms = now_ms;
                                st_v.lock().unwrap().force_key = true;
                                if let Some(enc) = encoder.as_ref() {
                                    let _ = evt_v.send(HostEvent::StreamInfo {
                                        stream_generation: generation,
                                        geometry_revision: disp.revision,
                                        display_id: disp.id.clone(),
                                        codec: enc.active_codec(),
                                        width: target_w,
                                        height: target_h,
                                        encoder_impl: enc.implementation_name().to_string(),
                                    });
                                }
                            }
                        }
                        interval_sent_bytes = 0;
                        interval_dropped = 0;
                        interval_frames = 0;
                        last_adapt_tick_ms = now_ms;
                    }

                    // 4. Encode & send pending frame as soon as FlightController grants credit
                    if pending_frame.is_some() {
                        let (can_send, force_key) = {
                            let mut s = st_v.lock().unwrap();
                            let fk = s.force_key;
                            let ok = fk || s.flight.can_send(32_768, now_ms);
                            if ok && fk {
                                s.force_key = false;
                            }
                            (ok, fk)
                        };
                        if can_send {
                            let raw = pending_frame.take().unwrap();
                            let rgba_frame = RgbaFrame {
                                width: raw.width,
                                height: raw.height,
                                data: raw.rgba.clone(),
                                capture_ms: raw.capture_ms,
                            };
                            let scaled = scale_rgba(&rgba_frame, target_w, target_h);
                            let enc = encoder.as_mut().unwrap();
                            match enc.encode(&scaled, force_key) {
                                Ok(Some(encoded)) => {
                                    let is_idle_keepalive = encoded.dirty_tiles == 0
                                        && !encoded.key
                                        && now_ms.saturating_sub(last_sent_ms) < 750;
                                    if !is_idle_keepalive {
                                        seq = seq.saturating_add(1).max(1);
                                        let hdr = ScreenFrameHeader {
                                            key: encoded.key,
                                            codec: encoded.codec,
                                            sequence: seq,
                                            geometry_revision: disp.revision,
                                            stream_generation: generation,
                                            capture_ms: raw.capture_ms,
                                            width: encoded.width as u16,
                                            height: encoded.height as u16,
                                            payload_len: encoded.payload.len() as u32,
                                        };
                                        if let Ok(packet) = hdr.encode_packet(&encoded.payload) {
                                            let pkt_len = packet.len();
                                            if media_v.send_video(packet) {
                                                last_sent_ms = now_ms;
                                                last_sent_capture = Some(raw);
                                                interval_sent_bytes += pkt_len as u64;
                                                interval_frames += 1;
                                                let mut s = st_v.lock().unwrap();
                                                s.flight.on_sent(seq, pkt_len, now_ms);
                                                s.last_frame_seq = seq;
                                                s.last_frame_at_ms = now_ms;
                                            } else {
                                                // Transport queue saturated: keep frame pending &
                                                // force IDR on next send so H.264 stays clean!
                                                interval_dropped += 1;
                                                pending_frame = Some(raw);
                                                st_v.lock().unwrap().force_key = true;
                                            }
                                        }
                                    } else {
                                        last_sent_capture = Some(raw);
                                    }
                                }
                                Ok(None) => {
                                    // Async HW encoder buffered frame — keep latest for static recovery
                                    last_sent_capture = Some(raw);
                                }
                                Err(_) => {
                                    st_v.lock().unwrap().force_key = true;
                                }
                            }
                        }
                    }

                    let elapsed = now_unix_ms().saturating_sub(loop_start);
                    let sleep_ms = if pending_frame.is_some() {
                        // A final frame is waiting on ACK credit: wake promptly (5ms)!
                        5
                    } else {
                        frame_interval_ms.saturating_sub(elapsed).max(2)
                    };
                    std::thread::sleep(Duration::from_millis(sleep_ms));
                }
            });
    }

    // Session runtime state: lease, input injector, clipboard, terminals, uploads, audio
    let injector = Arc::new(InputInjector::new());
    let clipboard = Arc::new(ClipboardSync::new());
    let mut active_lease: Option<ControlLease> = None;
    let mut input_paused_until_ms: u64 = 0;
    let mut last_cursor = CursorShape::Default;
    let mut terminals: HashMap<Uuid, Arc<RemoteShell>> = HashMap::new();
    let mut uploads: HashMap<Uuid, PendingUpload> = HashMap::new();
    let mut audio_handle: Option<tarodesk_platform::audio::AudioCaptureHandle> = None;

    let mut housekeep = tokio::time::interval(Duration::from_millis(120));

    loop {
        tokio::select! {
            _ = kick_rx.changed() => {
                let _ = evt_tx.send(HostEvent::SessionEnded { reason: "disconnected_by_host".into() });
                break;
            }
            _ = housekeep.tick() => {
                let now_ms = now_unix_ms();
                let cur_cfg = inner.config.lock().unwrap().clone();

                // Check lease expiry & local human takeover protection (TaroBird signature safety)
                if let Some(lease) = &active_lease {
                    let expired = now_ms > lease.expires_at_ms;
                    let foreign_activity = cur_cfg.security.local_takeover_mode != LocalTakeoverMode::Off && {
                        takeover_monitor_poll().foreign_events > 0
                    };
                    if expired || (foreign_activity && cur_cfg.security.local_takeover_mode == LocalTakeoverMode::Immediate) {
                        let reason = if foreign_activity {
                            "local_takeover"
                        } else {
                            "lease_expired"
                        };
                        let _ = injector.release_all();
                        takeover_monitor_stop();
                        active_lease = None;
                        input_paused_until_ms = 0;
                        release_exclusive_controller(&inner, session_id);
                        if let Some((sess, _)) = inner.active_sessions.lock().unwrap().get_mut(&session_id) {
                            sess.controlling = false;
                        }
                        let _ = evt_tx.send(HostEvent::ControlRevoked { reason: reason.into() });
                    } else if foreign_activity && cur_cfg.security.local_takeover_mode == LocalTakeoverMode::Pause3s {
                        let was_paused = now_ms < input_paused_until_ms;
                        input_paused_until_ms = now_ms + 3_000;
                        let _ = injector.release_all();
                        if !was_paused {
                            let _ = evt_tx.send(HostEvent::Notice {
                                code: "local_takeover_paused".into(),
                                message: "Local keyboard/mouse detected — remote input paused for 3s".into(),
                            });
                        }
                    }
                }

                // Poll cursor shape changes
                let shape = cursor_shape();
                if shape != last_cursor {
                    last_cursor = shape;
                    let _ = evt_tx.send(HostEvent::CursorUpdate { shape });
                }

                // Bidirectional clipboard sync (Control permission ONLY — never leak host clipboard to ViewOnly!)
                if cur_cfg.security.allow_clipboard && granted_permission == AccessPermission::Control
                    && let Some((text, hash)) = clipboard.poll_changed() {
                        let _ = evt_tx.send(HostEvent::ClipboardText { text, hash });
                    }
            }
            msg_res = ctrl_rx.recv_json::<ControlMessage>() => {
                let Ok(msg) = msg_res else { break; };
                match msg {
                    ControlMessage::Ping { client_ms } => {
                        let _ = evt_tx.send(HostEvent::Pong {
                            client_ms,
                            server_ms: now_unix_ms(),
                        });
                    }
                    ControlMessage::FrameAck { stream_generation, frame_sequence, held_ms } => {
                        stream_state.lock().unwrap().flight.on_ack(
                            stream_generation,
                            frame_sequence,
                            held_ms,
                            now_unix_ms(),
                        );
                    }
                    ControlMessage::RequestKeyframe => {
                        let now_ms = now_unix_ms();
                        let mut s = stream_state.lock().unwrap();
                        if now_ms.saturating_sub(s.last_keyframe_req_ms) >= 500 {
                            s.force_key = true;
                            s.last_keyframe_req_ms = now_ms;
                        }
                    }
                    ControlMessage::SelectDisplay { display_id } => {
                        let all = list_displays();
                        if let Some(found) = all.into_iter().find(|d| d.id == display_id) {
                            let mut s = stream_state.lock().unwrap();
                            s.display = found.clone();
                            s.generation = s.generation.saturating_add(1);
                            let next_gen = s.generation;
                            s.flight.reconfigure(next_gen);
                            s.force_key = true;
                            s.reconfigure = true;
                            if let Some((sess, _)) = inner.active_sessions.lock().unwrap().get_mut(&session_id) {
                                sess.display_name = found.name;
                            }
                        }
                    }
                    ControlMessage::SetQuality { quality, codec, max_fps, adaptive_resolution } => {
                        let mut s = stream_state.lock().unwrap();
                        s.quality = quality;
                        s.adaptive_resolution = adaptive_resolution;
                        s.codec = negotiate_codec(codec, &s.peer_supported_codecs);
                        let new_fps = max_fps.clamp(5, 120);
                        s.fps = new_fps;
                        s.flight.set_target_fps(new_fps);
                        s.generation = s.generation.saturating_add(1);
                        let next_gen = s.generation;
                        s.flight.reconfigure(next_gen);
                        s.force_key = true;
                        s.reconfigure = true;
                    }
                    ControlMessage::RequestControl { .. } => {
                        let cur_cfg = inner.config.lock().unwrap().clone();
                        if granted_permission != AccessPermission::Control || !cur_cfg.security.allow_control {
                            let _ = evt_tx.send(HostEvent::ControlRevoked { reason: "control_not_permitted".into() });
                        } else if session_state().locked {
                            let _ = evt_tx.send(HostEvent::ControlRevoked { reason: "screen_locked".into() });
                        } else if !try_acquire_exclusive_controller(&inner, session_id) {
                            let _ = evt_tx.send(HostEvent::ControlRevoked { reason: "control_held_by_another_session".into() });
                        } else {
                            if cur_cfg.security.local_takeover_mode != LocalTakeoverMode::Off {
                                let _ = takeover_monitor_start();
                            }
                            let lease = ControlLease {
                                lease_id: Uuid::new_v4().to_string(),
                                expires_at_ms: now_unix_ms() + tarodesk_protocol::session::CONTROL_LEASE_MS,
                                challenge: Uuid::new_v4().to_string(),
                            };
                            active_lease = Some(lease.clone());
                            input_paused_until_ms = 0;
                            if let Some((sess, _)) = inner.active_sessions.lock().unwrap().get_mut(&session_id) {
                                sess.controlling = true;
                            }
                            let _ = evt_tx.send(HostEvent::ControlGranted { lease });
                        }
                    }
                    ControlMessage::RenewControl { lease_id, challenge, .. } => {
                        if let Some(cur) = &mut active_lease
                            && cur.lease_id == lease_id && cur.challenge == challenge {
                                cur.expires_at_ms = now_unix_ms() + tarodesk_protocol::session::CONTROL_LEASE_MS;
                                cur.challenge = Uuid::new_v4().to_string();
                                let _ = evt_tx.send(HostEvent::ControlGranted { lease: cur.clone() });
                            }
                    }
                    ControlMessage::ReleaseControl => {
                        if active_lease.is_some() {
                            let _ = injector.release_all();
                            takeover_monitor_stop();
                            active_lease = None;
                            input_paused_until_ms = 0;
                            release_exclusive_controller(&inner, session_id);
                        }
                        if let Some((sess, _)) = inner.active_sessions.lock().unwrap().get_mut(&session_id) {
                            sess.controlling = false;
                        }
                        let _ = evt_tx.send(HostEvent::ControlRevoked { reason: "released".into() });
                    }
                    ControlMessage::Input { lease_id, event, .. } => {
                        let now_ms = now_unix_ms();
                        let valid_lease = active_lease
                            .as_ref()
                            .is_some_and(|l| l.lease_id == lease_id && now_ms <= l.expires_at_ms);
                        if valid_lease
                            && now_ms >= input_paused_until_ms
                            && granted_permission == AccessPermission::Control
                        {
                            let disp = stream_state.lock().unwrap().display.clone();
                            let _ = injector.inject(&disp, &event);
                        }
                    }
                    ControlMessage::ClipboardText { text, hash } => {
                        if inner.config.lock().unwrap().security.allow_clipboard
                            && granted_permission == AccessPermission::Control
                        {
                            let _ = clipboard.apply_remote(&text, hash);
                        }
                    }
                    ControlMessage::SetAudio { enabled } => {
                        let allowed = inner.config.lock().unwrap().security.allow_audio
                            && granted_permission == AccessPermission::Control;
                        if !enabled {
                            audio_handle = None;
                            let _ = evt_tx.send(HostEvent::AudioState { active: false, reason: None });
                        } else if !allowed {
                            let _ = evt_tx.send(HostEvent::AudioState {
                                active: false,
                                reason: Some("audio_disabled_on_host".into()),
                            });
                        } else {
                            let (atx, mut arx) = mpsc::channel::<(u32, u16, Vec<f32>)>(32);
                            match tarodesk_platform::audio::start_audio_capture(atx) {
                                Ok(handle) => {
                                    audio_handle = Some(handle);
                                    let _ = evt_tx.send(HostEvent::AudioState { active: true, reason: None });
                                    let media_a = media_tx.clone();
                                    tokio::spawn(async move {
                                        let mut seq = 0u32;
                                        while let Some((sr, ch, samples)) = arx.recv().await {
                                            seq = seq.wrapping_add(1);
                                            let (payload, compressed) = encode_audio_f32(&samples);
                                            let hdr = AudioFrameHeader {
                                                sequence: seq,
                                                sample_rate: sr,
                                                channels: ch,
                                                compressed,
                                                capture_ms: now_unix_ms(),
                                            };
                                            if let Ok(pkt) = hdr.encode_packet(&payload) {
                                                media_a.send_audio(pkt);
                                            }
                                        }
                                    });
                                }
                                Err(err) => {
                                    let _ = evt_tx.send(HostEvent::AudioState {
                                        active: false,
                                        reason: Some(err.to_string()),
                                    });
                                }
                            }
                        }
                    }
                    ControlMessage::SetPrivacyMode { .. } => {
                        let _ = evt_tx.send(HostEvent::PrivacyState { active: false });
                        let _ = evt_tx.send(HostEvent::Notice {
                            code: "unsupported".into(),
                            message: "Privacy screen blanking is not yet supported on this OS.".into(),
                        });
                    }
                    ControlMessage::LockHostScreen => {
                        if granted_permission == AccessPermission::Control {
                            let _ = lock_host_screen();
                        }
                    }
                    ControlMessage::File(op) => {
                        let file_permitted = matches!(
                            granted_permission,
                            AccessPermission::Control | AccessPermission::FilesOnly
                        ) && inner.config.lock().unwrap().security.allow_file_transfer;
                        if file_permitted {
                            handle_file_op(op, &mut uploads, &evt_tx).await;
                        } else {
                            let _ = evt_tx.send(HostEvent::FileAck {
                                transfer_id: file_op_transfer_id(&op),
                                ok: false,
                                message: Some("file_transfer_not_permitted".into()),
                            });
                        }
                    }
                    ControlMessage::Terminal(op) => {
                        if inner.config.lock().unwrap().security.allow_terminal
                            && granted_permission == AccessPermission::Control
                        {
                            handle_terminal_op(op, &mut terminals, &evt_tx);
                        }
                    }
                    ControlMessage::Disconnect => {
                        break;
                    }
                    ControlMessage::Hello { .. } => {}
                }
            }
        }
    }

    // Guaranteed cleanup: stop capture, release all pressed keys/buttons, stop takeover monitor
    let _ = video_stop_tx.send(true);
    if active_lease.is_some() {
        let _ = injector.release_all();
        takeover_monitor_stop();
        release_exclusive_controller(&inner, session_id);
    }
    drop(audio_handle);
    terminals.clear();
    for (_, up) in uploads.drain() {
        drop(up.file);
        let _ = std::fs::remove_file(&up.part_path);
    }
    inner.active_sessions.lock().unwrap().remove(&session_id);
    drop(evt_tx);
    let _ = writer_task.await;
    closer.close();

    // Post-session policies: access code auto-rotation & lock-on-disconnect
    let post_cfg = inner.config.lock().unwrap().clone();
    if post_cfg.security.access_code_rotation == AccessCodeRotation::AfterSession {
        inner.rotate_code();
    }
    if post_cfg.security.lock_on_disconnect && granted_permission == AccessPermission::Control {
        let _ = lock_host_screen();
    }

    Ok(())
}

fn try_acquire_exclusive_controller(inner: &HostInner, session_id: Uuid) -> bool {
    let mut slot = inner.active_controller_session.lock().unwrap();
    match *slot {
        None => {
            *slot = Some(session_id);
            true
        }
        Some(holder) if holder == session_id => true,
        Some(holder) => {
            // Reclaim if previous holder is no longer active
            let still_active = inner
                .active_sessions
                .lock()
                .unwrap()
                .get(&holder)
                .is_some_and(|(s, _)| s.controlling);
            if !still_active {
                *slot = Some(session_id);
                true
            } else {
                false
            }
        }
    }
}

fn release_exclusive_controller(inner: &HostInner, session_id: Uuid) {
    let mut slot = inner.active_controller_session.lock().unwrap();
    if *slot == Some(session_id) {
        *slot = None;
    }
}

fn file_op_transfer_id(op: &FileOp) -> Uuid {
    match op {
        FileOp::DownloadRequest { transfer_id, .. }
        | FileOp::UploadStart { transfer_id, .. }
        | FileOp::Chunk { transfer_id, .. }
        | FileOp::Cancel { transfer_id } => *transfer_id,
        _ => Uuid::nil(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn authenticate_controller(
    inner: &Arc<HostInner>,
    cfg: &AppConfig,
    controller: &DeviceIdentity,
    mode: SessionMode,
    auth_mode: AuthMode,
    access_code: Option<&str>,
    remote_addr: &str,
    request_trust: bool,
    ctrl_tx: &mut ControlSender,
) -> Result<Option<AccessPermission>> {
    let desired_perm = match mode {
        SessionMode::Control | SessionMode::Terminal => {
            if cfg.security.allow_control {
                AccessPermission::Control
            } else {
                AccessPermission::ViewOnly
            }
        }
        SessionMode::ViewOnly => AccessPermission::ViewOnly,
        SessionMode::FilesOnly => AccessPermission::FilesOnly,
    };

    // 1. Check trusted device list (exact Ed25519 public key pin — never locked out by IP brute force)
    if let Some(trusted) = cfg.security.trusted_devices.iter().find(|t| {
        t.device_id == controller.device_id && t.public_key_b64 == controller.public_key_b64
    }) && !cfg.security.ask_before_allowing
    {
        let effective = clamp_permission(desired_perm, trusted.permission);
        if effective != AccessPermission::None {
            return Ok(Some(effective));
        }
    }

    let peer_ip = peer_ip_key(remote_addr);
    let now_ms = now_unix_ms();

    // 2. Enforce per-IP cooldown against credential brute-force
    let rate_limited = {
        inner
            .auth_limiter
            .lock()
            .unwrap()
            .check_allowed(&peer_ip, now_ms)
            .is_some()
    };
    if rate_limited {
        let _ = ctrl_tx
            .send_json(&HostEvent::AuthDenied {
                reason: "rate_limited".into(),
            })
            .await;
        return Ok(None);
    }

    // 3. Check access code or permanent unattended password
    let current_code = inner.current_access_code();
    let code_matches = access_code.is_some_and(|c| !c.is_empty() && c == current_code);
    let perm_matches = cfg.security.allow_unattended
        && !cfg.security.permanent_password.is_empty()
        && access_code.is_some_and(|c| c == cfg.security.permanent_password);

    if (code_matches || perm_matches) && !cfg.security.ask_before_allowing {
        inner.auth_limiter.lock().unwrap().record_success(&peer_ip);
        if request_trust {
            let td = TrustedDevice {
                device_id: controller.device_id.clone(),
                name: controller.display_name.clone(),
                public_key_b64: controller.public_key_b64.clone(),
                fingerprint: controller.fingerprint.clone(),
                permission: desired_perm,
                added_at_ms: now_unix_ms(),
            };
            if let Some(tx) = inner.trusted_tx.lock().unwrap().as_ref() {
                let _ = tx.send(td);
            }
        }
        return Ok(Some(desired_perm));
    }

    // 4. Interactive approval request when `ask_before_allowing` or `AuthMode::InteractiveApproval`
    if cfg.security.ask_before_allowing || auth_mode == AuthMode::InteractiveApproval {
        let req_id = Uuid::new_v4();
        let (tx, rx) = oneshot::channel();
        inner.pending_approvals.lock().unwrap().insert(
            req_id,
            (
                PendingApproval {
                    request_id: req_id,
                    controller: controller.clone(),
                    requested_mode: mode,
                    remote_addr: remote_addr.to_string(),
                    requested_at_ms: now_unix_ms(),
                },
                tx,
            ),
        );
        let _ = ctrl_tx
            .send_json(&HostEvent::AuthPending {
                message: "Waiting for host user approval…".into(),
                timeout_secs: 60,
            })
            .await;

        let decision = match tokio::time::timeout(Duration::from_secs(60), rx).await {
            Ok(Ok(d)) => d,
            _ => {
                inner.pending_approvals.lock().unwrap().remove(&req_id);
                ApprovalDecision::Deny
            }
        };

        match decision {
            ApprovalDecision::AllowOnce(p) => {
                inner.auth_limiter.lock().unwrap().record_success(&peer_ip);
                return Ok(Some(clamp_permission(desired_perm, p)));
            }
            ApprovalDecision::AllowAndTrust(p) => {
                inner.auth_limiter.lock().unwrap().record_success(&peer_ip);
                let effective = clamp_permission(desired_perm, p);
                let td = TrustedDevice {
                    device_id: controller.device_id.clone(),
                    name: controller.display_name.clone(),
                    public_key_b64: controller.public_key_b64.clone(),
                    fingerprint: controller.fingerprint.clone(),
                    permission: effective,
                    added_at_ms: now_unix_ms(),
                };
                if let Some(tx) = inner.trusted_tx.lock().unwrap().as_ref() {
                    let _ = tx.send(td);
                }
                return Ok(Some(effective));
            }
            ApprovalDecision::Deny => {
                let _ = ctrl_tx
                    .send_json(&HostEvent::AuthDenied {
                        reason: "denied_by_host_user".into(),
                    })
                    .await;
                return Ok(None);
            }
        }
    }

    let should_rotate = inner
        .auth_limiter
        .lock()
        .unwrap()
        .record_failure(&peer_ip, now_ms);
    if should_rotate {
        inner.rotate_code();
    }
    let _ = ctrl_tx
        .send_json(&HostEvent::AuthDenied {
            reason: "invalid_access_code".into(),
        })
        .await;
    Ok(None)
}

fn clamp_permission(
    requested: AccessPermission,
    max_allowed: AccessPermission,
) -> AccessPermission {
    use AccessPermission::*;
    match (requested, max_allowed) {
        (_, None) | (None, _) => None,
        (Control, Control) => Control,
        (FilesOnly, Control | FilesOnly) => FilesOnly,
        (ViewOnly, Control | ViewOnly) => ViewOnly,
        (Control, ViewOnly) => ViewOnly,
        (Control, FilesOnly) => FilesOnly,
        _ => None,
    }
}

fn default_browse_dir() -> PathBuf {
    directories::UserDirs::new()
        .map(|u| u.home_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

struct PendingUpload {
    file: tokio::fs::File,
    part_path: PathBuf,
    final_path: PathBuf,
}

async fn handle_file_op(
    op: FileOp,
    uploads: &mut HashMap<Uuid, PendingUpload>,
    evt_tx: &mpsc::UnboundedSender<HostEvent>,
) {
    match op {
        FileOp::List { path } => {
            let dir = path
                .filter(|p| !p.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(default_browse_dir);
            let mut entries = Vec::new();
            if let Ok(mut rd) = tokio::fs::read_dir(&dir).await {
                while let Ok(Some(entry)) = rd.next_entry().await {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let full = entry.path();
                    if let Ok(meta) = entry.metadata().await {
                        let modified_ms = meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0);
                        entries.push(FileEntry {
                            name,
                            path: full.to_string_lossy().into_owned(),
                            is_dir: meta.is_dir(),
                            size: meta.len(),
                            modified_ms,
                        });
                    }
                }
            }
            entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then(a.name.cmp(&b.name)));
            let _ = evt_tx.send(HostEvent::FileList {
                path: dir.to_string_lossy().into_owned(),
                entries,
            });
        }
        FileOp::Mkdir { path } => {
            let res = tokio::fs::create_dir_all(&path).await;
            let _ = evt_tx.send(HostEvent::FileAck {
                transfer_id: Uuid::nil(),
                ok: res.is_ok(),
                message: res.err().map(|e| e.to_string()),
            });
        }
        FileOp::Delete { path } => {
            let p = PathBuf::from(&path);
            let res = if p.is_dir() {
                tokio::fs::remove_dir_all(&p).await
            } else {
                tokio::fs::remove_file(&p).await
            };
            let _ = evt_tx.send(HostEvent::FileAck {
                transfer_id: Uuid::nil(),
                ok: res.is_ok(),
                message: res.err().map(|e| e.to_string()),
            });
        }
        FileOp::DownloadRequest { transfer_id, path } => {
            let tx = evt_tx.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let Ok(mut file) = tokio::fs::File::open(&path).await else {
                    let _ = tx.send(HostEvent::FileAck {
                        transfer_id,
                        ok: false,
                        message: Some("cannot_open_file".into()),
                    });
                    return;
                };
                let total_bytes = file.metadata().await.map(|m| m.len()).unwrap_or(0);
                let mut buf = vec![0u8; 64 * 1024];
                let mut offset = 0u64;
                loop {
                    match file.read(&mut buf).await {
                        Ok(0) => {
                            let _ = tx.send(HostEvent::FileChunk {
                                transfer_id,
                                offset,
                                total_bytes,
                                data_b64: String::new(),
                                eof: true,
                            });
                            break;
                        }
                        Ok(n) => {
                            let eof = offset + (n as u64) >= total_bytes;
                            let _ = tx.send(HostEvent::FileChunk {
                                transfer_id,
                                offset,
                                total_bytes,
                                data_b64: STANDARD.encode(&buf[..n]),
                                eof,
                            });
                            offset += n as u64;
                            if eof {
                                break;
                            }
                        }
                        Err(err) => {
                            let _ = tx.send(HostEvent::FileAck {
                                transfer_id,
                                ok: false,
                                message: Some(err.to_string()),
                            });
                            break;
                        }
                    }
                }
            });
        }
        FileOp::UploadStart {
            transfer_id, path, ..
        } => {
            let final_path = PathBuf::from(&path);
            let part_name = format!(
                ".{}.tarodesk-part-{}",
                final_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("upload"),
                &transfer_id.to_string()[..8]
            );
            let part_path = final_path.with_file_name(part_name);
            match tokio::fs::File::create(&part_path).await {
                Ok(file) => {
                    uploads.insert(
                        transfer_id,
                        PendingUpload {
                            file,
                            part_path,
                            final_path,
                        },
                    );
                    let _ = evt_tx.send(HostEvent::FileAck {
                        transfer_id,
                        ok: true,
                        message: Some("upload_ready".into()),
                    });
                }
                Err(err) => {
                    let _ = evt_tx.send(HostEvent::FileAck {
                        transfer_id,
                        ok: false,
                        message: Some(err.to_string()),
                    });
                }
            }
        }
        FileOp::Chunk {
            transfer_id,
            data_b64,
            eof,
            ..
        } => {
            use tokio::io::AsyncWriteExt;
            let mut failed_err: Option<String> = None;
            if let Some(up) = uploads.get_mut(&transfer_id) {
                if !data_b64.is_empty() {
                    match STANDARD.decode(&data_b64) {
                        Ok(bytes) => {
                            if let Err(err) = up.file.write_all(&bytes).await {
                                failed_err = Some(err.to_string());
                            }
                        }
                        Err(_) => {
                            failed_err = Some("invalid_base64".into());
                        }
                    }
                }
                if failed_err.is_none()
                    && eof
                    && let Err(err) = up.file.flush().await
                {
                    failed_err = Some(err.to_string());
                }
            }
            if let Some(err) = failed_err {
                if let Some(up) = uploads.remove(&transfer_id) {
                    drop(up.file);
                    let _ = tokio::fs::remove_file(&up.part_path).await;
                }
                let _ = evt_tx.send(HostEvent::FileAck {
                    transfer_id,
                    ok: false,
                    message: Some(err),
                });
            } else if eof && let Some(up) = uploads.remove(&transfer_id) {
                drop(up.file);
                match tokio::fs::rename(&up.part_path, &up.final_path).await {
                    Ok(()) => {
                        let _ = evt_tx.send(HostEvent::FileAck {
                            transfer_id,
                            ok: true,
                            message: Some("upload_complete".into()),
                        });
                    }
                    Err(err) => {
                        let _ = tokio::fs::remove_file(&up.part_path).await;
                        let _ = evt_tx.send(HostEvent::FileAck {
                            transfer_id,
                            ok: false,
                            message: Some(err.to_string()),
                        });
                    }
                }
            }
        }
        FileOp::Cancel { transfer_id } => {
            if let Some(up) = uploads.remove(&transfer_id) {
                drop(up.file);
                let _ = tokio::fs::remove_file(&up.part_path).await;
            }
        }
    }
}

fn handle_terminal_op(
    op: TerminalOp,
    terminals: &mut HashMap<Uuid, Arc<RemoteShell>>,
    evt_tx: &mpsc::UnboundedSender<HostEvent>,
) {
    match op {
        TerminalOp::Open {
            term_id,
            cols,
            rows,
            shell,
        } => {
            let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
            let (exit_tx, mut exit_rx) = mpsc::unbounded_channel::<Option<i32>>();
            if let Ok(pty) = RemoteShell::spawn(cols, rows, shell.as_deref(), out_tx, exit_tx) {
                terminals.insert(term_id, Arc::new(pty));
                let tx = evt_tx.clone();
                tokio::spawn(async move {
                    while let Some(chunk) = out_rx.recv().await {
                        if tx
                            .send(HostEvent::TerminalOutput {
                                term_id,
                                data_b64: STANDARD.encode(&chunk),
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    if let Ok(code) = exit_rx.try_recv() {
                        let _ = tx.send(HostEvent::TerminalExited { term_id, code });
                    }
                });
            }
        }
        TerminalOp::Input { term_id, data_b64 } => {
            if let (Some(pty), Ok(bytes)) = (terminals.get(&term_id), STANDARD.decode(&data_b64)) {
                let _ = pty.write_input(&bytes);
            }
        }
        TerminalOp::Resize {
            term_id,
            cols,
            rows,
        } => {
            if let Some(pty) = terminals.get(&term_id) {
                let _ = pty.resize(cols, rows);
            }
        }
        TerminalOp::Close { term_id } => {
            terminals.remove(&term_id);
        }
    }
}
