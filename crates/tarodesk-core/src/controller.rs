//! Multi-session TaroDesk Controller supporting:
//! - Direct LAN / Tailscale / P2P QUIC (TLS 1.3 + BBR)
//! - Native `cloveric/tarobird-relay` public TLS 1.3 SNI passthrough
//!   (`tarobird://relay.example.com:443[?sni=...&code=...]` or `tls://...`)
//! - Zero-config `tarodesk-relay` 9-digit Device ID lookup with automatic
//!   direct QUIC attempt + seamless NAT-traversing `AttachBridge` End-to-End TLS 1.3
//! - Live video decoding into GPU-ready RGBA buffers, TaroBird metrics &
//!   renewable control lease, clipboard, audio, file browser, and remote PTY.

use crate::config::TransportMode;
use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tarodesk_codec::audio::decode_audio_f32;
use tarodesk_codec::{RgbaFrame, VideoDecoder, supported_decode_codecs};
use tarodesk_platform::audio::AudioPlayer;
use tarodesk_platform::clipboard::{ClipboardSync, hash_clipboard};
use tarodesk_platform::now_unix_ms;
use tarodesk_protocol::metrics::estimate_clock_offset_ms;
use tarodesk_protocol::session::{auth_transcript, derive_device_id, sign_ed25519, verify_ed25519};
use tarodesk_protocol::{
    AccessPermission, AudioFrameHeader, AuthMode, ControlLease, ControlMessage, CursorShape,
    DEFAULT_HOST_PORT, DeviceIdentity, DisplayInfo, FileEntry, FileOp, HostCapabilities, HostEvent,
    InputEvent, MetricsTracker, PROTOCOL_VERSION, PerformanceSnapshot, QualityPreset, RouteKind,
    ScreenFrameHeader, SessionMode, TerminalOp, VideoCodec,
};
use tarodesk_transport::{
    MediaPacket, QuicClient, SessionTransport, attach_relay_bridge, connect_e2e_tls,
    connect_via_relay,
};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct ConnectOptions {
    /// `tarobird://relay.example.com:443[?sni=...&code=...]`, `tls://host:443`,
    /// `ip:port`, `ip` (defaults to 47820), `tarodesk://ip:port?code=...`, or 9-digit Device ID.
    pub target: String,
    pub access_code: Option<String>,
    pub mode: SessionMode,
    pub auth_mode: AuthMode,
    pub quality: QualityPreset,
    pub preferred_codec: Option<VideoCodec>,
    pub max_fps: u32,
    pub adaptive_resolution: bool,
    pub request_trust: bool,
    pub transport_mode: TransportMode,
    pub relay_server: Option<String>,
    pub expected_fingerprint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionStateKind {
    Connecting,
    WaitingApproval(String),
    Connected,
    Disconnected(String),
    Error(String),
}

#[derive(Debug, Clone)]
pub struct FileTransferProgress {
    pub transfer_id: Uuid,
    pub file_name: String,
    pub direction: &'static str,
    pub transferred_bytes: u64,
    pub total_bytes: u64,
    pub done: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SessionViewState {
    pub id: Uuid,
    pub target_label: String,
    pub host_name: String,
    pub status: SessionStateKind,
    pub mode: SessionMode,
    pub capabilities: Option<HostCapabilities>,
    pub granted_permission: AccessPermission,
    pub displays: Vec<DisplayInfo>,
    pub active_display_id: String,
    pub quality: QualityPreset,
    pub active_codec: VideoCodec,
    pub controlling: bool,
    pub active_lease: Option<ControlLease>,
    pub last_auto_revoke: Option<String>,
    pub cursor_shape: CursorShape,
    pub audio_active: bool,
    pub privacy_active: bool,
    pub clipboard_sync: bool,
    pub latest_frame: Option<Arc<RgbaFrame>>,
    pub frame_version: u64,
    pub last_frame_seq: u32,
    pub metrics: PerformanceSnapshot,
    pub remote_dir: String,
    pub remote_files: Vec<FileEntry>,
    pub transfers: Vec<FileTransferProgress>,
    pub terminal_id: Option<Uuid>,
    pub terminal_output: String,
    pub notice: Option<String>,
}

impl SessionViewState {
    fn new(id: Uuid, opts: &ConnectOptions) -> Self {
        Self {
            id,
            target_label: opts.target.clone(),
            host_name: opts.target.clone(),
            status: SessionStateKind::Connecting,
            mode: opts.mode,
            capabilities: None,
            granted_permission: AccessPermission::None,
            displays: Vec::new(),
            active_display_id: String::new(),
            quality: opts.quality,
            active_codec: opts.preferred_codec.unwrap_or(VideoCodec::TileLz4),
            controlling: false,
            active_lease: None,
            last_auto_revoke: None,
            cursor_shape: CursorShape::Default,
            audio_active: false,
            privacy_active: false,
            clipboard_sync: true,
            latest_frame: None,
            frame_version: 0,
            last_frame_seq: 0,
            metrics: PerformanceSnapshot::default(),
            remote_dir: String::new(),
            remote_files: Vec::new(),
            transfers: Vec::new(),
            terminal_id: None,
            terminal_output: String::new(),
            notice: None,
        }
    }
}

type RepaintSlot = Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>;

fn notify_repaint(slot: &RepaintSlot) {
    if let Some(cb) = slot.lock().unwrap().as_ref().cloned() {
        cb();
    }
}

pub struct RemoteSession {
    pub id: Uuid,
    pub state: Arc<Mutex<SessionViewState>>,
    cmd_tx: mpsc::UnboundedSender<ControlMessage>,
    download_targets: Arc<Mutex<HashMap<Uuid, PathBuf>>>,
    repaint_cb: RepaintSlot,
    input_seq: std::sync::atomic::AtomicU32,
    stop_tx: watch::Sender<bool>,
}

impl RemoteSession {
    pub fn connect(identity: DeviceIdentity, pkcs8: Vec<u8>, opts: ConnectOptions) -> Arc<Self> {
        let id = Uuid::new_v4();
        let state = Arc::new(Mutex::new(SessionViewState::new(id, &opts)));
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<ControlMessage>();
        let (stop_tx, stop_rx) = watch::channel(false);
        let download_targets = Arc::new(Mutex::new(HashMap::new()));
        let repaint_cb: RepaintSlot = Arc::new(Mutex::new(None));

        let session = Arc::new(Self {
            id,
            state: state.clone(),
            cmd_tx,
            download_targets: download_targets.clone(),
            repaint_cb: repaint_cb.clone(),
            input_seq: std::sync::atomic::AtomicU32::new(1),
            stop_tx,
        });

        tokio::spawn(async move {
            if let Err(err) = run_session(
                identity,
                pkcs8,
                opts,
                state.clone(),
                cmd_rx,
                download_targets,
                repaint_cb.clone(),
                stop_rx,
            )
            .await
            {
                let mut s = state.lock().unwrap();
                if !matches!(
                    s.status,
                    SessionStateKind::Disconnected(_) | SessionStateKind::Error(_)
                ) {
                    s.status = SessionStateKind::Error(err.to_string());
                }
                drop(s);
                notify_repaint(&repaint_cb);
            }
        });

        session
    }

    /// Register a GUI wakeup callback invoked immediately whenever a decoded
    /// video frame or session state transition arrives (event-driven repaint).
    pub fn set_repaint_callback(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        *self.repaint_cb.lock().unwrap() = Some(cb);
    }

    pub fn snapshot(&self) -> SessionViewState {
        self.state.lock().unwrap().clone()
    }

    pub fn send(&self, msg: ControlMessage) {
        let _ = self.cmd_tx.send(msg);
    }

    pub fn request_control(&self) {
        let seq = self.state.lock().unwrap().last_frame_seq.max(1);
        self.send(ControlMessage::RequestControl {
            frame_sequence: seq,
        });
    }

    pub fn release_control(&self) {
        self.send(ControlMessage::ReleaseControl);
    }

    pub fn send_input(&self, event: InputEvent) {
        let (lease_id, frame_seq) = {
            let s = self.state.lock().unwrap();
            let Some(lease) = &s.active_lease else {
                return;
            };
            if !s.controlling {
                return;
            }
            (lease.lease_id.clone(), s.last_frame_seq.max(1))
        };
        let seq = self
            .input_seq
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.send(ControlMessage::Input {
            lease_id,
            sequence: seq,
            frame_sequence: frame_seq,
            event,
        });
    }

    pub fn select_display(&self, display_id: String) {
        self.send(ControlMessage::SelectDisplay { display_id });
    }

    pub fn set_quality(
        &self,
        quality: QualityPreset,
        codec: Option<VideoCodec>,
        max_fps: u32,
        adaptive_resolution: bool,
    ) {
        {
            let mut s = self.state.lock().unwrap();
            s.quality = quality;
            if let Some(c) = codec {
                s.active_codec = c;
            }
        }
        self.send(ControlMessage::SetQuality {
            quality,
            codec,
            max_fps,
            adaptive_resolution,
        });
    }

    pub fn set_audio(&self, enabled: bool) {
        self.send(ControlMessage::SetAudio { enabled });
    }

    pub fn set_privacy_mode(&self, enabled: bool) {
        self.send(ControlMessage::SetPrivacyMode { enabled });
    }

    pub fn lock_remote_screen(&self) {
        self.send(ControlMessage::LockHostScreen);
    }

    pub fn send_clipboard(&self, text: String) {
        let hash = hash_clipboard(&text);
        self.send(ControlMessage::ClipboardText { text, hash });
    }

    pub fn list_remote_files(&self, path: Option<String>) {
        self.send(ControlMessage::File(FileOp::List { path }));
    }

    pub fn download_file(&self, remote_path: String, local_dest: PathBuf) -> Uuid {
        let transfer_id = Uuid::new_v4();
        let file_name = PathBuf::from(&remote_path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "download".into());
        self.download_targets
            .lock()
            .unwrap()
            .insert(transfer_id, local_dest);
        self.state.lock().unwrap().transfers.insert(
            0,
            FileTransferProgress {
                transfer_id,
                file_name,
                direction: "download",
                transferred_bytes: 0,
                total_bytes: 0,
                done: false,
                error: None,
            },
        );
        self.send(ControlMessage::File(FileOp::DownloadRequest {
            transfer_id,
            path: remote_path,
        }));
        transfer_id
    }

    pub fn upload_file(&self, local_path: PathBuf, remote_dest: String) -> Uuid {
        let transfer_id = Uuid::new_v4();
        let file_name = local_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "upload".into());
        let cmd_tx = self.cmd_tx.clone();
        let state = self.state.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let Ok(mut f) = tokio::fs::File::open(&local_path).await else {
                return;
            };
            let total_bytes = f.metadata().await.map(|m| m.len()).unwrap_or(0);
            state.lock().unwrap().transfers.insert(
                0,
                FileTransferProgress {
                    transfer_id,
                    file_name,
                    direction: "upload",
                    transferred_bytes: 0,
                    total_bytes,
                    done: false,
                    error: None,
                },
            );
            let _ = cmd_tx.send(ControlMessage::File(FileOp::UploadStart {
                transfer_id,
                path: remote_dest,
                total_bytes,
            }));
            let mut buf = vec![0u8; 64 * 1024];
            let mut offset = 0u64;
            loop {
                match f.read(&mut buf).await {
                    Ok(0) => {
                        let _ = cmd_tx.send(ControlMessage::File(FileOp::Chunk {
                            transfer_id,
                            offset,
                            data_b64: String::new(),
                            eof: true,
                        }));
                        if let Some(t) = state
                            .lock()
                            .unwrap()
                            .transfers
                            .iter_mut()
                            .find(|t| t.transfer_id == transfer_id)
                        {
                            t.done = true;
                        }
                        break;
                    }
                    Ok(n) => {
                        let eof = offset + (n as u64) >= total_bytes;
                        let _ = cmd_tx.send(ControlMessage::File(FileOp::Chunk {
                            transfer_id,
                            offset,
                            data_b64: STANDARD.encode(&buf[..n]),
                            eof,
                        }));
                        offset += n as u64;
                        if let Some(t) = state
                            .lock()
                            .unwrap()
                            .transfers
                            .iter_mut()
                            .find(|t| t.transfer_id == transfer_id)
                        {
                            t.transferred_bytes = offset;
                            t.done = eof;
                        }
                        if eof {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        transfer_id
    }

    pub fn open_terminal(&self, cols: u16, rows: u16) -> Uuid {
        let term_id = Uuid::new_v4();
        {
            let mut s = self.state.lock().unwrap();
            s.terminal_id = Some(term_id);
            s.terminal_output.clear();
        }
        self.send(ControlMessage::Terminal(TerminalOp::Open {
            term_id,
            cols,
            rows,
            shell: None,
        }));
        term_id
    }

    pub fn send_terminal_input(&self, text: &str) {
        let Some(term_id) = self.state.lock().unwrap().terminal_id else {
            return;
        };
        self.send(ControlMessage::Terminal(TerminalOp::Input {
            term_id,
            data_b64: STANDARD.encode(text.as_bytes()),
        }));
    }

    pub fn disconnect(&self) {
        self.send(ControlMessage::Disconnect);
        let _ = self.stop_tx.send(true);
        let mut s = self.state.lock().unwrap();
        s.status = SessionStateKind::Disconnected("Disconnected".into());
        s.controlling = false;
    }
}

struct ParsedTarget {
    scheme: Option<String>,
    host_part: String,
    code: Option<String>,
    sni: Option<String>,
}

fn parse_target_uri(raw: &str, default_code: Option<String>) -> ParsedTarget {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some((s, r)) = trimmed.split_once("://") {
        (Some(s.to_ascii_lowercase()), r)
    } else {
        (None, trimmed)
    };
    let mut parts = rest.splitn(2, '?');
    let host_part = parts.next().unwrap_or("").trim_end_matches('/').to_string();
    let mut code = default_code;
    let mut sni = None;
    if let Some(query) = parts.next() {
        for kv in query.split('&') {
            if let Some(c) = kv.strip_prefix("code=")
                && code.is_none()
            {
                code = Some(c.to_string());
            } else if let Some(s) = kv.strip_prefix("sni=")
                && !s.trim().is_empty()
            {
                sni = Some(s.trim().to_string());
            }
        }
    }
    ParsedTarget {
        scheme,
        host_part,
        code,
        sni,
    }
}

async fn connect_tarobird_relay_public(
    host_part: &str,
    sni_override: Option<&str>,
    expected_fp: Option<String>,
) -> Result<SessionTransport> {
    let (host_only, with_port) = split_host_port(host_part, 443);
    let addr = tokio::net::lookup_host(&with_port)
        .await?
        .next()
        .context("tarobird_relay_host_unresolved")?;
    let tcp = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(addr))
        .await
        .context("tarobird_relay_tcp_timeout")??;
    let _ = tcp.set_nodelay(true);
    let sni = sni_override.unwrap_or(&host_only);
    connect_e2e_tls(tcp, sni, expected_fp).await
}

fn split_host_port(host_part: &str, default_port: u16) -> (String, String) {
    if let Ok(sa) = host_part.parse::<SocketAddr>() {
        return (sa.ip().to_string(), host_part.to_string());
    }
    if let Ok(ip) = host_part.parse::<std::net::IpAddr>() {
        return (
            ip.to_string(),
            SocketAddr::new(ip, default_port).to_string(),
        );
    }
    if let Some((h, p)) = host_part.rsplit_once(':')
        && p.parse::<u16>().is_ok()
    {
        return (
            h.trim_matches(|c| c == '[' || c == ']').to_string(),
            host_part.to_string(),
        );
    }
    (host_part.to_string(), format!("{host_part}:{default_port}"))
}

async fn connect_quic_direct(
    addr: SocketAddr,
    expected_fp: Option<String>,
    timeout_dur: Duration,
) -> Result<(QuicClient, SessionTransport)> {
    let client = QuicClient::new(expected_fp)?;
    let conn = tokio::time::timeout(timeout_dur, client.connect(addr))
        .await
        .context("quic_connect_timeout")??;
    let (ctrl_send, ctrl_recv) = tokio::time::timeout(timeout_dur, conn.accept_bi())
        .await
        .context("quic_control_stream_timeout")??;
    let transport = SessionTransport::from_quic(conn, ctrl_send, ctrl_recv);
    Ok((client, transport))
}

/// Establish a `SessionTransport` using the optimal route:
/// 1. `tarobird://` or `tls://` → Native `cloveric/tarobird-relay` public TLS 1.3 SNI passthrough.
/// 2. 9-digit Device ID → `tarodesk-relay` lookup (fast direct QUIC unless `RelayOnly`,
///    then automatic NAT-traversing `AttachBridge` End-to-End TLS 1.3!).
/// 3. `ip:port` / `hostname:port` / `tarodesk://` → Direct QUIC BBR (with automatic
///    TaroBird Relay TLS fallback when targeting port 443 or `RelayOnly`).
async fn establish_transport(
    opts: &ConnectOptions,
    controller_id: &str,
) -> Result<(
    Option<QuicClient>,
    SessionTransport,
    RouteKind,
    Option<String>,
)> {
    let parsed = parse_target_uri(&opts.target, opts.access_code.clone());

    // 1. Explicit TaroBird Relay / TLS URI (`tarobird://relay.example.com:443` or `tls://...`)
    if matches!(
        parsed.scheme.as_deref(),
        Some("tarobird" | "tarobird-relay" | "tls" | "https")
    ) {
        let tr = connect_tarobird_relay_public(
            &parsed.host_part,
            parsed.sni.as_deref(),
            opts.expected_fingerprint.clone(),
        )
        .await?;
        return Ok((None, tr, RouteKind::TaroBirdRelay, parsed.code));
    }

    // 2. 9-digit Device ID via `tarodesk-relay` (or NAT-traversing `AttachBridge`)
    let digits = tarodesk_protocol::session::normalize_device_id(&parsed.host_part);
    if digits.len() == 9 && parsed.scheme.is_none() {
        let relay = opts
            .relay_server
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .context("device_id_requires_lan_discovery_or_relay")?;
        let offer = connect_via_relay(relay, &digits, controller_id).await?;

        if opts.transport_mode != TransportMode::RelayOnly {
            for cand in &offer.host_addrs {
                if let Ok(addr) = cand.parse::<SocketAddr>()
                    && let Ok((client, tr)) = connect_quic_direct(
                        addr,
                        opts.expected_fingerprint.clone(),
                        Duration::from_millis(1600),
                    )
                    .await
                {
                    let route = RouteKind::classify_direct_ip(addr.ip());
                    return Ok((Some(client), tr, route, parsed.code));
                }
            }
            if opts.transport_mode == TransportMode::DirectOnly {
                bail!("direct_connection_failed_in_direct_only_mode");
            }
        }

        // Seamless NAT-to-NAT fallback through `tarodesk-relay` AttachBridge + E2E TLS 1.3
        let tcp = attach_relay_bridge(relay, &offer.session_token, "controller").await?;
        let tr = connect_e2e_tls(tcp, "tarodesk.local", opts.expected_fingerprint.clone()).await?;
        return Ok((None, tr, RouteKind::TaroDeskRelay, parsed.code));
    }

    // 3. Direct host / IP target (or TaroBird Relay public host:443)
    if opts.transport_mode == TransportMode::RelayOnly {
        let tr = connect_tarobird_relay_public(
            &parsed.host_part,
            parsed.sni.as_deref(),
            opts.expected_fingerprint.clone(),
        )
        .await?;
        return Ok((None, tr, RouteKind::TaroBirdRelay, parsed.code));
    }

    let (_, with_port) = split_host_port(&parsed.host_part, DEFAULT_HOST_PORT);
    let addr = tokio::net::lookup_host(&with_port)
        .await?
        .next()
        .context("target_hostname_unresolved")?;

    // If explicitly targeting port 443 without `tarodesk://`, prefer TaroBird Relay TLS passthrough
    if addr.port() == 443 && parsed.scheme.is_none() {
        let tr = connect_tarobird_relay_public(
            &parsed.host_part,
            parsed.sni.as_deref(),
            opts.expected_fingerprint.clone(),
        )
        .await?;
        return Ok((None, tr, RouteKind::TaroBirdRelay, parsed.code));
    }

    let (client, tr) = connect_quic_direct(
        addr,
        opts.expected_fingerprint.clone(),
        Duration::from_secs(8),
    )
    .await?;
    let route = RouteKind::classify_direct_ip(addr.ip());
    Ok((Some(client), tr, route, parsed.code))
}

#[allow(clippy::too_many_arguments)]
async fn run_session(
    identity: DeviceIdentity,
    pkcs8: Vec<u8>,
    opts: ConnectOptions,
    state: Arc<Mutex<SessionViewState>>,
    mut cmd_rx: mpsc::UnboundedReceiver<ControlMessage>,
    download_targets: Arc<Mutex<HashMap<Uuid, PathBuf>>>,
    repaint_cb: RepaintSlot,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<()> {
    let (quic_client, transport, route, resolved_code) =
        establish_transport(&opts, &identity.device_id).await?;
    let SessionTransport {
        mut ctrl_tx,
        mut ctrl_rx,
        media_tx: _unused_ctrl_media_tx,
        mut media_rx,
        tls_binding,
        closer,
    } = transport;

    // 1. Read Host's ServerChallenge to bind mutual Ed25519 authentication to
    //    THIS exact host identity, TLS 1.3 keying material, and fresh nonces.
    let challenge: HostEvent =
        tokio::time::timeout(Duration::from_secs(10), ctrl_rx.recv_json()).await??;
    let HostEvent::ServerChallenge {
        protocol_version: host_proto,
        host_device_id,
        host_public_key_b64,
        host_nonce,
    } = challenge
    else {
        closer.close();
        if let Some(c) = quic_client {
            c.close();
        }
        bail!("expected_server_challenge");
    };
    if host_proto != PROTOCOL_VERSION {
        closer.close();
        if let Some(c) = quic_client {
            c.close();
        }
        bail!("protocol_version_mismatch");
    }
    if derive_device_id(&host_public_key_b64).ok().as_deref() != Some(host_device_id.as_str()) {
        closer.close();
        if let Some(c) = quic_client {
            c.close();
        }
        bail!("invalid_host_device_id");
    }

    let nonce = Uuid::new_v4().to_string();
    let client_transcript = auth_transcript(
        "client",
        &host_public_key_b64,
        &identity.public_key_b64,
        &tls_binding,
        &host_nonce,
        &nonce,
        opts.mode,
        opts.request_trust,
    );
    let signature = sign_ed25519(&pkcs8, &client_transcript)?;
    let ctrl_pub_b64 = identity.public_key_b64.clone();

    ctrl_tx
        .send_json(&ControlMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
            controller: identity,
            mode: opts.mode,
            auth_mode: opts.auth_mode,
            access_code: resolved_code,
            nonce: nonce.clone(),
            signature,
            supported_codecs: supported_decode_codecs(),
            preferred_codec: opts.preferred_codec,
            quality: opts.quality,
            max_fps: opts.max_fps,
            flight_capacity: 8,
            adaptive_resolution: opts.adaptive_resolution,
            request_trust: opts.request_trust,
        })
        .await?;

    // 2. Wait for Welcome (possibly preceded by AuthPending) and verify Host's Ed25519 signature
    loop {
        let ev: HostEvent =
            tokio::time::timeout(Duration::from_secs(65), ctrl_rx.recv_json()).await??;
        match ev {
            HostEvent::AuthPending { message, .. } => {
                state.lock().unwrap().status = SessionStateKind::WaitingApproval(message);
                notify_repaint(&repaint_cb);
            }
            HostEvent::AuthDenied { reason } => {
                state.lock().unwrap().status = SessionStateKind::Error(reason.clone());
                notify_repaint(&repaint_cb);
                closer.close();
                if let Some(c) = quic_client {
                    c.close();
                }
                bail!("auth_denied: {reason}");
            }
            HostEvent::Welcome {
                capabilities,
                granted_permission,
                active_display_id,
                active_codec,
                quality,
                encoder_impl,
                host_signature,
                ..
            } => {
                let host_transcript = auth_transcript(
                    "host",
                    &host_public_key_b64,
                    &ctrl_pub_b64,
                    &tls_binding,
                    &host_nonce,
                    &nonce,
                    opts.mode,
                    opts.request_trust,
                );
                if !verify_ed25519(&host_public_key_b64, &host_transcript, &host_signature) {
                    state.lock().unwrap().status =
                        SessionStateKind::Error("invalid_host_signature".into());
                    notify_repaint(&repaint_cb);
                    closer.close();
                    if let Some(c) = quic_client {
                        c.close();
                    }
                    bail!("invalid_host_signature");
                }
                let mut s = state.lock().unwrap();
                s.host_name = capabilities.host_name.clone();
                s.displays = capabilities.displays.clone();
                s.active_display_id = active_display_id;
                s.granted_permission = granted_permission;
                s.active_codec = active_codec;
                s.quality = quality;
                s.capabilities = Some(capabilities);
                s.status = SessionStateKind::Connected;
                s.metrics.route = route;
                s.metrics.encoder_impl = encoder_impl;
                drop(s);
                notify_repaint(&repaint_cb);
                break;
            }
            _ => {}
        }
    }

    let metrics = Arc::new(Mutex::new(MetricsTracker::new()));
    metrics.lock().unwrap().set_route(route);
    let clock_offset_ms = Arc::new(Mutex::new(0i64));
    let (internal_cmd_tx, mut internal_cmd_rx) = mpsc::unbounded_channel::<ControlMessage>();

    match opts.mode {
        SessionMode::Control => {
            let _ = internal_cmd_tx.send(ControlMessage::RequestControl { frame_sequence: 1 });
        }
        SessionMode::FilesOnly => {
            let _ = internal_cmd_tx.send(ControlMessage::File(FileOp::List { path: None }));
        }
        SessionMode::Terminal => {
            let tid = Uuid::new_v4();
            state.lock().unwrap().terminal_id = Some(tid);
            let _ = internal_cmd_tx.send(ControlMessage::Terminal(TerminalOp::Open {
                term_id: tid,
                cols: 120,
                rows: 34,
                shell: None,
            }));
        }
        SessionMode::ViewOnly => {}
    }

    // Spawn unified video & audio decoder task (works identically over QUIC & E2E TLS relays!)
    let state_rx = state.clone();
    let metrics_rx = metrics.clone();
    let offset_rx = clock_offset_ms.clone();
    let ack_tx = internal_cmd_tx.clone();
    let repaint_media = repaint_cb.clone();
    let mut stop_media = stop_rx.clone();
    let media_task = tokio::spawn(async move {
        let mut decoder = VideoDecoder::new();
        let mut audio_player: Option<AudioPlayer> = None;
        let mut audio_attempted = false;

        loop {
            tokio::select! {
                _ = stop_media.changed() => break,
                pkt = media_rx.recv() => {
                    let Some(pkt) = pkt else { break; };
                    match pkt {
                        MediaPacket::Video(packet) => {
                            let recv_ms = now_unix_ms();
                            if let Ok((hdr, payload)) = ScreenFrameHeader::decode_packet(&packet) {
                                match decoder.decode(
                                    hdr.codec,
                                    hdr.width as u32,
                                    hdr.height as u32,
                                    payload,
                                    hdr.capture_ms,
                                ) {
                                    Ok(frame) => {
                                        let done_ms = now_unix_ms();
                                        let held_ms = done_ms.saturating_sub(recv_ms);
                                        let offset = *offset_rx.lock().unwrap();
                                        let latency = ((done_ms as i64) + offset - (hdr.capture_ms as i64))
                                            .clamp(0, 10_000) as u32;
                                        let snap = {
                                            let mut m = metrics_rx.lock().unwrap();
                                            m.record_received(
                                                hdr.sequence,
                                                hdr.stream_generation,
                                                packet.len(),
                                                frame.width,
                                                frame.height,
                                                hdr.codec,
                                                recv_ms,
                                            );
                                            m.set_implementations(
                                                state_rx.lock().unwrap().metrics.encoder_impl.clone(),
                                                decoder.implementation_name(),
                                            );
                                            m.record_rendered(done_ms, Some(latency));
                                            m.snapshot(done_ms)
                                        };
                                        {
                                            let mut s = state_rx.lock().unwrap();
                                            s.latest_frame = Some(Arc::new(frame));
                                            s.frame_version = s.frame_version.wrapping_add(1);
                                            s.last_frame_seq = hdr.sequence;
                                            s.active_codec = hdr.codec;
                                            s.metrics = snap;
                                        }
                                        notify_repaint(&repaint_media);
                                        let _ = ack_tx.send(ControlMessage::FrameAck {
                                            stream_generation: hdr.stream_generation,
                                            frame_sequence: hdr.sequence,
                                            held_ms: Some(held_ms),
                                        });
                                    }
                                    Err(_) => {
                                        let _ = ack_tx.send(ControlMessage::RequestKeyframe);
                                    }
                                }
                            }
                        }
                        MediaPacket::Audio(packet) => {
                            if !audio_attempted {
                                audio_attempted = true;
                                audio_player = AudioPlayer::open().ok();
                            }
                            if let Some(player) = &audio_player
                                && let Ok((hdr, body)) = AudioFrameHeader::decode_packet(&packet)
                                && let Ok(samples) = decode_audio_f32(body, hdr.compressed)
                            {
                                player.push_samples(&samples);
                            }
                        }
                    }
                }
            }
        }
    });

    // Control stream loop: pings, lease renewal, clipboard, incoming host events, outgoing commands
    let clipboard = ClipboardSync::new();
    let mut download_files: HashMap<Uuid, tokio::fs::File> = HashMap::new();
    let mut ping_interval = tokio::time::interval(Duration::from_secs(2));
    let mut lease_interval = tokio::time::interval(Duration::from_millis(2200));
    let mut clip_interval = tokio::time::interval(Duration::from_millis(500));

    loop {
        tokio::select! {
            _ = stop_rx.changed() => break,
            _ = ping_interval.tick() => {
                let _ = ctrl_tx.send_json(&ControlMessage::Ping { client_ms: now_unix_ms() }).await;
            }
            _ = lease_interval.tick() => {
                let renew = {
                    let s = state.lock().unwrap();
                    if s.controlling {
                        s.active_lease.as_ref().map(|l| (l.lease_id.clone(), l.challenge.clone(), s.last_frame_seq.max(1)))
                    } else {
                        None
                    }
                };
                if let Some((lease_id, challenge, frame_sequence)) = renew {
                    let _ = ctrl_tx.send_json(&ControlMessage::RenewControl { lease_id, frame_sequence, challenge }).await;
                }
            }
            _ = clip_interval.tick() => {
                let sync_on = {
                    let s = state.lock().unwrap();
                    s.clipboard_sync && s.controlling
                };
                if sync_on
                    && let Some((text, hash)) = clipboard.poll_changed() {
                        let _ = ctrl_tx.send_json(&ControlMessage::ClipboardText { text, hash }).await;
                    }
            }
            Some(cmd) = cmd_rx.recv() => {
                let is_disc = matches!(cmd, ControlMessage::Disconnect);
                if ctrl_tx.send_json(&cmd).await.is_err() || is_disc {
                    break;
                }
            }
            Some(cmd) = internal_cmd_rx.recv() => {
                if ctrl_tx.send_json(&cmd).await.is_err() {
                    break;
                }
            }
            ev_res = ctrl_rx.recv_json::<HostEvent>() => {
                let Ok(ev) = ev_res else {
                    let mut s = state.lock().unwrap();
                    if !matches!(s.status, SessionStateKind::Disconnected(_)) {
                        s.status = SessionStateKind::Disconnected("Connection closed".into());
                    }
                    break;
                };
                match ev {
                    HostEvent::Pong { client_ms, server_ms } => {
                        let end_ms = now_unix_ms();
                        let rtt = end_ms.saturating_sub(client_ms) as u32;
                        let offset = estimate_clock_offset_ms(server_ms as i64, client_ms as i64, end_ms as i64);
                        *clock_offset_ms.lock().unwrap() = offset;
                        let mut m = metrics.lock().unwrap();
                        m.set_rtt_ms(rtt);
                        state.lock().unwrap().metrics = m.snapshot(end_ms);
                    }
                    HostEvent::StreamInfo { stream_generation, display_id, codec, encoder_impl, .. } => {
                        metrics.lock().unwrap().reset_stream(stream_generation);
                        let mut s = state.lock().unwrap();
                        s.active_display_id = display_id;
                        s.active_codec = codec;
                        s.metrics.encoder_impl = encoder_impl;
                    }
                    HostEvent::DisplaysUpdated { displays, active_display_id } => {
                        let mut s = state.lock().unwrap();
                        s.displays = displays;
                        s.active_display_id = active_display_id;
                    }
                    HostEvent::ControlGranted { lease } => {
                        let mut s = state.lock().unwrap();
                        s.controlling = true;
                        s.active_lease = Some(lease);
                        s.last_auto_revoke = None;
                    }
                    HostEvent::ControlRevoked { reason } => {
                        let mut s = state.lock().unwrap();
                        s.controlling = false;
                        s.active_lease = None;
                        if reason != "released" {
                            s.last_auto_revoke = Some(reason);
                        }
                    }
                    HostEvent::CursorUpdate { shape } => {
                        state.lock().unwrap().cursor_shape = shape;
                    }
                    HostEvent::ClipboardText { text, hash } => {
                        if state.lock().unwrap().clipboard_sync {
                            let _ = clipboard.apply_remote(&text, hash);
                        }
                    }
                    HostEvent::AudioState { active, reason } => {
                        let mut s = state.lock().unwrap();
                        s.audio_active = active;
                        if let Some(r) = reason {
                            s.notice = Some(r);
                        }
                    }
                    HostEvent::PrivacyState { active } => {
                        state.lock().unwrap().privacy_active = active;
                    }
                    HostEvent::FileList { path, entries } => {
                        let mut s = state.lock().unwrap();
                        s.remote_dir = path;
                        s.remote_files = entries;
                    }
                    HostEvent::FileChunk { transfer_id, offset, total_bytes, data_b64, eof } => {
                        use tokio::io::AsyncWriteExt;
                        if let std::collections::hash_map::Entry::Vacant(e) = download_files.entry(transfer_id) {
                            let dest = download_targets.lock().unwrap().get(&transfer_id).cloned();
                            if let Some(dest) = dest
                                && let Ok(f) = tokio::fs::File::create(&dest).await {
                                    e.insert(f);
                                }
                        }
                        if let Some(f) = download_files.get_mut(&transfer_id) {
                            if let Ok(bytes) = STANDARD.decode(&data_b64) {
                                let _ = f.write_all(&bytes).await;
                                if let Some(t) = state.lock().unwrap().transfers.iter_mut().find(|t| t.transfer_id == transfer_id) {
                                    t.total_bytes = total_bytes;
                                    t.transferred_bytes = offset + bytes.len() as u64;
                                    t.done = eof;
                                }
                            }
                            if eof {
                                let _ = f.flush().await;
                                download_files.remove(&transfer_id);
                                download_targets.lock().unwrap().remove(&transfer_id);
                            }
                        }
                    }
                    HostEvent::FileAck { transfer_id, ok, message } => {
                        if let Some(t) = state.lock().unwrap().transfers.iter_mut().find(|t| t.transfer_id == transfer_id) {
                            if !ok {
                                t.error = message;
                            } else if message.as_deref() == Some("upload_complete") {
                                t.done = true;
                            }
                        }
                    }
                    HostEvent::TerminalOutput { data_b64, .. } => {
                        if let Ok(bytes) = STANDARD.decode(&data_b64) {
                            let text = String::from_utf8_lossy(&bytes);
                            let mut s = state.lock().unwrap();
                            s.terminal_output.push_str(&text);
                            if s.terminal_output.len() > 64 * 1024 {
                                let mut safe_cut = s.terminal_output.len() - 48 * 1024;
                                while safe_cut < s.terminal_output.len()
                                    && !s.terminal_output.is_char_boundary(safe_cut)
                                {
                                    safe_cut += 1;
                                }
                                s.terminal_output.drain(..safe_cut);
                            }
                        }
                    }
                    HostEvent::TerminalExited { code, .. } => {
                        let mut s = state.lock().unwrap();
                        s.terminal_output.push_str(&format!("\n[process exited: {:?}]\n", code));
                    }
                    HostEvent::Notice { message, .. } => {
                        state.lock().unwrap().notice = Some(message);
                    }
                    HostEvent::SessionEnded { reason } => {
                        state.lock().unwrap().status = SessionStateKind::Disconnected(reason);
                        notify_repaint(&repaint_cb);
                        break;
                    }
                    _ => {}
                }
                notify_repaint(&repaint_cb);
            }
        }
    }

    media_task.abort();
    closer.close();
    if let Some(c) = quic_client {
        c.close();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use crate::host::HostService;
    use tarodesk_protocol::DeviceIdentity;
    use tarodesk_relay::rendezvous::RendezvousHub;
    use tarodesk_relay::tarobird_compat::{
        TaroBirdRelayServerConfig, TlsFiles, spawn_tarobird_relay,
    };
    use tarodesk_transport::{TaroBirdRelayConfig, pem_cert_fingerprint256};

    #[tokio::test]
    async fn end_to_end_host_to_controller_video_lease_input_and_files() {
        let (host_id, host_pkcs8) = DeviceIdentity::generate("Test Host").unwrap();
        let mut cfg = AppConfig {
            device_name: "Test Host".into(),
            ..AppConfig::default()
        };
        cfg.security.host_enabled = true;
        cfg.security.allow_control = true;
        cfg.security.allow_file_transfer = true;
        cfg.security.allow_terminal = true;
        cfg.network.lan_discovery = false;

        let host = HostService::new(host_id, host_pkcs8, cfg, true);
        let addr = host.start(Some(0)).unwrap();
        let code = host.access_code();

        let (ctrl_id, ctrl_pkcs8) = DeviceIdentity::generate("Test Controller").unwrap();
        let session = RemoteSession::connect(
            ctrl_id,
            ctrl_pkcs8,
            ConnectOptions {
                target: format!("127.0.0.1:{}", addr.port()),
                access_code: Some(code),
                mode: SessionMode::Control,
                auth_mode: AuthMode::AccessCode,
                quality: QualityPreset::Smooth,
                preferred_codec: Some(VideoCodec::TileLz4),
                max_fps: 30,
                adaptive_resolution: true,
                request_trust: false,
                transport_mode: TransportMode::Auto,
                relay_server: None,
                expected_fingerprint: Some(host.snapshot().tls_fingerprint),
            },
        );

        let mut got_frame = false;
        let mut got_control = false;
        for _ in 0..80 {
            let snap = session.snapshot();
            if snap.status == SessionStateKind::Connected && snap.frame_version > 0 {
                got_frame = true;
            }
            if snap.controlling {
                got_control = true;
            }
            if got_frame && got_control {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(got_frame, "controller must receive live decoded frames");
        assert!(got_control, "controller must receive active control lease");

        let work_dir = std::env::temp_dir().join(format!("tarodesk-e2e-{}", Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&work_dir);
        let src_file = work_dir.join("upload_src.txt");
        let uploaded_file = work_dir.join("uploaded.txt");
        let downloaded_file = work_dir.join("downloaded.txt");
        std::fs::write(&src_file, b"Hello from TaroDesk QUIC file transfer!").unwrap();

        session.list_remote_files(Some(work_dir.to_string_lossy().into_owned()));
        let mut got_files = false;
        for _ in 0..40 {
            if !session.snapshot().remote_dir.is_empty() {
                got_files = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            got_files,
            "controller must receive remote directory listing"
        );

        let up_id = session.upload_file(
            src_file.clone(),
            uploaded_file.to_string_lossy().into_owned(),
        );
        for _ in 0..60 {
            if session
                .snapshot()
                .transfers
                .iter()
                .any(|t| t.transfer_id == up_id && t.done)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            std::fs::read(&uploaded_file).unwrap(),
            b"Hello from TaroDesk QUIC file transfer!"
        );

        let dl_id = session.download_file(
            uploaded_file.to_string_lossy().into_owned(),
            downloaded_file.clone(),
        );
        for _ in 0..60 {
            if session
                .snapshot()
                .transfers
                .iter()
                .any(|t| t.transfer_id == dl_id && t.done)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            std::fs::read(&downloaded_file).unwrap(),
            b"Hello from TaroDesk QUIC file transfer!"
        );

        session.open_terminal(80, 24);
        tokio::time::sleep(Duration::from_millis(200)).await;
        #[cfg(windows)]
        session.send_terminal_input("echo TARODESK_PTY_OK\r\n");
        #[cfg(not(windows))]
        session.send_terminal_input("echo TARODESK_PTY_OK\n");
        let mut pty_ok = false;
        for _ in 0..120 {
            if session
                .snapshot()
                .terminal_output
                .contains("TARODESK_PTY_OK")
            {
                pty_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(pty_ok, "remote PTY terminal must echo command output");

        let _ = std::fs::remove_dir_all(&work_dir);
        session.disconnect();
        host.stop();
    }

    #[tokio::test]
    async fn end_to_end_via_tarobird_relay_mtls() {
        // Generate hermetic CA + Relay Server cert + Host mTLS client cert
        let pki_dir = std::env::temp_dir().join(format!("tarodesk-tb-pki-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&pki_dir).unwrap();

        let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let srv_params = rcgen::CertificateParams::new(vec!["relay.tarobird.test".into()]).unwrap();
        let srv_key = rcgen::KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

        let cli_params = rcgen::CertificateParams::new(vec!["host.tarobird.test".into()]).unwrap();
        let cli_key = rcgen::KeyPair::generate().unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

        let ca_path = pki_dir.join("ca.pem");
        let srv_cert_path = pki_dir.join("server.pem");
        let srv_key_path = pki_dir.join("server.key");
        let cli_cert_path = pki_dir.join("client.pem");
        let cli_key_path = pki_dir.join("client.key");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        std::fs::write(&srv_cert_path, srv_cert.pem()).unwrap();
        std::fs::write(&srv_key_path, srv_key.serialize_pem()).unwrap();
        std::fs::write(&cli_cert_path, cli_cert.pem()).unwrap();
        std::fs::write(&cli_key_path, cli_key.serialize_pem()).unwrap();

        let client_fp = pem_cert_fingerprint256(&cli_cert_path).unwrap();

        // Boot real TaroBird-compatible mTLS relay (`tarocub-relay-control-v4` + `pool-v1` + SNI passthrough)
        let relay = spawn_tarobird_relay(TaroBirdRelayServerConfig {
            server_name: "relay.tarobird.test".into(),
            public_host: "127.0.0.1".parse().unwrap(),
            public_port: 0,
            tunnel_host: "127.0.0.1".parse().unwrap(),
            tunnel_port: 0,
            health_port: None,
            client_fingerprint256: client_fp,
            additional_hosts: vec![],
            max_connections: 32,
            max_total_connections: 64,
            screen_udp: None,
            tls: TlsFiles {
                ca: ca_path.clone(),
                cert: srv_cert_path,
                key: srv_key_path,
            },
        })
        .await
        .unwrap();

        let tunnel_port = relay.tunnel_addr.port();
        let public_port = relay.public_addrs[0].port();

        // Start TaroDesk Host pointing outbound to TaroBird Relay
        let (host_id, host_pkcs8) = DeviceIdentity::generate("Relayed Mac").unwrap();
        let mut cfg = AppConfig {
            device_name: "Relayed Mac".into(),
            ..AppConfig::default()
        };
        cfg.network.lan_discovery = false;
        cfg.security.allow_terminal = true;
        cfg.network.tarobird_relay = TaroBirdRelayConfig {
            enabled: true,
            host: "127.0.0.1".into(),
            tunnel_port,
            public_port,
            server_name: "relay.tarobird.test".into(),
            ca_cert_path: ca_path.to_string_lossy().into_owned(),
            client_cert_path: cli_cert_path.to_string_lossy().into_owned(),
            client_key_path: cli_key_path.to_string_lossy().into_owned(),
            enable_screen_udp: false,
        };

        let host = HostService::new(host_id, host_pkcs8, cfg, true);
        let _ = host.start(Some(0)).unwrap();
        let code = host.access_code();

        // Wait for Host to register on TaroBird Relay & warm standby pool
        let mut relay_online = false;
        for _ in 0..60 {
            let snap = host.snapshot();
            if snap.tarobird_relay.connected && snap.tarobird_relay.standby_pool_count > 0 {
                relay_online = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            relay_online,
            "Host must connect to TaroBird Relay (v4) and warm standby pool"
        );

        // Connect Controller strictly via TaroBird Relay public TLS port with SNI
        let (ctrl_id, ctrl_pkcs8) = DeviceIdentity::generate("Remote Viewer").unwrap();
        let session = RemoteSession::connect(
            ctrl_id,
            ctrl_pkcs8,
            ConnectOptions {
                target: format!("tarobird://127.0.0.1:{public_port}?sni=relay.tarobird.test"),
                access_code: Some(code),
                mode: SessionMode::Control,
                auth_mode: AuthMode::AccessCode,
                quality: QualityPreset::Smooth,
                preferred_codec: Some(VideoCodec::TileLz4),
                max_fps: 20,
                adaptive_resolution: true,
                request_trust: false,
                transport_mode: TransportMode::Auto,
                relay_server: None,
                expected_fingerprint: Some(host.snapshot().tls_fingerprint),
            },
        );

        let mut got_frame = false;
        let mut got_control = false;
        let mut route = RouteKind::Connecting;
        for _ in 0..100 {
            let snap = session.snapshot();
            if snap.status == SessionStateKind::Connected && snap.frame_version > 0 {
                got_frame = true;
                route = snap.metrics.route;
            }
            if snap.controlling {
                got_control = true;
            }
            if got_frame && got_control {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            got_frame,
            "Controller must receive live frames via TaroBird Relay"
        );
        assert!(
            got_control,
            "Controller must acquire control lease via TaroBird Relay"
        );
        assert_eq!(route, RouteKind::TaroBirdRelay);

        // Verify remote PTY through TaroBird Relay end-to-end TLS tunnel
        session.open_terminal(80, 24);
        tokio::time::sleep(Duration::from_millis(200)).await;
        #[cfg(windows)]
        session.send_terminal_input("echo TAROBIRD_RELAY_E2E_OK\r\n");
        #[cfg(not(windows))]
        session.send_terminal_input("echo TAROBIRD_RELAY_E2E_OK\n");
        let mut pty_ok = false;
        for _ in 0..120 {
            if session
                .snapshot()
                .terminal_output
                .contains("TAROBIRD_RELAY_E2E_OK")
            {
                pty_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(pty_ok, "PTY terminal must work through TaroBird Relay");

        session.disconnect();
        host.stop();
        relay.stop();
        let _ = std::fs::remove_dir_all(&pki_dir);
    }

    #[tokio::test]
    async fn end_to_end_via_tarodesk_relay_attach_bridge() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = listener.local_addr().unwrap();
        let hub = RendezvousHub::new();
        let hub_bg = hub.clone();
        let relay_task = tokio::spawn(async move {
            loop {
                if let Ok((s, p)) = listener.accept().await {
                    let h = hub_bg.clone();
                    tokio::spawn(async move {
                        let _ = h.handle_connection(s, p).await;
                    });
                }
            }
        });

        let (host_id, host_pkcs8) = DeviceIdentity::generate("NAT Host").unwrap();
        let host_device_id = host_id.device_id.clone();
        let mut cfg = AppConfig {
            device_name: "NAT Host".into(),
            ..AppConfig::default()
        };
        cfg.network.lan_discovery = false;
        cfg.network.relay_server = relay_addr.to_string();

        let host = HostService::new(host_id, host_pkcs8, cfg, true);
        let _ = host.start(Some(0)).unwrap();
        let code = host.access_code();

        for _ in 0..40 {
            if host.snapshot().relay_connected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(host.snapshot().relay_connected);

        // Connect by 9-digit Device ID forcing `RelayOnly` (AttachBridge + E2E TLS 1.3)
        let (ctrl_id, ctrl_pkcs8) = DeviceIdentity::generate("NAT Controller").unwrap();
        let session = RemoteSession::connect(
            ctrl_id,
            ctrl_pkcs8,
            ConnectOptions {
                target: host_device_id,
                access_code: Some(code),
                mode: SessionMode::Control,
                auth_mode: AuthMode::AccessCode,
                quality: QualityPreset::Smooth,
                preferred_codec: Some(VideoCodec::TileLz4),
                max_fps: 20,
                adaptive_resolution: true,
                request_trust: false,
                transport_mode: TransportMode::RelayOnly,
                relay_server: Some(relay_addr.to_string()),
                expected_fingerprint: Some(host.snapshot().tls_fingerprint),
            },
        );

        let mut got_frame = false;
        let mut route = RouteKind::Connecting;
        for _ in 0..80 {
            let snap = session.snapshot();
            if snap.status == SessionStateKind::Connected && snap.frame_version > 0 {
                got_frame = true;
                route = snap.metrics.route;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            got_frame,
            "NAT-to-NAT AttachBridge must deliver live frames"
        );
        assert_eq!(route, RouteKind::TaroDeskRelay);

        session.disconnect();
        host.stop();
        relay_task.abort();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn end_to_end_macos_videotoolbox_h264() {
        let (host_id, host_pkcs8) = DeviceIdentity::generate("Apple Silicon Host").unwrap();
        let mut cfg = AppConfig {
            device_name: "Apple Silicon Host".into(),
            ..AppConfig::default()
        };
        cfg.network.lan_discovery = false;

        let host = HostService::new(host_id, host_pkcs8, cfg, true);
        let addr = host.start(Some(0)).unwrap();
        let code = host.access_code();

        let (ctrl_id, ctrl_pkcs8) = DeviceIdentity::generate("H264 Viewer").unwrap();
        let session = RemoteSession::connect(
            ctrl_id,
            ctrl_pkcs8,
            ConnectOptions {
                target: format!("127.0.0.1:{}", addr.port()),
                access_code: Some(code),
                mode: SessionMode::ViewOnly,
                auth_mode: AuthMode::AccessCode,
                quality: QualityPreset::Smooth,
                preferred_codec: Some(VideoCodec::H264),
                max_fps: 20,
                adaptive_resolution: false,
                request_trust: false,
                transport_mode: TransportMode::DirectOnly,
                relay_server: None,
                expected_fingerprint: Some(host.snapshot().tls_fingerprint),
            },
        );

        let mut got_h264 = false;
        for _ in 0..80 {
            let snap = session.snapshot();
            if snap.status == SessionStateKind::Connected
                && snap.frame_version > 0
                && snap.active_codec == VideoCodec::H264
            {
                got_h264 = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            got_h264,
            "macOS must stream real VideoToolbox HW H.264 frames end-to-end"
        );
        session.disconnect();
        host.stop();
    }

    #[tokio::test]
    async fn interactive_approval_and_wrong_code_rejection() {
        let (host_id, host_pkcs8) = DeviceIdentity::generate("Approval Host").unwrap();
        let mut cfg = AppConfig {
            device_name: "Approval Host".into(),
            ..AppConfig::default()
        };
        cfg.security.host_enabled = true;
        cfg.security.ask_before_allowing = true;
        cfg.network.lan_discovery = false;

        let host = Arc::new(HostService::new(host_id, host_pkcs8, cfg, true));
        let addr = host.start(Some(0)).unwrap();

        let (ctrl_id, ctrl_pkcs8) = DeviceIdentity::generate("Controller A").unwrap();
        let session = RemoteSession::connect(
            ctrl_id,
            ctrl_pkcs8,
            ConnectOptions {
                target: format!("127.0.0.1:{}", addr.port()),
                access_code: None,
                mode: SessionMode::ViewOnly,
                auth_mode: AuthMode::InteractiveApproval,
                quality: QualityPreset::Smooth,
                preferred_codec: Some(VideoCodec::TileLz4),
                max_fps: 15,
                adaptive_resolution: false,
                request_trust: true,
                transport_mode: TransportMode::Auto,
                relay_server: None,
                expected_fingerprint: Some(host.snapshot().tls_fingerprint),
            },
        );

        let mut req_id = None;
        for _ in 0..40 {
            let pending = host.snapshot().pending_approvals;
            if let Some(p) = pending.first() {
                req_id = Some(p.request_id);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let req_id = req_id.expect("host must surface interactive approval request");
        host.resolve_approval(
            req_id,
            crate::host::ApprovalDecision::AllowAndTrust(AccessPermission::ViewOnly),
        );

        let mut connected = false;
        for _ in 0..40 {
            if session.snapshot().status == SessionStateKind::Connected {
                connected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(connected, "approved controller must connect cleanly");
        session.disconnect();
        host.stop();
    }
}
