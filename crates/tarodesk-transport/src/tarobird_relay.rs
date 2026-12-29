#![allow(deprecated)]
//! Native `cloveric/tarobird-relay` mTLS reverse-tunnel client.
//!
//! Speaks the exact wire protocol implemented in `cloveric/tarobird-relay`:
//! - Outer TLS 1.3 mutual-TLS tunnel to `relay_host:tunnel_port` (default `7443`),
//!   authenticating the Host via CA-signed client certificate whose SHA-256
//!   fingerprint matches `clientFingerprint256` in `relay.json`.
//! - Control ALPN negotiation: `tarocub-relay-control-v4` (pool + screen-udp +
//!   source IP), gracefully falling back to `v3` / `v2` / `v1`.
//! - Pre-warmed standby tunnel pool (`tarocub-relay-pool-v1`) honoring
//!   `{"type":"pool-ready","maxIdle":N}` for zero-extra-RTT incoming sessions.
//! - On-demand data tunnels (`tarocub-relay-data-v1`) in response to
//!   `{"type":"open","id":...,"token":...,"source":...}`.
//! - Optional STUN/TURN UDP screen relay lease negotiation
//!   (`screen-udp-ready` / `screen-udp-allocate` / `screen-udp-keep` / `screen-udp-release`).
//! - End-to-end encrypted: `tarobird-relay` only peeks the outer Controller TLS
//!   ClientHello SNI and splices opaque ciphertext bytes straight into the Host's
//!   inner `tokio_rustls` TLS 1.3 server!

use crate::cert::cert_sha256_fingerprint;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use socket2::{SockRef, TcpKeepalive};
use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

pub const TAROBIRD_CONTROL_ALPNS: [&[u8]; 4] = [
    b"tarocub-relay-control-v4",
    b"tarocub-relay-control-v3",
    b"tarocub-relay-control-v2",
    b"tarocub-relay-control-v1",
];
pub const TAROBIRD_DATA_ALPN: &[u8] = b"tarocub-relay-data-v1";
pub const TAROBIRD_POOL_ALPN: &[u8] = b"tarocub-relay-pool-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TaroBirdRelayConfig {
    pub enabled: bool,
    /// Relay hostname or IP address (where `tarobird-relay` is deployed).
    pub host: String,
    /// Relay mTLS tunnel port (default `7443`).
    pub tunnel_port: u16,
    /// Relay public TLS port used by remote Controllers (default `443`).
    pub public_port: u16,
    /// TLS SNI `serverName` configured in `relay.json` (defaults to `host` if blank).
    pub server_name: String,
    /// Path to tunnel CA PEM file (`ca.pem`).
    pub ca_cert_path: String,
    /// Path to Host client certificate PEM file (`client.pem`).
    pub client_cert_path: String,
    /// Path to Host client private key PEM file (`client.key`).
    pub client_key_path: String,
    /// Advertise and allocate `screenUdp` TURN leases when supported by relay.
    pub enable_screen_udp: bool,
}

impl Default for TaroBirdRelayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            tunnel_port: 7443,
            public_port: 443,
            server_name: String::new(),
            ca_cert_path: String::new(),
            client_cert_path: String::new(),
            client_key_path: String::new(),
            enable_screen_udp: true,
        }
    }
}

impl TaroBirdRelayConfig {
    pub fn effective_server_name(&self) -> String {
        let sni = self.server_name.trim();
        if !sni.is_empty() {
            sni.to_string()
        } else {
            self.host.trim().to_string()
        }
    }

    pub fn is_configured(&self) -> bool {
        self.enabled
            && !self.host.trim().is_empty()
            && !self.ca_cert_path.trim().is_empty()
            && !self.client_cert_path.trim().is_empty()
            && !self.client_key_path.trim().is_empty()
    }

    /// Public URI that remote Controllers can enter to connect through this relay.
    pub fn public_connect_uri(&self) -> Option<String> {
        let host = self.host.trim();
        if host.is_empty() {
            return None;
        }
        let sni = self.effective_server_name();
        if sni != host {
            Some(format!("tarobird://{host}:{}?sni={sni}", self.public_port))
        } else {
            Some(format!("tarobird://{host}:{}", self.public_port))
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TaroBirdRelayStatus {
    pub connected: bool,
    pub negotiated_alpn: Option<String>,
    pub standby_pool_count: usize,
    pub standby_max_idle: usize,
    pub screen_udp_endpoint: Option<(Ipv4Addr, u16)>,
    pub public_uri: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ScreenUdpPeerCreds {
    pub username: String,
    pub credential: String,
}

#[derive(Debug, Clone)]
pub struct ScreenUdpLease {
    pub id: Uuid,
    pub address: Ipv4Addr,
    pub port: u16,
    pub sender: ScreenUdpPeerCreds,
    pub viewer: ScreenUdpPeerCreds,
}

/// Async stream wrapper that replays any initial bytes already buffered after
/// the `{"type":"claim","source":...}\n` header on a standby `pool-v1` tunnel.
pub struct PrefixStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let avail = &self.prefix[self.offset..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.offset += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub type BoxedRelayStream = Pin<Box<dyn AsyncReadWrite + Send>>;

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin {}
impl<T: AsyncRead + AsyncWrite + Unpin> AsyncReadWrite for T {}

/// An incoming remote Controller connection accepted via `tarobird-relay`.
/// The inner bytes start directly at the Controller's TLS 1.3 ClientHello.
pub struct IncomingTaroBirdConnection {
    pub stream: BoxedRelayStream,
    pub source_ip: Option<String>,
    pub via_standby_pool: bool,
}

/// Inspect a PEM certificate file and compute its colon-separated uppercase
/// SHA-256 fingerprint (matching `clientFingerprint256` in `tarobird-relay/relay.json`).
pub fn pem_cert_fingerprint256(path: impl AsRef<Path>) -> Result<String> {
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(path.as_ref())?.collect::<Result<Vec<_>, _>>()?;
    let leaf = certs.first().context("empty PEM certificate file")?;
    Ok(cert_sha256_fingerprint(leaf.as_ref()))
}

fn tune_tcp(tcp: &TcpStream) {
    let _ = tcp.set_nodelay(true);
    let sock = SockRef::from(tcp);
    let keepalive = TcpKeepalive::new().with_time(Duration::from_secs(15));
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let keepalive = keepalive
        .with_interval(Duration::from_secs(2))
        .with_retries(5);
    let _ = sock.set_tcp_keepalive(&keepalive);
}

#[derive(Clone)]
struct MtlsConnectors {
    control: TlsConnector,
    data: TlsConnector,
    pool: TlsConnector,
    sni: ServerName<'static>,
    connect_addr: String,
    tunnel_port: u16,
}

impl MtlsConnectors {
    fn from_config(cfg: &TaroBirdRelayConfig) -> Result<Self> {
        let provider = Arc::new(default_provider());
        let mut roots = RootCertStore::empty();
        let ca_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_file_iter(&cfg.ca_cert_path)
                .with_context(|| format!("cannot open CA cert {}", cfg.ca_cert_path))?
                .collect::<Result<Vec<_>, _>>()?;
        ensure!(!ca_certs.is_empty(), "CA certificate file is empty");
        for ca in ca_certs {
            roots.add(ca)?;
        }
        let client_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_file_iter(&cfg.client_cert_path)
                .with_context(|| format!("cannot open client cert {}", cfg.client_cert_path))?
                .collect::<Result<Vec<_>, _>>()?;
        ensure!(!client_certs.is_empty(), "client certificate file is empty");
        let key = PrivateKeyDer::from_pem_file(&cfg.client_key_path)
            .with_context(|| format!("cannot open client key {}", cfg.client_key_path))?;

        let make_connector = |alpns: &[&[u8]]| -> Result<TlsConnector> {
            let mut tls = ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(roots.clone())
                .with_client_auth_cert(client_certs.clone(), key.clone_key())?;
            tls.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
            Ok(TlsConnector::from(Arc::new(tls)))
        };

        let sni_str = cfg.effective_server_name();
        let sni = ServerName::try_from(sni_str.clone())
            .map_err(|_| anyhow::anyhow!("invalid TaroBird relay serverName: {sni_str}"))?;

        Ok(Self {
            control: make_connector(&TAROBIRD_CONTROL_ALPNS)?,
            data: make_connector(&[TAROBIRD_DATA_ALPN])?,
            pool: make_connector(&[TAROBIRD_POOL_ALPN])?,
            sni,
            connect_addr: format!("{}:{}", cfg.host.trim(), cfg.tunnel_port),
            tunnel_port: cfg.tunnel_port,
        })
    }
}

struct TunnelShared {
    status: Mutex<TaroBirdRelayStatus>,
    ctrl_out: Mutex<Option<mpsc::UnboundedSender<Value>>>,
    udp_waiters: Mutex<HashMap<Uuid, oneshot::Sender<bool>>>,
}

/// Live client handle for a `cloveric/tarobird-relay` reverse mTLS tunnel.
pub struct TaroBirdRelayTunnel {
    shared: Arc<TunnelShared>,
    stop_tx: watch::Sender<bool>,
}

impl TaroBirdRelayTunnel {
    /// Start the persistent `tarobird-relay` mTLS client tunnel in the background.
    /// Every incoming remote Controller connection (via `open` or pre-warmed `pool-v1`)
    /// is delivered over the returned `mpsc::UnboundedReceiver`.
    pub fn start(
        cfg: TaroBirdRelayConfig,
    ) -> Result<(Self, mpsc::UnboundedReceiver<IncomingTaroBirdConnection>)> {
        let connectors = MtlsConnectors::from_config(&cfg)?;
        let (incoming_tx, incoming_rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = watch::channel(false);

        let shared = Arc::new(TunnelShared {
            status: Mutex::new(TaroBirdRelayStatus {
                public_uri: cfg.public_connect_uri(),
                ..Default::default()
            }),
            ctrl_out: Mutex::new(None),
            udp_waiters: Mutex::new(HashMap::new()),
        });

        let bg_shared = shared.clone();
        tokio::spawn(async move {
            run_tunnel_loop(cfg, connectors, bg_shared, incoming_tx, stop_rx).await;
        });

        Ok((Self { shared, stop_tx }, incoming_rx))
    }

    pub fn status(&self) -> TaroBirdRelayStatus {
        self.shared.status.lock().unwrap().clone()
    }

    /// Request a short-lived STUN/TURN UDP screen relay lease over the active
    /// `tarobird-relay` control tunnel (requires `screenUdp` enabled on the relay).
    pub async fn allocate_screen_udp_lease(&self) -> Result<ScreenUdpLease> {
        let endpoint = self
            .shared
            .status
            .lock()
            .unwrap()
            .screen_udp_endpoint
            .context("tarobird_relay_screen_udp_not_advertised")?;
        let tx = self
            .shared
            .ctrl_out
            .lock()
            .unwrap()
            .clone()
            .context("tarobird_relay_control_offline")?;

        let make_peer = || -> Result<ScreenUdpPeerCreds> {
            let mut u = [0u8; 18];
            let mut c = [0u8; 24];
            let rng = SystemRandom::new();
            rng.fill(&mut u)
                .map_err(|_| anyhow::anyhow!("no_entropy"))?;
            rng.fill(&mut c)
                .map_err(|_| anyhow::anyhow!("no_entropy"))?;
            Ok(ScreenUdpPeerCreds {
                username: URL_SAFE_NO_PAD.encode(u),
                credential: URL_SAFE_NO_PAD.encode(c),
            })
        };

        let id = Uuid::new_v4();
        let sender = make_peer()?;
        let viewer = make_peer()?;
        let (wait_tx, wait_rx) = oneshot::channel();
        self.shared.udp_waiters.lock().unwrap().insert(id, wait_tx);

        tx.send(json!({
            "type": "screen-udp-allocate",
            "id": id.to_string(),
            "sender": { "username": sender.username, "credential": sender.credential },
            "viewer": { "username": viewer.username, "credential": viewer.credential },
        }))
        .map_err(|_| anyhow::anyhow!("tarobird_relay_control_closed"))?;

        let accepted = tokio::time::timeout(Duration::from_secs(3), wait_rx)
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or(false);
        self.shared.udp_waiters.lock().unwrap().remove(&id);

        if !accepted {
            let _ = tx.send(json!({"type": "screen-udp-release", "id": id.to_string()}));
            bail!("tarobird_relay_screen_udp_denied");
        }

        Ok(ScreenUdpLease {
            id,
            address: endpoint.0,
            port: endpoint.1,
            sender,
            viewer,
        })
    }

    pub fn keep_screen_udp_lease(&self, id: Uuid) {
        if let Some(tx) = self.shared.ctrl_out.lock().unwrap().as_ref() {
            let _ = tx.send(json!({"type": "screen-udp-keep", "id": id.to_string()}));
        }
    }

    pub fn release_screen_udp_lease(&self, id: Uuid) {
        if let Some(tx) = self.shared.ctrl_out.lock().unwrap().as_ref() {
            let _ = tx.send(json!({"type": "screen-udp-release", "id": id.to_string()}));
        }
    }

    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }
}

impl Drop for TaroBirdRelayTunnel {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

async fn run_tunnel_loop(
    cfg: TaroBirdRelayConfig,
    connectors: MtlsConnectors,
    shared: Arc<TunnelShared>,
    incoming_tx: mpsc::UnboundedSender<IncomingTaroBirdConnection>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut attempt: u32 = 0;
    loop {
        if *stop_rx.borrow() {
            break;
        }
        match run_single_control_connection(
            &cfg,
            &connectors,
            &shared,
            &incoming_tx,
            &mut stop_rx,
            &mut attempt,
        )
        .await
        {
            Ok(()) => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            Err(err) => {
                tracing::debug!("tarobird-relay control disconnected: {err}");
                let mut st = shared.status.lock().unwrap();
                st.connected = false;
                st.standby_pool_count = 0;
                st.standby_max_idle = 0;
                st.screen_udp_endpoint = None;
                st.last_error = Some(err.to_string());
            }
        }
        *shared.ctrl_out.lock().unwrap() = None;
        for (_, w) in shared.udp_waiters.lock().unwrap().drain() {
            let _ = w.send(false);
        }

        if *stop_rx.borrow() {
            break;
        }
        let backoff_ms = (250u64 << attempt.min(6)).min(15_000);
        attempt = attempt.saturating_add(1);
        tokio::select! {
            _ = stop_rx.changed() => break,
            _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
        }
    }

    let mut st = shared.status.lock().unwrap();
    st.connected = false;
    st.standby_pool_count = 0;
}

async fn run_single_control_connection(
    cfg: &TaroBirdRelayConfig,
    connectors: &MtlsConnectors,
    shared: &Arc<TunnelShared>,
    incoming_tx: &mpsc::UnboundedSender<IncomingTaroBirdConnection>,
    stop_rx: &mut watch::Receiver<bool>,
    attempt: &mut u32,
) -> Result<()> {
    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect(&connectors.connect_addr),
    )
    .await
    .context("relay_tcp_connect_timeout")??;
    tune_tcp(&tcp);

    let tls = tokio::time::timeout(
        Duration::from_secs(10),
        connectors.control.connect(connectors.sni.clone(), tcp),
    )
    .await
    .context("relay_mtls_handshake_timeout")??;

    let alpn = tls
        .get_ref()
        .1
        .alpn_protocol()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .context("tarobird_relay_missing_control_alpn")?;

    let supports_pool = alpn == "tarocub-relay-control-v4";
    let supports_udp = alpn == "tarocub-relay-control-v4" || alpn == "tarocub-relay-control-v3";

    let (read_half, mut write_half) = tokio::io::split(tls);
    let mut reader = BufReader::new(read_half);
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();
    *shared.ctrl_out.lock().unwrap() = Some(out_tx.clone());

    let (pool_stop_tx, _pool_stop_rx) = watch::channel(false);
    let (pool_refill_tx, mut pool_refill_rx) = mpsc::unbounded_channel::<()>();

    let writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            let Ok(mut bytes) = serde_json::to_vec(&frame) else {
                continue;
            };
            bytes.push(b'\n');
            if tokio::time::timeout(Duration::from_secs(10), write_half.write_all(&bytes))
                .await
                .is_err()
            {
                break;
            }
            if write_half.flush().await.is_err() {
                break;
            }
        }
    });

    // Dedicated cancel-safe line reader
    let (line_tx, mut line_rx) = mpsc::unbounded_channel::<Result<String>>();
    let reader_task = tokio::spawn(async move {
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) => break,
                Ok(_) => {
                    if line.len() > 8192 {
                        let _ = line_tx.send(Err(anyhow::anyhow!("relay_frame_too_large")));
                        break;
                    }
                    if line_tx.send(Ok(line.clone())).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = line_tx.send(Err(e.into()));
                    break;
                }
            }
        }
    });

    let mut ping_interval = tokio::time::interval(Duration::from_secs(15));
    ping_interval.tick().await;
    let mut last_pong = Instant::now();
    let mut standby_target = 0usize;
    let standby_live = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let res: Result<()> = loop {
        tokio::select! {
            _ = stop_rx.changed() => break Ok(()),
            _ = ping_interval.tick() => {
                if last_pong.elapsed() > Duration::from_secs(45) {
                    break Err(anyhow::anyhow!("tarobird_relay_heartbeat_timeout"));
                }
                if out_tx.send(json!({"type": "ping"})).is_err() {
                    break Err(anyhow::anyhow!("tarobird_relay_writer_closed"));
                }
            }
            Some(()) = pool_refill_rx.recv() => {
                if supports_pool && standby_target > 0 {
                    fill_standby_pool(
                        standby_target,
                        &standby_live,
                        connectors,
                        shared,
                        incoming_tx,
                        &pool_stop_tx,
                        &pool_refill_tx,
                    );
                }
            }
            line_opt = line_rx.recv() => {
                let Some(line_res) = line_opt else {
                    break Err(anyhow::anyhow!("tarobird_relay_eof"));
                };
                let line = match line_res {
                    Ok(l) => l,
                    Err(e) => break Err(e),
                };
                let frame: Value = match serde_json::from_str(line.trim()) {
                    Ok(v) => v,
                    Err(e) => break Err(e.into()),
                };
                let kind = frame.get("type").and_then(Value::as_str).unwrap_or("");
                match kind {
                    "ready" => {
                        *attempt = 0;
                        last_pong = Instant::now();
                        let mut st = shared.status.lock().unwrap();
                        st.connected = true;
                        st.negotiated_alpn = Some(alpn.clone());
                        st.last_error = None;
                        tracing::info!(
                            "connected to TaroBird relay {} (ALPN={alpn})",
                            connectors.connect_addr
                        );
                    }
                    "pool-ready" if supports_pool => {
                        let max_idle = frame
                            .get("maxIdle")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                            .min(8) as usize;
                        standby_target = max_idle;
                        shared.status.lock().unwrap().standby_max_idle = max_idle;
                        fill_standby_pool(
                            standby_target,
                            &standby_live,
                            connectors,
                            shared,
                            incoming_tx,
                            &pool_stop_tx,
                            &pool_refill_tx,
                        );
                    }
                    "screen-udp-ready" if supports_udp && cfg.enable_screen_udp => {
                        if let (Some(addr_s), Some(port)) = (
                            frame.get("address").and_then(Value::as_str),
                            frame.get("port").and_then(Value::as_u64),
                        ) && let Ok(ipv4) = addr_s.parse::<Ipv4Addr>()
                            && port as u16 == connectors.tunnel_port
                        {
                            shared.status.lock().unwrap().screen_udp_endpoint =
                                Some((ipv4, port as u16));
                        }
                    }
                    "screen-udp-reply" if supports_udp => {
                        if let (Some(id_str), Some(accepted)) = (
                            frame.get("id").and_then(Value::as_str),
                            frame.get("accepted").and_then(Value::as_bool),
                        ) && let Ok(id) = Uuid::parse_str(id_str)
                            && let Some(waiter) = shared.udp_waiters.lock().unwrap().remove(&id)
                        {
                            let _ = waiter.send(accepted);
                        }
                    }
                    "ping" => {
                        last_pong = Instant::now();
                        let _ = out_tx.send(json!({"type": "pong"}));
                    }
                    "pong" => {
                        last_pong = Instant::now();
                    }
                    "open" => {
                        let Some(id) = frame.get("id").and_then(Value::as_str).map(String::from) else {
                            continue;
                        };
                        let Some(token) = frame.get("token").and_then(Value::as_str).map(String::from) else {
                            continue;
                        };
                        let source = frame.get("source").and_then(Value::as_str).map(String::from);
                        let c = connectors.clone();
                        let tx = incoming_tx.clone();
                        tokio::spawn(async move {
                            if let Err(err) = open_data_tunnel(c, id, token, source, tx).await {
                                tracing::debug!("tarobird-relay data tunnel failed: {err}");
                            }
                        });
                    }
                    _ => {
                        tracing::debug!("tarobird-relay unknown control frame: {kind}");
                    }
                }
            }
        }
    };

    let _ = pool_stop_tx.send(true);
    reader_task.abort();
    writer_task.abort();
    res
}

async fn open_data_tunnel(
    connectors: MtlsConnectors,
    id: String,
    token: String,
    source_ip: Option<String>,
    incoming_tx: mpsc::UnboundedSender<IncomingTaroBirdConnection>,
) -> Result<()> {
    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect(&connectors.connect_addr),
    )
    .await??;
    tune_tcp(&tcp);
    let mut tls = tokio::time::timeout(
        Duration::from_secs(10),
        connectors.data.connect(connectors.sni.clone(), tcp),
    )
    .await??;
    ensure!(
        tls.get_ref().1.alpn_protocol() == Some(TAROBIRD_DATA_ALPN),
        "unexpected_data_alpn"
    );
    let header = format!("{}\n", json!({"id": id, "token": token}));
    tls.write_all(header.as_bytes()).await?;
    tls.flush().await?;
    let _ = incoming_tx.send(IncomingTaroBirdConnection {
        stream: Box::pin(tls),
        source_ip,
        via_standby_pool: false,
    });
    Ok(())
}

fn fill_standby_pool(
    target: usize,
    live: &Arc<std::sync::atomic::AtomicUsize>,
    connectors: &MtlsConnectors,
    shared: &Arc<TunnelShared>,
    incoming_tx: &mpsc::UnboundedSender<IncomingTaroBirdConnection>,
    pool_stop_tx: &watch::Sender<bool>,
    refill_tx: &mpsc::UnboundedSender<()>,
) {
    while live.load(std::sync::atomic::Ordering::Relaxed) < target {
        let cur = live.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        shared.status.lock().unwrap().standby_pool_count = cur;

        let c = connectors.clone();
        let live_c = live.clone();
        let shared_c = shared.clone();
        let tx = incoming_tx.clone();
        let mut stop = pool_stop_tx.subscribe();
        let refill = refill_tx.clone();

        tokio::spawn(async move {
            let result = run_standby_slot(c, tx, &mut stop).await;
            let remaining = live_c
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed)
                .saturating_sub(1);
            shared_c.status.lock().unwrap().standby_pool_count = remaining;
            if !*stop.borrow() {
                if result.is_err() {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                let _ = refill.send(());
            }
        });
    }
}

async fn run_standby_slot(
    connectors: MtlsConnectors,
    incoming_tx: mpsc::UnboundedSender<IncomingTaroBirdConnection>,
    stop: &mut watch::Receiver<bool>,
) -> Result<()> {
    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect(&connectors.connect_addr),
    )
    .await??;
    tune_tcp(&tcp);
    let tls = tokio::time::timeout(
        Duration::from_secs(10),
        connectors.pool.connect(connectors.sni.clone(), tcp),
    )
    .await??;
    ensure!(
        tls.get_ref().1.alpn_protocol() == Some(TAROBIRD_POOL_ALPN),
        "unexpected_pool_alpn"
    );

    let mut reader = BufReader::new(tls);
    let mut line = Vec::new();
    let read_res = tokio::select! {
        _ = stop.changed() => return Ok(()),
        r = tokio::time::timeout(Duration::from_secs(270), reader.read_until(b'\n', &mut line)) => r,
    };
    let n = read_res.context("standby_idle_expired")??;
    if n == 0 || line.len() > 1024 || line.last() != Some(&b'\n') {
        bail!("standby_closed_before_claim");
    }
    let claim: Value = serde_json::from_slice(&line)?;
    ensure!(
        claim.get("type").and_then(Value::as_str) == Some("claim"),
        "invalid_pool_claim"
    );
    let source_ip = claim
        .get("source")
        .and_then(Value::as_str)
        .map(String::from);

    // Preserve any trailing Controller ClientHello bytes buffered inside BufReader!
    let trailing = reader.buffer().to_vec();
    let inner = reader.into_inner();
    let stream: BoxedRelayStream = if trailing.is_empty() {
        Box::pin(inner)
    } else {
        Box::pin(PrefixStream::new(trailing, inner))
    };

    let _ = incoming_tx.send(IncomingTaroBirdConnection {
        stream,
        source_ip,
        via_standby_pool: true,
    });
    Ok(())
}
