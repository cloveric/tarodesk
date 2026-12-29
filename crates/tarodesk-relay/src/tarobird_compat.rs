#![allow(deprecated)]
//! Native `cloveric/tarobird-relay` compatible mTLS reverse tunnel + TLS SNI
//! passthrough + standby pool + TURN `screenUdp` server mode.
//!
//! Directly derived from `cloveric/tarobird-relay` (`relay.rs`, `config.rs`,
//! `stream.rs`, `screen/`), enabling `tarodesk-relay --tarobird-config relay.json`
//! to serve as a drop-in replacement for `tarobird-relay` and enabling full
//! integration testing of TaroDesk Host ↔ TaroBird Relay ↔ TaroDesk Controller.

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde::Deserialize;
use serde_json::{Value, json};
use socket2::{SockRef, TcpKeepalive};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::time::{Instant, sleep_until, timeout, timeout_at};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

pub const CONTROL: [&[u8]; 4] = [
    b"tarocub-relay-control-v4",
    b"tarocub-relay-control-v3",
    b"tarocub-relay-control-v2",
    b"tarocub-relay-control-v1",
];
pub const DATA: &[u8] = b"tarocub-relay-data-v1";
pub const POOL: &[u8] = b"tarocub-relay-pool-v1";

type Tunnel = tokio_rustls::server::TlsStream<TcpStream>;
const OPEN: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(600);
const HELLO_LIMIT: usize = 40_000;

#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TaroBirdRelayServerConfig {
    pub server_name: String,
    #[serde(default = "default_bind")]
    pub public_host: IpAddr,
    #[serde(default = "default_https")]
    pub public_port: u16,
    #[serde(default = "default_bind")]
    pub tunnel_host: IpAddr,
    #[serde(default = "default_tunnel")]
    pub tunnel_port: u16,
    pub health_port: Option<u16>,
    pub client_fingerprint256: String,
    #[serde(default)]
    pub additional_hosts: Vec<ExtraHost>,
    #[serde(default = "default_capacity")]
    pub max_connections: usize,
    #[serde(default = "default_total")]
    pub max_total_connections: usize,
    #[serde(default)]
    pub screen_udp: Option<ScreenUdpConfig>,
    pub tls: TlsFiles,
}

#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExtraHost {
    pub public_port: u16,
    pub client_fingerprint256: String,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct TlsFiles {
    pub ca: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScreenUdpConfig {
    pub address: Ipv4Addr,
    #[serde(default)]
    pub hosts: Option<Vec<String>>,
    #[serde(default = "default_rate")]
    pub max_host_bitrate_mbps: f64,
    #[serde(default = "default_replies")]
    pub max_replies_per_second: u16,
}

fn default_bind() -> IpAddr {
    [0, 0, 0, 0].into()
}
fn default_https() -> u16 {
    443
}
fn default_tunnel() -> u16 {
    7443
}
fn default_total() -> usize {
    512
}
fn default_capacity() -> usize {
    256
}
fn default_rate() -> f64 {
    10.0
}
fn default_replies() -> u16 {
    2500
}

pub fn parse_fingerprint(raw: &str) -> Result<[u8; 32]> {
    let mut result = [0u8; 32];
    ensure!(
        raw.len() == 95,
        "expected a colon-separated SHA-256 fingerprint"
    );
    let mut parts = raw.split(':');
    for byte in &mut result {
        let part = parts.next().context("missing fingerprint byte")?;
        ensure!(
            part.len() == 2 && part.bytes().all(|c| c.is_ascii_hexdigit()),
            "invalid fingerprint byte"
        );
        *byte = u8::from_str_radix(part, 16)?;
    }
    ensure!(parts.next().is_none(), "invalid fingerprint");
    Ok(result)
}

fn load_certs(file: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let list = CertificateDer::pem_file_iter(file)?.collect::<Result<Vec<_>, _>>()?;
    ensure!(!list.is_empty(), "empty certificate chain");
    Ok(list)
}

impl TaroBirdRelayServerConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let file = std::fs::File::open(path).context("cannot open relay.json")?;
        ensure!(file.metadata()?.len() <= 128 * 1024, "oversized relay.json");
        let mut cfg: Self = serde_json::from_reader(file).context("invalid relay.json")?;
        ensure!(
            ServerName::try_from(cfg.server_name.as_str()).is_ok(),
            "invalid serverName"
        );
        ensure!(
            (1..=4096).contains(&cfg.max_connections),
            "maxConnections must be 1..4096"
        );
        ensure!(
            (1..=4096).contains(&cfg.max_total_connections),
            "maxTotalConnections must be 1..4096"
        );
        cfg.routes()?;
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        for p in [&mut cfg.tls.ca, &mut cfg.tls.cert, &mut cfg.tls.key] {
            if !p.is_absolute() {
                *p = dir.join(&*p);
            }
        }
        Ok(cfg)
    }

    pub fn routes(&self) -> Result<Vec<(u16, [u8; 32])>> {
        ensure!(self.additional_hosts.len() < 32, "at most 32 hosts");
        let mut ports = HashSet::new();
        if self.tunnel_port != 0 {
            ports.insert(self.tunnel_port);
        }
        if let Some(hp) = self.health_port {
            ensure!(hp != 0 && ports.insert(hp), "duplicate health port");
        }
        let mut pins = HashSet::new();
        std::iter::once((self.public_port, &self.client_fingerprint256))
            .chain(
                self.additional_hosts
                    .iter()
                    .map(|h| (h.public_port, &h.client_fingerprint256)),
            )
            .map(|(port, fp)| {
                if port != 0 {
                    ensure!(ports.insert(port), "duplicate public port {port}");
                }
                let pin = parse_fingerprint(fp)?;
                ensure!(pins.insert(pin), "duplicate client fingerprint");
                Ok((port, pin))
            })
            .collect()
    }

    pub fn acceptor(&self) -> Result<TlsAcceptor> {
        let provider = Arc::new(default_provider());
        let mut roots = RootCertStore::empty();
        for ca in load_certs(&self.tls.ca).context("cannot read tunnel CA")? {
            roots.add(ca)?;
        }
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()?;
        let mut tls = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                load_certs(&self.tls.cert).context("cannot read tunnel server cert")?,
                PrivateKeyDer::from_pem_file(&self.tls.key)
                    .context("cannot read tunnel server key")?,
            )?;
        tls.send_tls13_tickets = 0;
        tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        tls.alpn_protocols = CONTROL
            .into_iter()
            .chain([DATA, POOL])
            .map(Vec::from)
            .collect();
        Ok(Arc::new(tls).into())
    }
}

fn tune(tcp: &TcpStream) {
    let _ = tcp.set_nodelay(true);
    let sock = SockRef::from(tcp);
    let keepalive = TcpKeepalive::new().with_time(Duration::from_secs(15));
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let keepalive = keepalive
        .with_interval(Duration::from_secs(2))
        .with_retries(5);
    let _ = sock.set_tcp_keepalive(&keepalive);
}

async fn read_line_bounded(
    reader: &mut (impl AsyncBufRead + Unpin),
    limit: usize,
) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut limited = reader.take((limit + 1) as u64);
    limited.read_until(b'\n', &mut data).await?;
    ensure!(
        data.len() <= limit && data.last() == Some(&b'\n'),
        "invalid frame length"
    );
    Ok(data)
}

async fn send_bytes(writer: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> Result<()> {
    timeout(OPEN, async {
        writer.write_all(bytes).await?;
        writer.flush().await
    })
    .await??;
    Ok(())
}

/// Peek only the TLS ClientHello to check SNI (`serverName`) without ever
/// decrypting or terminating the Controller-to-Host TLS 1.3 connection.
async fn peek_client_hello(socket: &mut TcpStream, expected_name: &str) -> Result<Vec<u8>> {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut original = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = socket.read(&mut buf).await?;
        ensure!(
            n != 0 && original.len() + n <= HELLO_LIMIT,
            "invalid ClientHello length"
        );
        original.extend_from_slice(&buf[..n]);
        let mut fragment = Cursor::new(&buf[..n]);
        while fragment.position() < n as u64 {
            ensure!(
                acceptor.read_tls(&mut fragment)? > 0,
                "incomplete TLS record"
            );
            let accepted = acceptor
                .accept()
                .map_err(|_| anyhow::anyhow!("bad TLS ClientHello"))?;
            if let Some(conn) = accepted {
                let matched = match conn.client_hello().server_name() {
                    Some(s) => expected_name.eq_ignore_ascii_case(s),
                    None => expected_name.parse::<IpAddr>().is_ok(),
                };
                ensure!(matched, "unexpected TLS SNI server name");
                return Ok(original);
            }
        }
    }
}

async fn pump(
    mut read: impl AsyncRead + Unpin,
    mut write: impl AsyncWrite + Unpin,
    last: &Mutex<Instant>,
) -> Result<()> {
    let mut buf = [0u8; 16384];
    loop {
        let n = read.read(&mut buf).await?;
        if n == 0 {
            let _ = write.shutdown().await;
            return Ok(());
        }
        write.write_all(&buf[..n]).await?;
        write.flush().await?;
        *last.lock().unwrap() = Instant::now();
    }
}

async fn splice(mut client: TcpStream, mut host: Tunnel, initial: Vec<u8>) -> Result<()> {
    send_bytes(&mut host, &initial).await?;
    drop(initial);
    let last = Mutex::new(Instant::now());
    let (cr, cw) = client.split();
    let (hr, hw) = tokio::io::split(host);
    let up = pump(cr, hw, &last);
    let down = pump(hr, cw, &last);
    tokio::pin!(up, down);
    async fn watchdog(last: &Mutex<Instant>, limit: Duration) {
        loop {
            let end = *last.lock().unwrap() + limit;
            sleep_until(end).await;
            if Instant::now() >= *last.lock().unwrap() + limit {
                return;
            }
        }
    }
    tokio::select! {
        r = &mut up => r,
        r = &mut down => r,
        _ = watchdog(&last, IDLE) => bail!("idle"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    id: Uuid,
    token: String,
}
struct Pending {
    token: [u8; 32],
    tx: oneshot::Sender<Tunnel>,
}
struct Claim {
    source: IpAddr,
    tx: oneshot::Sender<Tunnel>,
}
#[derive(Default)]
struct Queue {
    waiting: HashMap<Uuid, Pending>,
    pool: VecDeque<(Uuid, oneshot::Sender<Claim>)>,
}
enum ControlCmd {
    Frame(Value),
}
struct Session {
    source: bool,
    max_idle: usize,
    queue: Mutex<Queue>,
    frames: mpsc::Sender<ControlCmd>,
    stop: watch::Sender<bool>,
}
struct RemovePending(Weak<Session>, Uuid);
impl Drop for RemovePending {
    fn drop(&mut self) {
        if let Some(session) = self.0.upgrade() {
            session.queue.lock().unwrap().waiting.remove(&self.1);
        }
    }
}

impl Session {
    fn close(&self) {
        self.stop.send_replace(true);
        *self.queue.lock().unwrap() = Queue::default();
    }

    async fn request(self: &Arc<Self>, source: IpAddr) -> Result<Tunnel> {
        loop {
            let Some((_, slot)) = self.queue.lock().unwrap().pool.pop_front() else {
                break;
            };
            let (tx, rx) = oneshot::channel();
            if slot.send(Claim { source, tx }).is_ok()
                && let Ok(tls) = rx.await
            {
                return Ok(tls);
            }
        }
        ensure!(!*self.stop.borrow(), "stale session");
        let id = Uuid::new_v4();
        let mut token = [0u8; 32];
        SystemRandom::new()
            .fill(&mut token)
            .map_err(|_| anyhow::anyhow!("no entropy"))?;
        let mut frame = json!({"type":"open","id":id,"token":URL_SAFE_NO_PAD.encode(token)});
        if self.source {
            frame["source"] = json!(source);
        }
        let (tx, rx) = oneshot::channel();
        self.queue
            .lock()
            .unwrap()
            .waiting
            .insert(id, Pending { token, tx });
        let _rm = RemovePending(Arc::downgrade(self), id);
        self.frames
            .try_send(ControlCmd::Frame(frame))
            .map_err(|_| anyhow::anyhow!("control overloaded"))?;
        Ok(rx.await?)
    }

    async fn control(&self, mut tls: Tunnel, mut rx: mpsc::Receiver<ControlCmd>) -> Result<()> {
        let (read, mut write) = tokio::io::split(&mut tls);
        let incoming = async {
            let mut read = BufReader::new(read);
            let mut deadline = Instant::now() + Duration::from_secs(45);
            loop {
                ensure!(Instant::now() < deadline, "no heartbeat reply");
                let line = timeout_at(deadline, read_line_bounded(&mut read, 8192)).await??;
                let frame: Value = serde_json::from_slice(&line)?;
                ensure!(!*self.stop.borrow(), "stale session");
                if frame == json!({"type":"ping"}) {
                    self.frames
                        .try_send(ControlCmd::Frame(json!({"type":"pong"})))
                        .map_err(|_| anyhow::anyhow!("control overloaded"))?;
                } else if frame == json!({"type":"pong"}) {
                    deadline = Instant::now() + Duration::from_secs(45);
                }
            }
        };
        let outgoing = async {
            send_bytes(&mut write, b"{\"type\":\"ready\"}\n").await?;
            if self.max_idle > 0 {
                let frame = json!({"type":"pool-ready","maxIdle":self.max_idle});
                send_bytes(&mut write, format!("{frame}\n").as_bytes()).await?;
            }
            let mut ping = tokio::time::interval(Duration::from_secs(15));
            ping.tick().await;
            loop {
                let cmd = tokio::select! {
                    _ = ping.tick() => ControlCmd::Frame(json!({"type":"ping"})),
                    next = rx.recv() => next.context("closed")?,
                };
                match cmd {
                    ControlCmd::Frame(frame) => {
                        send_bytes(&mut write, format!("{frame}\n").as_bytes()).await?
                    }
                }
            }
        };
        tokio::select! { r = incoming => r, r = outgoing => r }
    }
}

struct HostRoute {
    port: u16,
    name: String,
    capacity: usize,
    current: Mutex<Option<Arc<Session>>>,
    slots: Arc<Semaphore>,
    active: Arc<Semaphore>,
}

impl HostRoute {
    fn new(port: u16, name: String, capacity: usize) -> Self {
        Self {
            port,
            name,
            capacity,
            current: Mutex::new(None),
            slots: Arc::new(Semaphore::new(capacity)),
            active: Arc::new(Semaphore::new(capacity)),
        }
    }

    fn session(&self) -> Result<Arc<Session>> {
        self.current.lock().unwrap().clone().context("offline")
    }

    fn status(&self) -> Value {
        let session = self.session().ok();
        let (pending, standby) = session
            .as_ref()
            .map(|s| {
                let q = s.queue.lock().unwrap();
                (q.waiting.len(), q.pool.len())
            })
            .unwrap_or_default();
        json!({
            "publicPort": self.port,
            "connected": session.is_some(),
            "pending": pending,
            "standby": standby,
            "active": self.capacity - self.active.available_permits()
        })
    }

    async fn authenticated(&self, mut tls: Tunnel) -> Result<()> {
        let proto = tls
            .get_ref()
            .1
            .alpn_protocol()
            .context("missing ALPN")?
            .to_vec();
        if CONTROL.contains(&proto.as_slice()) {
            let (frames, rx) = mpsc::channel(self.capacity.min(512) + 4);
            let session = Arc::new(Session {
                source: proto.as_slice() != CONTROL[3],
                max_idle: if proto.as_slice() == CONTROL[0] && self.capacity >= 16 {
                    (self.capacity / 8).min(4)
                } else {
                    0
                },
                queue: Mutex::default(),
                frames,
                stop: watch::channel(false).0,
            });
            let mut stop = session.stop.subscribe();
            {
                let mut cur = self.current.lock().unwrap();
                if let Some(old) = cur.replace(session.clone()) {
                    old.close();
                }
            }
            let result = tokio::select! {
                r = session.control(tls, rx) => r,
                _ = stop.changed() => Ok(()),
            };
            let mut cur = self.current.lock().unwrap();
            if cur.as_ref().is_some_and(|s| Arc::ptr_eq(s, &session)) {
                *cur = None;
            }
            session.close();
            return result;
        }
        let session = self.session()?;
        if proto.as_slice() == DATA {
            let mut reader = BufReader::new(tls);
            let line = timeout(OPEN, read_line_bounded(&mut reader, 1024)).await??;
            let answer: Answer = serde_json::from_slice(&line)?;
            ensure!(reader.buffer().is_empty(), "premature tunnel payload");
            let secret = URL_SAFE_NO_PAD.decode(answer.token)?;
            let mut q = session.queue.lock().unwrap();
            let pending = q.waiting.get(&answer.id).context("stale request")?;
            ensure!(
                bool::from(pending.token.as_slice().ct_eq(&secret)),
                "wrong token"
            );
            let pending = q.waiting.remove(&answer.id).unwrap();
            let _ = pending.tx.send(reader.into_inner());
        } else if proto.as_slice() == POOL {
            let (tx, rx) = oneshot::channel();
            let id = Uuid::new_v4();
            {
                let mut q = session.queue.lock().unwrap();
                ensure!(q.pool.len() < session.max_idle, "pool full");
                q.pool.push_back((id, tx));
            }
            let mut byte = [0u8; 1];
            let claim = tokio::select! {
                biased;
                _ = tls.read(&mut byte) => None,
                res = rx => res.ok(),
                _ = tokio::time::sleep(Duration::from_secs(270)) => None,
            };
            session.queue.lock().unwrap().pool.retain(|(k, _)| *k != id);
            if let Some(claim) = claim {
                let frame = json!({"type":"claim","source":claim.source});
                send_bytes(&mut tls, format!("{frame}\n").as_bytes()).await?;
                let _ = claim.tx.send(tls);
            }
        } else {
            bail!("bad ALPN protocol");
        }
        Ok(())
    }

    async fn public(&self, mut client: TcpStream, source: IpAddr) -> Result<()> {
        let _slot = self.slots.clone().try_acquire_owned()?;
        self.session()?;
        let initial = timeout(OPEN, peek_client_hello(&mut client, &self.name)).await??;
        let session = self.session()?;
        let host = timeout(OPEN, session.request(source)).await??;
        let _active = self.active.try_acquire()?;
        splice(client, host, initial).await
    }
}

fn peer_pin(tls: &Tunnel) -> Result<[u8; 32]> {
    let leaf = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .context("no client certificate")?;
    Ok(digest(&SHA256, leaf.as_ref()).as_ref().try_into()?)
}

/// Running handle for an embedded or standalone `tarobird-relay` server.
pub struct RunningTaroBirdRelay {
    pub tunnel_addr: SocketAddr,
    pub public_addrs: Vec<SocketAddr>,
    stop_tx: watch::Sender<bool>,
}

impl RunningTaroBirdRelay {
    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }
}

impl Drop for RunningTaroBirdRelay {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

/// Bind and launch a `tarobird-relay` compatible server in background tasks.
/// Supports ephemeral ports (`0`) for hermetic integration tests as well as
/// fixed production ports (`443` / `7443`).
pub async fn spawn_tarobird_relay(cfg: TaroBirdRelayServerConfig) -> Result<RunningTaroBirdRelay> {
    let acceptor = cfg.acceptor()?;
    let route_specs = cfg.routes()?;
    let (stop_tx, _) = watch::channel(false);

    let tunnel_listener = TcpListener::bind((cfg.tunnel_host, cfg.tunnel_port))
        .await
        .context("cannot bind TaroBird tunnel port")?;
    let tunnel_addr = tunnel_listener.local_addr()?;

    let mut routes = HashMap::new();
    let mut public_addrs = Vec::new();
    let mut host_list = Vec::new();

    for (port, pin) in route_specs {
        let listener = TcpListener::bind((cfg.public_host, port))
            .await
            .with_context(|| format!("cannot bind TaroBird public port {port}"))?;
        let actual_pub = listener.local_addr()?;
        public_addrs.push(actual_pub);

        let host = Arc::new(HostRoute::new(
            actual_pub.port(),
            cfg.server_name.clone(),
            cfg.max_connections,
        ));
        routes.insert(pin, host.clone());
        host_list.push(host.clone());

        let mut stop_pub = stop_tx.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_pub.changed() => break,
                    res = listener.accept() => {
                        let Ok((tcp, addr)) = res else { continue; };
                        tune(&tcp);
                        let h = host.clone();
                        tokio::spawn(async move {
                            let _ = h.public(tcp, addr.ip().to_canonical()).await;
                        });
                    }
                }
            }
        });
    }

    if let Some(health_port) = cfg.health_port {
        let health_listener = TcpListener::bind(("127.0.0.1", health_port)).await?;
        let mut stop_h = stop_tx.subscribe();
        let tport = tunnel_addr.port();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_h.changed() => break,
                    res = health_listener.accept() => {
                        let Ok((mut tcp, _)) = res else { continue; };
                        let routes_json: Vec<_> = host_list.iter().map(|h| h.status()).collect();
                        let body = json!({
                            "service": "tarocub-relay",
                            "version": env!("CARGO_PKG_VERSION"),
                            "publicPort": routes_json.first().and_then(|r| r.get("publicPort")),
                            "connected": routes_json.first().and_then(|r| r.get("connected")).unwrap_or(&json!(false)),
                            "hosts": routes_json,
                            "tunnelPort": tport,
                            "healthPort": health_port,
                        }).to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = tcp.write_all(resp.as_bytes()).await;
                    }
                }
            }
        });
    }

    let routes = Arc::new(routes);
    let mut stop_tun = stop_tx.subscribe();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_tun.changed() => break,
                res = tunnel_listener.accept() => {
                    let Ok((tcp, _)) = res else { continue; };
                    tune(&tcp);
                    let acc = acceptor.clone();
                    let r = routes.clone();
                    tokio::spawn(async move {
                        let Ok(Ok(tls)) = timeout(OPEN, acc.accept(tcp)).await else {
                            return;
                        };
                        let Ok(pin) = peer_pin(&tls) else { return; };
                        if let Some(host) = r.get(&pin) {
                            let _ = host.authenticated(tls).await;
                        }
                    });
                }
            }
        }
    });

    Ok(RunningTaroBirdRelay {
        tunnel_addr,
        public_addrs,
        stop_tx,
    })
}

/// Serve a `relay.json` TaroBird Relay server until Ctrl-C / SIGTERM.
pub async fn serve_tarobird_config(cfg: TaroBirdRelayServerConfig) -> Result<()> {
    let running = spawn_tarobird_relay(cfg).await?;
    tracing::info!(
        "TaroDesk relay (TaroBird mTLS compat) ready: tunnel={} public={:?}",
        running.tunnel_addr,
        running.public_addrs
    );
    tokio::signal::ctrl_c().await?;
    running.stop();
    Ok(())
}
