//! QUIC-over-TURN-UDP transport adapter for `cloveric/tarobird-relay`'s
//! `screenUdp` channel (`screen-udp-allocate` + RFC 5766 TURN `ChannelData`).
//!
//! Runs unmodified `quinn` (QUIC + TLS 1.3 + BBR) directly inside `tarobird-relay`'s
//! authenticated TURN `ChannelData` (`0x4000`) framing — zero changes required on
//! existing deployed `tarobird-relay` servers and zero TCP head-of-line blocking!

use anyhow::{Context, Result, bail, ensure};
use md5::{Digest, Md5};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use ring::hmac;
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll, ready};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::net::UdpSocket;
use uuid::Uuid;

const STUN_COOKIE: u32 = 0x2112_a442;
const REALM: &[u8] = b"tarobird-screen";
pub const TURN_CHANNEL_NUM: u16 = 0x4000;
/// Safe QUIC MTU ceiling inside 4-byte TURN ChannelData over IPv4 UDP (1452 - 4).
pub const TURN_QUIC_MAX_MTU: u16 = 1448;

const ALLOCATE: u16 = 0x0003;
const REFRESH: u16 = 0x0004;
const PERMISSION: u16 = 0x0008;
const CHANNEL_BIND: u16 = 0x0009;
const USERNAME: u16 = 0x0006;
const INTEGRITY: u16 = 0x0008;
const CHANNEL: u16 = 0x000c;
const LIFETIME: u16 = 0x000d;
const PEER: u16 = 0x0012;
const REALM_ATTR: u16 = 0x0014;
const NONCE: u16 = 0x0015;
const TRANSPORT: u16 = 0x0019;

fn encode_xor_addr(addr: SocketAddrV4) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[1] = 1;
    b[2..4].copy_from_slice(&(addr.port() ^ (STUN_COOKIE >> 16) as u16).to_be_bytes());
    b[4..8].copy_from_slice(&(u32::from(*addr.ip()) ^ STUN_COOKIE).to_be_bytes());
    b
}

fn encode_stun(
    kind: u16,
    tx: [u8; 12],
    attrs: &[(u16, &[u8])],
    key: Option<&hmac::Key>,
) -> Vec<u8> {
    let n: usize = attrs
        .iter()
        .map(|a| 4 + a.1.len().next_multiple_of(4))
        .sum::<usize>()
        + if key.is_some() { 24 } else { 0 };
    let mut out = Vec::with_capacity(20 + n);
    out.extend(kind.to_be_bytes());
    out.extend((n as u16).to_be_bytes());
    out.extend(STUN_COOKIE.to_be_bytes());
    out.extend(tx);
    for &(tag, val) in attrs {
        out.extend(tag.to_be_bytes());
        out.extend((val.len() as u16).to_be_bytes());
        out.extend_from_slice(val);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    if let Some(k) = key {
        let sig = hmac::sign(k, &out);
        out.extend(INTEGRITY.to_be_bytes());
        out.extend(20u16.to_be_bytes());
        out.extend_from_slice(sig.as_ref());
    }
    out
}

type StunReply<'a> = (u16, [u8; 12], Vec<(u16, &'a [u8])>);

fn parse_stun_reply(data: &[u8]) -> Option<StunReply<'_>> {
    if data.len() < 20
        || (data[0] & 0xc0) != 0
        || data[4..8] != STUN_COOKIE.to_be_bytes()
        || u16::from_be_bytes([data[2], data[3]]) as usize != data.len() - 20
    {
        return None;
    }
    let kind = u16::from_be_bytes([data[0], data[1]]);
    let tx: [u8; 12] = data[8..20].try_into().ok()?;
    let mut attrs = Vec::new();
    let mut at = 20;
    while at + 4 <= data.len() {
        let tag = u16::from_be_bytes([data[at], data[at + 1]]);
        let len = u16::from_be_bytes([data[at + 2], data[at + 3]]) as usize;
        let val = data.get(at + 4..at + 4 + len)?;
        attrs.push((tag, val));
        at += 4 + len.next_multiple_of(4);
    }
    Some((kind, tx, attrs))
}

fn turn_hmac_key(username: &str, credential: &str) -> hmac::Key {
    let md5 = Md5::new()
        .chain_update(username.as_bytes())
        .chain_update(b":")
        .chain_update(REALM)
        .chain_update(b":")
        .chain_update(credential.as_bytes())
        .finalize();
    hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &md5)
}

async fn stun_rpc(
    io: &UdpSocket,
    relay: SocketAddrV4,
    kind: u16,
    extra: &[(u16, &[u8])],
    user: &str,
    key: &hmac::Key,
    nonce: &mut Vec<u8>,
) -> Result<()> {
    let target = SocketAddr::V4(relay);
    for attempt in 0..4u8 {
        let mut attrs: Vec<(u16, &[u8])> = extra.to_vec();
        if !nonce.is_empty() {
            attrs.extend([
                (USERNAME, user.as_bytes()),
                (REALM_ATTR, REALM),
                (NONCE, nonce.as_slice()),
            ]);
        }
        let tx: [u8; 12] = Uuid::new_v4().as_bytes()[..12].try_into().unwrap();
        let pkt = encode_stun(kind, tx, &attrs, (!nonce.is_empty()).then_some(key));
        io.send_to(&pkt, target).await?;

        let mut buf = [0u8; 1600];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), io.recv_from(&mut buf))
            .await
            .context("turn_rpc_timeout")??;
        let Some((rk, rtx, rattrs)) = parse_stun_reply(&buf[..n]) else {
            bail!("turn_invalid_stun_reply");
        };
        ensure!(bool::from(rtx.ct_eq(&tx)), "turn_tx_mismatch");
        if rk == (kind | 0x0100) {
            return Ok(());
        }
        if let Some((_, new_nonce)) = rattrs.iter().find(|(t, _)| *t == NONCE) {
            *nonce = new_nonce.to_vec();
            if attempt < 3 {
                continue;
            }
        }
        bail!("turn_rpc_rejected: kind=0x{rk:04x}");
    }
    bail!("turn_rpc_retries_exhausted")
}

/// `quinn::AsyncUdpSocket` wrapping a bound `tarobird-relay` TURN `ChannelData`
/// allocation (`0x4000`), allowing unmodified QUIC + TLS 1.3 + BBR over UDP relay.
#[derive(Debug)]
pub struct TurnUdpSocket {
    io: Arc<UdpSocket>,
    relay: SocketAddr,
}

#[derive(Debug)]
struct TurnPoller(Arc<TurnUdpSocket>);

impl UdpPoller for TurnPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.0.io.poll_send_ready(cx)
    }
}

impl TurnUdpSocket {
    /// Perform full TURN `ALLOCATE` + `CREATE_PERMISSION` + `CHANNEL_BIND` against
    /// `tarobird-relay`'s `screenUdp` socket (handling `401 Unauthorized` &
    /// `438 Stale Nonce` challenges automatically).
    pub async fn bind_to_tarobird_relay(
        relay: SocketAddrV4,
        username: &str,
        credential: &str,
    ) -> Result<Arc<Self>> {
        let io = UdpSocket::bind("0.0.0.0:0").await?;
        let key = turn_hmac_key(username, credential);
        let mut nonce = Vec::new();
        let peer_attr = encode_xor_addr(relay);

        stun_rpc(
            &io,
            relay,
            ALLOCATE,
            &[(TRANSPORT, &[17, 0, 0, 0])],
            username,
            &key,
            &mut nonce,
        )
        .await?;
        stun_rpc(
            &io,
            relay,
            PERMISSION,
            &[(PEER, &peer_attr)],
            username,
            &key,
            &mut nonce,
        )
        .await?;
        stun_rpc(
            &io,
            relay,
            CHANNEL_BIND,
            &[(CHANNEL, &[0x40, 0x00, 0x00, 0x00]), (PEER, &peer_attr)],
            username,
            &key,
            &mut nonce,
        )
        .await?;

        Ok(Arc::new(Self {
            io: Arc::new(io),
            relay: SocketAddr::V4(relay),
        }))
    }

    /// Send a TURN `REFRESH` keepalive (call every ~45s to keep the 90s allocation alive).
    pub async fn refresh(&self, username: &str, credential: &str) -> Result<()> {
        let SocketAddr::V4(relay) = self.relay else {
            bail!("turn_requires_ipv4");
        };
        let key = turn_hmac_key(username, credential);
        let mut nonce = Vec::new();
        let life = 90u32.to_be_bytes();
        stun_rpc(
            &self.io,
            relay,
            REFRESH,
            &[(LIFETIME, &life)],
            username,
            &key,
            &mut nonce,
        )
        .await
    }

    pub fn relay_addr(&self) -> SocketAddr {
        self.relay
    }
}

impl AsyncUdpSocket for TurnUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(TurnPoller(self))
    }

    fn try_send(&self, t: &Transmit<'_>) -> io::Result<()> {
        let mut framed = Vec::with_capacity(4 + t.contents.len());
        framed.extend_from_slice(&TURN_CHANNEL_NUM.to_be_bytes());
        framed.extend_from_slice(&(t.contents.len() as u16).to_be_bytes());
        framed.extend_from_slice(t.contents);
        self.io.try_send_to(&framed, self.relay).map(|_| ())
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut raw = [0u8; 1700];
        loop {
            let mut rb = tokio::io::ReadBuf::new(&mut raw);
            let from = ready!(self.io.poll_recv_from(cx, &mut rb))?;
            let p = rb.filled();
            if from != self.relay || p.len() < 4 {
                continue;
            }
            let chan = u16::from_be_bytes([p[0], p[1]]);
            if chan != TURN_CHANNEL_NUM {
                continue;
            }
            let len = u16::from_be_bytes([p[2], p[3]]) as usize;
            if len == 0 || len > p.len() - 4 || len > bufs[0].len() {
                continue;
            }
            bufs[0][..len].copy_from_slice(&p[4..4 + len]);
            meta[0] = RecvMeta {
                addr: self.relay,
                len,
                stride: len,
                ecn: None,
                dst_ip: None,
            };
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;
    use crate::cert::{PinnedOrTofuVerifier, TlsIdentity};
    use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
    use rustls::crypto::ring::default_provider;
    use std::collections::HashMap;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quic_over_turn_udp_channel_data_roundtrip() {
        let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(relay_v4) = relay_sock.local_addr().unwrap() else {
            panic!("expected IPv4 loopback");
        };

        // Minimal hermetic RFC 5766 TURN relay mirroring tarobird-relay's screenUdp:
        // issues 401 nonce challenge, validates HMAC-SHA1 MESSAGE-INTEGRITY, and relays 0x4000 ChannelData.
        let (u_host, c_host) = ("host_user_1234", "host_secret_5678");
        let (u_view, c_view) = ("view_user_9876", "view_secret_4321");
        let k_host = turn_hmac_key(u_host, c_host);
        let k_view = turn_hmac_key(u_view, c_view);
        let server_nonce = b"tarobird-turn-nonce-v1".to_vec();

        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut bound: HashMap<SocketAddr, String> = HashMap::new();
            let mut host_addr: Option<SocketAddr> = None;
            let mut view_addr: Option<SocketAddr> = None;
            loop {
                let Ok((n, from)) = relay_sock.recv_from(&mut buf).await else {
                    break;
                };
                let pkt = &buf[..n];
                // ChannelData 0x4000 forwarding between bound host & viewer
                if pkt.len() >= 4 && u16::from_be_bytes([pkt[0], pkt[1]]) == TURN_CHANNEL_NUM {
                    let dst = if Some(from) == host_addr {
                        view_addr
                    } else if Some(from) == view_addr {
                        host_addr
                    } else {
                        None
                    };
                    if let Some(d) = dst {
                        let _ = relay_sock.send_to(pkt, d).await;
                    }
                    continue;
                }
                let Some((kind, tx, attrs)) = parse_stun_reply(pkt) else {
                    continue;
                };
                let user = attrs
                    .iter()
                    .find(|(t, _)| *t == USERNAME)
                    .and_then(|(_, v)| std::str::from_utf8(v).ok());
                let nonce = attrs.iter().find(|(t, _)| *t == NONCE).map(|(_, v)| *v);
                if user.is_none() || nonce != Some(server_nonce.as_slice()) {
                    // 401 Unauthorized error response with REALM + NONCE
                    let err = encode_stun(
                        kind | 0x0110,
                        tx,
                        &[(REALM_ATTR, REALM), (NONCE, &server_nonce)],
                        None,
                    );
                    let _ = relay_sock.send_to(&err, from).await;
                    continue;
                }
                let user = user.unwrap();
                let key = if user == u_host {
                    &k_host
                } else if user == u_view {
                    &k_view
                } else {
                    continue;
                };
                if kind == CHANNEL_BIND {
                    bound.insert(from, user.to_string());
                    if user == u_host {
                        host_addr = Some(from);
                    } else {
                        view_addr = Some(from);
                    }
                }
                let ok = encode_stun(kind | 0x0100, tx, &[], Some(key));
                let _ = relay_sock.send_to(&ok, from).await;
            }
        });

        let turn_host = TurnUdpSocket::bind_to_tarobird_relay(relay_v4, u_host, c_host)
            .await
            .unwrap();
        let turn_view = TurnUdpSocket::bind_to_tarobird_relay(relay_v4, u_view, c_view)
            .await
            .unwrap();
        turn_host.refresh(u_host, c_host).await.unwrap();

        let id = TlsIdentity::generate("tarodesk.turn.test").unwrap();
        let fp = id.sha256_fingerprint.clone();
        let provider = Arc::new(default_provider());

        let mut tc = quinn::TransportConfig::default();
        let mut mtu = quinn::MtuDiscoveryConfig::default();
        mtu.upper_bound(TURN_QUIC_MAX_MTU);
        tc.mtu_discovery_config(Some(mtu));
        tc.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        let tc = Arc::new(tc);

        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(id.rustls_cert_chain(), id.rustls_private_key())
            .unwrap();
        srv_tls.alpn_protocols = vec![tarodesk_protocol::ALPN_TARODESK.to_vec()];
        let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(srv_tls).unwrap(),
        ));
        srv_cfg.transport_config(tc.clone());

        let mut cli_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(PinnedOrTofuVerifier::new(Some(fp)))
            .with_no_client_auth();
        cli_tls.alpn_protocols = vec![tarodesk_protocol::ALPN_TARODESK.to_vec()];
        let mut cli_cfg =
            quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(cli_tls).unwrap()));
        cli_cfg.transport_config(tc);

        let rt: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
        let host_ep = quinn::Endpoint::new_with_abstract_socket(
            Default::default(),
            Some(srv_cfg),
            turn_host,
            rt.clone(),
        )
        .unwrap();
        let view_ep =
            quinn::Endpoint::new_with_abstract_socket(Default::default(), None, turn_view, rt)
                .unwrap();

        let (hc, vc) = tokio::join!(
            async { host_ep.accept().await.unwrap().await.unwrap() },
            async {
                view_ep
                    .connect_with(cli_cfg, SocketAddr::V4(relay_v4), "tarodesk.turn.test")
                    .unwrap()
                    .await
                    .unwrap()
            }
        );

        let payload = vec![0x5Au8; 64 * 1024];
        let expected = payload.clone();
        let send_task = tokio::spawn(async move {
            let mut uni = hc.open_uni().await.unwrap();
            uni.write_all(&payload).await.unwrap();
            uni.finish().unwrap();
            let _ = uni.stopped().await;
        });
        let mut recv_uni = vc.accept_uni().await.unwrap();
        let received = recv_uni.read_to_end(128 * 1024).await.unwrap();
        assert_eq!(received, expected);

        send_task.await.unwrap();
        relay_task.abort();
    }
}
