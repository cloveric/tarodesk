#![allow(deprecated)]
//! Unified end-to-end encrypted session transport supporting BOTH:
//! 1. **QUIC (UDP, TLS 1.3 + BBR)** for direct LAN, Tailscale, and P2P connections.
//! 2. **End-to-End TLS 1.3 over multiplexed byte streams** for `tarobird-relay`
//!    (mTLS reverse tunnel + SNI passthrough) and `tarodesk-relay` (`AttachBridge`).
//!
//! Over relayed TLS streams, control messages (input, leases, clipboard, files,
//! terminal) are strictly prioritized ahead of video frames, and video frames
//! use a bounded queue so slow WAN relays never accumulate multi-second lag.

use crate::cert::{PinnedOrTofuVerifier, TlsIdentity};
use crate::quic::{read_binary_frame, write_binary_frame, write_json_frame};
use anyhow::{Context, Result, ensure};
use quinn::{Connection, RecvStream, SendStream};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::ServerName;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::sync::Arc;
use std::time::Duration;
use tarodesk_protocol::ALPN_TARODESK;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const TAG_CTRL_JSON: u8 = 0x00;
const TAG_VIDEO_FRAME: u8 = 0x01;
const TAG_AUDIO_FRAME: u8 = 0x02;
const TAG_CLOSE: u8 = 0xFF;

const MAX_CTRL_BYTES: usize = 2 * 1024 * 1024;
const MAX_MEDIA_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug)]
pub enum MediaPacket {
    Video(Vec<u8>),
    Audio(Vec<u8>),
}

/// Control-channel outbound sender (clonable / usable from single writer task).
pub enum ControlSender {
    Quic(SendStream),
    Framed(mpsc::UnboundedSender<Vec<u8>>),
}

impl ControlSender {
    pub async fn send_json<T: Serialize>(&mut self, value: &T) -> Result<()> {
        match self {
            Self::Quic(s) => write_json_frame(s, value).await,
            Self::Framed(tx) => {
                let bytes = serde_json::to_vec(value)?;
                ensure!(bytes.len() <= MAX_CTRL_BYTES, "ctrl_frame_too_large");
                tx.send(bytes)
                    .map_err(|_| anyhow::anyhow!("session_transport_closed"))
            }
        }
    }
}

/// Cancel-safe control-channel inbound receiver.
pub struct ControlReceiver {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    reader_task: Option<tokio::task::JoinHandle<()>>,
}

impl ControlReceiver {
    pub async fn recv_json<T: DeserializeOwned>(&mut self) -> Result<T> {
        let raw = self
            .rx
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("control_channel_closed"))?;
        Ok(serde_json::from_slice(&raw)?)
    }
}

impl Drop for ControlReceiver {
    fn drop(&mut self) {
        if let Some(handle) = self.reader_task.take() {
            handle.abort();
        }
    }
}

/// Media-channel outbound sender (cheaply clonable for video & audio producers).
#[derive(Clone)]
pub enum MediaSender {
    Quic(Connection),
    Framed {
        video_tx: mpsc::Sender<Vec<u8>>,
        audio_tx: mpsc::Sender<Vec<u8>>,
    },
}

impl MediaSender {
    pub fn send_video(&self, packet: Vec<u8>) {
        match self {
            Self::Quic(conn) => {
                let c = conn.clone();
                tokio::spawn(async move {
                    if let Ok(mut uni) = c.open_uni().await {
                        let _ = uni.write_all(&[TAG_VIDEO_FRAME]).await;
                        let _ = write_binary_frame(&mut uni, &packet).await;
                        let _ = uni.finish();
                    }
                });
            }
            Self::Framed { video_tx, .. } => {
                // Non-blocking: drop frame if the relay link is saturated so latency stays crisp.
                let _ = video_tx.try_send(packet);
            }
        }
    }

    pub fn send_audio(&self, packet: Vec<u8>) {
        match self {
            Self::Quic(conn) => {
                let mut dg = Vec::with_capacity(1 + packet.len());
                dg.push(TAG_AUDIO_FRAME);
                dg.extend_from_slice(&packet);
                if conn.send_datagram(dg.into()).is_err() {
                    let c = conn.clone();
                    tokio::spawn(async move {
                        if let Ok(mut uni) = c.open_uni().await {
                            let _ = uni.write_all(&[TAG_AUDIO_FRAME]).await;
                            let _ = write_binary_frame(&mut uni, &packet).await;
                            let _ = uni.finish();
                        }
                    });
                }
            }
            Self::Framed { audio_tx, .. } => {
                let _ = audio_tx.try_send(packet);
            }
        }
    }
}

/// Cancel-safe media-channel inbound receiver (delivers both video & audio packets).
pub struct MediaReceiver {
    rx: mpsc::Receiver<MediaPacket>,
    reader_task: Option<tokio::task::JoinHandle<()>>,
}

impl MediaReceiver {
    pub async fn recv(&mut self) -> Option<MediaPacket> {
        self.rx.recv().await
    }
}

impl Drop for MediaReceiver {
    fn drop(&mut self) {
        if let Some(handle) = self.reader_task.take() {
            handle.abort();
        }
    }
}

/// Handle to tear down the underlying transport cleanly.
pub struct SessionCloser {
    quic: Option<Connection>,
    stop_tx: Option<watch::Sender<bool>>,
    bg_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl SessionCloser {
    pub fn close(mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(conn) = self.quic.take() {
            conn.close(0u32.into(), b"session_closed");
        }
        for task in self.bg_tasks.drain(..) {
            task.abort();
        }
    }
}

impl Drop for SessionCloser {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(true);
        }
        for task in self.bg_tasks.drain(..) {
            task.abort();
        }
    }
}

/// Split endpoints of a live authenticated-ready transport session.
pub struct SessionTransport {
    pub ctrl_tx: ControlSender,
    pub ctrl_rx: ControlReceiver,
    pub media_tx: MediaSender,
    pub media_rx: MediaReceiver,
    pub closer: SessionCloser,
}

impl SessionTransport {
    /// Wrap an already-established QUIC connection & its primary control bi-stream.
    pub fn from_quic(conn: Connection, ctrl_send: SendStream, mut ctrl_recv: RecvStream) -> Self {
        let (stop_tx, stop_rx) = watch::channel(false);

        // Cancel-safe JSON control reader task
        let (ctrl_in_tx, ctrl_in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let ctrl_reader = tokio::spawn(async move {
            while let Ok(raw) = read_raw_json_frame_quic(&mut ctrl_recv).await {
                if ctrl_in_tx.send(raw).is_err() {
                    break;
                }
            }
        });

        // Unified QUIC media reader (uni-streams + audio datagrams in one cancel-safe loop)
        let (media_in_tx, media_in_rx) = mpsc::channel::<MediaPacket>(16);
        let conn_media = conn.clone();
        let mut stop_media = stop_rx;
        let media_reader = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_media.changed() => break,
                    dg = conn_media.read_datagram() => {
                        match dg {
                            Ok(bytes) if bytes.first() == Some(&TAG_AUDIO_FRAME) => {
                                let _ = media_in_tx.try_send(MediaPacket::Audio(bytes[1..].to_vec()));
                            }
                            Ok(_) => {}
                            Err(_) => {
                                // Datagrams disabled or connection closed; rely on accept_uni exit.
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                    res = conn_media.accept_uni() => {
                        let Ok(mut uni) = res else { break; };
                        let mut tag = [0u8; 1];
                        if uni.read_exact(&mut tag).await.is_err() {
                            continue;
                        }
                        let Ok(packet) = read_binary_frame(&mut uni).await else {
                            continue;
                        };
                        match tag[0] {
                            TAG_VIDEO_FRAME => {
                                let _ = media_in_tx.send(MediaPacket::Video(packet)).await;
                            }
                            TAG_AUDIO_FRAME => {
                                let _ = media_in_tx.try_send(MediaPacket::Audio(packet));
                            }
                            _ => {}
                        }
                    }
                }
            }
        });

        Self {
            ctrl_tx: ControlSender::Quic(ctrl_send),
            ctrl_rx: ControlReceiver {
                rx: ctrl_in_rx,
                reader_task: Some(ctrl_reader),
            },
            media_tx: MediaSender::Quic(conn.clone()),
            media_rx: MediaReceiver {
                rx: media_in_rx,
                reader_task: Some(media_reader),
            },
            closer: SessionCloser {
                quic: Some(conn),
                stop_tx: Some(stop_tx),
                bg_tasks: Vec::new(),
            },
        }
    }

    /// Wrap any end-to-end encrypted `AsyncRead + AsyncWrite` stream (typically
    /// `tokio_rustls::TlsStream`) with priority-multiplexed framing.
    pub fn from_stream<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (stop_tx, mut stop_rx_w) = watch::channel(false);
        let mut stop_rx_r = stop_tx.subscribe();

        let (ctrl_out_tx, mut ctrl_out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (video_out_tx, mut video_out_rx) = mpsc::channel::<Vec<u8>>(4);
        let (audio_out_tx, mut audio_out_rx) = mpsc::channel::<Vec<u8>>(8);

        let writer = tokio::spawn(async move {
            loop {
                // Biased select ensures control messages & remote inputs ALWAYS preempt video!
                tokio::select! {
                    biased;
                    _ = stop_rx_w.changed() => {
                        let _ = write_mux_frame(&mut wr, TAG_CLOSE, &[]).await;
                        let _ = wr.shutdown().await;
                        break;
                    }
                    ctrl = ctrl_out_rx.recv() => {
                        let Some(bytes) = ctrl else { break; };
                        if write_mux_frame(&mut wr, TAG_CTRL_JSON, &bytes).await.is_err() {
                            break;
                        }
                    }
                    audio = audio_out_rx.recv() => {
                        let Some(bytes) = audio else { continue; };
                        if write_mux_frame(&mut wr, TAG_AUDIO_FRAME, &bytes).await.is_err() {
                            break;
                        }
                    }
                    video = video_out_rx.recv() => {
                        let Some(bytes) = video else { continue; };
                        if write_mux_frame(&mut wr, TAG_VIDEO_FRAME, &bytes).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let (ctrl_in_tx, ctrl_in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (media_in_tx, media_in_rx) = mpsc::channel::<MediaPacket>(16);

        let reader = tokio::spawn(async move {
            let mut hdr = [0u8; 5];
            loop {
                tokio::select! {
                    _ = stop_rx_r.changed() => break,
                    res = rd.read_exact(&mut hdr) => {
                        if res.is_err() {
                            break;
                        }
                        let tag = hdr[0];
                        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                        if tag == TAG_CLOSE {
                            break;
                        }
                        let max = if tag == TAG_CTRL_JSON { MAX_CTRL_BYTES } else { MAX_MEDIA_BYTES };
                        if len == 0 || len > max {
                            break;
                        }
                        let mut buf = vec![0u8; len];
                        if rd.read_exact(&mut buf).await.is_err() {
                            break;
                        }
                        match tag {
                            TAG_CTRL_JSON => {
                                if ctrl_in_tx.send(buf).is_err() {
                                    break;
                                }
                            }
                            TAG_VIDEO_FRAME => {
                                // Prefer dropping oldest if decoder is temporarily backlogged?
                                // Bounded send with short timeout prevents blocking control frames!
                                if media_in_tx.try_send(MediaPacket::Video(buf)).is_err() {
                                    // Drop single frame to keep control loop unblocked
                                }
                            }
                            TAG_AUDIO_FRAME => {
                                let _ = media_in_tx.try_send(MediaPacket::Audio(buf));
                            }
                            _ => {}
                        }
                    }
                }
            }
        });

        Self {
            ctrl_tx: ControlSender::Framed(ctrl_out_tx),
            ctrl_rx: ControlReceiver {
                rx: ctrl_in_rx,
                reader_task: None,
            },
            media_tx: MediaSender::Framed {
                video_tx: video_out_tx,
                audio_tx: audio_out_tx,
            },
            media_rx: MediaReceiver {
                rx: media_in_rx,
                reader_task: None,
            },
            closer: SessionCloser {
                quic: None,
                stop_tx: Some(stop_tx),
                bg_tasks: vec![writer, reader],
            },
        }
    }
}

async fn read_raw_json_frame_quic(stream: &mut RecvStream) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    ensure!(len > 0 && len <= MAX_CTRL_BYTES, "invalid_json_frame_len");
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn write_mux_frame(
    wr: &mut (impl AsyncWrite + Unpin),
    tag: u8,
    payload: &[u8],
) -> Result<()> {
    let mut hdr = [0u8; 5];
    hdr[0] = tag;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    wr.write_all(&hdr).await?;
    if !payload.is_empty() {
        wr.write_all(payload).await?;
    }
    wr.flush().await?;
    Ok(())
}

/// Build an End-to-End TLS 1.3 server acceptor for relayed TaroDesk streams
/// (used inside `tarobird-relay` mTLS tunnels and `tarodesk-relay` `AttachBridge`).
pub fn build_e2e_tls_acceptor(identity: &TlsIdentity) -> Result<TlsAcceptor> {
    let provider = Arc::new(default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(identity.rustls_cert_chain(), identity.rustls_private_key())?;
    tls.alpn_protocols = vec![ALPN_TARODESK.to_vec()];
    Ok(TlsAcceptor::from(Arc::new(tls)))
}

/// Perform an End-to-End TLS 1.3 server handshake on top of any relayed stream.
pub async fn accept_e2e_tls<S>(stream: S, identity: &TlsIdentity) -> Result<SessionTransport>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let acceptor = build_e2e_tls_acceptor(identity)?;
    let tls = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream))
        .await
        .context("e2e_tls_accept_timeout")??;
    Ok(SessionTransport::from_stream(tls))
}

/// Perform an End-to-End TLS 1.3 client handshake with SNI (`server_name`) and
/// optional SHA-256 certificate pinning on top of a TCP or relayed stream.
///
/// When connecting through `cloveric/tarobird-relay`, `server_name` MUST match
/// `relay.json`'s `serverName` so the relay can route by TLS ClientHello SNI
/// without ever decrypting the stream.
pub async fn connect_e2e_tls<S>(
    stream: S,
    server_name: &str,
    expected_fingerprint: Option<String>,
) -> Result<SessionTransport>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let provider = Arc::new(default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(PinnedOrTofuVerifier::new(expected_fingerprint))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN_TARODESK.to_vec()];

    let sni = ServerName::try_from(server_name.to_string())
        .or_else(|_| ServerName::try_from("tarodesk.local".to_string()))
        .map_err(|_| anyhow::anyhow!("invalid_tls_server_name"))?;
    let connector = TlsConnector::from(Arc::new(tls));
    let tls_stream = tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, stream))
        .await
        .context("e2e_tls_connect_timeout")??;
    Ok(SessionTransport::from_stream(tls_stream))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tarodesk_protocol::ControlMessage;

    #[tokio::test]
    async fn e2e_tls_multiplexed_transport_roundtrips_control_and_media() {
        let id = TlsIdentity::generate("relay.tarodesk.test").unwrap();
        let fp = id.sha256_fingerprint.clone();
        let (a, b) = tokio::io::duplex(256 * 1024);

        let srv = tokio::spawn(async move {
            let mut tr = accept_e2e_tls(a, &id).await.unwrap();
            let msg: ControlMessage = tr.ctrl_rx.recv_json().await.unwrap();
            assert!(matches!(msg, ControlMessage::Ping { client_ms: 4242 }));
            tr.media_tx.send_video(vec![0xAA; 1024]);
            tr.media_tx.send_audio(vec![0xBB; 128]);
            tokio::time::sleep(Duration::from_millis(80)).await;
            tr.closer.close();
        });

        let mut cli = connect_e2e_tls(b, "relay.tarodesk.test", Some(fp))
            .await
            .unwrap();
        cli.ctrl_tx
            .send_json(&ControlMessage::Ping { client_ms: 4242 })
            .await
            .unwrap();

        let mut got_v = false;
        let mut got_a = false;
        for _ in 0..2 {
            match cli.media_rx.recv().await.unwrap() {
                MediaPacket::Video(v) => {
                    assert_eq!(v.len(), 1024);
                    got_v = true;
                }
                MediaPacket::Audio(a) => {
                    assert_eq!(a.len(), 128);
                    got_a = true;
                }
            }
        }
        assert!(got_v && got_a);
        cli.closer.close();
        srv.await.unwrap();
    }
}
