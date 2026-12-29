#![allow(deprecated)]
//! Unified end-to-end encrypted session transport supporting BOTH:
//! 1. **QUIC (UDP, TLS 1.3 + BBR)** for direct LAN, Tailscale, P2P, and
//!    QUIC-over-TaroBird-Relay TURN UDP (`turn_quic`).
//! 2. **End-to-End TLS 1.3 over multiplexed byte streams** for `tarobird-relay`
//!    (mTLS reverse tunnel + SNI passthrough) and `tarodesk-relay` (`AttachBridge`).
//!
//! Hardened for TaroBird-level smoothness & security:
//! - Exports TLS 1.3 keying material (`tarodesk-auth/v2`) on both QUIC & TLS
//!   streams to bind Ed25519 mutual authentication to THIS exact connection.
//! - Chunks relayed video frames into 16 KiB slices and drains control/input
//!   messages between EVERY chunk so mouse/keyboard never queues behind video.
//! - Parallelizes QUIC uni-stream reception so packet loss on frame N never
//!   stalls reading frame N+1.
//! - Reports exact enqueue status (`bool`) from `send_video` so `FlightController`
//!   refunds dropped frames immediately and never wedges.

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
use tarodesk_protocol::wire::SCREEN_PACKET_LIMIT;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const TAG_CTRL_JSON: u8 = 0x00;
const TAG_VIDEO_FRAME: u8 = 0x01;
const TAG_AUDIO_FRAME: u8 = 0x02;
const TAG_VIDEO_CHUNK_CONT: u8 = 0x03;
const TAG_VIDEO_CHUNK_FIN: u8 = 0x04;
const TAG_CLOSE: u8 = 0xFF;

const RELAY_VIDEO_CHUNK_BYTES: usize = 16 * 1024;
const MAX_CTRL_BYTES: usize = 2 * 1024 * 1024;
const MAX_MEDIA_BYTES: usize = SCREEN_PACKET_LIMIT + 64;
const TLS_BINDING_LABEL: &[u8] = b"tarodesk-auth/v2";

#[derive(Debug)]
pub enum MediaPacket {
    Video(Vec<u8>),
    Audio(Vec<u8>),
}

enum FramedCtrlCmd {
    Json(Vec<u8>),
    Flush(oneshot::Sender<()>),
}

enum ControlSenderInner {
    Quic(SendStream),
    Framed(mpsc::UnboundedSender<FramedCtrlCmd>),
}

/// Control-channel outbound sender.
pub struct ControlSender(ControlSenderInner);

impl ControlSender {
    pub async fn send_json<T: Serialize>(&mut self, value: &T) -> Result<()> {
        match &mut self.0 {
            ControlSenderInner::Quic(s) => write_json_frame(s, value).await,
            ControlSenderInner::Framed(tx) => {
                let bytes = serde_json::to_vec(value)?;
                ensure!(bytes.len() <= MAX_CTRL_BYTES, "ctrl_frame_too_large");
                tx.send(FramedCtrlCmd::Json(bytes))
                    .map_err(|_| anyhow::anyhow!("session_transport_closed"))
            }
        }
    }

    /// Ensure final control messages (e.g. `AuthDenied` / `SessionEnded`) are
    /// flushed onto the underlying wire before tearing down the connection.
    pub async fn flush_before_close(&mut self) {
        match &mut self.0 {
            ControlSenderInner::Quic(s) => {
                let _ = s.finish();
                let _ = tokio::time::timeout(Duration::from_millis(250), s.stopped()).await;
            }
            ControlSenderInner::Framed(tx) => {
                let (done_tx, done_rx) = oneshot::channel();
                if tx.send(FramedCtrlCmd::Flush(done_tx)).is_ok() {
                    let _ = tokio::time::timeout(Duration::from_millis(250), done_rx).await;
                }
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
    /// Enqueue a video packet. Returns `true` if accepted onto the wire/queue,
    /// `false` if dropped due to backpressure (caller must refund `FlightController`
    /// credit and trigger an IDR keyframe for inter-frame codecs like H.264).
    pub fn send_video(&self, packet: Vec<u8>) -> bool {
        match self {
            Self::Quic(conn) => {
                if conn.close_reason().is_some() {
                    return false;
                }
                let c = conn.clone();
                tokio::spawn(async move {
                    if let Ok(mut uni) = c.open_uni().await {
                        let _ = uni.write_all(&[TAG_VIDEO_FRAME]).await;
                        let _ = write_binary_frame(&mut uni, &packet).await;
                        let _ = uni.finish();
                    }
                });
                true
            }
            Self::Framed { video_tx, .. } => video_tx.try_send(packet).is_ok(),
        }
    }

    pub fn send_audio(&self, packet: Vec<u8>) -> bool {
        match self {
            Self::Quic(conn) => {
                if conn.close_reason().is_some() {
                    return false;
                }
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
                true
            }
            Self::Framed { audio_tx, .. } => audio_tx.try_send(packet).is_ok(),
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
    /// 32-byte TLS 1.3 exported keying material (`tarodesk-auth/v2`) uniquely
    /// identifying THIS exact cryptographic session (prevents Hello replay).
    pub tls_binding: [u8; 32],
    pub closer: SessionCloser,
}

impl SessionTransport {
    /// Wrap an already-established QUIC connection & its primary control bi-stream.
    pub fn from_quic(conn: Connection, ctrl_send: SendStream, mut ctrl_recv: RecvStream) -> Self {
        let mut tls_binding = [0u8; 32];
        let _ = conn.export_keying_material(&mut tls_binding, TLS_BINDING_LABEL, b"");

        let (stop_tx, stop_rx) = watch::channel(false);

        let (ctrl_in_tx, ctrl_in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let ctrl_reader = tokio::spawn(async move {
            while let Ok(raw) = read_raw_json_frame_quic(&mut ctrl_recv).await {
                if ctrl_in_tx.send(raw).is_err() {
                    break;
                }
            }
        });

        // Parallel QUIC uni-stream reader so packet loss on frame N never stalls frame N+1!
        let (media_in_tx, media_in_rx) = mpsc::channel::<MediaPacket>(16);
        let conn_media = conn.clone();
        let mut stop_media = stop_rx;
        let stream_sem = Arc::new(Semaphore::new(16));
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
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                    res = conn_media.accept_uni() => {
                        let Ok(mut uni) = res else { break; };
                        let Ok(permit) = stream_sem.clone().acquire_owned().await else { break; };
                        let tx = media_in_tx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let mut tag = [0u8; 1];
                            if uni.read_exact(&mut tag).await.is_err() {
                                return;
                            }
                            let Ok(packet) = read_binary_frame(&mut uni).await else {
                                return;
                            };
                            match tag[0] {
                                TAG_VIDEO_FRAME => {
                                    let _ = tx.send(MediaPacket::Video(packet)).await;
                                }
                                TAG_AUDIO_FRAME => {
                                    let _ = tx.try_send(MediaPacket::Audio(packet));
                                }
                                _ => {}
                            }
                        });
                    }
                }
            }
        });

        Self {
            ctrl_tx: ControlSender(ControlSenderInner::Quic(ctrl_send)),
            ctrl_rx: ControlReceiver {
                rx: ctrl_in_rx,
                reader_task: Some(ctrl_reader),
            },
            media_tx: MediaSender::Quic(conn.clone()),
            media_rx: MediaReceiver {
                rx: media_in_rx,
                reader_task: Some(media_reader),
            },
            tls_binding,
            closer: SessionCloser {
                quic: Some(conn),
                stop_tx: Some(stop_tx),
                bg_tasks: Vec::new(),
            },
        }
    }

    /// Wrap any end-to-end encrypted `AsyncRead + AsyncWrite` stream with
    /// priority-multiplexed framing and 16 KiB mid-frame preemption for control/input.
    pub fn from_stream<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_stream_with_binding(stream, [0u8; 32])
    }

    pub fn from_stream_with_binding<S>(stream: S, tls_binding: [u8; 32]) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (stop_tx, mut stop_rx_w) = watch::channel(false);
        let mut stop_rx_r = stop_tx.subscribe();

        let (ctrl_out_tx, mut ctrl_out_rx) = mpsc::unbounded_channel::<FramedCtrlCmd>();
        let (video_out_tx, mut video_out_rx) = mpsc::channel::<Vec<u8>>(4);
        let (audio_out_tx, mut audio_out_rx) = mpsc::channel::<Vec<u8>>(8);

        let writer = tokio::spawn(async move {
            let mut audio_open = true;
            let mut video_open = true;
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx_w.changed() => {
                        // Drain any queued final control message (e.g. AuthDenied) before close
                        while let Ok(cmd) = ctrl_out_rx.try_recv() {
                            match cmd {
                                FramedCtrlCmd::Json(b) => {
                                    let _ = write_mux_frame(&mut wr, TAG_CTRL_JSON, &b).await;
                                }
                                FramedCtrlCmd::Flush(ack) => {
                                    let _ = wr.flush().await;
                                    let _ = ack.send(());
                                }
                            }
                        }
                        let _ = write_mux_frame(&mut wr, TAG_CLOSE, &[]).await;
                        let _ = wr.shutdown().await;
                        break;
                    }
                    ctrl = ctrl_out_rx.recv() => {
                        let Some(cmd) = ctrl else { break; };
                        match cmd {
                            FramedCtrlCmd::Json(bytes) => {
                                if write_mux_frame(&mut wr, TAG_CTRL_JSON, &bytes).await.is_err() {
                                    break;
                                }
                            }
                            FramedCtrlCmd::Flush(ack) => {
                                let _ = wr.flush().await;
                                let _ = ack.send(());
                            }
                        }
                    }
                    audio = audio_out_rx.recv(), if audio_open => {
                        let Some(bytes) = audio else {
                            audio_open = false;
                            continue;
                        };
                        if write_mux_frame(&mut wr, TAG_AUDIO_FRAME, &bytes).await.is_err() {
                            break;
                        }
                    }
                    video = video_out_rx.recv(), if video_open => {
                        let Some(bytes) = video else {
                            video_open = false;
                            continue;
                        };
                        if bytes.len() <= RELAY_VIDEO_CHUNK_BYTES {
                            if write_mux_frame(&mut wr, TAG_VIDEO_FRAME, &bytes).await.is_err() {
                                break;
                            }
                        } else {
                            // Slice large video frames into 16 KiB chunks and let control/input
                            // messages preempt BETWEEN chunks (eliminates relay input jitter!).
                            let mut offset = 0usize;
                            let mut failed = false;
                            while offset < bytes.len() {
                                while let Ok(cmd) = ctrl_out_rx.try_recv() {
                                    match cmd {
                                        FramedCtrlCmd::Json(cb) => {
                                            if write_mux_frame(&mut wr, TAG_CTRL_JSON, &cb).await.is_err() {
                                                failed = true;
                                                break;
                                            }
                                        }
                                        FramedCtrlCmd::Flush(ack) => {
                                            let _ = wr.flush().await;
                                            let _ = ack.send(());
                                        }
                                    }
                                }
                                if failed {
                                    break;
                                }
                                let end = (offset + RELAY_VIDEO_CHUNK_BYTES).min(bytes.len());
                                let tag = if end == bytes.len() {
                                    TAG_VIDEO_CHUNK_FIN
                                } else {
                                    TAG_VIDEO_CHUNK_CONT
                                };
                                if write_mux_frame(&mut wr, tag, &bytes[offset..end]).await.is_err() {
                                    failed = true;
                                    break;
                                }
                                offset = end;
                            }
                            if failed {
                                break;
                            }
                        }
                    }
                }
            }
        });

        let (ctrl_in_tx, ctrl_in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (media_in_tx, media_in_rx) = mpsc::channel::<MediaPacket>(16);

        let reader = tokio::spawn(async move {
            let mut hdr = [0u8; 5];
            let mut video_accum: Vec<u8> = Vec::new();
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
                                video_accum.clear();
                                let _ = media_in_tx.try_send(MediaPacket::Video(buf));
                            }
                            TAG_VIDEO_CHUNK_CONT => {
                                if video_accum.len() + buf.len() <= MAX_MEDIA_BYTES {
                                    video_accum.extend_from_slice(&buf);
                                } else {
                                    video_accum.clear();
                                }
                            }
                            TAG_VIDEO_CHUNK_FIN => {
                                if video_accum.len() + buf.len() <= MAX_MEDIA_BYTES {
                                    video_accum.extend_from_slice(&buf);
                                    let full = std::mem::take(&mut video_accum);
                                    let _ = media_in_tx.try_send(MediaPacket::Video(full));
                                } else {
                                    video_accum.clear();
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
            ctrl_tx: ControlSender(ControlSenderInner::Framed(ctrl_out_tx)),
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
            tls_binding,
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

/// Build an End-to-End TLS 1.3 server acceptor for relayed TaroDesk streams.
pub fn build_e2e_tls_acceptor(identity: &TlsIdentity) -> Result<TlsAcceptor> {
    let provider = Arc::new(default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(identity.rustls_cert_chain(), identity.rustls_private_key())?;
    tls.alpn_protocols = vec![ALPN_TARODESK.to_vec()];
    Ok(TlsAcceptor::from(Arc::new(tls)))
}

/// Perform an End-to-End TLS 1.3 server handshake and export TLS 1.3 channel binding.
pub async fn accept_e2e_tls<S>(stream: S, identity: &TlsIdentity) -> Result<SessionTransport>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let acceptor = build_e2e_tls_acceptor(identity)?;
    let tls = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream))
        .await
        .context("e2e_tls_accept_timeout")??;
    let mut binding = [0u8; 32];
    let _ = tls
        .get_ref()
        .1
        .export_keying_material(&mut binding, TLS_BINDING_LABEL, None);
    Ok(SessionTransport::from_stream_with_binding(tls, binding))
}

/// Perform an End-to-End TLS 1.3 client handshake with SNI (`server_name`) and
/// optional SHA-256 certificate pinning, exporting matching TLS 1.3 channel binding.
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
    let mut binding = [0u8; 32];
    let _ = tls_stream
        .get_ref()
        .1
        .export_keying_material(&mut binding, TLS_BINDING_LABEL, None);
    Ok(SessionTransport::from_stream_with_binding(
        tls_stream, binding,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tarodesk_protocol::ControlMessage;

    #[tokio::test]
    async fn e2e_tls_multiplexed_transport_roundtrips_control_chunked_video_and_binding() {
        let id = TlsIdentity::generate("relay.tarodesk.test").unwrap();
        let fp = id.sha256_fingerprint.clone();
        let (a, b) = tokio::io::duplex(256 * 1024);

        let srv = tokio::spawn(async move {
            let mut tr = accept_e2e_tls(a, &id).await.unwrap();
            let msg: ControlMessage = tr.ctrl_rx.recv_json().await.unwrap();
            assert!(matches!(msg, ControlMessage::Ping { client_ms: 4242 }));
            // Send a 48 KiB video frame (exercises 16 KiB mid-frame preemption chunking!)
            assert!(tr.media_tx.send_video(vec![0xAA; 48 * 1024]));
            assert!(tr.media_tx.send_audio(vec![0xBB; 128]));
            let binding = tr.tls_binding;
            tokio::time::sleep(Duration::from_millis(80)).await;
            tr.closer.close();
            binding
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
                    assert_eq!(v.len(), 48 * 1024);
                    got_v = true;
                }
                MediaPacket::Audio(a) => {
                    assert_eq!(a.len(), 128);
                    got_a = true;
                }
            }
        }
        assert!(got_v && got_a);
        let cli_binding = cli.tls_binding;
        cli.closer.close();
        let srv_binding = srv.await.unwrap();
        assert_eq!(cli_binding, srv_binding);
        assert_ne!(cli_binding, [0u8; 32]);
    }
}
