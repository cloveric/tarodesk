//! Zero-knowledge Device ID rendezvous & encrypted byte-stream relay server.
//!
//! Evolved from `cloveric/tarobird-relay/src/relay.rs`:
//! - Verifies Ed25519 signatures on Host registrations.
//! - Pairs incoming Controller requests with registered 9-digit Device IDs.
//! - Provides candidate direct addresses for hole-punching and opaque
//!   end-to-end encrypted byte-stream splicing when direct UDP is blocked.

use anyhow::{Result, bail, ensure};
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tarodesk_protocol::session::{derive_device_id, verify_ed25519};
use tarodesk_protocol::{RelayMessage, TargetPlatform};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

pub struct RegisteredHost {
    pub device_id: String,
    pub public_key_b64: String,
    pub host_name: String,
    pub platform: TargetPlatform,
    pub local_addrs: Vec<String>,
    pub observed_addr: SocketAddr,
    pub tx: mpsc::Sender<RelayMessage>,
    pub registered_at: Instant,
}

#[derive(Default)]
struct State {
    hosts: HashMap<String, RegisteredHost>,
    pending_bridges: HashMap<String, oneshot::Sender<TcpStream>>,
    total_bridges: u64,
}

#[derive(Clone, Default)]
pub struct RendezvousHub {
    state: Arc<Mutex<State>>,
}

/// Reads exactly one newline-terminated line without over-reading past `\n`
/// so any pipelined TLS ClientHello bytes following `AttachBridge\n` remain
/// intact in the TCP stream.
async fn read_exact_line(stream: &mut TcpStream, max_len: usize) -> Result<String> {
    let mut buf = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    loop {
        let n = stream.read(&mut b).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(String::new());
            }
            bail!("unexpected_eof_before_newline");
        }
        buf.push(b[0]);
        if b[0] == b'\n' {
            break;
        }
        ensure!(buf.len() <= max_len, "relay_line_too_long");
    }
    Ok(String::from_utf8(buf)?)
}

impl RendezvousHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn status_json(&self) -> serde_json::Value {
        let s = self.state.lock().unwrap();
        let hosts: Vec<_> = s
            .hosts
            .values()
            .map(|h| {
                json!({
                    "device_id": h.device_id,
                    "host_name": h.host_name,
                    "platform": h.platform,
                    "uptime_secs": h.registered_at.elapsed().as_secs(),
                    "key_len": h.public_key_b64.len(),
                })
            })
            .collect();
        json!({
            "online_hosts": s.hosts.len(),
            "hosts": hosts,
            "pending_bridges": s.pending_bridges.len(),
            "total_bridges": s.total_bridges,
        })
    }

    pub async fn handle_connection(&self, mut stream: TcpStream, peer: SocketAddr) -> Result<()> {
        let _ = stream.set_nodelay(true);
        let line =
            tokio::time::timeout(Duration::from_secs(10), read_exact_line(&mut stream, 8192))
                .await??;
        if line.is_empty() {
            return Ok(());
        }
        let first: RelayMessage = serde_json::from_str(line.trim())?;
        match first {
            RelayMessage::RegisterHost {
                device_id,
                public_key_b64,
                host_name,
                platform,
                local_addrs,
                timestamp_ms,
                signature,
            } => {
                // 1. Verify Device ID is cryptographically derived from `public_key_b64`
                let derived = derive_device_id(&public_key_b64);
                if derived.as_deref().ok() != Some(device_id.as_str()) {
                    write_msg(
                        &mut stream,
                        &RelayMessage::RegisterAck {
                            ok: false,
                            observed_addr: peer.to_string(),
                            reason: Some("device_id_key_mismatch".into()),
                        },
                    )
                    .await?;
                    return Ok(());
                }
                // 2. Reject stale or far-future registration signatures (±120s window)
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64;
                if now_ms.abs_diff(timestamp_ms) > 120_000 {
                    write_msg(
                        &mut stream,
                        &RelayMessage::RegisterAck {
                            ok: false,
                            observed_addr: peer.to_string(),
                            reason: Some("stale_registration_timestamp".into()),
                        },
                    )
                    .await?;
                    return Ok(());
                }
                // 3. Verify Ed25519 signature
                let signed_text = format!("tarodesk-register/v1|{device_id}|{timestamp_ms}");
                if !verify_ed25519(&public_key_b64, signed_text.as_bytes(), &signature) {
                    write_msg(
                        &mut stream,
                        &RelayMessage::RegisterAck {
                            ok: false,
                            observed_addr: peer.to_string(),
                            reason: Some("invalid_ed25519_signature".into()),
                        },
                    )
                    .await?;
                    return Ok(());
                }
                let (tx, mut rx) = mpsc::channel::<RelayMessage>(32);
                let key_conflict = {
                    let mut s = self.state.lock().unwrap();
                    // 4. Refuse overwrite if an existing live Host owns this ID with a different key!
                    if let Some(existing) = s.hosts.get(&device_id)
                        && existing.public_key_b64 != public_key_b64
                    {
                        true
                    } else {
                        s.hosts.insert(
                            device_id.clone(),
                            RegisteredHost {
                                device_id: device_id.clone(),
                                public_key_b64,
                                host_name,
                                platform,
                                local_addrs,
                                observed_addr: peer,
                                tx,
                                registered_at: Instant::now(),
                            },
                        );
                        false
                    }
                };
                if key_conflict {
                    write_msg(
                        &mut stream,
                        &RelayMessage::RegisterAck {
                            ok: false,
                            observed_addr: peer.to_string(),
                            reason: Some("device_id_owned_by_another_key".into()),
                        },
                    )
                    .await?;
                    return Ok(());
                }
                write_msg(
                    &mut stream,
                    &RelayMessage::RegisterAck {
                        ok: true,
                        observed_addr: peer.to_string(),
                        reason: None,
                    },
                )
                .await?;
                tracing::info!("host registered: device_id={device_id} peer={peer}");

                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut incoming = String::new();
                let mut ping = tokio::time::interval(Duration::from_secs(20));
                ping.tick().await;
                loop {
                    tokio::select! {
                        _ = ping.tick() => {
                            let mut bytes = serde_json::to_vec(&RelayMessage::Ping)?;
                            bytes.push(b'\n');
                            if write_half.write_all(&bytes).await.is_err() || write_half.flush().await.is_err() {
                                break;
                            }
                        }
                        Some(msg) = rx.recv() => {
                            let mut bytes = serde_json::to_vec(&msg)?;
                            bytes.push(b'\n');
                            if write_half.write_all(&bytes).await.is_err() || write_half.flush().await.is_err() {
                                break;
                            }
                        }
                        res = reader.read_line(&mut incoming) => {
                            match res {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {
                                    if let Ok(RelayMessage::Ping) = serde_json::from_str::<RelayMessage>(incoming.trim()) {
                                        let mut bytes = serde_json::to_vec(&RelayMessage::Pong)?;
                                        bytes.push(b'\n');
                                        let _ = write_half.write_all(&bytes).await;
                                        let _ = write_half.flush().await;
                                    }
                                    incoming.clear();
                                }
                            }
                        }
                    }
                }
                let mut s = self.state.lock().unwrap();
                if s.hosts
                    .get(&device_id)
                    .is_some_and(|h| h.observed_addr == peer)
                {
                    s.hosts.remove(&device_id);
                }
                tracing::info!("host disconnected: device_id={device_id}");
            }
            RelayMessage::ConnectRequest {
                target_device_id,
                controller_device_id,
                session_token,
            } => {
                let target = {
                    let s = self.state.lock().unwrap();
                    s.hosts
                        .get(&target_device_id)
                        .map(|h| (h.tx.clone(), h.local_addrs.clone(), h.observed_addr))
                };
                let Some((host_tx, mut addrs, observed)) = target else {
                    write_msg(
                        &mut stream,
                        &RelayMessage::BridgeError {
                            reason: "host_offline".into(),
                        },
                    )
                    .await?;
                    return Ok(());
                };
                if !addrs.iter().any(|a| a == &observed.to_string()) {
                    addrs.push(observed.to_string());
                }
                let _ = host_tx.try_send(RelayMessage::IncomingBridge {
                    session_token: session_token.clone(),
                    controller_device_id,
                    controller_addr: peer.to_string(),
                });
                write_msg(
                    &mut stream,
                    &RelayMessage::BridgeReady {
                        session_token,
                        host_addrs: addrs,
                    },
                )
                .await?;
            }
            RelayMessage::AttachBridge { session_token, .. } => {
                let paired = {
                    let mut s = self.state.lock().unwrap();
                    if let Some(waiter) = s.pending_bridges.remove(&session_token) {
                        s.total_bridges += 1;
                        Err(waiter)
                    } else {
                        let (tx, rx) = oneshot::channel();
                        s.pending_bridges.insert(session_token.clone(), tx);
                        Ok(rx)
                    }
                };
                match paired {
                    Err(waiter) => {
                        let _ = waiter.send(stream);
                    }
                    Ok(rx) => match tokio::time::timeout(Duration::from_secs(15), rx).await {
                        Ok(Ok(mut peer_stream)) => {
                            let _ =
                                tokio::io::copy_bidirectional(&mut stream, &mut peer_stream).await;
                        }
                        _ => {
                            self.state
                                .lock()
                                .unwrap()
                                .pending_bridges
                                .remove(&session_token);
                        }
                    },
                }
            }
            _ => bail!("unexpected_initial_relay_message"),
        }
        Ok(())
    }
}

async fn write_msg(stream: &mut TcpStream, msg: &RelayMessage) -> Result<()> {
    let mut bytes = serde_json::to_vec(msg)?;
    bytes.push(b'\n');
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tarodesk_protocol::DeviceIdentity;
    use tarodesk_transport::relay_client::{
        attach_relay_bridge, connect_via_relay, register_host_on_relay,
    };
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn relay_registers_host_resolves_and_splices_bridge() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hub = RendezvousHub::new();
        let hub_bg = hub.clone();
        tokio::spawn(async move {
            loop {
                if let Ok((s, p)) = listener.accept().await {
                    let h = hub_bg.clone();
                    tokio::spawn(async move {
                        let _ = h.handle_connection(s, p).await;
                    });
                }
            }
        });

        let (id, pkcs8) = DeviceIdentity::generate("Office Mac").unwrap();
        let (mut bridge_rx, _handle, reg) = register_host_on_relay(
            &addr.to_string(),
            &id,
            &pkcs8,
            vec!["192.168.1.50:47820".into()],
        )
        .await
        .unwrap();
        assert!(reg.connected);

        let offer = connect_via_relay(&addr.to_string(), &id.device_id, "999888777")
            .await
            .unwrap();
        assert!(offer.host_addrs.iter().any(|a| a == "192.168.1.50:47820"));

        let req = tokio::time::timeout(Duration::from_secs(2), bridge_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(req.session_token, offer.session_token);

        let mut host_s = attach_relay_bridge(&addr.to_string(), &req.session_token, "host")
            .await
            .unwrap();
        let mut ctrl_s = attach_relay_bridge(&addr.to_string(), &offer.session_token, "controller")
            .await
            .unwrap();

        ctrl_s.write_all(b"opaque-e2e-tls-bytes").await.unwrap();
        ctrl_s.flush().await.unwrap();
        let mut buf = [0u8; 20];
        host_s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"opaque-e2e-tls-bytes");
    }
}
