//! Client for `tarodesk-relay` (zero-knowledge Device ID rendezvous & encrypted
//! byte-stream bridge relay for NAT-to-NAT traversal).

use anyhow::{Context, Result, bail};
use std::time::Duration;
use tarodesk_protocol::session::sign_ed25519;
use tarodesk_protocol::{DeviceIdentity, RelayMessage, TargetPlatform};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

#[derive(Debug, Clone)]
pub struct RelayRegistration {
    pub relay_addr: String,
    pub observed_addr: String,
    pub connected: bool,
}

#[derive(Debug, Clone)]
pub struct IncomingBridgeRequest {
    pub session_token: String,
    pub controller_device_id: String,
    pub controller_addr: String,
}

#[derive(Debug, Clone)]
pub struct RelayBridgeOffer {
    pub session_token: String,
    pub host_addrs: Vec<String>,
}

async fn write_line(stream: &mut TcpStream, msg: &RelayMessage) -> Result<()> {
    let mut bytes = serde_json::to_vec(msg)?;
    bytes.push(b'\n');
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_line(reader: &mut BufReader<&mut TcpStream>) -> Result<RelayMessage> {
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line))
        .await
        .context("relay_read_timeout")??;
    if n == 0 {
        bail!("relay_eof");
    }
    Ok(serde_json::from_str(line.trim())?)
}

/// Registers a Host's 9-digit Device ID on `tarodesk-relay` and returns the
/// observed public address along with a live control stream that receives
/// `IncomingBridgeRequest` notifications whenever a Controller requests a
/// NAT-traversing encrypted bridge.
pub async fn register_host_on_relay(
    relay_addr: &str,
    identity: &DeviceIdentity,
    pkcs8: &[u8],
    local_addrs: Vec<String>,
) -> Result<(
    mpsc::UnboundedReceiver<IncomingBridgeRequest>,
    tokio::task::JoinHandle<()>,
    RelayRegistration,
)> {
    let mut stream = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(relay_addr))
        .await
        .context("relay_connect_timeout")??;
    let _ = stream.set_nodelay(true);
    let timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let payload = format!(
        "tarodesk-register/v1|{}|{}",
        identity.device_id, timestamp_ms
    );
    let signature = sign_ed25519(pkcs8, payload.as_bytes())?;

    write_line(
        &mut stream,
        &RelayMessage::RegisterHost {
            device_id: identity.device_id.clone(),
            public_key_b64: identity.public_key_b64.clone(),
            host_name: identity.display_name.clone(),
            platform: TargetPlatform::current(),
            local_addrs,
            timestamp_ms,
            signature,
        },
    )
    .await?;

    let observed_addr = {
        let mut reader = BufReader::new(&mut stream);
        match read_line(&mut reader).await? {
            RelayMessage::RegisterAck {
                ok: true,
                observed_addr,
                ..
            } => observed_addr,
            RelayMessage::RegisterAck {
                ok: false, reason, ..
            } => bail!("relay_register_denied: {}", reason.unwrap_or_default()),
            _ => bail!("relay_unexpected_reply"),
        }
    };

    let (bridge_tx, bridge_rx) = mpsc::unbounded_channel();
    let handle = tokio::spawn(async move {
        let (rd, mut wr) = stream.into_split();
        let mut reader = BufReader::new(rd);
        let mut line = String::new();
        let mut ping = tokio::time::interval(Duration::from_secs(20));
        ping.tick().await;
        loop {
            tokio::select! {
                _ = ping.tick() => {
                    let Ok(mut b) = serde_json::to_vec(&RelayMessage::Ping) else { break; };
                    b.push(b'\n');
                    if wr.write_all(&b).await.is_err() || wr.flush().await.is_err() {
                        break;
                    }
                }
                res = reader.read_line(&mut line) => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if let Ok(msg) = serde_json::from_str::<RelayMessage>(line.trim()) {
                                match msg {
                                    RelayMessage::Ping => {
                                        if let Ok(mut b) = serde_json::to_vec(&RelayMessage::Pong) {
                                            b.push(b'\n');
                                            let _ = wr.write_all(&b).await;
                                            let _ = wr.flush().await;
                                        }
                                    }
                                    RelayMessage::IncomingBridge {
                                        session_token,
                                        controller_device_id,
                                        controller_addr,
                                    } => {
                                        if bridge_tx
                                            .send(IncomingBridgeRequest {
                                                session_token,
                                                controller_device_id,
                                                controller_addr,
                                            })
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            line.clear();
                        }
                    }
                }
            }
        }
    });

    Ok((
        bridge_rx,
        handle,
        RelayRegistration {
            relay_addr: relay_addr.to_string(),
            observed_addr,
            connected: true,
        },
    ))
}

/// Requests candidate direct addresses AND a `session_token` for encrypted
/// byte-stream bridging through `tarodesk-relay` if direct QUIC is unreachable.
pub async fn connect_via_relay(
    relay_addr: &str,
    target_device_id: &str,
    controller_device_id: &str,
) -> Result<RelayBridgeOffer> {
    let mut stream = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(relay_addr))
        .await
        .context("relay_connect_timeout")??;
    let _ = stream.set_nodelay(true);
    let session_token = uuid::Uuid::new_v4().to_string();
    write_line(
        &mut stream,
        &RelayMessage::ConnectRequest {
            target_device_id: target_device_id.to_string(),
            controller_device_id: controller_device_id.to_string(),
            session_token,
        },
    )
    .await?;
    let mut reader = BufReader::new(&mut stream);
    match read_line(&mut reader).await? {
        RelayMessage::BridgeReady {
            session_token,
            host_addrs,
        } => Ok(RelayBridgeOffer {
            session_token,
            host_addrs,
        }),
        RelayMessage::BridgeError { reason } => bail!("relay_bridge_error: {reason}"),
        _ => bail!("relay_unexpected_reply"),
    }
}

/// Attaches a fresh TCP connection to `tarodesk-relay`'s opaque byte-stream
/// splicer for `session_token`. Once paired, both peers run End-to-End TLS 1.3
/// directly over this stream.
pub async fn attach_relay_bridge(
    relay_addr: &str,
    session_token: &str,
    role: &str,
) -> Result<TcpStream> {
    let mut stream = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(relay_addr))
        .await
        .context("relay_bridge_connect_timeout")??;
    let _ = stream.set_nodelay(true);
    write_line(
        &mut stream,
        &RelayMessage::AttachBridge {
            session_token: session_token.to_string(),
            role: role.to_string(),
        },
    )
    .await?;
    Ok(stream)
}
