#![allow(deprecated)]
//! QUIC (TLS 1.3 + BBR) server & client transport with length-prefixed JSON
//! and binary video/audio stream framing.

use crate::cert::{PinnedOrTofuVerifier, TlsIdentity};
use anyhow::{Context, Result, ensure};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    ClientConfig, Connection, Endpoint, RecvStream, SendStream, ServerConfig, TransportConfig,
};
use rustls::crypto::ring::default_provider;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tarodesk_protocol::ALPN_TARODESK;

const MAX_JSON_FRAME: usize = 2 * 1024 * 1024;
const MAX_BINARY_FRAME: usize = 8 * 1024 * 1024;

fn build_transport_config() -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    cfg.keep_alive_interval(Some(Duration::from_secs(5)));
    cfg.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    cfg.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    cfg.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    cfg.datagram_send_buffer_size(2 * 1024 * 1024);
    cfg.max_concurrent_uni_streams(256u32.into());
    cfg.max_concurrent_bidi_streams(64u32.into());
    Arc::new(cfg)
}

pub struct QuicServer {
    endpoint: Endpoint,
    local_addr: SocketAddr,
    fingerprint: String,
}

impl QuicServer {
    pub fn bind(bind_addr: SocketAddr, identity: &TlsIdentity) -> Result<Self> {
        let provider = Arc::new(default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(identity.rustls_cert_chain(), identity.rustls_private_key())?;
        tls.alpn_protocols = vec![ALPN_TARODESK.to_vec()];

        let mut server_cfg = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        server_cfg.transport_config(build_transport_config());

        let endpoint = Endpoint::server(server_cfg, bind_addr)
            .with_context(|| format!("failed to bind QUIC UDP socket on {bind_addr}"))?;
        let local_addr = endpoint.local_addr()?;
        Ok(Self {
            endpoint,
            local_addr,
            fingerprint: identity.sha256_fingerprint.clone(),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub async fn accept(&self) -> Option<quinn::Incoming> {
        self.endpoint.accept().await
    }

    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"host_shutdown");
    }
}

pub struct QuicClient {
    endpoint: Endpoint,
}

impl QuicClient {
    pub fn new(expected_fingerprint: Option<String>) -> Result<Self> {
        let provider = Arc::new(default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(PinnedOrTofuVerifier::new(expected_fingerprint))
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN_TARODESK.to_vec()];

        let mut client_cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        client_cfg.transport_config(build_transport_config());

        let mut endpoint = Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))?;
        endpoint.set_default_client_config(client_cfg);
        Ok(Self { endpoint })
    }

    pub async fn connect(&self, addr: SocketAddr) -> Result<Connection> {
        let connecting = self.endpoint.connect(addr, "tarodesk.local")?;
        let conn = tokio::time::timeout(Duration::from_secs(8), connecting)
            .await
            .context("quic_connect_timeout")??;
        Ok(conn)
    }

    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"client_close");
    }
}

pub async fn write_json_frame<T: Serialize>(stream: &mut SendStream, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(bytes.len() <= MAX_JSON_FRAME, "json_frame_too_large");
    let len = (bytes.len() as u32).to_be_bytes();
    stream.write_all(&len).await?;
    stream.write_all(&bytes).await?;
    Ok(())
}

pub async fn read_json_frame<T: DeserializeOwned>(stream: &mut RecvStream) -> Result<T> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    ensure!(len > 0 && len <= MAX_JSON_FRAME, "invalid_json_frame_len");
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

pub async fn write_binary_frame(stream: &mut SendStream, payload: &[u8]) -> Result<()> {
    ensure!(payload.len() <= MAX_BINARY_FRAME, "binary_frame_too_large");
    let len = (payload.len() as u32).to_be_bytes();
    stream.write_all(&len).await?;
    stream.write_all(payload).await?;
    Ok(())
}

pub async fn read_binary_frame(stream: &mut RecvStream) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    ensure!(
        len > 0 && len <= MAX_BINARY_FRAME,
        "invalid_binary_frame_len"
    );
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tarodesk_protocol::ControlMessage;

    #[tokio::test]
    async fn quic_bbr_loopback_handshake_and_framing() {
        let id = TlsIdentity::generate("tarodesk-test").unwrap();
        let server = QuicServer::bind("127.0.0.1:0".parse().unwrap(), &id).unwrap();
        let addr = server.local_addr();
        let fp = id.sha256_fingerprint.clone();

        let srv_task = tokio::spawn(async move {
            let incoming = server.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let msg: ControlMessage = read_json_frame(&mut recv).await.unwrap();
            assert!(matches!(msg, ControlMessage::Ping { client_ms: 1234 }));
            write_binary_frame(&mut send, b"hello-quic-bbr")
                .await
                .unwrap();
            send.finish().unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let client = QuicClient::new(Some(fp)).unwrap();
        let conn = client.connect(addr).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        write_json_frame(&mut send, &ControlMessage::Ping { client_ms: 1234 })
            .await
            .unwrap();
        let data = read_binary_frame(&mut recv).await.unwrap();
        assert_eq!(data, b"hello-quic-bbr");
        srv_task.await.unwrap();
    }
}
