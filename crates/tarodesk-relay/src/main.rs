//! `tarodesk-relay` — Self-hosted pure Rust relay supporting BOTH:
//! 1. **TaroBird Relay compatible mode** (`--tarobird-config relay.json`):
//!    mTLS reverse tunnel (`tarocub-relay-control-v4` / `pool-v1` / `data-v1`),
//!    TLS ClientHello SNI passthrough, and `/health` JSON status.
//! 2. **TaroDesk zero-config mode** (`--listen 0.0.0.0:7443`):
//!    Ed25519-verified 9-digit Device ID rendezvous, opaque encrypted bridge
//!    splicing, and RFC 5389 STUN NAT discovery.

use anyhow::Result;
use clap::Parser;
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use tarodesk_relay::rendezvous::RendezvousHub;
use tarodesk_relay::screen_udp::ScreenUdpServer;
use tarodesk_relay::tarobird_compat::{TaroBirdRelayServerConfig, serve_tarobird_config};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UdpSocket};

#[derive(Parser, Debug)]
#[command(
    name = "tarodesk-relay",
    version,
    about = "Self-hosted pure Rust TaroBird-compatible mTLS relay & Device ID rendezvous server"
)]
struct Args {
    /// Run in native `cloveric/tarobird-relay` mTLS mode using a `relay.json` file.
    #[arg(long)]
    tarobird_config: Option<PathBuf>,

    /// TCP listen address for zero-config Device ID rendezvous & encrypted bridge relay.
    #[arg(long, default_value = "0.0.0.0:7443")]
    listen: SocketAddr,

    /// UDP listen address for STUN NAT discovery & screen UDP relay.
    #[arg(long, default_value = "0.0.0.0:7443")]
    udp_listen: SocketAddr,

    /// Optional localhost HTTP /health status port.
    #[arg(long)]
    health_port: Option<u16>,

    /// Maximum STUN/UDP replies per second.
    #[arg(long, default_value_t = 2500)]
    max_replies_per_sec: u16,

    /// Validate flags / config file and exit without opening ports.
    #[arg(long)]
    check: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();

    if let Some(cfg_path) = &args.tarobird_config {
        let cfg = TaroBirdRelayServerConfig::load(cfg_path)?;
        let _ = cfg.acceptor()?;
        if args.check {
            println!(
                "tarodesk-relay (TaroBird mTLS config) OK: serverName={} routes={}",
                cfg.server_name,
                cfg.additional_hosts.len() + 1
            );
            return Ok(());
        }
        return serve_tarobird_config(cfg).await;
    }

    if args.check {
        println!(
            "tarodesk-relay config OK: tcp={} udp={} health={:?}",
            args.listen, args.udp_listen, args.health_port
        );
        return Ok(());
    }

    let hub = RendezvousHub::new();
    let udp_server = ScreenUdpServer::new(args.max_replies_per_sec);

    let tcp_listener = TcpListener::bind(args.listen).await?;
    let udp_socket = UdpSocket::bind(args.udp_listen).await?;
    tracing::info!(
        "tarodesk-relay listening on tcp={} udp={}",
        args.listen,
        args.udp_listen
    );

    let udp_bg = udp_server.clone();
    tokio::spawn(async move {
        udp_bg.run(udp_socket).await;
    });

    if let Some(health_port) = args.health_port {
        let h_hub = hub.clone();
        let h_udp = udp_server.clone();
        let health_listener = TcpListener::bind(("127.0.0.1", health_port)).await?;
        tracing::info!("health endpoint listening on http://127.0.0.1:{health_port}/health");
        tokio::spawn(async move {
            while let Ok((mut s, _)) = health_listener.accept().await {
                let body = json!({
                    "ok": true,
                    "service": "tarodesk-relay",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rendezvous": h_hub.status_json(),
                    "stun_bindings": h_udp.binding_count(),
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
    }

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("shutting down tarodesk-relay");
                break;
            }
            res = tcp_listener.accept() => {
                if let Ok((stream, peer)) = res {
                    let h = hub.clone();
                    tokio::spawn(async move {
                        if let Err(err) = h.handle_connection(stream, peer).await {
                            tracing::debug!("relay connection ended ({peer}): {err}");
                        }
                    });
                }
            }
        }
    }
    Ok(())
}
