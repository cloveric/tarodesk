//! Built-in network & system self-diagnostics (`tarodesk doctor`).
//!
//! Inspired by OpenRemote's capability self-check & Peteroooooooo/remote-control `doctor`.

use crate::discovery::detect_local_network;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticCheck {
    pub name: String,
    pub ok: bool,
    pub summary: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticReport {
    pub generated_at_ms: u64,
    pub lan_ips: Vec<String>,
    pub tailscale_ip: Option<String>,
    pub stun_mapped_addr: Option<String>,
    pub relay_rtt_ms: Option<u32>,
    pub checks: Vec<DiagnosticCheck>,
}

/// Real RFC 5389 STUN Binding probe to discover public NAT-mapped IPv4:port.
async fn probe_stun(server: &str) -> Option<(SocketAddrV4, u32)> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let target: SocketAddr = tokio::net::lookup_host(server)
        .await
        .ok()?
        .find(|a| a.is_ipv4())?;
    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&0x0001u16.to_be_bytes()); // Binding Request
    req[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes()); // Magic Cookie
    req[8..20].copy_from_slice(&[0x54, 0x44, 0x53, 0x4B, 1, 2, 3, 4, 5, 6, 7, 8]);
    let start = Instant::now();
    sock.send_to(&req, target).await.ok()?;
    let mut buf = [0u8; 256];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    let rtt = start.elapsed().as_millis() as u32;
    if n < 20 || buf[4..8] != 0x2112_A442u32.to_be_bytes() {
        return None;
    }
    let mut at = 20usize;
    while at + 4 <= n {
        let attr = u16::from_be_bytes([buf[at], buf[at + 1]]);
        let len = u16::from_be_bytes([buf[at + 2], buf[at + 3]]) as usize;
        if at + 4 + len > n {
            break;
        }
        // XOR-MAPPED-ADDRESS (0x0020) IPv4
        if attr == 0x0020 && len >= 8 && buf[at + 5] == 0x01 {
            let port = u16::from_be_bytes([buf[at + 6], buf[at + 7]]) ^ 0x2112;
            let ip_xor = u32::from_be_bytes(buf[at + 8..at + 12].try_into().ok()?);
            let ip = Ipv4Addr::from(ip_xor ^ 0x2112_A442);
            return Some((SocketAddrV4::new(ip, port), rtt));
        }
        at += 4 + len.next_multiple_of(4);
    }
    None
}

pub async fn run_diagnostics(host_port: u16, relay_addr: Option<&str>) -> DiagnosticReport {
    let mut checks = Vec::new();
    let net = detect_local_network();

    checks.push(DiagnosticCheck {
        name: "Local LAN Network".into(),
        ok: !net.lan_ips.is_empty(),
        summary: if net.lan_ips.is_empty() {
            "No private LAN interface found".into()
        } else {
            net.lan_ips
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        },
        detail: format!("Direct QUIC listen port: UDP/{host_port}"),
    });

    checks.push(DiagnosticCheck {
        name: "Tailscale / Mesh VPN".into(),
        ok: net.tailscale_ip.is_some(),
        summary: net
            .tailscale_ip
            .map(|ip| format!("Detected ({ip})"))
            .unwrap_or_else(|| "Not detected (optional)".into()),
        detail: "100.64.0.0/10 mesh interface enables direct encrypted cross-network access without a relay."
            .into(),
    });

    let udp_ok = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .await
        .is_ok();
    checks.push(DiagnosticCheck {
        name: "QUIC / UDP Socket".into(),
        ok: udp_ok,
        summary: if udp_ok {
            "UDP/QUIC available".into()
        } else {
            "UDP socket bind failed".into()
        },
        detail: "QUIC with BBR congestion control and TLS 1.3 encryption.".into(),
    });

    let mut stun_mapped_addr = None;
    if let Some((mapped, rtt)) = probe_stun("stun.cloudflare.com:3478").await {
        stun_mapped_addr = Some(mapped.to_string());
        checks.push(DiagnosticCheck {
            name: "STUN Public NAT Mapping".into(),
            ok: true,
            summary: format!("{mapped} ({rtt} ms)"),
            detail: "Public UDP egress is open for P2P hole-punching and UDP relays.".into(),
        });
    } else {
        checks.push(DiagnosticCheck {
            name: "STUN Public NAT Mapping".into(),
            ok: false,
            summary: "Unreachable (offline or UDP 3478 filtered)".into(),
            detail: "LAN and Tailscale direct connections still work without public STUN.".into(),
        });
    }

    let mut relay_rtt_ms = None;
    if let Some(addr) = relay_addr.filter(|s| !s.trim().is_empty()) {
        let start = Instant::now();
        match tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr)).await {
            Ok(Ok(_)) => {
                let rtt = start.elapsed().as_millis() as u32;
                relay_rtt_ms = Some(rtt);
                checks.push(DiagnosticCheck {
                    name: "Self-Hosted Relay".into(),
                    ok: true,
                    summary: format!("Reachable · {rtt} ms ({addr})"),
                    detail: "Zero-knowledge rendezvous and encrypted relay ready.".into(),
                });
            }
            _ => {
                checks.push(DiagnosticCheck {
                    name: "Self-Hosted Relay".into(),
                    ok: false,
                    summary: format!("Unreachable ({addr})"),
                    detail: "Verify relay address, firewall ports, and TLS settings.".into(),
                });
            }
        }
    } else {
        checks.push(DiagnosticCheck {
            name: "Self-Hosted Relay".into(),
            ok: true,
            summary: "Not configured (Direct LAN / Tailscale mode)".into(),
            detail:
                "Deploy `tarodesk-relay` on any VPS for cross-network 9-digit Device ID access."
                    .into(),
        });
    }

    let generated_at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    DiagnosticReport {
        generated_at_ms,
        lan_ips: net.lan_ips.iter().map(|i| i.to_string()).collect(),
        tailscale_ip: net.tailscale_ip.map(|i| i.to_string()),
        stun_mapped_addr,
        relay_rtt_ms,
        checks,
    }
}
