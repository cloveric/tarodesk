//! Zero-config LAN device auto-discovery (UDP broadcast beacon) & Tailscale/LAN
//! interface detection.

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tarodesk_protocol::{DEFAULT_DISCOVERY_PORT, DiscoveryBeacon, RouteKind, TargetPlatform};
use tokio::net::UdpSocket;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalNetworkInfo {
    pub lan_ips: Vec<Ipv4Addr>,
    pub tailscale_ip: Option<Ipv4Addr>,
    pub primary_lan_ip: Option<Ipv4Addr>,
}

/// Detect local LAN IPv4 addresses and Tailscale CGNAT (`100.64.0.0/10`) IP.
pub fn detect_local_network() -> LocalNetworkInfo {
    let mut lan_ips = Vec::new();
    let mut tailscale_ip = None;

    // Fast outbound route probe for primary LAN IP (zero packets sent).
    let primary_lan_ip = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("8.8.8.8:80")?;
            s.local_addr()
        })
        .ok()
        .and_then(|addr| match addr.ip() {
            IpAddr::V4(v4) if !v4.is_loopback() => Some(v4),
            _ => None,
        });

    if let Some(ip) = primary_lan_ip {
        if RouteKind::classify_direct_ip(IpAddr::V4(ip)) == RouteKind::QuicTailscaleDirect {
            tailscale_ip = Some(ip);
        } else {
            lan_ips.push(ip);
        }
    }

    // Enumerate system interfaces via POSIX `getifaddrs` on Unix to find all LAN + Tailscale IPs.
    #[cfg(unix)]
    unsafe {
        let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut addrs) == 0 && !addrs.is_null() {
            let mut cur = addrs;
            while !cur.is_null() {
                let ifa = &*cur;
                if !ifa.ifa_addr.is_null() && (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() {
                        match RouteKind::classify_direct_ip(IpAddr::V4(ip)) {
                            RouteKind::QuicTailscaleDirect => {
                                if tailscale_ip.is_none() {
                                    tailscale_ip = Some(ip);
                                }
                            }
                            RouteKind::QuicLanDirect if !lan_ips.contains(&ip) => {
                                lan_ips.push(ip);
                            }
                            _ => {}
                        }
                    }
                }
                cur = ifa.ifa_next;
            }
            libc::freeifaddrs(addrs);
        }
    }

    let primary_lan_ip = lan_ips.first().copied().or(primary_lan_ip);
    LocalNetworkInfo {
        lan_ips,
        tailscale_ip,
        primary_lan_ip,
    }
}

#[derive(Debug, Clone)]
pub struct DiscoveredPeer {
    pub device_id: String,
    pub host_name: String,
    pub platform: TargetPlatform,
    pub addr: SocketAddr,
    pub fingerprint: String,
    pub hosting: bool,
    pub display_count: usize,
    pub last_seen: Instant,
    pub route: RouteKind,
}

pub struct LanDiscovery {
    peers: Arc<Mutex<HashMap<String, DiscoveredPeer>>>,
    stop: tokio::sync::watch::Sender<bool>,
}

impl LanDiscovery {
    pub fn start(
        self_device_id: String,
        beacon_provider: Arc<dyn Fn() -> Option<DiscoveryBeacon> + Send + Sync>,
    ) -> Self {
        let peers = Arc::new(Mutex::new(HashMap::<String, DiscoveredPeer>::new()));
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);

        let peers_bg = peers.clone();
        tokio::spawn(async move {
            let bind_socket = || -> anyhow::Result<UdpSocket> {
                let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
                sock.set_reuse_address(true)?;
                #[cfg(unix)]
                let _ = sock.set_reuse_port(true);
                sock.set_broadcast(true)?;
                sock.set_nonblocking(true)?;
                sock.bind(
                    &SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, DEFAULT_DISCOVERY_PORT).into(),
                )?;
                Ok(UdpSocket::from_std(sock.into())?)
            };

            let socket = match bind_socket() {
                Ok(s) => s,
                Err(err) => {
                    tracing::debug!("LAN discovery bind skipped: {err}");
                    return;
                }
            };

            let mut buf = [0u8; 2048];
            let mut ticker = tokio::time::interval(Duration::from_secs(2));
            let bcast = SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::BROADCAST,
                DEFAULT_DISCOVERY_PORT,
            ));

            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = ticker.tick() => {
                        if let Some(beacon) = beacon_provider()
                            && let Ok(payload) = serde_json::to_vec(&beacon) {
                                let _ = socket.send_to(&payload, bcast).await;
                            }
                        let now = Instant::now();
                        if let Ok(mut map) = peers_bg.lock() {
                            map.retain(|_, p| now.duration_since(p.last_seen) < Duration::from_secs(12));
                        }
                    }
                    res = socket.recv_from(&mut buf) => {
                        if let Ok((n, from)) = res
                            && let Ok(beacon) = serde_json::from_slice::<DiscoveryBeacon>(&buf[..n])
                                && beacon.magic == DiscoveryBeacon::MAGIC && beacon.device_id != self_device_id {
                                    let peer_addr = SocketAddr::new(from.ip(), beacon.quic_port);
                                    let route = RouteKind::classify_direct_ip(from.ip());
                                    if let Ok(mut map) = peers_bg.lock() {
                                        map.insert(beacon.device_id.clone(), DiscoveredPeer {
                                            device_id: beacon.device_id,
                                            host_name: beacon.host_name,
                                            platform: beacon.platform,
                                            addr: peer_addr,
                                            fingerprint: beacon.fingerprint,
                                            hosting: beacon.hosting,
                                            display_count: beacon.display_count,
                                            last_seen: Instant::now(),
                                            route,
                                        });
                                    }
                                }
                    }
                }
            }
        });

        Self {
            peers,
            stop: stop_tx,
        }
    }

    pub fn snapshot(&self) -> Vec<DiscoveredPeer> {
        let mut list: Vec<_> = self.peers.lock().unwrap().values().cloned().collect();
        list.sort_by(|a, b| a.host_name.cmp(&b.host_name));
        list
    }
}

impl Drop for LanDiscovery {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}
