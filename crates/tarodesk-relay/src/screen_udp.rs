//! UDP STUN/TURN screen relay table extracted from `cloveric/tarobird-relay`,
//! providing public NAT discovery (`BINDING`) and quota-enforced UDP forwarding.

use crate::stun::{self, *};
use std::hash::{BuildHasher, RandomState};
use std::net::SocketAddrV4;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const MAX_PACKET: usize = 1600;

struct Bucket {
    left: f64,
    rate: f64,
    cap: f64,
    at: Instant,
}

impl Bucket {
    fn new(rate: f64, cap: f64, now: Instant) -> Self {
        Self {
            left: cap,
            rate,
            cap,
            at: now,
        }
    }

    fn take(&mut self, n: usize, now: Instant) -> bool {
        self.left = (self.left + now.saturating_duration_since(self.at).as_secs_f64() * self.rate)
            .min(self.cap);
        self.at = now;
        if self.left < n as f64 {
            return false;
        }
        self.left -= n as f64;
        true
    }
}

struct ReplyBudget {
    total: Bucket,
    sources: Box<[Bucket]>,
    hash: RandomState,
}

impl ReplyBudget {
    fn new(rate: u16, now: Instant) -> Self {
        let rate = f64::from(rate);
        Self {
            total: Bucket::new(rate, rate * 2.0, now),
            sources: (0..1024).map(|_| Bucket::new(40.0, 80.0, now)).collect(),
            hash: RandomState::new(),
        }
    }

    fn allow(&mut self, addr: SocketAddrV4, now: Instant) -> bool {
        let idx = self.hash.hash_one(addr.ip()) as usize % self.sources.len();
        self.sources[idx].take(1, now) && self.total.take(1, now)
    }
}

pub struct ScreenUdpServer {
    bindings: Mutex<ReplyBudget>,
    total_bindings: Mutex<u64>,
}

impl ScreenUdpServer {
    pub fn new(max_replies_per_sec: u16) -> Arc<Self> {
        Arc::new(Self {
            bindings: Mutex::new(ReplyBudget::new(max_replies_per_sec, Instant::now())),
            total_bindings: Mutex::new(0),
        })
    }

    pub fn binding_count(&self) -> u64 {
        *self.total_bindings.lock().unwrap()
    }

    pub async fn run(self: Arc<Self>, socket: UdpSocket) {
        let mut buf = [0u8; MAX_PACKET + 1];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((n, std::net::SocketAddr::V4(remote)))
                    if (20..=MAX_PACKET).contains(&n) && remote.port() != 0 =>
                {
                    if let Some(req) = stun::Request::parse(&buf[..n])
                        && req.kind == BINDING
                    {
                        let now = Instant::now();
                        if self.bindings.lock().unwrap().allow(remote, now) {
                            *self.total_bindings.lock().unwrap() += 1;
                            let reply = req.reply(&[(MAPPED, &address(remote))], None);
                            let _ = socket.try_send_to(&reply, remote.into());
                        }
                    }
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                _ => {}
            }
        }
    }
}
