//! Sliding-window performance telemetry tracker & route classification.
//!
//! Ported directly from TaroBird's `src/client-protocol/screen-metrics.ts` and
//! `screen-rtc.ts` route classifiers.

use crate::wire::VideoCodec;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RouteKind {
    QuicLanDirect,
    QuicTailscaleDirect,
    QuicP2pDirect,
    TaroBirdRelay,
    TaroDeskRelay,
    QuicRelay,
    #[default]
    Connecting,
}

impl RouteKind {
    pub fn is_relayed(self) -> bool {
        matches!(
            self,
            Self::TaroBirdRelay | Self::TaroDeskRelay | Self::QuicRelay
        )
    }

    pub fn label_en(self) -> &'static str {
        match self {
            Self::QuicLanDirect => "QUIC · LAN Direct",
            Self::QuicTailscaleDirect => "QUIC · Tailscale Direct",
            Self::QuicP2pDirect => "QUIC · P2P Direct",
            Self::TaroBirdRelay => "TaroBird Relay · E2E TLS 1.3",
            Self::TaroDeskRelay => "TaroDesk Relay · E2E TLS 1.3",
            Self::QuicRelay => "QUIC · Self-Hosted Relay",
            Self::Connecting => "Connecting…",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::QuicLanDirect => "QUIC · 局域网直连",
            Self::QuicTailscaleDirect => "QUIC · Tailscale 直连",
            Self::QuicP2pDirect => "QUIC · P2P 直连",
            Self::TaroBirdRelay => "TaroBird 中转 · 端到端 TLS 1.3",
            Self::TaroDeskRelay => "TaroDesk 中转 · 端到端 TLS 1.3",
            Self::QuicRelay => "QUIC · 自建中转",
            Self::Connecting => "连接中…",
        }
    }

    /// Classify a peer IP into LAN, Tailscale (CGNAT 100.64.0.0/10 / fd7a:115c:a1e0::/48),
    /// or P2P direct (matching TaroBird's `screenRtcHostRoute`).
    pub fn classify_direct_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                if o[0] == 100 && (64..=127).contains(&o[1]) {
                    Self::QuicTailscaleDirect
                } else if v4.is_private() || v4.is_loopback() || v4.is_link_local() {
                    Self::QuicLanDirect
                } else {
                    Self::QuicP2pDirect
                }
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                if s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0 {
                    Self::QuicTailscaleDirect
                } else if v6.is_loopback() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
                {
                    Self::QuicLanDirect
                } else {
                    Self::QuicP2pDirect
                }
            }
        }
    }
}

/// NTP midpoint clock-offset estimator (from TaroBird's `estimateServerTimeOffset`).
pub fn estimate_clock_offset_ms(
    server_time_ms: i64,
    request_start_ms: i64,
    request_end_ms: i64,
) -> i64 {
    let rtt = (request_end_ms - request_start_ms).max(0);
    server_time_ms - (request_end_ms - rtt / 2)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PerformanceSnapshot {
    pub fps: u32,
    pub latency_ms: Option<u32>,
    pub p95_latency_ms: Option<u32>,
    pub rtt_ms: Option<u32>,
    pub bitrate_kbps: u32,
    pub width: u32,
    pub height: u32,
    pub codec: Option<VideoCodec>,
    pub encoder_impl: String,
    pub decoder_impl: String,
    pub dropped_frames: u64,
    pub skipped_frames: u64,
    pub route: RouteKind,
    pub sample_count: usize,
    pub updated_at_ms: u64,
}

struct FrameSample {
    at_ms: u64,
    bytes: usize,
}

struct LatencySample {
    at_ms: u64,
    latency_ms: u32,
}

const WINDOW_MS: u64 = 1000;
const LATENCY_WINDOW_MS: u64 = 2000;
const MAX_LATENCY_SAMPLES: usize = 60;

pub struct MetricsTracker {
    received: VecDeque<FrameSample>,
    rendered: VecDeque<u64>,
    latencies: VecDeque<LatencySample>,
    last_sequence: u32,
    last_generation: u32,
    width: u32,
    height: u32,
    codec: Option<VideoCodec>,
    encoder_impl: String,
    decoder_impl: String,
    dropped_frames: u64,
    skipped_frames: u64,
    route: RouteKind,
    rtt_ms: Option<u32>,
}

impl Default for MetricsTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsTracker {
    pub fn new() -> Self {
        Self {
            received: VecDeque::new(),
            rendered: VecDeque::new(),
            latencies: VecDeque::new(),
            last_sequence: 0,
            last_generation: 0,
            width: 0,
            height: 0,
            codec: None,
            encoder_impl: String::new(),
            decoder_impl: String::new(),
            dropped_frames: 0,
            skipped_frames: 0,
            route: RouteKind::Connecting,
            rtt_ms: None,
        }
    }

    pub fn set_route(&mut self, route: RouteKind) {
        self.route = route;
    }

    pub fn set_rtt_ms(&mut self, rtt_ms: u32) {
        self.rtt_ms = Some(rtt_ms);
    }

    pub fn set_implementations(&mut self, encoder: impl Into<String>, decoder: impl Into<String>) {
        self.encoder_impl = encoder.into();
        self.decoder_impl = decoder.into();
    }

    pub fn reset_stream(&mut self, generation: u32) {
        self.last_generation = generation;
        self.last_sequence = 0;
        self.received.clear();
        self.rendered.clear();
        self.latencies.clear();
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_received(
        &mut self,
        sequence: u32,
        generation: u32,
        bytes: usize,
        width: u32,
        height: u32,
        codec: VideoCodec,
        now_ms: u64,
    ) {
        if generation != self.last_generation {
            self.last_generation = generation;
            self.last_sequence = 0;
        }
        if self.last_sequence > 0 && sequence > self.last_sequence + 1 {
            self.dropped_frames += (sequence - self.last_sequence - 1) as u64;
        }
        if sequence > self.last_sequence {
            self.last_sequence = sequence;
        }
        self.width = width;
        self.height = height;
        self.codec = Some(codec);
        self.received.push_back(FrameSample {
            at_ms: now_ms,
            bytes,
        });
        self.prune(now_ms);
    }

    pub fn record_skipped(&mut self, count: u64) {
        self.skipped_frames += count;
    }

    pub fn record_rendered(&mut self, now_ms: u64, latency_ms: Option<u32>) {
        self.rendered.push_back(now_ms);
        if let Some(lat) = latency_ms
            && lat <= 30_000
        {
            self.latencies.push_back(LatencySample {
                at_ms: now_ms,
                latency_ms: lat,
            });
            if self.latencies.len() > MAX_LATENCY_SAMPLES {
                self.latencies.pop_front();
            }
        }
        self.prune(now_ms);
    }

    fn prune(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(WINDOW_MS);
        while self.received.front().is_some_and(|s| s.at_ms < cutoff) {
            self.received.pop_front();
        }
        while self.rendered.front().is_some_and(|&t| t < cutoff) {
            self.rendered.pop_front();
        }
        let lat_cutoff = now_ms.saturating_sub(LATENCY_WINDOW_MS);
        while self.latencies.front().is_some_and(|s| s.at_ms < lat_cutoff) {
            self.latencies.pop_front();
        }
    }

    pub fn snapshot(&mut self, now_ms: u64) -> PerformanceSnapshot {
        self.prune(now_ms);
        let total_bytes: usize = self.received.iter().map(|s| s.bytes).sum();
        let bitrate_kbps = ((total_bytes as u64 * 8) / 1000) as u32;
        let fps = self.rendered.len() as u32;
        let latency_ms = self.latencies.back().map(|s| s.latency_ms);
        let p95_latency_ms = if !self.latencies.is_empty() {
            let mut sorted: Vec<u32> = self.latencies.iter().map(|s| s.latency_ms).collect();
            sorted.sort_unstable();
            let idx = ((sorted.len() as f64 * 0.95) as usize).min(sorted.len() - 1);
            Some(sorted[idx])
        } else {
            None
        };
        PerformanceSnapshot {
            fps,
            latency_ms,
            p95_latency_ms,
            rtt_ms: self.rtt_ms,
            bitrate_kbps,
            width: self.width,
            height: self.height,
            codec: self.codec,
            encoder_impl: self.encoder_impl.clone(),
            decoder_impl: self.decoder_impl.clone(),
            dropped_frames: self.dropped_frames,
            skipped_frames: self.skipped_frames,
            route: self.route,
            sample_count: self.latencies.len(),
            updated_at_ms: now_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn route_classifier_detects_tailscale_and_lan() {
        assert_eq!(
            RouteKind::classify_direct_ip(IpAddr::V4(Ipv4Addr::new(100, 100, 1, 5))),
            RouteKind::QuicTailscaleDirect
        );
        assert_eq!(
            RouteKind::classify_direct_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))),
            RouteKind::QuicLanDirect
        );
        assert_eq!(
            RouteKind::classify_direct_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            RouteKind::QuicP2pDirect
        );
    }

    #[test]
    fn metrics_tracker_computes_fps_bitrate_and_p95() {
        let mut tracker = MetricsTracker::new();
        tracker.set_route(RouteKind::QuicLanDirect);
        for seq in 1..=60u32 {
            let t = 1000 + (seq as u64) * 16;
            tracker.record_received(seq, 1, 10_000, 1920, 1080, VideoCodec::TileLz4, t);
            tracker.record_rendered(t, Some(5 + (seq % 10)));
        }
        let snap = tracker.snapshot(1960);
        assert!(snap.fps >= 55);
        assert!(snap.bitrate_kbps > 4000);
        assert_eq!(snap.p95_latency_ms, Some(14));
        assert_eq!(snap.dropped_frames, 0);
    }
}
