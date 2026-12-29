//! Adaptive frame flight-window and byte-rate pacer.
//!
//! Ported directly from TaroBird's `client/electron/screen-capture-core.mjs`
//! and hardened with generation-scoped ACKs, backpressure refund, and
//! exponential stale-frame recovery (`1.8s -> 3.6s -> 7.2s`) so neither quality
//! switches nor transient relay stalls can ever freeze streaming.

use crate::quality::{FLIGHT_MAX, FLIGHT_MIN};
use std::collections::BTreeMap;

pub const PACE_SAMPLES: u32 = 8;
pub const FLIGHT_BYTES: usize = 512 * 1024;
pub const CONGESTION_FLIGHT_TWO_MS: u64 = 650;
pub const CONGESTION_FLIGHT_ONE_MS: u64 = 1650;
pub const INFLIGHT_STALL_TWO_MS: u64 = 550;
pub const INFLIGHT_STALL_ONE_MS: u64 = 1550;
pub const STALE_INFLIGHT_BASE_MS: u64 = 1800;
pub const PACE_BYTES_PER_MS_RELAY: f64 = 425.0;
pub const PACE_BYTES_PER_MS_DIRECT: f64 = 4250.0;
pub const PACE_BURST_BYTES: f64 = 768.0 * 1024.0;

#[derive(Debug, Clone)]
pub struct TokenBucket {
    tokens: f64,
    rate_per_ms: f64,
    cap: f64,
    last_ms: u64,
}

impl TokenBucket {
    pub fn new(rate_per_ms: f64, cap: f64, now_ms: u64) -> Self {
        Self {
            tokens: cap,
            rate_per_ms,
            cap,
            last_ms: now_ms,
        }
    }

    pub fn set_rate(&mut self, rate_per_ms: f64, now_ms: u64) {
        self.refill(now_ms);
        self.rate_per_ms = rate_per_ms.max(50.0);
    }

    pub fn refill(&mut self, now_ms: u64) {
        let elapsed = now_ms.saturating_sub(self.last_ms) as f64;
        self.tokens = (self.tokens + elapsed * self.rate_per_ms).min(self.cap);
        self.last_ms = now_ms;
    }

    pub fn can_take(&mut self, bytes: usize, now_ms: u64) -> bool {
        self.refill(now_ms);
        self.tokens >= (bytes as f64).min(self.cap)
    }

    pub fn take(&mut self, bytes: usize, now_ms: u64) -> bool {
        self.refill(now_ms);
        let cost = bytes as f64;
        if self.tokens < cost.min(self.cap) {
            return false;
        }
        self.tokens = (self.tokens - cost).max(0.0);
        true
    }

    pub fn refund(&mut self, bytes: usize) {
        self.tokens = (self.tokens + bytes as f64).min(self.cap);
    }
}

#[derive(Debug, Clone, Copy)]
struct OutstandingFrame {
    sent_ms: u64,
    bytes: usize,
}

#[derive(Debug, Clone)]
pub struct FlightController {
    generation: u32,
    max_flight: u32,
    interval_ms: f64,
    outstanding: BTreeMap<u32, OutstandingFrame>,
    min_rtt_ms: Option<f64>,
    delivery_ms: Option<u64>,
    cadence_ms: Option<f64>,
    last_ack_ms: Option<u64>,
    paced_samples: u32,
    stale_probes: u32,
    next_probe_ms: u64,
    bucket: TokenBucket,
}

impl FlightController {
    pub fn new(max_flight: u32, target_fps: u32, direct: bool, now_ms: u64) -> Self {
        let rate = if direct {
            PACE_BYTES_PER_MS_DIRECT
        } else {
            PACE_BYTES_PER_MS_RELAY
        };
        Self {
            generation: 1,
            max_flight: max_flight.clamp(FLIGHT_MIN, FLIGHT_MAX),
            interval_ms: 1000.0 / (target_fps.max(1) as f64),
            outstanding: BTreeMap::new(),
            min_rtt_ms: None,
            delivery_ms: None,
            cadence_ms: None,
            last_ack_ms: None,
            paced_samples: 0,
            stale_probes: 0,
            next_probe_ms: 0,
            bucket: TokenBucket::new(rate, PACE_BURST_BYTES, now_ms),
        }
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub fn set_target_fps(&mut self, fps: u32) {
        self.interval_ms = 1000.0 / (fps.max(1) as f64);
    }

    pub fn set_direct(&mut self, direct: bool, now_ms: u64) {
        self.bucket.set_rate(
            if direct {
                PACE_BYTES_PER_MS_DIRECT
            } else {
                PACE_BYTES_PER_MS_RELAY
            },
            now_ms,
        );
    }

    pub fn set_rate_bytes_per_sec(&mut self, bytes_per_sec: f64, now_ms: u64) {
        self.bucket.set_rate(bytes_per_sec / 1000.0, now_ms);
    }

    /// Reconfigure for a new stream generation (display / resolution / codec switch):
    /// drops stale in-flight accounting immediately so an unacknowledged old-generation
    /// frame can never stall the new stream.
    pub fn reconfigure(&mut self, generation: u32) {
        self.generation = generation.max(1);
        self.outstanding.clear();
        self.stale_probes = 0;
        self.next_probe_ms = 0;
    }

    /// Reclaims stale unacknowledged frames after an exponential timeout
    /// (`1.8s -> 3.6s -> 7.2s`) so transient packet loss or relay stalls never
    /// wedge the sender permanently. Returns `true` when caller should emit one
    /// fresh IDR recovery probe.
    pub fn reclaim_stale(&mut self, now_ms: u64) -> bool {
        if self.outstanding.is_empty() {
            return false;
        }
        let oldest = self
            .outstanding
            .values()
            .map(|e| now_ms.saturating_sub(e.sent_ms))
            .max()
            .unwrap_or(0);
        let timeout_ms = STALE_INFLIGHT_BASE_MS << self.stale_probes.min(2);
        if oldest >= timeout_ms && now_ms >= self.next_probe_ms {
            self.outstanding.clear();
            self.stale_probes = self.stale_probes.saturating_add(1).min(3);
            let next_wait = STALE_INFLIGHT_BASE_MS << self.stale_probes.min(2);
            self.next_probe_ms = now_ms.saturating_add(next_wait);
            return true;
        }
        false
    }

    pub fn effective_window(&self, now_ms: u64) -> u32 {
        let oldest = self
            .outstanding
            .values()
            .map(|e| now_ms.saturating_sub(e.sent_ms))
            .max()
            .unwrap_or(0);
        let delivery = self.delivery_ms.unwrap_or(0);
        if delivery >= CONGESTION_FLIGHT_ONE_MS || oldest >= INFLIGHT_STALL_ONE_MS {
            return 1;
        }
        if delivery >= CONGESTION_FLIGHT_TWO_MS || oldest >= INFLIGHT_STALL_TWO_MS {
            return 2;
        }
        if let (Some(rtt), Some(cadence)) = (self.min_rtt_ms, self.cadence_ms)
            && self.paced_samples >= PACE_SAMPLES
        {
            let bdp = 2 + (rtt / self.interval_ms.max(cadence) + 0.25).floor() as u32;
            return bdp.clamp(FLIGHT_MIN, self.max_flight);
        }
        FLIGHT_MIN
    }

    pub fn can_send(&mut self, estimated_bytes: usize, now_ms: u64) -> bool {
        let _ = self.reclaim_stale(now_ms);
        let cap = self.effective_window(now_ms) as usize;
        if self.outstanding.len() >= cap {
            return false;
        }
        if self.outstanding.len() >= FLIGHT_MIN as usize {
            let unacked: usize = self.outstanding.values().map(|e| e.bytes).sum();
            if unacked + estimated_bytes > FLIGHT_BYTES {
                return false;
            }
        }
        self.bucket.can_take(estimated_bytes, now_ms)
    }

    pub fn on_sent(&mut self, sequence: u32, bytes: usize, now_ms: u64) {
        self.outstanding.insert(
            sequence,
            OutstandingFrame {
                sent_ms: now_ms,
                bytes,
            },
        );
        let _ = self.bucket.take(bytes, now_ms);
    }

    /// Refunds in-flight slot and token bucket credit when a frame was dropped by
    /// transport backpressure instead of being queued onto the wire.
    pub fn cancel_sent(&mut self, sequence: u32) {
        if let Some(entry) = self.outstanding.remove(&sequence) {
            self.bucket.refund(entry.bytes);
        }
    }

    pub fn on_ack(&mut self, generation: u32, sequence: u32, held_ms: Option<u64>, now_ms: u64) {
        if generation != 0 && generation != self.generation {
            return;
        }
        self.stale_probes = 0;
        self.next_probe_ms = 0;
        if let Some(entry) = self.outstanding.remove(&sequence) {
            let delivery = now_ms.saturating_sub(entry.sent_ms);
            self.delivery_ms = Some(delivery);
            let net_rtt = delivery.saturating_sub(held_ms.unwrap_or(0)) as f64;
            self.min_rtt_ms = Some(match self.min_rtt_ms {
                Some(prev) => prev.min(net_rtt),
                None => net_rtt,
            });
            if let Some(prev_ack) = self.last_ack_ms {
                let gap = now_ms.saturating_sub(prev_ack).max(1) as f64;
                self.cadence_ms = Some(match self.cadence_ms {
                    Some(c) => c * 0.8 + gap * 0.2,
                    None => gap,
                });
                self.paced_samples = self.paced_samples.saturating_add(1);
            }
            self.last_ack_ms = Some(now_ms);
        }
        // Expire any frames older than acknowledged sequence (UDP/per-frame stream skip).
        self.outstanding.retain(|&seq, _| seq > sequence);
    }

    pub fn reset(&mut self) {
        self.outstanding.clear();
        self.stale_probes = 0;
        self.next_probe_ms = 0;
    }

    pub fn in_flight(&self) -> usize {
        self.outstanding.len()
    }

    pub fn delivery_ms(&self) -> Option<u64> {
        self.delivery_ms
    }

    pub fn oldest_inflight_ms(&self, now_ms: u64) -> u64 {
        self.outstanding
            .values()
            .map(|e| now_ms.saturating_sub(e.sent_ms))
            .max()
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flight_window_steps_down_under_congestion() {
        let mut fc = FlightController::new(8, 60, false, 0);
        assert_eq!(fc.effective_window(0), 3);
        fc.on_sent(1, 20_000, 0);
        assert_eq!(fc.effective_window(600), 2);
        assert_eq!(fc.effective_window(1600), 1);
    }

    #[test]
    fn flight_window_widens_on_healthy_high_bdp_link() {
        let mut fc = FlightController::new(12, 60, true, 0);
        for i in 1..=12u32 {
            let send_t = (i as u64) * 16;
            fc.on_sent(i, 8_000, send_t);
            fc.on_ack(1, i, Some(4), send_t + 84);
        }
        assert!(fc.effective_window(400) >= 6);
    }

    #[test]
    fn stale_inflight_frames_reclaim_with_backoff_and_reconfigure_clears() {
        let mut fc = FlightController::new(8, 60, false, 0);
        fc.on_sent(1, 20_000, 100);
        fc.on_sent(2, 20_000, 116);
        assert!(!fc.can_send(20_000, 1_800));
        // After 1.8s stale window expires -> reclaims & allows single IDR probe!
        assert!(fc.reclaim_stale(1_950));
        assert_eq!(fc.in_flight(), 0);
        assert!(fc.can_send(20_000, 1_950));

        // Quality switch reconfigures generation and ignores stale ACKs
        fc.on_sent(3, 20_000, 2_000);
        fc.reconfigure(2);
        assert_eq!(fc.in_flight(), 0);
        fc.on_sent(1, 20_000, 2_050);
        fc.on_ack(1, 1, Some(1), 2_060); // stale generation 1 ignored!
        assert_eq!(fc.in_flight(), 1);
        fc.on_ack(2, 1, Some(1), 2_070);
        assert_eq!(fc.in_flight(), 0);
    }
}
