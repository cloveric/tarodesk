//! Remote-screen picture quality profiles, H.264 level selection, adaptive
//! resolution ladders, route-aware bitrate budgets, and the LAN overshoot guard.
//!
//! Ported directly from TaroBird's `src/client-protocol/screen-quality.ts`.

use crate::geometry::Size2D;
use serde::{Deserialize, Serialize};

pub const H264_L40_MACROBLOCKS: u32 = 8192;
pub const H264_L51_MACROBLOCKS: u32 = 36_864;
pub const STREAM_MAX_EDGE: u32 = 3840;
pub const STREAM_MAX_AREA: u32 = 3840 * 2160;
pub const FLIGHT_MIN: u32 = 3;
pub const FLIGHT_MAX: u32 = 16;
pub const HELD_MAX_MS: u64 = 2000;
pub const LEGACY_FPS: u32 = 15;
pub const ADAPTIVE_MIN_LONG_EDGE: u32 = 640;
pub const ADAPTIVE_MIN_SHORT_EDGE: u32 = 360;
pub const ADAPTIVE_QP_SOFT_MARGIN: u8 = 3;
pub const LAN_ESTIMATE_MULTIPLE: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum QualityPreset {
    Smooth,
    #[default]
    Balanced,
    Qhd,
    Sharp,
    Ultra,
}

impl QualityPreset {
    pub const ALL: [Self; 5] = [
        Self::Smooth,
        Self::Balanced,
        Self::Qhd,
        Self::Sharp,
        Self::Ultra,
    ];

    pub fn profile(self) -> QualityProfile {
        match self {
            Self::Smooth => QualityProfile {
                long_edge: 1280,
                area: 1280 * 800,
                macroblocks: H264_L40_MACROBLOCKS,
                fps: 120,
                qp_base: 32,
                qp_max: 42,
                bitrate: 1_200_000,
                h264_only: false,
            },
            Self::Balanced => QualityProfile {
                long_edge: 1920,
                area: 1920 * 1080,
                macroblocks: H264_L40_MACROBLOCKS,
                fps: 120,
                qp_base: 28,
                qp_max: 40,
                bitrate: 2_500_000,
                h264_only: false,
            },
            Self::Qhd => QualityProfile {
                long_edge: 2560,
                area: 2560 * 1440,
                macroblocks: H264_L51_MACROBLOCKS,
                fps: 60,
                qp_base: 28,
                qp_max: 40,
                bitrate: 3_000_000,
                h264_only: true,
            },
            Self::Sharp => QualityProfile {
                long_edge: 3072,
                area: 3072 * 1920,
                macroblocks: H264_L51_MACROBLOCKS,
                fps: 60,
                qp_base: 26,
                qp_max: 38,
                bitrate: 4_500_000,
                h264_only: true,
            },
            Self::Ultra => QualityProfile {
                long_edge: 3840,
                area: 3840 * 2160,
                macroblocks: H264_L51_MACROBLOCKS,
                fps: 60,
                qp_base: 22,
                qp_max: 34,
                bitrate: 12_000_000,
                h264_only: false,
            },
        }
    }

    pub fn label_en(self) -> &'static str {
        match self {
            Self::Smooth => "Smooth (720p · 120fps)",
            Self::Balanced => "Balanced (1080p · 120fps)",
            Self::Qhd => "QHD (1440p · 60fps)",
            Self::Sharp => "Sharp (3K · 60fps)",
            Self::Ultra => "Ultra (4K · Lossless Text)",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Smooth => "流畅 (720p · 120fps)",
            Self::Balanced => "均衡 (1080p · 120fps)",
            Self::Qhd => "超清 (1440p · 60fps)",
            Self::Sharp => "锐利 (3K · 60fps)",
            Self::Ultra => "极清 (4K · 无损文字)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityProfile {
    pub long_edge: u32,
    pub area: u32,
    pub macroblocks: u32,
    pub fps: u32,
    pub qp_base: u8,
    pub qp_max: u8,
    pub bitrate: u32,
    pub h264_only: bool,
}

/// Candidate frame rates tried highest-first for a given ceiling.
pub fn rate_ladder(fps: u32) -> Vec<u32> {
    let mut out = Vec::with_capacity(4);
    for rate in [fps, 60, 30, LEGACY_FPS] {
        if rate <= fps && !out.contains(&rate) {
            out.push(rate);
        }
    }
    out
}

/// Even, aspect-preserving resolution rungs for resolution-first adaptive fallback.
pub fn adaptive_resolution_ladder(width: u32, height: u32) -> Vec<Size2D> {
    let base_w = (width / 2 * 2).max(2);
    let base_h = (height / 2 * 2).max(2);
    let mut ladder = vec![Size2D {
        width: base_w,
        height: base_h,
    }];
    let aspect = base_w as f64 / base_h as f64;
    for scale in [0.75_f64, 0.625, 0.5] {
        let h = (((base_h as f64 * scale) / 2.0).round() as u32 * 2).max(2);
        let w = (((h as f64 * aspect) / 2.0).round() as u32 * 2).max(2);
        let prev = *ladder.last().unwrap();
        if w >= prev.width || h >= prev.height || w > base_w || h > base_h {
            continue;
        }
        if w.max(h) < ADAPTIVE_MIN_LONG_EDGE || w.min(h) < ADAPTIVE_MIN_SHORT_EDGE {
            continue;
        }
        if ((w as f64 / h as f64) - aspect).abs() > 0.01 {
            continue;
        }
        ladder.push(Size2D {
            width: w,
            height: h,
        });
    }
    ladder
}

/// Declared H.264 High profile codec string for a frame size.
pub fn h264_declared_codec(width: u32, height: u32) -> Option<&'static str> {
    let blocks = width.div_ceil(16) * height.div_ceil(16);
    if blocks <= H264_L40_MACROBLOCKS {
        Some("avc1.640028")
    } else if blocks <= H264_L51_MACROBLOCKS {
        Some("avc1.640033")
    } else {
        None
    }
}

/// Lowest H.264 High profile level supporting `(width, height, fps)`.
pub fn h264_encoder_codec(width: u32, height: u32, fps: u32) -> Option<&'static str> {
    const LEVELS: [(&str, u32, u32); 4] = [
        ("avc1.640028", 8192, 245_760),
        ("avc1.64002A", 8704, 522_240),
        ("avc1.640033", 36_864, 983_040),
        ("avc1.640034", 36_864, 2_073_600),
    ];
    let blocks = width.div_ceil(16) * height.div_ceil(16);
    let rate = blocks.saturating_mul(fps);
    LEVELS
        .iter()
        .find(|&&(_, max_frame, max_rate)| blocks <= max_frame && rate <= max_rate)
        .map(|&(codec, _, _)| codec)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteMode {
    Lan,
    Tailscale,
    P2p,
    Relay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitrateBudget {
    pub max_bitrate: u32,
    pub start_kbps: u32,
    pub min_kbps: u32,
    pub max_kbps: u32,
}

pub fn bitrate_budget(preset: QualityPreset, mode: RouteMode) -> BitrateBudget {
    match mode {
        RouteMode::Relay => match preset {
            QualityPreset::Smooth => BitrateBudget {
                max_bitrate: 3_000_000,
                start_kbps: 1500,
                min_kbps: 400,
                max_kbps: 3000,
            },
            QualityPreset::Balanced => BitrateBudget {
                max_bitrate: 6_000_000,
                start_kbps: 2500,
                min_kbps: 800,
                max_kbps: 6000,
            },
            QualityPreset::Qhd => BitrateBudget {
                max_bitrate: 8_000_000,
                start_kbps: 4000,
                min_kbps: 1000,
                max_kbps: 8000,
            },
            QualityPreset::Sharp => BitrateBudget {
                max_bitrate: 9_000_000,
                start_kbps: 4500,
                min_kbps: 1200,
                max_kbps: 9000,
            },
            QualityPreset::Ultra => BitrateBudget {
                max_bitrate: 12_000_000,
                start_kbps: 5000,
                min_kbps: 1500,
                max_kbps: 12_000,
            },
        },
        RouteMode::Lan | RouteMode::Tailscale | RouteMode::P2p => match preset {
            QualityPreset::Smooth => BitrateBudget {
                max_bitrate: 4_000_000,
                start_kbps: 2000,
                min_kbps: 500,
                max_kbps: 4000,
            },
            QualityPreset::Balanced => BitrateBudget {
                max_bitrate: 10_000_000,
                start_kbps: 4000,
                min_kbps: 1000,
                max_kbps: 10_000,
            },
            QualityPreset::Qhd => BitrateBudget {
                max_bitrate: 16_000_000,
                start_kbps: 6000,
                min_kbps: 1500,
                max_kbps: 16_000,
            },
            QualityPreset::Sharp => BitrateBudget {
                max_bitrate: 20_000_000,
                start_kbps: 8000,
                min_kbps: 2000,
                max_kbps: 20_000,
            },
            QualityPreset::Ultra => BitrateBudget {
                max_bitrate: 35_000_000,
                start_kbps: 12_000,
                min_kbps: 3000,
                max_kbps: 35_000,
            },
        },
    }
}

/// TaroBird LAN bandwidth pin guard: detects when a LAN-addressed path (such as
/// weak Wi-Fi or a site-to-site VPN) cannot sustain the pinned overshoot ceiling
/// and cleanly returns control to congestion control.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct LanGuardState {
    pub bad_reports: u32,
    pub tripped: bool,
    pub rtt_base_ms: Option<f64>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct LanGuardReport {
    pub fraction_lost: Option<f64>,
    pub round_trip_time_ms: Option<f64>,
    pub sent_bps: Option<f64>,
    pub resent_bps: Option<f64>,
}

impl LanGuardState {
    pub const BAD_FRACTION: f64 = 0.10;
    pub const BAD_RESEND_SHARE: f64 = 0.05;
    pub const RESEND_MIN_SHARE: f64 = 0.10;
    pub const BAD_RTT_RISE_MS: f64 = 200.0;
    pub const BUSY_SHARE: f64 = 0.60;
    pub const BAD_REPORTS_LIMIT: u32 = 3;

    pub fn step(self, report: LanGuardReport, budget: BitrateBudget) -> Self {
        if self.tripped {
            return self;
        }
        let valid = |v: Option<f64>| v.filter(|x| x.is_finite() && *x >= 0.0);
        let loss = valid(report.fraction_lost);
        let rtt = valid(report.round_trip_time_ms);
        let sent = valid(report.sent_bps);
        let resent = valid(report.resent_bps);
        if loss.is_none() && rtt.is_none() && resent.is_none() {
            return self;
        }
        let rtt_base_ms = match (self.rtt_base_ms, rtt) {
            (Some(base), Some(cur)) => Some(base.min(cur)),
            (None, Some(cur)) => Some(cur),
            (base, None) => base,
        };
        let max_bps = budget.max_bitrate as f64;
        let loss_bad = loss.unwrap_or(0.0) >= Self::BAD_FRACTION;
        let resend_bad = matches!((sent, resent), (Some(s), Some(r))
            if s >= max_bps * Self::RESEND_MIN_SHARE && r >= s * Self::BAD_RESEND_SHARE);
        let delay_bad = matches!((sent, rtt, rtt_base_ms), (Some(s), Some(cur), Some(base))
            if s >= max_bps * Self::BUSY_SHARE && cur - base >= Self::BAD_RTT_RISE_MS);

        if !loss_bad && !resend_bad && !delay_bad {
            return Self {
                bad_reports: 0,
                tripped: false,
                rtt_base_ms,
            };
        }
        let bad_reports = self.bad_reports + 1;
        Self {
            bad_reports,
            tripped: bad_reports >= Self::BAD_REPORTS_LIMIT,
            rtt_base_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_ladder_preserves_aspect_and_even_dimensions() {
        let ladder = adaptive_resolution_ladder(1920, 1080);
        assert!(ladder.len() >= 3);
        assert_eq!(
            ladder[0],
            Size2D {
                width: 1920,
                height: 1080
            }
        );
        for rung in &ladder {
            assert_eq!(rung.width % 2, 0);
            assert_eq!(rung.height % 2, 0);
        }
    }

    #[test]
    fn h264_level_selection_matches_tarobird() {
        assert_eq!(h264_encoder_codec(1920, 1080, 30), Some("avc1.640028"));
        assert_eq!(h264_encoder_codec(1920, 1080, 60), Some("avc1.64002A"));
        assert_eq!(h264_encoder_codec(1920, 1080, 120), Some("avc1.640033"));
        assert_eq!(h264_declared_codec(2560, 1440), Some("avc1.640033"));
    }

    #[test]
    fn lan_guard_trips_after_three_bad_reports() {
        let budget = bitrate_budget(QualityPreset::Balanced, RouteMode::Lan);
        let mut guard = LanGuardState::default();
        for i in 1..=3 {
            guard = guard.step(
                LanGuardReport {
                    fraction_lost: Some(0.15),
                    round_trip_time_ms: Some(12.0),
                    sent_bps: Some(5_000_000.0),
                    resent_bps: Some(100_000.0),
                },
                budget,
            );
            assert_eq!(guard.tripped, i == 3);
        }
    }
}
