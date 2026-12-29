//! Display geometry, aspect-preserving macroblock-safe encode sizing, and
//! normalized `[0, 1]` -> global/physical coordinate conversion.
//!
//! Ported directly from TaroBird's `client/electron/screen-geometry.mjs`.

use crate::quality::QualityProfile;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Size2D {
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PhysicalRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisplayInfo {
    /// Stable display identifier (CoreGraphics UUID on macOS, monitor key on Windows, RandR id on Linux).
    pub id: String,
    pub native_id: u32,
    pub name: String,
    pub revision: u32,
    pub is_primary: bool,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub scale: f32,
    pub rotation: u16,
}

impl DisplayInfo {
    pub fn physical_size(&self) -> Size2D {
        Size2D {
            width: ((self.width as f64 * self.scale as f64).round() as u32).max(2),
            height: ((self.height as f64 * self.scale as f64).round() as u32).max(2),
        }
    }

    /// Aspect-preserving, even, macroblock-safe encoded frame size matching
    /// TaroBird's `encodeSize()`. Never upscales.
    pub fn encode_size(&self, profile: QualityProfile) -> Size2D {
        let phys = self.physical_size();
        let pw = phys.width as f64;
        let ph = phys.height as f64;
        let mut factor = (1.0_f64)
            .min(profile.long_edge as f64 / pw.max(ph))
            .min((profile.area as f64 / (pw * ph)).sqrt());

        for _ in 0..256 {
            let w = (((pw * factor) / 2.0).floor() as u32 * 2).max(2);
            let h = (((ph * factor) / 2.0).floor() as u32 * 2).max(2);
            let blocks = w.div_ceil(16) * h.div_ceil(16);
            if blocks <= profile.macroblocks {
                return Size2D {
                    width: w,
                    height: h,
                };
            }
            factor *= 0.999;
        }
        Size2D {
            width: (profile.long_edge / 2 * 2).max(2),
            height: 720,
        }
    }

    /// Map normalized `[0, 1]` coordinates on this display to macOS global points.
    /// `1.0` maps to the last physical pixel of this display, never the adjacent display.
    pub fn to_global_point(&self, nx: f64, ny: f64) -> Option<(f64, f64)> {
        if !(0.0..=1.0).contains(&nx) || !(0.0..=1.0).contains(&ny) {
            return None;
        }
        let pixel = 1.0 / (self.scale.max(0.25) as f64);
        let x = self.x as f64 + (nx * self.width as f64).min((self.width as f64 - pixel).max(0.0));
        let y =
            self.y as f64 + (ny * self.height as f64).min((self.height as f64 - pixel).max(0.0));
        Some((x, y))
    }

    /// Map normalized `[0, 1]` coordinates to whole physical pixels on Windows/Linux.
    pub fn to_physical_point(&self, rect: PhysicalRect, nx: f64, ny: f64) -> Option<(i32, i32)> {
        if !(0.0..=1.0).contains(&nx) || !(0.0..=1.0).contains(&ny) {
            return None;
        }
        let x = rect.x
            + ((nx * rect.width as f64).floor() as i32)
                .min(rect.width - 1)
                .max(0);
        let y = rect.y
            + ((ny * rect.height as f64).floor() as i32)
                .min(rect.height - 1)
                .max(0);
        Some((x, y))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quality::QualityPreset;

    #[test]
    fn retina_16_10_display_fits_level_40_macroblocks() {
        let disp = DisplayInfo {
            id: "cg-1".into(),
            native_id: 1,
            name: "Built-in Retina Display".into(),
            revision: 1,
            is_primary: true,
            x: 0,
            y: 0,
            width: 1728,
            height: 1117,
            scale: 2.0,
            rotation: 0,
        };
        let profile = QualityPreset::Balanced.profile();
        let size = disp.encode_size(profile);
        assert_eq!(size.width % 2, 0);
        assert_eq!(size.height % 2, 0);
        assert!(size.width.div_ceil(16) * size.height.div_ceil(16) <= profile.macroblocks);
    }

    #[test]
    fn global_point_never_crosses_into_neighbor_display() {
        let disp = DisplayInfo {
            id: "cg-1".into(),
            native_id: 1,
            name: "Main".into(),
            revision: 1,
            is_primary: true,
            x: 0,
            y: 0,
            width: 1440,
            height: 900,
            scale: 2.0,
            rotation: 0,
        };
        let (x, y) = disp.to_global_point(1.0, 1.0).unwrap();
        assert!(x < 1440.0);
        assert!(y < 900.0);
    }
}
