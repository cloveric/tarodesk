//! Fast RGBA frame downscaler for quality presets & adaptive resolution ladders.

use crate::RgbaFrame;

/// Downscale `src` RGBA8888 into `(dst_w, dst_h)` using bilinear sampling.
/// Returns a clone directly if dimensions already match.
pub fn scale_rgba(src: &RgbaFrame, dst_w: u32, dst_h: u32) -> RgbaFrame {
    if src.width == dst_w && src.height == dst_h {
        return src.clone();
    }
    let sw = src.width as usize;
    let sh = src.height as usize;
    let dw = dst_w.max(2) as usize;
    let dh = dst_h.max(2) as usize;
    let mut out = vec![255u8; dw * dh * 4];

    let x_scale = (sw as f64) / (dw as f64);
    let y_scale = (sh as f64) / (dh as f64);

    for dy in 0..dh {
        let sy_f = ((dy as f64 + 0.5) * y_scale - 0.5).clamp(0.0, (sh.saturating_sub(1)) as f64);
        let y0 = sy_f.floor() as usize;
        let y1 = (y0 + 1).min(sh.saturating_sub(1));
        let wy = ((sy_f - y0 as f64) * 256.0) as u32;
        let iwy = 256 - wy;

        let row0 = y0 * sw * 4;
        let row1 = y1 * sw * 4;
        let dst_row = dy * dw * 4;

        for dx in 0..dw {
            let sx_f =
                ((dx as f64 + 0.5) * x_scale - 0.5).clamp(0.0, (sw.saturating_sub(1)) as f64);
            let x0 = sx_f.floor() as usize;
            let x1 = (x0 + 1).min(sw.saturating_sub(1));
            let wx = ((sx_f - x0 as f64) * 256.0) as u32;
            let iwx = 256 - wx;

            let p00 = row0 + x0 * 4;
            let p10 = row0 + x1 * 4;
            let p01 = row1 + x0 * 4;
            let p11 = row1 + x1 * 4;
            let dst = dst_row + dx * 4;

            for c in 0..3 {
                let top = src.data[p00 + c] as u32 * iwx + src.data[p10 + c] as u32 * wx;
                let bot = src.data[p01 + c] as u32 * iwx + src.data[p11 + c] as u32 * wx;
                out[dst + c] = ((top * iwy + bot * wy + 32768) >> 16) as u8;
            }
            out[dst + 3] = 255;
        }
    }

    RgbaFrame {
        width: dw as u32,
        height: dh as u32,
        data: out,
        capture_ms: src.capture_ms,
    }
}

/// Convert BGRA8888 buffer (macOS ScreenCaptureKit / Windows DXGI) to RGBA8888.
pub fn bgra_to_rgba(bgra: &[u8], width: u32, height: u32, bytes_per_row: usize) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    let mut rgba = vec![255u8; w * h * 4];
    for y in 0..h {
        let src_row = &bgra[y * bytes_per_row..y * bytes_per_row + w * 4];
        let dst_row = &mut rgba[y * w * 4..(y + 1) * w * 4];
        for (s, d) in src_row
            .as_chunks::<4>()
            .0
            .iter()
            .zip(dst_row.as_chunks_mut::<4>().0.iter_mut())
        {
            d[0] = s[2];
            d[1] = s[1];
            d[2] = s[0];
            d[3] = 255;
        }
    }
    rgba
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downscale_preserves_solid_color() {
        let src = RgbaFrame::new_solid(640, 360, [40, 120, 200, 255], 1);
        let dst = scale_rgba(&src, 320, 180);
        assert_eq!(dst.width, 320);
        assert_eq!(dst.height, 180);
        assert_eq!(&dst.data[0..4], &[40, 120, 200, 255]);
    }
}
