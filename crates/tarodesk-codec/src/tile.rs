//! TaroTile: Pure-Rust 64x64 dirty-tile 4:4:4 lossless-text LZ4 codec.
//!
//! Designed specifically for remote desktop clarity & low latency:
//! - Splits RGBA frames into 64x64 tiles and hashes each tile with fast FNV-1a.
//! - Unchanged tiles transmit zero bytes (static desktops use near-zero bandwidth).
//! - Changed tiles use packed RGB (24-bit, stripping constant opaque alpha) plus
//!   optional light bit-mask quantization in `Smooth` mode, then LZ4 compression.
//! - Preserves exact 4:4:4 RGB subpixel clarity for IDE/terminal/Chinese text!

use crate::{EncodedFrame, RgbaFrame};
use anyhow::{Result, bail, ensure};
use tarodesk_protocol::wire::{SCREEN_HEADER_BYTES, SCREEN_PACKET_LIMIT};
use tarodesk_protocol::{QualityPreset, VideoCodec};

pub const TILE_SIZE: u32 = 64;
const MAGIC: [u8; 4] = *b"TT44";

pub fn empty_delta_payload(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(14);
    out.extend_from_slice(&MAGIC);
    out.push(0); // delta
    out.push(0); // lossless RGB24
    out.extend_from_slice(&(width as u16).to_le_bytes());
    out.extend_from_slice(&(height as u16).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // 0 dirty tiles
    out
}

#[inline]
fn hash_tile(rgba: &[u8], frame_w: usize, tx: usize, ty: usize, tw: usize, th: usize) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let x0 = tx * (TILE_SIZE as usize);
    let y0 = ty * (TILE_SIZE as usize);
    let stride = frame_w * 4;
    for row in 0..th {
        let start = (y0 + row) * stride + x0 * 4;
        let line = &rgba[start..start + tw * 4];
        // Process 8 bytes at a time for speed on 64-bit CPUs
        let mut i = 0;
        while i + 8 <= line.len() {
            let v = u64::from_ne_bytes(line[i..i + 8].try_into().unwrap());
            h ^= v;
            h = h.wrapping_mul(0x1000_0000_01b3);
            i += 8;
        }
        while i < line.len() {
            h ^= line[i] as u64;
            h = h.wrapping_mul(0x1000_0000_01b3);
            i += 1;
        }
    }
    h
}

pub struct TileEncoder {
    width: u32,
    height: u32,
    tile_hashes: Vec<u64>,
    force_key: bool,
    color_mask: u8,
    scratch: Vec<u8>,
}

impl TileEncoder {
    pub fn new(preset: QualityPreset) -> Self {
        Self {
            width: 0,
            height: 0,
            tile_hashes: Vec::new(),
            force_key: true,
            color_mask: mask_for_preset(preset),
            scratch: Vec::new(),
        }
    }

    pub fn set_quality(&mut self, preset: QualityPreset) {
        let next = mask_for_preset(preset);
        if next != self.color_mask {
            self.color_mask = next;
            self.force_key = true;
        }
    }

    pub fn force_keyframe(&mut self) {
        self.force_key = true;
    }

    pub fn encode(&mut self, frame: &RgbaFrame, force_key: bool) -> Result<EncodedFrame> {
        let expected = (frame.width as usize) * (frame.height as usize) * 4;
        ensure!(frame.data.len() == expected, "tile_encoder_rgba_mismatch");

        let cols = frame.width.div_ceil(TILE_SIZE) as usize;
        let rows = frame.height.div_ceil(TILE_SIZE) as usize;
        let total_tiles = cols * rows;

        let is_key = force_key
            || self.force_key
            || self.width != frame.width
            || self.height != frame.height
            || self.tile_hashes.len() != total_tiles;

        let mut next_hashes = if is_key {
            vec![0u64; total_tiles]
        } else {
            self.tile_hashes.clone()
        };

        let max_payload = SCREEN_PACKET_LIMIT - SCREEN_HEADER_BYTES;
        let mut active_mask = self.color_mask;
        let mut payload = Vec::new();
        let mut dirty_tiles = 0usize;

        // If a dense keyframe exceeds the wire packet ceiling, step down channel quantization
        // so it still compresses below `SCREEN_PACKET_LIMIT` instead of silently failing.
        for attempt in 0..3 {
            self.scratch.clear();
            dirty_tiles = 0;
            let stride = (frame.width as usize) * 4;
            for ty in 0..rows {
                let y0 = ty * (TILE_SIZE as usize);
                let th = (frame.height as usize - y0).min(TILE_SIZE as usize);
                for tx in 0..cols {
                    let x0 = tx * (TILE_SIZE as usize);
                    let tw = (frame.width as usize - x0).min(TILE_SIZE as usize);
                    let idx = ty * cols + tx;
                    let h = hash_tile(&frame.data, frame.width as usize, tx, ty, tw, th);
                    if !is_key && next_hashes[idx] == h {
                        continue;
                    }
                    next_hashes[idx] = h;
                    dirty_tiles += 1;

                    self.scratch.extend_from_slice(&(tx as u16).to_le_bytes());
                    self.scratch.extend_from_slice(&(ty as u16).to_le_bytes());
                    for row in 0..th {
                        let start = (y0 + row) * stride + x0 * 4;
                        let line = &frame.data[start..start + tw * 4];
                        if active_mask == 0xFF {
                            for px in line.as_chunks::<4>().0 {
                                self.scratch.push(px[0]);
                                self.scratch.push(px[1]);
                                self.scratch.push(px[2]);
                            }
                        } else {
                            for px in line.as_chunks::<4>().0 {
                                self.scratch.push(px[0] & active_mask);
                                self.scratch.push(px[1] & active_mask);
                                self.scratch.push(px[2] & active_mask);
                            }
                        }
                    }
                }
            }

            payload.clear();
            payload.extend_from_slice(&MAGIC);
            payload.push(if is_key { 1 } else { 0 });
            payload.push(if active_mask == 0xFF { 0 } else { 1 });
            payload.extend_from_slice(&(frame.width as u16).to_le_bytes());
            payload.extend_from_slice(&(frame.height as u16).to_le_bytes());
            payload.extend_from_slice(&(dirty_tiles as u32).to_le_bytes());
            if dirty_tiles > 0 {
                let compressed = lz4_flex::compress_prepend_size(&self.scratch);
                payload.extend_from_slice(&compressed);
            }
            if payload.len() <= max_payload {
                break;
            }
            if attempt == 0 {
                active_mask = 0xF0;
            } else if attempt == 1 {
                active_mask = 0xE0;
            } else {
                bail!("tile_frame_exceeds_packet_limit");
            }
        }

        // Only commit hashes & clear force_key once encoding succeeded within wire bounds!
        self.width = frame.width;
        self.height = frame.height;
        self.tile_hashes = next_hashes;
        self.force_key = false;

        Ok(EncodedFrame {
            codec: VideoCodec::TileLz4,
            key: is_key,
            width: frame.width,
            height: frame.height,
            payload,
            dirty_tiles,
            total_tiles,
            encoder_impl: if active_mask == 0xFF {
                "TaroTile 4:4:4 Lossless"
            } else {
                "TaroTile 4:4:4 Smooth"
            },
        })
    }
}

fn mask_for_preset(preset: QualityPreset) -> u8 {
    match preset {
        QualityPreset::Smooth => 0xF8, // 5-bit per channel for ultra-high LZ4 ratio
        _ => 0xFF,                     // Exact 8-bit 4:4:4 lossless RGB text clarity
    }
}

pub struct TileDecoder {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
}

impl Default for TileDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl TileDecoder {
    pub fn new() -> Self {
        Self {
            width: 0,
            height: 0,
            rgba: Vec::new(),
        }
    }

    pub fn reset(&mut self) {
        self.width = 0;
        self.height = 0;
        self.rgba.clear();
    }

    pub fn decode(
        &mut self,
        expected_w: u32,
        expected_h: u32,
        payload: &[u8],
        capture_ms: u64,
    ) -> Result<RgbaFrame> {
        ensure!(payload.len() >= 14, "tile_payload_too_short");
        ensure!(payload[0..4] == MAGIC, "tile_payload_bad_magic");
        let is_key = payload[4] == 1;
        let width = u16::from_le_bytes([payload[6], payload[7]]) as u32;
        let height = u16::from_le_bytes([payload[8], payload[9]]) as u32;
        let dirty_tiles = u32::from_le_bytes(payload[10..14].try_into().unwrap()) as usize;
        ensure!(
            width > 0 && height > 0 && width == expected_w && height == expected_h,
            "tile_dimension_mismatch"
        );

        let bytes_needed = (width as usize) * (height as usize) * 4;
        if self.width != width || self.height != height || self.rgba.len() != bytes_needed {
            ensure!(is_key || dirty_tiles == 0, "tile_delta_without_keyframe");
            self.width = width;
            self.height = height;
            self.rgba.clear();
            self.rgba.resize(bytes_needed, 255);
        }

        if dirty_tiles > 0 {
            let cols = width.div_ceil(TILE_SIZE) as usize;
            let rows = height.div_ceil(TILE_SIZE) as usize;
            let total_tiles = cols * rows;
            ensure!(dirty_tiles <= total_tiles, "tile_dirty_count_out_of_bounds");
            // Bound uncompressed LZ4 allocation strictly by maximum possible tile bytes
            // so a malicious prepended length header can never trigger OOM!
            ensure!(payload.len() >= 18, "tile_lz4_header_truncated");
            let declared_uncompressed =
                u32::from_le_bytes(payload[14..18].try_into().unwrap()) as usize;
            let max_uncompressed = (width as usize) * (height as usize) * 3 + total_tiles * 4;
            ensure!(
                declared_uncompressed <= max_uncompressed,
                "tile_lz4_uncompressed_limit_exceeded"
            );
            let raw = lz4_flex::decompress_size_prepended(&payload[14..])
                .map_err(|e| anyhow::anyhow!("tile_lz4_decompress: {e}"))?;
            let stride = (width as usize) * 4;
            let mut offset = 0usize;

            for _ in 0..dirty_tiles {
                ensure!(offset + 4 <= raw.len(), "tile_truncated_header");
                let tx = u16::from_le_bytes([raw[offset], raw[offset + 1]]) as usize;
                let ty = u16::from_le_bytes([raw[offset + 2], raw[offset + 3]]) as usize;
                offset += 4;
                if tx >= cols || ty >= rows {
                    bail!("tile_index_out_of_bounds");
                }
                let x0 = tx * (TILE_SIZE as usize);
                let y0 = ty * (TILE_SIZE as usize);
                let tw = (width as usize - x0).min(TILE_SIZE as usize);
                let th = (height as usize - y0).min(TILE_SIZE as usize);
                let tile_bytes = tw * th * 3;
                ensure!(offset + tile_bytes <= raw.len(), "tile_truncated_pixels");

                let mut src = offset;
                for row in 0..th {
                    let dst_start = (y0 + row) * stride + x0 * 4;
                    let dst = &mut self.rgba[dst_start..dst_start + tw * 4];
                    for px in dst.as_chunks_mut::<4>().0 {
                        px[0] = raw[src];
                        px[1] = raw[src + 1];
                        px[2] = raw[src + 2];
                        px[3] = 255;
                        src += 3;
                    }
                }
                offset += tile_bytes;
            }
        }

        Ok(RgbaFrame {
            width,
            height,
            data: self.rgba.clone(),
            capture_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dirty_tile_roundtrip_and_zero_bandwidth_idle() {
        let mut frame = RgbaFrame::new_solid(320, 180, [24, 30, 48, 255], 100);
        let mut enc = TileEncoder::new(QualityPreset::Balanced);
        let mut dec = TileDecoder::new();

        // Keyframe encodes all tiles
        let k = enc.encode(&frame, false).unwrap();
        assert!(k.key);
        assert_eq!(k.dirty_tiles, k.total_tiles);
        let out1 = dec.decode(320, 180, &k.payload, 100).unwrap();
        assert_eq!(out1.data, frame.data);

        // Identical second frame sends 0 dirty tiles (14 bytes total!)
        let idle = enc.encode(&frame, false).unwrap();
        assert!(!idle.key);
        assert_eq!(idle.dirty_tiles, 0);
        assert_eq!(idle.payload.len(), 14);

        // Modify a single pixel in tile (1, 1) -> only 1 dirty tile sent!
        let idx = (70 * 320 + 70) * 4;
        frame.data[idx] = 255;
        frame.data[idx + 1] = 128;
        frame.data[idx + 2] = 64;
        let delta = enc.encode(&frame, false).unwrap();
        assert_eq!(delta.dirty_tiles, 1);
        let out2 = dec.decode(320, 180, &delta.payload, 116).unwrap();
        assert_eq!(out2.data, frame.data);
    }
}
