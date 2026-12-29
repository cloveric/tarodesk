//! Hybrid video & audio codec engine for TaroDesk.
//!
//! Combines:
//! - **TaroTile (`TileLz4`)**: Pure-Rust 64x64 dirty-tile 4:4:4 lossless-text
//!   codec with LZ4 compression (zero external deps, sub-2ms latency, crisp text).
//! - **Hardware H.264 (`VideoToolbox`)**: Pure-Rust FFI to Apple VideoToolbox
//!   on macOS for hardware GPU H.264 encode/decode (Annex-B bitstream matching
//!   TaroBird's `ScreenFrameHeader`).
//! - **Adaptive Scaler** and **Audio LZ4-PCM16** packetizer.

pub mod audio;
pub mod scaler;
pub mod tile;
#[cfg(target_os = "macos")]
pub mod videotoolbox;

use anyhow::Result;
use tarodesk_protocol::{QualityPreset, VideoCodec};

/// Decoded RGBA8888 framebuffer ready for GPU texture upload.
#[derive(Debug, Clone)]
pub struct RgbaFrame {
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
    pub capture_ms: u64,
}

impl RgbaFrame {
    pub fn new_solid(width: u32, height: u32, rgba: [u8; 4], capture_ms: u64) -> Self {
        let count = (width as usize) * (height as usize);
        let mut data = Vec::with_capacity(count * 4);
        for _ in 0..count {
            data.extend_from_slice(&rgba);
        }
        Self {
            width,
            height,
            data,
            capture_ms,
        }
    }
}

/// Encoded video chunk ready to be wrapped in a `ScreenFrameHeader`.
#[derive(Debug, Clone)]
pub struct EncodedFrame {
    pub codec: VideoCodec,
    pub key: bool,
    pub width: u32,
    pub height: u32,
    pub payload: Vec<u8>,
    pub dirty_tiles: usize,
    pub total_tiles: usize,
    pub encoder_impl: &'static str,
}

/// Unified host-side video encoder supporting TaroTile 4:4:4 and macOS HW H.264.
pub struct VideoEncoder {
    codec: VideoCodec,
    tile: tile::TileEncoder,
    #[cfg(target_os = "macos")]
    vt: Option<videotoolbox::VtH264Encoder>,
    preset: QualityPreset,
    fps: u32,
}

impl VideoEncoder {
    pub fn new(preferred: VideoCodec, preset: QualityPreset, fps: u32) -> Self {
        let codec = match preferred {
            VideoCodec::H264 => {
                #[cfg(target_os = "macos")]
                {
                    VideoCodec::H264
                }
                #[cfg(not(target_os = "macos"))]
                {
                    VideoCodec::TileLz4
                }
            }
            VideoCodec::RawRgba => VideoCodec::RawRgba,
            _ => VideoCodec::TileLz4,
        };
        Self {
            codec,
            tile: tile::TileEncoder::new(preset),
            #[cfg(target_os = "macos")]
            vt: None,
            preset,
            fps: fps.clamp(5, 120),
        }
    }

    pub fn active_codec(&self) -> VideoCodec {
        self.codec
    }

    pub fn implementation_name(&self) -> &'static str {
        match self.codec {
            #[cfg(target_os = "macos")]
            VideoCodec::H264 => "VideoToolbox H.264 HW",
            VideoCodec::TileLz4 => "TaroTile 4:4:4 LZ4",
            VideoCodec::RawRgba => "Raw RGBA",
            _ => "TaroTile 4:4:4 LZ4",
        }
    }

    pub fn set_quality(&mut self, preset: QualityPreset, fps: u32) {
        self.preset = preset;
        self.fps = fps.clamp(5, 120);
        self.tile.set_quality(preset);
        #[cfg(target_os = "macos")]
        if let Some(vt) = &mut self.vt {
            vt.set_bitrate(preset.profile().bitrate);
        }
    }

    pub fn set_bitrate(&mut self, bitrate: u32) {
        #[cfg(target_os = "macos")]
        if let Some(vt) = &mut self.vt {
            vt.set_bitrate(bitrate);
        }
        #[cfg(not(target_os = "macos"))]
        let _ = bitrate;
    }

    pub fn force_keyframe(&mut self) {
        self.tile.force_keyframe();
        #[cfg(target_os = "macos")]
        if let Some(vt) = &mut self.vt {
            vt.force_keyframe();
        }
    }

    /// Encode a frame. Returns `Ok(None)` when the async hardware encoder
    /// buffered a frame (caller simply skips without fabricating a fake Tile frame).
    pub fn encode(&mut self, frame: &RgbaFrame, force_key: bool) -> Result<Option<EncodedFrame>> {
        match self.codec {
            VideoCodec::RawRgba => Ok(Some(EncodedFrame {
                codec: VideoCodec::RawRgba,
                key: true,
                width: frame.width,
                height: frame.height,
                payload: frame.data.clone(),
                dirty_tiles: 1,
                total_tiles: 1,
                encoder_impl: "Raw RGBA",
            })),
            #[cfg(target_os = "macos")]
            VideoCodec::H264 => {
                let need_new = self
                    .vt
                    .as_ref()
                    .is_none_or(|e| e.width() != frame.width || e.height() != frame.height);
                if need_new {
                    let bitrate = self.preset.profile().bitrate;
                    match videotoolbox::VtH264Encoder::new(
                        frame.width,
                        frame.height,
                        self.fps,
                        bitrate,
                    ) {
                        Ok(enc) => self.vt = Some(enc),
                        Err(err) => {
                            tracing::warn!(
                                "VideoToolbox H.264 init failed ({err}), falling back to TaroTile 4:4:4"
                            );
                            self.codec = VideoCodec::TileLz4;
                            return self.tile.encode(frame, force_key).map(Some);
                        }
                    }
                }
                if let Some(vt) = &mut self.vt {
                    match vt.encode_rgba(&frame.data, frame.capture_ms, force_key) {
                        Ok(Some((key, annexb))) => {
                            return Ok(Some(EncodedFrame {
                                codec: VideoCodec::H264,
                                key,
                                width: frame.width,
                                height: frame.height,
                                payload: annexb,
                                dirty_tiles: 1,
                                total_tiles: 1,
                                encoder_impl: "VideoToolbox H.264 HW (Async)",
                            }));
                        }
                        Ok(None) => {
                            return Ok(None);
                        }
                        Err(err) => {
                            tracing::warn!(
                                "VideoToolbox encode failed ({err}), falling back to TaroTile 4:4:4"
                            );
                            self.vt = None;
                            self.codec = VideoCodec::TileLz4;
                        }
                    }
                }
                self.tile.encode(frame, force_key).map(Some)
            }
            _ => self.tile.encode(frame, force_key).map(Some),
        }
    }
}

/// Unified controller-side video decoder.
pub struct VideoDecoder {
    tile: tile::TileDecoder,
    #[cfg(target_os = "macos")]
    vt: Option<videotoolbox::VtH264Decoder>,
    last_impl: &'static str,
}

impl Default for VideoDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl VideoDecoder {
    pub fn new() -> Self {
        Self {
            tile: tile::TileDecoder::new(),
            #[cfg(target_os = "macos")]
            vt: None,
            last_impl: "TaroTile 4:4:4 LZ4",
        }
    }

    pub fn implementation_name(&self) -> &'static str {
        self.last_impl
    }

    pub fn reset(&mut self) {
        self.tile.reset();
        #[cfg(target_os = "macos")]
        {
            self.vt = None;
        }
    }

    pub fn decode(
        &mut self,
        codec: VideoCodec,
        width: u32,
        height: u32,
        payload: &[u8],
        capture_ms: u64,
    ) -> Result<RgbaFrame> {
        match codec {
            VideoCodec::RawRgba => {
                self.last_impl = "Raw RGBA";
                let expected = (width as usize) * (height as usize) * 4;
                anyhow::ensure!(payload.len() == expected, "raw_rgba_size_mismatch");
                Ok(RgbaFrame {
                    width,
                    height,
                    data: payload.to_vec(),
                    capture_ms,
                })
            }
            #[cfg(target_os = "macos")]
            VideoCodec::H264 => {
                self.last_impl = "VideoToolbox H.264 HW";
                let dec = self.vt.get_or_insert_with(videotoolbox::VtH264Decoder::new);
                let rgba = dec.decode_annexb(payload)?;
                Ok(RgbaFrame {
                    width: dec.width().max(width),
                    height: dec.height().max(height),
                    data: rgba,
                    capture_ms,
                })
            }
            _ => {
                self.last_impl = "TaroTile 4:4:4 LZ4";
                self.tile.decode(width, height, payload, capture_ms)
            }
        }
    }
}

/// Available encode/decode codecs on this platform (ordered by preference:
/// H.264 HW first when supported for smooth motion, TaroTile 4:4:4 everywhere).
pub fn supported_codecs() -> Vec<VideoCodec> {
    #[cfg(target_os = "macos")]
    {
        vec![VideoCodec::H264, VideoCodec::TileLz4]
    }
    #[cfg(not(target_os = "macos"))]
    {
        vec![VideoCodec::TileLz4]
    }
}

/// Codecs this Controller can actually decode locally.
pub fn supported_decode_codecs() -> Vec<VideoCodec> {
    supported_codecs()
}
