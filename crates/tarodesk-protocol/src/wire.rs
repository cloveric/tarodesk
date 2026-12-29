//! Binary video and audio frame wire encoding.
//!
//! Preserves TaroBird's compact 32-byte little-endian `ScreenFrameHeader`
//! layout (version, keyframe flag, codec id, sequence, geometry revision,
//! stream generation, capture Unix ms timestamp, width, height, payload len),
//! extended for TaroDesk's pure-Rust 4:4:4 dirty-tile LZ4 codec (`TileLz4`)
//! and hardware H.264 (`H264`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const SCREEN_HEADER_BYTES: usize = 32;
pub const SCREEN_PACKET_LIMIT: usize = 12 * 1024 * 1024;
pub const SCREEN_MAX_EDGE: u16 = 4096;
pub const SCREEN_MAX_PIXELS: u64 = 4096 * 2304;

pub const AUDIO_HEADER_BYTES: usize = 20;
pub const AUDIO_PACKET_LIMIT: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u16)]
pub enum VideoCodec {
    /// Annex-B H.264 bitstream (VideoToolbox / Media Foundation / VA-API).
    H264 = 1,
    /// Legacy VP8 compatibility identifier from TaroBird.
    Vp8 = 2,
    /// Pure-Rust 64x64 dirty-tile 4:4:4 lossless-text LZ4 codec (zero chroma blur).
    TileLz4 = 3,
    /// Uncompressed RGBA fallback for diagnostics/local loopback tests.
    RawRgba = 4,
}

impl VideoCodec {
    pub fn from_u16(value: u16) -> Option<Self> {
        match value {
            1 => Some(Self::H264),
            2 => Some(Self::Vp8),
            3 => Some(Self::TileLz4),
            4 => Some(Self::RawRgba),
            _ => None,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::H264 => "H.264 HW",
            Self::Vp8 => "VP8",
            Self::TileLz4 => "TaroTile 4:4:4",
            Self::RawRgba => "Raw RGBA",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WireError {
    #[error("screen_frame_size")]
    FrameSize,
    #[error("screen_frame_header")]
    InvalidHeader,
    #[error("screen_frame_sequence")]
    InvalidSequence,
    #[error("screen_frame_geometry")]
    InvalidGeometry,
    #[error("audio_frame_invalid")]
    InvalidAudio,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreenFrameHeader {
    pub key: bool,
    pub codec: VideoCodec,
    pub sequence: u32,
    pub geometry_revision: u32,
    pub stream_generation: u32,
    pub capture_ms: u64,
    pub width: u16,
    pub height: u16,
    pub payload_len: u32,
}

impl ScreenFrameHeader {
    pub fn validate(&self) -> Result<(), WireError> {
        if self.sequence == 0 || self.geometry_revision == 0 || self.stream_generation == 0 {
            return Err(WireError::InvalidSequence);
        }
        if self.width == 0
            || self.height == 0
            || self.width > SCREEN_MAX_EDGE
            || self.height > SCREEN_MAX_EDGE
            || (self.width as u64) * (self.height as u64) > SCREEN_MAX_PIXELS
        {
            return Err(WireError::InvalidGeometry);
        }
        let payload = self.payload_len as usize;
        if payload == 0 || payload + SCREEN_HEADER_BYTES > SCREEN_PACKET_LIMIT {
            return Err(WireError::FrameSize);
        }
        Ok(())
    }

    /// Encode header + payload into a single contiguous wire packet matching
    /// TaroBird's 32-byte layout.
    pub fn encode_packet(&self, payload: &[u8]) -> Result<Vec<u8>, WireError> {
        let mut header = *self;
        header.payload_len = u32::try_from(payload.len()).map_err(|_| WireError::FrameSize)?;
        header.validate()?;
        let mut out = Vec::with_capacity(SCREEN_HEADER_BYTES + payload.len());
        out.push(1); // wire version
        out.push(if header.key { 1 } else { 0 });
        out.extend_from_slice(&(header.codec as u16).to_le_bytes());
        out.extend_from_slice(&header.sequence.to_le_bytes());
        out.extend_from_slice(&header.geometry_revision.to_le_bytes());
        out.extend_from_slice(&header.stream_generation.to_le_bytes());
        out.extend_from_slice(&(header.capture_ms as f64).to_le_bytes());
        out.extend_from_slice(&header.width.to_le_bytes());
        out.extend_from_slice(&header.height.to_le_bytes());
        out.extend_from_slice(&header.payload_len.to_le_bytes());
        debug_assert_eq!(out.len(), SCREEN_HEADER_BYTES);
        out.extend_from_slice(payload);
        Ok(out)
    }

    /// Parse a wire packet and return `(header, payload_slice)`.
    pub fn decode_packet(bytes: &[u8]) -> Result<(Self, &[u8]), WireError> {
        if bytes.len() <= SCREEN_HEADER_BYTES || bytes.len() > SCREEN_PACKET_LIMIT {
            return Err(WireError::FrameSize);
        }
        let version = bytes[0];
        let key_byte = bytes[1];
        if version != 1 || key_byte > 1 {
            return Err(WireError::InvalidHeader);
        }
        let codec_id = u16::from_le_bytes([bytes[2], bytes[3]]);
        let codec = VideoCodec::from_u16(codec_id).ok_or(WireError::InvalidHeader)?;
        let sequence = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        let geometry_revision = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        let stream_generation = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        let capture_f64 = f64::from_le_bytes(bytes[16..24].try_into().unwrap());
        if !capture_f64.is_finite() || capture_f64 < 0.0 || capture_f64 > (1u64 << 53) as f64 {
            return Err(WireError::InvalidGeometry);
        }
        let width = u16::from_le_bytes([bytes[24], bytes[25]]);
        let height = u16::from_le_bytes([bytes[26], bytes[27]]);
        let payload_len = u32::from_le_bytes(bytes[28..32].try_into().unwrap());
        if payload_len as usize != bytes.len() - SCREEN_HEADER_BYTES {
            return Err(WireError::InvalidHeader);
        }
        let header = Self {
            key: key_byte == 1,
            codec,
            sequence,
            geometry_revision,
            stream_generation,
            capture_ms: capture_f64 as u64,
            width,
            height,
            payload_len,
        };
        header.validate()?;
        Ok((header, &bytes[SCREEN_HEADER_BYTES..]))
    }
}

/// Compact 20-byte audio packet header (PCM16-LZ4 48kHz stereo).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioFrameHeader {
    pub sequence: u32,
    pub sample_rate: u32,
    pub channels: u16,
    pub compressed: bool,
    pub capture_ms: u64,
}

impl AudioFrameHeader {
    pub fn encode_packet(&self, payload: &[u8]) -> Result<Vec<u8>, WireError> {
        if payload.is_empty() || payload.len() + AUDIO_HEADER_BYTES > AUDIO_PACKET_LIMIT {
            return Err(WireError::InvalidAudio);
        }
        let mut out = Vec::with_capacity(AUDIO_HEADER_BYTES + payload.len());
        out.push(1);
        out.push(if self.compressed { 1 } else { 0 });
        out.extend_from_slice(&self.channels.to_le_bytes());
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out.extend_from_slice(&self.sample_rate.to_le_bytes());
        out.extend_from_slice(&self.capture_ms.to_le_bytes());
        debug_assert_eq!(out.len(), AUDIO_HEADER_BYTES);
        out.extend_from_slice(payload);
        Ok(out)
    }

    pub fn decode_packet(bytes: &[u8]) -> Result<(Self, &[u8]), WireError> {
        if bytes.len() <= AUDIO_HEADER_BYTES || bytes.len() > AUDIO_PACKET_LIMIT {
            return Err(WireError::InvalidAudio);
        }
        if bytes[0] != 1 || bytes[1] > 1 {
            return Err(WireError::InvalidAudio);
        }
        let channels = u16::from_le_bytes([bytes[2], bytes[3]]);
        if channels == 0 || channels > 8 {
            return Err(WireError::InvalidAudio);
        }
        let sequence = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        let sample_rate = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        let capture_ms = u64::from_le_bytes(bytes[12..20].try_into().unwrap());
        Ok((
            Self {
                sequence,
                sample_rate,
                channels,
                compressed: bytes[1] == 1,
                capture_ms,
            },
            &bytes[AUDIO_HEADER_BYTES..],
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_screen_frame_header() {
        let hdr = ScreenFrameHeader {
            key: true,
            codec: VideoCodec::TileLz4,
            sequence: 42,
            geometry_revision: 3,
            stream_generation: 1,
            capture_ms: 1_760_000_000_123,
            width: 1920,
            height: 1080,
            payload_len: 0,
        };
        let payload = b"encoded-tile-data";
        let packet = hdr.encode_packet(payload).unwrap();
        assert_eq!(packet.len(), SCREEN_HEADER_BYTES + payload.len());
        let (decoded, body) = ScreenFrameHeader::decode_packet(&packet).unwrap();
        assert_eq!(decoded.codec, VideoCodec::TileLz4);
        assert!(decoded.key);
        assert_eq!(decoded.sequence, 42);
        assert_eq!(decoded.capture_ms, 1_760_000_000_123);
        assert_eq!(decoded.width, 1920);
        assert_eq!(decoded.height, 1080);
        assert_eq!(body, payload);
    }

    #[test]
    fn rejects_invalid_header_and_geometry() {
        let hdr = ScreenFrameHeader {
            key: false,
            codec: VideoCodec::H264,
            sequence: 0,
            geometry_revision: 1,
            stream_generation: 1,
            capture_ms: 100,
            width: 1280,
            height: 720,
            payload_len: 10,
        };
        assert_eq!(hdr.encode_packet(b"abc"), Err(WireError::InvalidSequence));
    }

    #[test]
    fn roundtrip_audio_packet() {
        let hdr = AudioFrameHeader {
            sequence: 7,
            sample_rate: 48_000,
            channels: 2,
            compressed: true,
            capture_ms: 999_999,
        };
        let packet = hdr.encode_packet(b"audio-bytes").unwrap();
        let (dec, body) = AudioFrameHeader::decode_packet(&packet).unwrap();
        assert_eq!(dec, hdr);
        assert_eq!(body, b"audio-bytes");
    }
}
