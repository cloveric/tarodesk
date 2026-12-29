//! Pure-Rust low-latency PCM16 + LZ4 audio frame codec (48 kHz stereo 20 ms chunks).

use anyhow::Result;

/// Encode interleaved `f32` samples (`-1.0..=1.0`) to compressed PCM16 bytes.
pub fn encode_audio_f32(samples: &[f32]) -> (Vec<u8>, bool) {
    let mut pcm = Vec::with_capacity(samples.len() * 2);
    for &s in samples {
        let v = (s.clamp(-1.0, 1.0) * 32767.0).round() as i16;
        pcm.extend_from_slice(&v.to_le_bytes());
    }
    let compressed = lz4_flex::compress_prepend_size(&pcm);
    if compressed.len() < pcm.len() {
        (compressed, true)
    } else {
        (pcm, false)
    }
}

/// Decode compressed or raw PCM16 bytes back into interleaved `f32` samples.
pub fn decode_audio_f32(payload: &[u8], compressed: bool) -> Result<Vec<f32>> {
    let owned;
    let raw: &[u8] = if compressed {
        owned = lz4_flex::decompress_size_prepended(payload)
            .map_err(|e| anyhow::anyhow!("audio_lz4_decompress: {e}"))?;
        &owned
    } else {
        payload
    };
    let mut samples = Vec::with_capacity(raw.len() / 2);
    for pair in raw.as_chunks::<2>().0 {
        let v = i16::from_le_bytes([pair[0], pair[1]]);
        samples.push(v as f32 / 32767.0);
    }
    Ok(samples)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_audio_chunk() {
        let src: Vec<f32> = (0..960).map(|i| ((i as f32) * 0.05).sin() * 0.5).collect();
        let (bytes, compressed) = encode_audio_f32(&src);
        let dst = decode_audio_f32(&bytes, compressed).unwrap();
        assert_eq!(dst.len(), src.len());
        for (a, b) in src.iter().zip(dst.iter()) {
            assert!((a - b).abs() < 0.001);
        }
    }
}
