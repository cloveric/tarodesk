//! Cross-platform system audio capture & playback via `cpal`.

use anyhow::{Context, Result};
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

pub struct AudioCaptureHandle {
    _stream: cpal::Stream,
    pub sample_rate: u32,
    pub channels: u16,
}

unsafe impl Send for AudioCaptureHandle {}

/// Starts capturing audio chunks (`Vec<f32>`, ~20 ms each) from the default input/loopback device.
pub fn start_audio_capture(tx: mpsc::Sender<(u32, u16, Vec<f32>)>) -> Result<AudioCaptureHandle> {
    let host = cpal::default_host();
    let device = host
        .default_input_device()
        .context("audio_input_device_unavailable")?;
    let config = device.default_input_config()?;
    let sample_rate = config.sample_rate().0;
    let channels = config.channels();
    let chunk_samples = ((sample_rate as usize) / 50) * (channels as usize);
    let buf = Arc::new(Mutex::new(Vec::<f32>::with_capacity(chunk_samples * 2)));

    let err_fn = |err| tracing::debug!("audio capture error: {err}");
    let stream = match config.sample_format() {
        cpal::SampleFormat::F32 => {
            let buf = buf.clone();
            let tx = tx.clone();
            device.build_input_stream(
                &config.into(),
                move |data: &[f32], _| {
                    let mut guard = buf.lock().unwrap();
                    guard.extend_from_slice(data);
                    while guard.len() >= chunk_samples {
                        let chunk: Vec<f32> = guard.drain(..chunk_samples).collect();
                        let _ = tx.try_send((sample_rate, channels, chunk));
                    }
                },
                err_fn,
                None,
            )?
        }
        cpal::SampleFormat::I16 => {
            let buf = buf.clone();
            let tx = tx.clone();
            device.build_input_stream(
                &config.into(),
                move |data: &[i16], _| {
                    let mut guard = buf.lock().unwrap();
                    guard.extend(data.iter().map(|&s| s as f32 / 32768.0));
                    while guard.len() >= chunk_samples {
                        let chunk: Vec<f32> = guard.drain(..chunk_samples).collect();
                        let _ = tx.try_send((sample_rate, channels, chunk));
                    }
                },
                err_fn,
                None,
            )?
        }
        _ => anyhow::bail!("unsupported_audio_sample_format"),
    };
    stream.play()?;
    Ok(AudioCaptureHandle {
        _stream: stream,
        sample_rate,
        channels,
    })
}

pub struct AudioPlayer {
    queue: Arc<Mutex<VecDeque<f32>>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for AudioPlayer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
    }
}

impl AudioPlayer {
    pub fn open() -> Result<Self> {
        let queue = Arc::new(Mutex::new(VecDeque::<f32>::with_capacity(48_000)));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<()>>(1);
        let q_bg = queue.clone();
        let stop_bg = stop.clone();

        std::thread::Builder::new()
            .name("tarodesk-audio-out".into())
            .spawn(move || {
                let start = (|| -> Result<cpal::Stream> {
                    let host = cpal::default_host();
                    let device = host
                        .default_output_device()
                        .context("audio_output_device_unavailable")?;
                    let config = device.default_output_config()?;
                    let q = q_bg;
                    let err_fn = |err| tracing::debug!("audio playback error: {err}");
                    let stream = match config.sample_format() {
                        cpal::SampleFormat::F32 => device.build_output_stream(
                            &config.into(),
                            move |out: &mut [f32], _| {
                                let mut guard = q.lock().unwrap();
                                for sample in out.iter_mut() {
                                    *sample = guard.pop_front().unwrap_or(0.0);
                                }
                            },
                            err_fn,
                            None,
                        )?,
                        cpal::SampleFormat::I16 => device.build_output_stream(
                            &config.into(),
                            move |out: &mut [i16], _| {
                                let mut guard = q.lock().unwrap();
                                for sample in out.iter_mut() {
                                    let v = guard.pop_front().unwrap_or(0.0);
                                    *sample = (v.clamp(-1.0, 1.0) * 32767.0) as i16;
                                }
                            },
                            err_fn,
                            None,
                        )?,
                        _ => anyhow::bail!("unsupported_audio_output_format"),
                    };
                    stream.play()?;
                    Ok(stream)
                })();
                match start {
                    Ok(stream) => {
                        let _ = init_tx.send(Ok(()));
                        while !stop_bg.load(std::sync::atomic::Ordering::Acquire) {
                            std::thread::sleep(std::time::Duration::from_millis(50));
                        }
                        drop(stream);
                    }
                    Err(err) => {
                        let _ = init_tx.send(Err(err));
                    }
                }
            })?;

        init_rx.recv().context("audio_init_dropped")??;
        Ok(Self { queue, stop })
    }

    pub fn push_samples(&self, samples: &[f32]) {
        if let Ok(mut guard) = self.queue.lock() {
            // Bound jitter buffer to ~250ms to prevent latency buildup.
            while guard.len() > 24_000 {
                guard.pop_front();
            }
            guard.extend(samples.iter().copied());
        }
    }
}
