//! Pure-Rust macOS VideoToolbox hardware H.264 encoder & decoder via direct
//! C-ABI FFI to `VideoToolbox.framework`, `CoreMedia.framework`, and
//! `CoreVideo.framework`. Zero Objective-C or C source files required.

use anyhow::{Result, bail, ensure};
use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

type OSStatus = i32;
type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFStringRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFMutableDictionaryRef = *mut c_void;
type CFBooleanRef = *const c_void;
type CFNumberRef = *const c_void;
type CFArrayRef = *const c_void;
type CVPixelBufferRef = *mut c_void;
type CVImageBufferRef = *mut c_void;
type CMSampleBufferRef = *mut c_void;
type CMBlockBufferRef = *mut c_void;
type CMFormatDescriptionRef = *const c_void;
type VTCompressionSessionRef = *mut c_void;
type VTDecompressionSessionRef = *mut c_void;

const K_CV_PIXEL_FORMAT_32BGRA: u32 = 0x4247_5241; // 'BGRA'
const K_CM_VIDEO_CODEC_H264: u32 = 0x6176_6331; // 'avc1'
const K_CF_NUMBER_SINT32: i32 = 3;
const K_CF_NUMBER_FLOAT64: i32 = 6;
const K_CV_PIXEL_BUFFER_LOCK_READ_ONLY: u64 = 1;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct CMTime {
    value: i64,
    timescale: i32,
    flags: u32,
    epoch: i64,
}

impl CMTime {
    fn from_ms(ms: u64) -> Self {
        Self {
            value: ms as i64,
            timescale: 1000,
            flags: 1, // kCMTimeFlags_Valid
            epoch: 0,
        }
    }
    const INVALID: Self = Self {
        value: 0,
        timescale: 0,
        flags: 0,
        epoch: 0,
    };
}

#[repr(C)]
struct VTDecompressionOutputCallbackRecord {
    callback: Option<
        unsafe extern "C" fn(
            decompression_output_ref_con: *mut c_void,
            source_frame_ref_con: *mut c_void,
            status: OSStatus,
            info_flags: u32,
            image_buffer: CVImageBufferRef,
            presentation_timestamp: CMTime,
            presentation_duration: CMTime,
        ),
    >,
    ref_con: *mut c_void,
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFAllocatorDefault: CFAllocatorRef;
    static kCFBooleanTrue: CFBooleanRef;
    static kCFBooleanFalse: CFBooleanRef;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;
    fn CFRelease(cf: CFTypeRef);
    fn CFDictionaryCreateMutable(
        allocator: CFAllocatorRef,
        capacity: isize,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> CFMutableDictionaryRef;
    fn CFDictionarySetValue(dict: CFMutableDictionaryRef, key: *const c_void, value: *const c_void);
    fn CFDictionaryGetValue(dict: CFDictionaryRef, key: *const c_void) -> *const c_void;
    fn CFArrayGetCount(array: CFArrayRef) -> isize;
    fn CFArrayGetValueAtIndex(array: CFArrayRef, idx: isize) -> *const c_void;
    fn CFNumberCreate(
        allocator: CFAllocatorRef,
        kind: i32,
        value_ptr: *const c_void,
    ) -> CFNumberRef;
}

#[link(name = "CoreVideo", kind = "framework")]
unsafe extern "C" {
    fn CVPixelBufferCreate(
        allocator: CFAllocatorRef,
        width: usize,
        height: usize,
        pixel_format: u32,
        pixel_buffer_attributes: CFDictionaryRef,
        pixel_buffer_out: *mut CVPixelBufferRef,
    ) -> OSStatus;
    fn CVPixelBufferLockBaseAddress(buf: CVPixelBufferRef, lock_flags: u64) -> OSStatus;
    fn CVPixelBufferUnlockBaseAddress(buf: CVPixelBufferRef, lock_flags: u64) -> OSStatus;
    fn CVPixelBufferGetBaseAddress(buf: CVPixelBufferRef) -> *mut u8;
    fn CVPixelBufferGetBytesPerRow(buf: CVPixelBufferRef) -> usize;
    fn CVPixelBufferGetWidth(buf: CVPixelBufferRef) -> usize;
    fn CVPixelBufferGetHeight(buf: CVPixelBufferRef) -> usize;
    fn CVPixelBufferRelease(buf: CVPixelBufferRef);
}

#[link(name = "CoreMedia", kind = "framework")]
unsafe extern "C" {
    static kCMSampleAttachmentKey_NotSync: CFStringRef;
    fn CMSampleBufferGetDataBuffer(sbuf: CMSampleBufferRef) -> CMBlockBufferRef;
    fn CMSampleBufferGetFormatDescription(sbuf: CMSampleBufferRef) -> CMFormatDescriptionRef;
    fn CMSampleBufferGetSampleAttachmentsArray(
        sbuf: CMSampleBufferRef,
        create_if_necessary: bool,
    ) -> CFArrayRef;
    fn CMBlockBufferGetDataLength(buf: CMBlockBufferRef) -> usize;
    fn CMBlockBufferCopyDataBytes(
        buf: CMBlockBufferRef,
        offset: usize,
        len: usize,
        dest: *mut u8,
    ) -> OSStatus;
    fn CMBlockBufferCreateWithMemoryBlock(
        structure_allocator: CFAllocatorRef,
        memory_block: *mut c_void,
        block_length: usize,
        block_allocator: CFAllocatorRef,
        custom_block_source: *const c_void,
        offset_to_data: usize,
        data_length: usize,
        flags: u32,
        block_buffer_out: *mut CMBlockBufferRef,
    ) -> OSStatus;
    fn CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
        video_desc: CMFormatDescriptionRef,
        parameter_set_index: usize,
        parameter_set_pointer_out: *mut *const u8,
        parameter_set_size_out: *mut usize,
        parameter_set_count_out: *mut usize,
        nal_unit_header_length_out: *mut i32,
    ) -> OSStatus;
    fn CMVideoFormatDescriptionCreateFromH264ParameterSets(
        allocator: CFAllocatorRef,
        parameter_set_count: usize,
        parameter_set_pointers: *const *const u8,
        parameter_set_sizes: *const usize,
        nal_unit_header_length: i32,
        format_description_out: *mut CMFormatDescriptionRef,
    ) -> OSStatus;
    fn CMSampleBufferCreateReady(
        allocator: CFAllocatorRef,
        data_buffer: CMBlockBufferRef,
        format_description: CMFormatDescriptionRef,
        num_samples: isize,
        num_sample_timing_entries: isize,
        sample_timing_array: *const c_void,
        num_sample_size_entries: isize,
        sample_size_array: *const usize,
        sample_buffer_out: *mut CMSampleBufferRef,
    ) -> OSStatus;
}

#[link(name = "VideoToolbox", kind = "framework")]
unsafe extern "C" {
    static kVTCompressionPropertyKey_RealTime: CFStringRef;
    static kVTCompressionPropertyKey_AllowFrameReordering: CFStringRef;
    static kVTCompressionPropertyKey_ProfileLevel: CFStringRef;
    static kVTProfileLevel_H264_High_AutoLevel: CFStringRef;
    static kVTCompressionPropertyKey_AverageBitRate: CFStringRef;
    static kVTCompressionPropertyKey_ExpectedFrameRate: CFStringRef;
    static kVTCompressionPropertyKey_MaxKeyFrameInterval: CFStringRef;
    static kVTEncodeFrameOptionKey_ForceKeyFrame: CFStringRef;
    static kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: CFStringRef;
    static kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder: CFStringRef;

    fn VTCompressionSessionCreate(
        allocator: CFAllocatorRef,
        width: i32,
        height: i32,
        codec_type: u32,
        encoder_spec: CFDictionaryRef,
        source_image_buffer_attrs: CFDictionaryRef,
        compressed_data_allocator: CFAllocatorRef,
        output_callback: Option<
            unsafe extern "C" fn(
                output_callback_ref_con: *mut c_void,
                source_frame_ref_con: *mut c_void,
                status: OSStatus,
                info_flags: u32,
                sample_buffer: CMSampleBufferRef,
            ),
        >,
        output_callback_ref_con: *mut c_void,
        compression_session_out: *mut VTCompressionSessionRef,
    ) -> OSStatus;
    fn VTSessionSetProperty(session: *mut c_void, key: CFStringRef, value: CFTypeRef) -> OSStatus;
    fn VTCompressionSessionPrepareToEncodeFrames(session: VTCompressionSessionRef) -> OSStatus;
    fn VTCompressionSessionEncodeFrame(
        session: VTCompressionSessionRef,
        image_buffer: CVImageBufferRef,
        presentation_timestamp: CMTime,
        duration: CMTime,
        frame_properties: CFDictionaryRef,
        source_frame_ref_con: *mut c_void,
        info_flags_out: *mut u32,
    ) -> OSStatus;
    fn VTCompressionSessionInvalidate(session: VTCompressionSessionRef);

    fn VTDecompressionSessionCreate(
        allocator: CFAllocatorRef,
        video_format_description: CMFormatDescriptionRef,
        video_decoder_spec: CFDictionaryRef,
        destination_image_buffer_attrs: CFDictionaryRef,
        output_callback: *const VTDecompressionOutputCallbackRecord,
        decompression_session_out: *mut VTDecompressionSessionRef,
    ) -> OSStatus;
    fn VTDecompressionSessionDecodeFrame(
        session: VTDecompressionSessionRef,
        sample_buffer: CMSampleBufferRef,
        decode_flags: u32,
        source_frame_ref_con: *mut c_void,
        info_flags_out: *mut u32,
    ) -> OSStatus;
    fn VTDecompressionSessionWaitForAsynchronousFrames(
        session: VTDecompressionSessionRef,
    ) -> OSStatus;
    fn VTDecompressionSessionInvalidate(session: VTDecompressionSessionRef);
}

struct EncoderSink {
    tx: Mutex<mpsc::Sender<(u64, bool, Vec<u8>)>>,
    in_flight: AtomicUsize,
}

unsafe extern "C" fn encode_callback(
    ref_con: *mut c_void,
    _source_ref: *mut c_void,
    status: OSStatus,
    _info_flags: u32,
    sample_buffer: CMSampleBufferRef,
) {
    if ref_con.is_null() {
        return;
    }
    let sink = unsafe { &*(ref_con as *const EncoderSink) };
    sink.in_flight.fetch_sub(1, Ordering::AcqRel);
    if status != 0 || sample_buffer.is_null() {
        return;
    }
    let attachments = unsafe { CMSampleBufferGetSampleAttachmentsArray(sample_buffer, false) };
    let mut is_key = true;
    if !attachments.is_null() && unsafe { CFArrayGetCount(attachments) } > 0 {
        let dict = unsafe { CFArrayGetValueAtIndex(attachments, 0) } as CFDictionaryRef;
        if !dict.is_null() {
            let not_sync =
                unsafe { CFDictionaryGetValue(dict, kCMSampleAttachmentKey_NotSync as _) };
            if !not_sync.is_null() && not_sync == unsafe { kCFBooleanTrue as _ } {
                is_key = false;
            }
        }
    }

    let mut annexb = Vec::new();
    if is_key {
        let fmt = unsafe { CMSampleBufferGetFormatDescription(sample_buffer) };
        if !fmt.is_null() {
            let mut count = 0usize;
            let mut nal_len = 0i32;
            let st = unsafe {
                CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                    fmt,
                    0,
                    null_mut(),
                    null_mut(),
                    &mut count,
                    &mut nal_len,
                )
            };
            if st == 0 {
                for idx in 0..count {
                    let mut ptr = null();
                    let mut size = 0usize;
                    if unsafe {
                        CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                            fmt,
                            idx,
                            &mut ptr,
                            &mut size,
                            null_mut(),
                            null_mut(),
                        )
                    } == 0
                        && !ptr.is_null()
                        && size > 0
                    {
                        annexb.extend_from_slice(&[0, 0, 0, 1]);
                        annexb.extend_from_slice(unsafe { std::slice::from_raw_parts(ptr, size) });
                    }
                }
            }
        }
    }

    let data_buf = unsafe { CMSampleBufferGetDataBuffer(sample_buffer) };
    if data_buf.is_null() {
        return;
    }
    let total_len = unsafe { CMBlockBufferGetDataLength(data_buf) };
    if total_len == 0 {
        return;
    }
    let mut avcc = vec![0u8; total_len];
    if unsafe { CMBlockBufferCopyDataBytes(data_buf, 0, total_len, avcc.as_mut_ptr()) } != 0 {
        return;
    }

    // Convert 4-byte length-prefixed AVCC NALUs to Annex-B start codes.
    let mut offset = 0usize;
    while offset + 4 <= avcc.len() {
        let nalu_len = u32::from_be_bytes(avcc[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if offset + nalu_len > avcc.len() {
            break;
        }
        annexb.extend_from_slice(&[0, 0, 0, 1]);
        annexb.extend_from_slice(&avcc[offset..offset + nalu_len]);
        offset += nalu_len;
    }

    if !annexb.is_empty()
        && let Ok(tx) = sink.tx.lock()
    {
        let _ = tx.send((0, is_key, annexb));
    }
}

pub struct VtH264Encoder {
    session: VTCompressionSessionRef,
    sink: Arc<EncoderSink>,
    rx: mpsc::Receiver<(u64, bool, Vec<u8>)>,
    width: u32,
    height: u32,
    force_key: bool,
    frame_idx: u64,
}

unsafe impl Send for VtH264Encoder {}

impl VtH264Encoder {
    pub fn new(width: u32, height: u32, fps: u32, bitrate: u32) -> Result<Self> {
        ensure!(width >= 16 && height >= 16, "vt_dimensions_too_small");
        let (tx, rx) = mpsc::channel();
        let sink = Arc::new(EncoderSink {
            tx: Mutex::new(tx),
            in_flight: AtomicUsize::new(0),
        });

        let spec = unsafe {
            let d = CFDictionaryCreateMutable(
                kCFAllocatorDefault,
                1,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            );
            CFDictionarySetValue(
                d,
                kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder as _,
                kCFBooleanTrue as _,
            );
            d
        };

        let mut session: VTCompressionSessionRef = null_mut();
        let status = unsafe {
            VTCompressionSessionCreate(
                kCFAllocatorDefault,
                width as i32,
                height as i32,
                K_CM_VIDEO_CODEC_H264,
                spec as _,
                null(),
                kCFAllocatorDefault,
                Some(encode_callback),
                Arc::as_ptr(&sink) as *mut c_void,
                &mut session,
            )
        };
        unsafe { CFRelease(spec as _) };
        if status != 0 || session.is_null() {
            bail!("VTCompressionSessionCreate failed: {status}");
        }

        unsafe {
            VTSessionSetProperty(
                session as _,
                kVTCompressionPropertyKey_RealTime,
                kCFBooleanTrue as _,
            );
            VTSessionSetProperty(
                session as _,
                kVTCompressionPropertyKey_AllowFrameReordering,
                kCFBooleanFalse as _,
            );
            VTSessionSetProperty(
                session as _,
                kVTCompressionPropertyKey_ProfileLevel,
                kVTProfileLevel_H264_High_AutoLevel as _,
            );
            let br = bitrate as i32;
            let cf_br = CFNumberCreate(
                kCFAllocatorDefault,
                K_CF_NUMBER_SINT32,
                (&br as *const i32).cast(),
            );
            VTSessionSetProperty(
                session as _,
                kVTCompressionPropertyKey_AverageBitRate,
                cf_br as _,
            );
            CFRelease(cf_br as _);

            let fr = fps as f64;
            let cf_fr = CFNumberCreate(
                kCFAllocatorDefault,
                K_CF_NUMBER_FLOAT64,
                (&fr as *const f64).cast(),
            );
            VTSessionSetProperty(
                session as _,
                kVTCompressionPropertyKey_ExpectedFrameRate,
                cf_fr as _,
            );
            CFRelease(cf_fr as _);

            // On-demand IDR via force_key rather than heavy 3-second periodic keyframe spikes.
            let key_interval = (fps * 60) as i32;
            let cf_ki = CFNumberCreate(
                kCFAllocatorDefault,
                K_CF_NUMBER_SINT32,
                (&key_interval as *const i32).cast(),
            );
            VTSessionSetProperty(
                session as _,
                kVTCompressionPropertyKey_MaxKeyFrameInterval,
                cf_ki as _,
            );
            CFRelease(cf_ki as _);

            VTCompressionSessionPrepareToEncodeFrames(session);
        }

        Ok(Self {
            session,
            sink,
            rx,
            width,
            height,
            force_key: true,
            frame_idx: 0,
        })
    }

    pub fn width(&self) -> u32 {
        self.width
    }
    pub fn height(&self) -> u32 {
        self.height
    }
    pub fn force_keyframe(&mut self) {
        self.force_key = true;
    }

    pub fn in_flight(&self) -> usize {
        self.sink.in_flight.load(Ordering::Acquire)
    }

    /// Adjust average bitrate live without tearing down or rebuilding the VideoToolbox session.
    pub fn set_bitrate(&mut self, bitrate: u32) {
        unsafe {
            let br = bitrate.clamp(400_000, 60_000_000) as i32;
            let cf_br = CFNumberCreate(
                kCFAllocatorDefault,
                K_CF_NUMBER_SINT32,
                (&br as *const i32).cast(),
            );
            VTSessionSetProperty(
                self.session as _,
                kVTCompressionPropertyKey_AverageBitRate,
                cf_br as _,
            );
            CFRelease(cf_br as _);
        }
    }

    /// Submit a frame asynchronously to VideoToolbox (returns in <0.5ms without
    /// blocking the capture thread on `VTCompressionSessionCompleteFrames`).
    pub fn submit_rgba(&mut self, rgba: &[u8], capture_ms: u64, force_key: bool) -> Result<()> {
        let w = self.width as usize;
        let h = self.height as usize;
        ensure!(rgba.len() == w * h * 4, "vt_rgba_len_mismatch");

        let mut pixel_buf: CVPixelBufferRef = null_mut();
        let st = unsafe {
            CVPixelBufferCreate(
                kCFAllocatorDefault,
                w,
                h,
                K_CV_PIXEL_FORMAT_32BGRA,
                null(),
                &mut pixel_buf,
            )
        };
        if st != 0 || pixel_buf.is_null() {
            bail!("CVPixelBufferCreate failed: {st}");
        }

        unsafe {
            CVPixelBufferLockBaseAddress(pixel_buf, 0);
            let base = CVPixelBufferGetBaseAddress(pixel_buf);
            let stride = CVPixelBufferGetBytesPerRow(pixel_buf);
            for y in 0..h {
                let src = &rgba[y * w * 4..(y + 1) * w * 4];
                let dst = std::slice::from_raw_parts_mut(base.add(y * stride), w * 4);
                for (s, d) in src
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(dst.as_chunks_mut::<4>().0.iter_mut())
                {
                    d[0] = s[2];
                    d[1] = s[1];
                    d[2] = s[0];
                    d[3] = 255;
                }
            }
            CVPixelBufferUnlockBaseAddress(pixel_buf, 0);
        }

        let props = if force_key || self.force_key {
            self.force_key = false;
            unsafe {
                let d = CFDictionaryCreateMutable(
                    kCFAllocatorDefault,
                    1,
                    &kCFTypeDictionaryKeyCallBacks,
                    &kCFTypeDictionaryValueCallBacks,
                );
                CFDictionarySetValue(
                    d,
                    kVTEncodeFrameOptionKey_ForceKeyFrame as _,
                    kCFBooleanTrue as _,
                );
                d
            }
        } else {
            null_mut()
        };

        self.frame_idx += 1;
        let pts = CMTime::from_ms(if capture_ms > 0 {
            capture_ms
        } else {
            self.frame_idx * 16
        });
        self.sink.in_flight.fetch_add(1, Ordering::AcqRel);
        let enc_st = unsafe {
            VTCompressionSessionEncodeFrame(
                self.session,
                pixel_buf,
                pts,
                CMTime::INVALID,
                props as _,
                null_mut(),
                null_mut(),
            )
        };
        if !props.is_null() {
            unsafe { CFRelease(props as _) };
        }
        unsafe { CVPixelBufferRelease(pixel_buf) };
        if enc_st != 0 {
            self.sink.in_flight.fetch_sub(1, Ordering::AcqRel);
            bail!("VTCompressionSessionEncodeFrame failed: {enc_st}");
        }
        Ok(())
    }

    pub fn try_recv_encoded(&self) -> Option<(bool, Vec<u8>)> {
        self.rx.try_recv().ok().map(|(_, k, b)| (k, b))
    }

    pub fn recv_encoded_timeout(&self, timeout: Duration) -> Option<(bool, Vec<u8>)> {
        self.rx.recv_timeout(timeout).ok().map(|(_, k, b)| (k, b))
    }

    /// Async-pipelined encode: submits without blocking on `CompleteFrames` and
    /// immediately returns the next ready Annex-B frame (waiting briefly only on
    /// forced keyframes or when `in_flight >= 2` to cap pipeline depth at <= 2 frames).
    pub fn encode_rgba(
        &mut self,
        rgba: &[u8],
        capture_ms: u64,
        force_key: bool,
    ) -> Result<Option<(bool, Vec<u8>)>> {
        // Cap encoder pipeline depth to <= 2 frames (avoids 69ms queue buildup at 3K 120fps)
        if self.in_flight() >= 2
            && let Some(ready) = self.recv_encoded_timeout(Duration::from_millis(25))
        {
            self.submit_rgba(rgba, capture_ms, force_key)?;
            return Ok(Some(ready));
        }
        self.submit_rgba(rgba, capture_ms, force_key)?;
        if let Some(ready) = self.try_recv_encoded() {
            return Ok(Some(ready));
        }
        let wait = if force_key || self.frame_idx <= 2 {
            Duration::from_millis(80)
        } else {
            Duration::from_millis(12)
        };
        Ok(self.recv_encoded_timeout(wait))
    }
}

impl Drop for VtH264Encoder {
    fn drop(&mut self) {
        if !self.session.is_null() {
            unsafe {
                VTCompressionSessionInvalidate(self.session);
                CFRelease(self.session as _);
            }
        }
    }
}

struct DecoderSink {
    latest: Mutex<Option<(u32, u32, Vec<u8>)>>,
}

unsafe extern "C" fn decode_callback(
    ref_con: *mut c_void,
    _source_ref: *mut c_void,
    status: OSStatus,
    _info_flags: u32,
    image_buffer: CVImageBufferRef,
    _pts: CMTime,
    _duration: CMTime,
) {
    if status != 0 || image_buffer.is_null() || ref_con.is_null() {
        return;
    }
    let sink = unsafe { &*(ref_con as *const DecoderSink) };
    unsafe {
        if CVPixelBufferLockBaseAddress(image_buffer, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY) != 0 {
            return;
        }
        let w = CVPixelBufferGetWidth(image_buffer);
        let h = CVPixelBufferGetHeight(image_buffer);
        let stride = CVPixelBufferGetBytesPerRow(image_buffer);
        let base = CVPixelBufferGetBaseAddress(image_buffer);
        if !base.is_null() && w > 0 && h > 0 && stride >= w * 4 {
            let mut rgba = vec![255u8; w * h * 4];
            for y in 0..h {
                let src = std::slice::from_raw_parts(base.add(y * stride), w * 4);
                let dst = &mut rgba[y * w * 4..(y + 1) * w * 4];
                for (s, d) in src
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(dst.as_chunks_mut::<4>().0.iter_mut())
                {
                    d[0] = s[2];
                    d[1] = s[1];
                    d[2] = s[0];
                    d[3] = 255;
                }
            }
            if let Ok(mut guard) = sink.latest.lock() {
                *guard = Some((w as u32, h as u32, rgba));
            }
        }
        CVPixelBufferUnlockBaseAddress(image_buffer, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY);
    }
}

pub struct VtH264Decoder {
    session: VTDecompressionSessionRef,
    format_desc: CMFormatDescriptionRef,
    sps: Vec<u8>,
    pps: Vec<u8>,
    sink: Arc<DecoderSink>,
    width: u32,
    height: u32,
}

unsafe impl Send for VtH264Decoder {}

impl Default for VtH264Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl VtH264Decoder {
    pub fn new() -> Self {
        Self {
            session: null_mut(),
            format_desc: null(),
            sps: Vec::new(),
            pps: Vec::new(),
            sink: Arc::new(DecoderSink {
                latest: Mutex::new(None),
            }),
            width: 0,
            height: 0,
        }
    }

    pub fn width(&self) -> u32 {
        self.width
    }
    pub fn height(&self) -> u32 {
        self.height
    }

    fn recreate_session(&mut self) -> Result<()> {
        if !self.session.is_null() {
            unsafe {
                VTDecompressionSessionInvalidate(self.session);
                CFRelease(self.session as _);
            }
            self.session = null_mut();
        }
        if !self.format_desc.is_null() {
            unsafe { CFRelease(self.format_desc as _) };
            self.format_desc = null();
        }
        ensure!(
            !self.sps.is_empty() && !self.pps.is_empty(),
            "missing_sps_pps"
        );

        let ptrs = [self.sps.as_ptr(), self.pps.as_ptr()];
        let sizes = [self.sps.len(), self.pps.len()];
        let mut fmt: CMFormatDescriptionRef = null();
        let st = unsafe {
            CMVideoFormatDescriptionCreateFromH264ParameterSets(
                kCFAllocatorDefault,
                2,
                ptrs.as_ptr(),
                sizes.as_ptr(),
                4,
                &mut fmt,
            )
        };
        if st != 0 || fmt.is_null() {
            bail!("CMVideoFormatDescriptionCreateFromH264ParameterSets failed: {st}");
        }
        self.format_desc = fmt;

        let dst_attrs = unsafe {
            let d = CFDictionaryCreateMutable(
                kCFAllocatorDefault,
                1,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            );
            let pix = K_CV_PIXEL_FORMAT_32BGRA as i32;
            let cf_pix = CFNumberCreate(
                kCFAllocatorDefault,
                K_CF_NUMBER_SINT32,
                (&pix as *const i32).cast(),
            );
            let key = cf_string_pixel_format_type();
            if !key.is_null() {
                CFDictionarySetValue(d, key as _, cf_pix as _);
            }
            CFRelease(cf_pix as _);
            d
        };

        let dec_spec = unsafe {
            let d = CFDictionaryCreateMutable(
                kCFAllocatorDefault,
                1,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            );
            CFDictionarySetValue(
                d,
                kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder as _,
                kCFBooleanTrue as _,
            );
            d
        };

        let cb = VTDecompressionOutputCallbackRecord {
            callback: Some(decode_callback),
            ref_con: Arc::as_ptr(&self.sink) as *mut c_void,
        };
        let mut session: VTDecompressionSessionRef = null_mut();
        let st = unsafe {
            VTDecompressionSessionCreate(
                kCFAllocatorDefault,
                self.format_desc,
                dec_spec as _,
                dst_attrs as _,
                &cb,
                &mut session,
            )
        };
        unsafe {
            CFRelease(dst_attrs as _);
            CFRelease(dec_spec as _);
        }
        if st != 0 || session.is_null() {
            bail!("VTDecompressionSessionCreate failed: {st}");
        }
        self.session = session;
        Ok(())
    }

    pub fn decode_annexb(&mut self, annexb: &[u8]) -> Result<Vec<u8>> {
        let nalus = split_annexb_nalus(annexb);
        let mut params_changed = false;
        let mut avcc = Vec::with_capacity(annexb.len());

        for nalu in nalus {
            if nalu.is_empty() {
                continue;
            }
            let nalu_type = nalu[0] & 0x1f;
            match nalu_type {
                7 => {
                    if self.sps != nalu {
                        self.sps = nalu.to_vec();
                        params_changed = true;
                    }
                }
                8 => {
                    if self.pps != nalu {
                        self.pps = nalu.to_vec();
                        params_changed = true;
                    }
                }
                _ => {
                    avcc.extend_from_slice(&(nalu.len() as u32).to_be_bytes());
                    avcc.extend_from_slice(nalu);
                }
            }
        }

        if params_changed || self.session.is_null() {
            self.recreate_session()?;
        }
        ensure!(!avcc.is_empty(), "empty_h264_slice");

        let mut block_buf: CMBlockBufferRef = null_mut();
        let st = unsafe {
            CMBlockBufferCreateWithMemoryBlock(
                kCFAllocatorDefault,
                avcc.as_mut_ptr() as *mut c_void,
                avcc.len(),
                cf_allocator_null(),
                null(),
                0,
                avcc.len(),
                0,
                &mut block_buf,
            )
        };
        if st != 0 || block_buf.is_null() {
            bail!("CMBlockBufferCreateWithMemoryBlock failed: {st}");
        }

        let mut sample_buf: CMSampleBufferRef = null_mut();
        let sample_size = avcc.len();
        let st = unsafe {
            CMSampleBufferCreateReady(
                kCFAllocatorDefault,
                block_buf,
                self.format_desc,
                1,
                0,
                null(),
                1,
                &sample_size,
                &mut sample_buf,
            )
        };
        unsafe { CFRelease(block_buf as _) };
        if st != 0 || sample_buf.is_null() {
            bail!("CMSampleBufferCreateReady failed: {st}");
        }

        let dec_st = unsafe {
            VTDecompressionSessionDecodeFrame(self.session, sample_buf, 0, null_mut(), null_mut())
        };
        unsafe {
            VTDecompressionSessionWaitForAsynchronousFrames(self.session);
            CFRelease(sample_buf as _);
        }
        if dec_st != 0 {
            bail!("VTDecompressionSessionDecodeFrame failed: {dec_st}");
        }

        let Some((w, h, rgba)) = self.sink.latest.lock().unwrap().take() else {
            bail!("vt_decoder_no_output_frame");
        };
        self.width = w;
        self.height = h;
        Ok(rgba)
    }
}

impl Drop for VtH264Decoder {
    fn drop(&mut self) {
        if !self.session.is_null() {
            unsafe {
                VTDecompressionSessionInvalidate(self.session);
                CFRelease(self.session as _);
            }
        }
        if !self.format_desc.is_null() {
            unsafe { CFRelease(self.format_desc as _) };
        }
    }
}

unsafe fn cf_string_pixel_format_type() -> CFStringRef {
    #[link(name = "CoreVideo", kind = "framework")]
    unsafe extern "C" {
        static kCVPixelBufferPixelFormatTypeKey: CFStringRef;
    }
    unsafe { kCVPixelBufferPixelFormatTypeKey }
}

unsafe fn cf_allocator_null() -> CFAllocatorRef {
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFAllocatorNull: CFAllocatorRef;
    }
    unsafe { kCFAllocatorNull }
}

fn split_annexb_nalus(data: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 {
            if i + 4 <= data.len() && data[i + 2] == 0 && data[i + 3] == 1 {
                starts.push((i, i + 4));
                i += 4;
                continue;
            } else if data[i + 2] == 1 {
                starts.push((i, i + 3));
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    let mut nalus = Vec::new();
    for idx in 0..starts.len() {
        let body_start = starts[idx].1;
        let body_end = if idx + 1 < starts.len() {
            starts[idx + 1].0
        } else {
            data.len()
        };
        if body_end > body_start {
            nalus.push(&data[body_start..body_end]);
        }
    }
    nalus
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_h264_roundtrip_on_macos() {
        let w = 320u32;
        let h = 180u32;
        let mut rgba = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            for x in 0..w {
                let idx = ((y * w + x) * 4) as usize;
                rgba[idx] = (x * 255 / w) as u8;
                rgba[idx + 1] = (y * 255 / h) as u8;
                rgba[idx + 2] = 180;
                rgba[idx + 3] = 255;
            }
        }
        let mut enc = VtH264Encoder::new(w, h, 60, 2_000_000).unwrap();
        let (key, annexb) = enc.encode_rgba(&rgba, 1000, true).unwrap().unwrap();
        assert!(key);
        assert!(annexb.len() > 20);
        let mut dec = VtH264Decoder::new();
        let decoded = dec.decode_annexb(&annexb).unwrap();
        assert_eq!(dec.width(), w);
        assert_eq!(dec.height(), h);
        assert_eq!(decoded.len(), rgba.len());
    }
}
