//! Pure-Rust macOS platform backend extracted from TaroBird (`screen_macos.rs` +
//! `cursor_macos.rs` + ScreenCaptureKit via `objc2`/`block2`).
//!
//! Zero Objective-C `.m` source files: uses direct C-ABI FFI + `objc2` runtime
//! bindings to CoreGraphics, ScreenCaptureKit, CoreMedia, CoreVideo, AppKit,
//! and ApplicationServices.

use crate::{
    CapturedFrame, ScreenCapturer, SessionState, SystemPermissions, TakeoverPoll, now_unix_ms,
};
use anyhow::{Result, bail};
use block2::RcBlock;
use objc2::encode::{Encoding, RefEncode};
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::{AnyClass, AnyObject, Bool, MessageReceiver, NSObject, ProtocolObject};
use objc2::{AnyThread, DefinedClass, MainThreadMarker, define_class, msg_send, sel};
use objc2_foundation::{NSArray, NSError, NSObjectProtocol, NSPoint, NSRect, NSSize};
use std::collections::BTreeSet;
use std::ffi::{CStr, CString, c_char, c_void};
use std::ptr::{NonNull, null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;
use tarodesk_protocol::{DisplayInfo, TargetPlatform};

type CFTypeRef = *const c_void;
type CGEventRef = *mut c_void;
type CGEventSourceRef = *mut c_void;
type CFMachPortRef = *mut c_void;
type CGDisplayModeRef = *const c_void;
type CMSampleBufferRef = *mut c_void;
type CVPixelBufferRef = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CGPoint {
    pub x: f64,
    pub y: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct CGSize {
    width: f64,
    height: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct CGRect {
    origin: CGPoint,
    size: CGSize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct CMTime {
    value: i64,
    timescale: i32,
    flags: u32,
    epoch: i64,
}

unsafe impl objc2::Encode for CMTime {
    const ENCODING: Encoding = Encoding::Struct(
        "?",
        &[i64::ENCODING, i32::ENCODING, u32::ENCODING, i64::ENCODING],
    );
}

#[repr(C)]
struct CGImage {
    _opaque: [u8; 0],
}

unsafe impl RefEncode for CGImage {
    const ENCODING_REF: Encoding = Encoding::Pointer(&Encoding::Struct("CGImage", &[]));
}

#[link(name = "AppKit", kind = "framework")]
unsafe extern "C" {}

#[link(name = "ScreenCaptureKit", kind = "framework")]
unsafe extern "C" {}

#[link(name = "ApplicationServices", kind = "framework")]
unsafe extern "C" {
    fn AXIsProcessTrusted() -> bool;
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGPreflightScreenCaptureAccess() -> bool;
    fn CGRequestScreenCaptureAccess() -> bool;
    fn CGPreflightListenEventAccess() -> bool;
    fn CGRequestListenEventAccess() -> bool;

    fn CGGetActiveDisplayList(max_displays: u32, active: *mut u32, count: *mut u32) -> i32;
    fn CGDisplayBounds(display: u32) -> CGRect;
    fn CGDisplayIsMain(display: u32) -> u32;
    fn CGDisplayRotation(display: u32) -> f64;
    fn CGDisplayCopyDisplayMode(display: u32) -> CGDisplayModeRef;
    fn CGDisplayModeGetPixelWidth(mode: CGDisplayModeRef) -> usize;
    fn CGDisplayModeGetPixelHeight(mode: CGDisplayModeRef) -> usize;
    fn CGDisplayModeRelease(mode: CGDisplayModeRef);

    fn CGEventSourceCreate(state: i32) -> CGEventSourceRef;
    fn CGEventCreate(source: CGEventSourceRef) -> CGEventRef;
    fn CGEventCreateMouseEvent(
        source: CGEventSourceRef,
        kind: u32,
        point: CGPoint,
        button: u32,
    ) -> CGEventRef;
    fn CGEventCreateKeyboardEvent(source: CGEventSourceRef, key: u16, down: bool) -> CGEventRef;
    fn CGEventCreateScrollWheelEvent2(
        source: CGEventSourceRef,
        units: u32,
        count: u32,
        wheel1: i32,
        wheel2: i32,
        wheel3: i32,
    ) -> CGEventRef;
    fn CGEventSetType(event: CGEventRef, kind: u32);
    fn CGEventSetFlags(event: CGEventRef, flags: u64);
    fn CGEventSetLocation(event: CGEventRef, point: CGPoint);
    fn CGEventGetLocation(event: CGEventRef) -> CGPoint;
    fn CGEventSetIntegerValueField(event: CGEventRef, field: u32, value: i64);
    fn CGEventGetIntegerValueField(event: CGEventRef, field: u32) -> i64;
    fn CGEventKeyboardSetUnicodeString(event: CGEventRef, length: usize, string: *const u16);
    fn CGEventPost(tap: u32, event: CGEventRef);
    fn CGSessionCopyCurrentDictionary() -> CFTypeRef;

    fn CGEventTapCreate(
        tap: u32,
        place: u32,
        options: u32,
        mask: u64,
        callback: extern "C" fn(*mut c_void, u32, CGEventRef, *mut c_void) -> CGEventRef,
        info: *mut c_void,
    ) -> CFMachPortRef;
    fn CGEventTapEnable(tap: CFMachPortRef, enable: bool);

    fn CGImageGetWidth(image: *const CGImage) -> usize;
    fn CGImageGetHeight(image: *const CGImage) -> usize;
    fn CGColorSpaceCreateDeviceRGB() -> *mut c_void;
    fn CGColorSpaceRelease(space: *mut c_void);
    fn CGBitmapContextCreate(
        data: *mut c_void,
        width: usize,
        height: usize,
        bits_per_component: usize,
        bytes_per_row: usize,
        space: *mut c_void,
        bitmap_info: u32,
    ) -> *mut c_void;
    fn CGContextDrawImage(context: *mut c_void, rect: NSRect, image: *const CGImage);
    fn CGContextRelease(context: *mut c_void);
}

#[link(name = "ColorSync", kind = "framework")]
unsafe extern "C" {
    fn CGDisplayCreateUUIDFromDisplayID(display: u32) -> CFTypeRef;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFRunLoopCommonModes: CFTypeRef;
    static kCFRunLoopDefaultMode: CFTypeRef;
    fn CFRelease(value: CFTypeRef);
    fn CFGetTypeID(value: CFTypeRef) -> usize;
    fn CFBooleanGetTypeID() -> usize;
    fn CFBooleanGetValue(value: CFTypeRef) -> bool;
    fn CFDictionaryGetValue(dictionary: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
    fn CFStringCreateWithCString(
        alloc: CFTypeRef,
        string: *const c_char,
        encoding: u32,
    ) -> CFTypeRef;
    fn CFStringGetCString(
        string: CFTypeRef,
        buffer: *mut c_char,
        size: isize,
        encoding: u32,
    ) -> bool;
    fn CFUUIDCreateString(alloc: CFTypeRef, uuid: CFTypeRef) -> CFTypeRef;
    fn CFRunLoopRunInMode(mode: CFTypeRef, seconds: f64, return_after_source_handled: bool) -> i32;
    fn CFMachPortCreateRunLoopSource(
        alloc: CFTypeRef,
        port: CFMachPortRef,
        order: isize,
    ) -> CFTypeRef;
    fn CFMachPortInvalidate(port: CFMachPortRef);
    fn CFRunLoopGetCurrent() -> CFTypeRef;
    fn CFRunLoopAddSource(run_loop: CFTypeRef, source: CFTypeRef, mode: CFTypeRef);
}

#[link(name = "CoreMedia", kind = "framework")]
unsafe extern "C" {
    fn CMSampleBufferIsValid(sbuf: CMSampleBufferRef) -> bool;
    fn CMSampleBufferGetImageBuffer(sbuf: CMSampleBufferRef) -> CVPixelBufferRef;
}

#[link(name = "CoreVideo", kind = "framework")]
unsafe extern "C" {
    fn CVPixelBufferLockBaseAddress(buf: CVPixelBufferRef, flags: u64) -> i32;
    fn CVPixelBufferUnlockBaseAddress(buf: CVPixelBufferRef, flags: u64) -> i32;
    fn CVPixelBufferGetBaseAddress(buf: CVPixelBufferRef) -> *const u8;
    fn CVPixelBufferGetBytesPerRow(buf: CVPixelBufferRef) -> usize;
    fn CVPixelBufferGetWidth(buf: CVPixelBufferRef) -> usize;
    fn CVPixelBufferGetHeight(buf: CVPixelBufferRef) -> usize;
}

unsafe extern "C" {
    fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> *mut AnyObject;
    fn dispatch_release(object: *mut AnyObject);
}

const UTF8: u32 = 0x0800_0100;
const PRIVATE_STATE: i32 = -1;
const HID_TAP: u32 = 0;
/// TaroBird event-source tag (`"tarobs"`): distinguishes remote synthetic input
/// from local human physical mouse/keyboard input.
pub const TAG: i64 = 0x7461_726f_6273;
const MAX_TEXT_UNITS: usize = 2048;
const TEXT_CHUNK: usize = 20;
const MODIFIER_KEYS: [u16; 8] = [0x36, 0x37, 0x38, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e];
const TAP_DISABLED_BY_TIMEOUT: u32 = 0xFFFF_FFFE;
const TAP_DISABLED_BY_USER_INPUT: u32 = 0xFFFF_FFFF;

mod field {
    pub const CLICK_STATE: u32 = 1;
    pub const BUTTON_NUMBER: u32 = 3;
    pub const AUTOREPEAT: u32 = 8;
    pub const USER_DATA: u32 = 42;
    pub const CONTINUOUS: u32 = 88;
}

mod kind {
    pub const LEFT_DOWN: u32 = 1;
    pub const LEFT_UP: u32 = 2;
    pub const RIGHT_DOWN: u32 = 3;
    pub const RIGHT_UP: u32 = 4;
    pub const MOVED: u32 = 5;
    pub const LEFT_DRAGGED: u32 = 6;
    pub const RIGHT_DRAGGED: u32 = 7;
    pub const KEY_DOWN: u32 = 10;
    pub const KEY_UP: u32 = 11;
    pub const FLAGS_CHANGED: u32 = 12;
    pub const SCROLL: u32 = 22;
    pub const OTHER_DOWN: u32 = 25;
    pub const OTHER_UP: u32 = 26;
    pub const OTHER_DRAGGED: u32 = 27;
}

const MONITORED: [u32; 14] = [
    kind::LEFT_DOWN,
    kind::LEFT_UP,
    kind::RIGHT_DOWN,
    kind::RIGHT_UP,
    kind::MOVED,
    kind::LEFT_DRAGGED,
    kind::RIGHT_DRAGGED,
    kind::KEY_DOWN,
    kind::KEY_UP,
    kind::FLAGS_CHANGED,
    kind::SCROLL,
    kind::OTHER_DOWN,
    kind::OTHER_UP,
    kind::OTHER_DRAGGED,
];

pub fn check_permissions(request: bool) -> SystemPermissions {
    let screen_capture =
        unsafe { CGPreflightScreenCaptureAccess() || (request && CGRequestScreenCaptureAccess()) };
    let accessibility = unsafe { AXIsProcessTrusted() };
    let input_monitoring =
        unsafe { CGPreflightListenEventAccess() || (request && CGRequestListenEventAccess()) };
    let note = if screen_capture && accessibility && input_monitoring {
        "All macOS remote control permissions granted.".into()
    } else if !screen_capture {
        "Grant Screen Recording in System Settings to share your display.".into()
    } else if !accessibility {
        "Grant Accessibility in System Settings to allow remote mouse & keyboard control.".into()
    } else {
        "Grant Input Monitoring for instant local-takeover protection.".into()
    };
    SystemPermissions {
        platform: TargetPlatform::Macos,
        screen_capture,
        accessibility,
        input_monitoring,
        note,
    }
}

pub fn open_permission_settings(kind: &str) -> Result<()> {
    let url = match kind {
        "capture" | "screen" => {
            "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
        }
        "accessibility" => {
            "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
        }
        "input-monitoring" | "input" => {
            "x-apple.systempreferences:com.apple.preference.security?Privacy_ListenEvent"
        }
        _ => "x-apple.systempreferences:com.apple.preference.security?Privacy",
    };
    std::process::Command::new("open").arg(url).spawn()?;
    Ok(())
}

pub fn lock_screen() -> Result<()> {
    std::process::Command::new("pmset")
        .arg("displaysleepnow")
        .spawn()?;
    Ok(())
}

fn cf_string(value: CFTypeRef) -> Option<String> {
    if value.is_null() {
        return None;
    }
    let mut buffer = [0 as c_char; 128];
    unsafe { CFStringGetCString(value, buffer.as_mut_ptr(), buffer.len() as isize, UTF8) }.then(
        || {
            unsafe { CStr::from_ptr(buffer.as_ptr()) }
                .to_string_lossy()
                .into_owned()
        },
    )
}

pub fn display_uuid(display: u32) -> Option<String> {
    let uuid = unsafe { CGDisplayCreateUUIDFromDisplayID(display) };
    if uuid.is_null() {
        return None;
    }
    let string = unsafe { CFUUIDCreateString(null(), uuid) };
    let result = cf_string(string);
    unsafe {
        if !string.is_null() {
            CFRelease(string);
        }
        CFRelease(uuid);
    }
    result.filter(|s| s.len() <= 64 && s.chars().all(|c| c.is_ascii_hexdigit() || c == '-'))
}

pub fn list_displays() -> Vec<DisplayInfo> {
    let mut ids = [0u32; 16];
    let mut count = 0u32;
    let err = unsafe { CGGetActiveDisplayList(16, ids.as_mut_ptr(), &mut count) };
    if err != 0 || count == 0 {
        return vec![crate::synthetic_display()];
    }
    let mut result = Vec::with_capacity(count as usize);
    for (idx, &id) in ids[..count.min(16) as usize].iter().enumerate() {
        let bounds = unsafe { CGDisplayBounds(id) };
        let w = bounds.size.width.round().max(1.0) as u32;
        let h = bounds.size.height.round().max(1.0) as u32;
        let mut scale = 1.0f32;
        let mode = unsafe { CGDisplayCopyDisplayMode(id) };
        if !mode.is_null() {
            let pw = unsafe { CGDisplayModeGetPixelWidth(mode) } as f32;
            let ph = unsafe { CGDisplayModeGetPixelHeight(mode) } as f32;
            unsafe { CGDisplayModeRelease(mode) };
            if w > 0 && h > 0 && pw > 0.0 && ph > 0.0 {
                scale = (pw / w as f32).clamp(0.5, 4.0);
            }
        }
        let is_primary = unsafe { CGDisplayIsMain(id) } != 0;
        let rot = (unsafe { CGDisplayRotation(id) }.round() as i32).rem_euclid(360) as u16;
        let rotation = match rot {
            90 | 180 | 270 => rot,
            _ => 0,
        };
        let uuid = display_uuid(id).unwrap_or_else(|| format!("cg-{id}"));
        let name = if is_primary {
            format!("Display {} (Primary)", idx + 1)
        } else {
            format!("Display {}", idx + 1)
        };
        result.push(DisplayInfo {
            id: uuid,
            native_id: id,
            name,
            revision: 1,
            is_primary,
            x: bounds.origin.x.round() as i32,
            y: bounds.origin.y.round() as i32,
            width: w,
            height: h,
            scale,
            rotation,
        });
    }
    result
}

pub fn session_state() -> SessionState {
    let dict = unsafe { CGSessionCopyCurrentDictionary() };
    if dict.is_null() {
        return SessionState {
            available: false,
            on_console: false,
            locked: false,
        };
    }
    let bool_val = |key: &str| -> Option<bool> {
        let c = CString::new(key).ok()?;
        let cf_key = unsafe { CFStringCreateWithCString(null(), c.as_ptr(), UTF8) };
        if cf_key.is_null() {
            return None;
        }
        let val = unsafe { CFDictionaryGetValue(dict, cf_key) };
        unsafe { CFRelease(cf_key) };
        if val.is_null() || unsafe { CFGetTypeID(val) != CFBooleanGetTypeID() } {
            return None;
        }
        Some(unsafe { CFBooleanGetValue(val) })
    };
    let on_console = bool_val("kCGSessionOnConsoleKey").unwrap_or(true);
    let locked = bool_val("CGSSessionScreenIsLocked").unwrap_or(false);
    let login_done = bool_val("kCGSessionLoginDoneKey").unwrap_or(true);
    unsafe { CFRelease(dict) };
    SessionState {
        available: on_console && login_done && !locked,
        on_console,
        locked,
    }
}

// ---------------- CGEvent input injection (from TaroBird screen_macos.rs) ----------------

struct Event(CGEventRef);
impl Drop for Event {
    fn drop(&mut self) {
        unsafe { CFRelease(self.0 as CFTypeRef) };
    }
}

struct Source(CGEventSourceRef);
unsafe impl Send for Source {}
static SOURCE: Mutex<Option<Source>> = Mutex::new(None);

fn source() -> Result<CGEventSourceRef, String> {
    let mut slot = SOURCE.lock().map_err(|_| "screen_input_failed")?;
    if slot.is_none() {
        let created = unsafe { CGEventSourceCreate(PRIVATE_STATE) };
        if created.is_null() {
            return Err("screen_input_unavailable".into());
        }
        *slot = Some(Source(created));
    }
    Ok(slot.as_ref().map(|s| s.0).unwrap_or(null_mut()))
}

fn wrap(event: CGEventRef) -> Result<Event, String> {
    if event.is_null() {
        return Err("screen_input_unavailable".into());
    }
    unsafe { CGEventSetIntegerValueField(event, field::USER_DATA, TAG) };
    Ok(Event(event))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MouseBtn {
    Left,
    Right,
    Other,
}

impl MouseBtn {
    fn number(self) -> u32 {
        match self {
            Self::Left => 0,
            Self::Right => 1,
            Self::Other => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MouseAction {
    Move,
    Drag,
    Down,
    Up,
}

fn mouse_kind(action: MouseAction, button: MouseBtn) -> u32 {
    use MouseBtn::*;
    match (action, button) {
        (MouseAction::Move, _) => kind::MOVED,
        (MouseAction::Drag, Left) => kind::LEFT_DRAGGED,
        (MouseAction::Drag, Right) => kind::RIGHT_DRAGGED,
        (MouseAction::Drag, Other) => kind::OTHER_DRAGGED,
        (MouseAction::Down, Left) => kind::LEFT_DOWN,
        (MouseAction::Down, Right) => kind::RIGHT_DOWN,
        (MouseAction::Down, Other) => kind::OTHER_DOWN,
        (MouseAction::Up, Left) => kind::LEFT_UP,
        (MouseAction::Up, Right) => kind::RIGHT_UP,
        (MouseAction::Up, Other) => kind::OTHER_UP,
    }
}

#[derive(Default)]
struct Pressed {
    keys: BTreeSet<u16>,
    buttons: BTreeSet<MouseBtn>,
}
static PRESSED: Mutex<Pressed> = Mutex::new(Pressed {
    keys: BTreeSet::new(),
    buttons: BTreeSet::new(),
});

fn post(event: &Event) {
    unsafe { CGEventPost(HID_TAP, event.0) };
}

pub fn post_mouse(
    action: MouseAction,
    button: MouseBtn,
    point: CGPoint,
    clicks: i64,
    flags: u64,
) -> Result<(), String> {
    if !point.x.is_finite() || !point.y.is_finite() || !(1..=3).contains(&clicks) {
        return Err("screen_input_invalid".into());
    }
    let event = wrap(unsafe {
        CGEventCreateMouseEvent(
            source()?,
            mouse_kind(action, button),
            point,
            button.number(),
        )
    })?;
    unsafe {
        CGEventSetIntegerValueField(event.0, field::BUTTON_NUMBER, button.number() as i64);
        if matches!(action, MouseAction::Down | MouseAction::Up) {
            CGEventSetIntegerValueField(event.0, field::CLICK_STATE, clicks);
        }
        CGEventSetFlags(event.0, flags);
    }
    post(&event);
    if let Ok(mut p) = PRESSED.lock() {
        match action {
            MouseAction::Down => {
                p.buttons.insert(button);
            }
            MouseAction::Up => {
                p.buttons.remove(&button);
            }
            _ => {}
        }
    }
    Ok(())
}

pub fn post_scroll(point: CGPoint, wheel1: i32, wheel2: i32, flags: u64) -> Result<(), String> {
    if !point.x.is_finite() || !point.y.is_finite() || wheel1.abs() > 2000 || wheel2.abs() > 2000 {
        return Err("screen_input_invalid".into());
    }
    let event =
        wrap(unsafe { CGEventCreateScrollWheelEvent2(source()?, 0, 2, wheel1, wheel2, 0) })?;
    unsafe {
        CGEventSetLocation(event.0, point);
        CGEventSetIntegerValueField(event.0, field::CONTINUOUS, 1);
        CGEventSetFlags(event.0, flags);
    }
    post(&event);
    Ok(())
}

pub fn post_key(
    keycode: u16,
    down: bool,
    flags: u64,
    modifier: bool,
    repeat: bool,
) -> Result<(), String> {
    if keycode > 0x7f || modifier != MODIFIER_KEYS.contains(&keycode) {
        return Err("screen_input_invalid".into());
    }
    let event = wrap(unsafe { CGEventCreateKeyboardEvent(source()?, keycode, down) })?;
    unsafe {
        if modifier {
            CGEventSetType(event.0, kind::FLAGS_CHANGED);
        }
        CGEventSetFlags(event.0, flags);
        if repeat && down && !modifier {
            CGEventSetIntegerValueField(event.0, field::AUTOREPEAT, 1);
        }
    }
    post(&event);
    if let Ok(mut p) = PRESSED.lock() {
        if down {
            p.keys.insert(keycode);
        } else {
            p.keys.remove(&keycode);
        }
    }
    Ok(())
}

pub fn post_text(text: &str) -> Result<(), String> {
    let units: Vec<u16> = text.encode_utf16().collect();
    if units.is_empty()
        || units.len() > MAX_TEXT_UNITS
        || text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err("screen_input_invalid".into());
    }
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut segment = String::new();
    let flush = |segment: &mut String| -> Result<(), String> {
        let u: Vec<u16> = segment.encode_utf16().collect();
        segment.clear();
        let mut start = 0;
        while start < u.len() {
            let mut end = (start + TEXT_CHUNK).min(u.len());
            if end < u.len() && (0xD800..0xDC00).contains(&u[end - 1]) {
                end -= 1;
            }
            for down in [true, false] {
                let ev = wrap(unsafe { CGEventCreateKeyboardEvent(source()?, 0, down) })?;
                unsafe {
                    CGEventSetFlags(ev.0, 0);
                    CGEventKeyboardSetUnicodeString(ev.0, end - start, u[start..].as_ptr());
                }
                post(&ev);
            }
            start = end;
        }
        Ok(())
    };
    for c in normalized.chars() {
        match c {
            '\n' | '\t' => {
                flush(&mut segment)?;
                let key = if c == '\n' { 0x24 } else { 0x30 };
                post_key(key, true, 0, false, false)?;
                post_key(key, false, 0, false, false)?;
            }
            _ => segment.push(c),
        }
    }
    flush(&mut segment)
}

pub fn cursor() -> CGPoint {
    let ev = unsafe { CGEventCreate(null_mut()) };
    if ev.is_null() {
        return CGPoint { x: 0.0, y: 0.0 };
    }
    let ev = Event(ev);
    unsafe { CGEventGetLocation(ev.0) }
}

pub fn release_all() -> Result<u32, String> {
    let (keys, buttons) = {
        let mut p = PRESSED.lock().map_err(|_| "screen_input_failed")?;
        (std::mem::take(&mut p.keys), std::mem::take(&mut p.buttons))
    };
    let mut posted = 0;
    for key in keys.iter().filter(|k| !MODIFIER_KEYS.contains(k)) {
        let _ = post_key(*key, false, 0, false, false);
        posted += 1;
    }
    for key in keys.iter().filter(|k| MODIFIER_KEYS.contains(k)) {
        let _ = post_key(*key, false, 0, true, false);
        posted += 1;
    }
    if !buttons.is_empty() {
        let pt = cursor();
        for btn in buttons {
            let _ = post_mouse(MouseAction::Up, btn, pt, 1, 0);
            posted += 1;
        }
    }
    Ok(posted)
}

// ---------------- Local takeover monitor (from TaroBird screen_macos.rs) ----------------

#[derive(Default)]
struct MonitorState {
    cancelled: AtomicBool,
    alive: AtomicBool,
    failed: AtomicBool,
    foreign: AtomicU64,
    interrupted: AtomicU64,
    tap: AtomicUsize,
}

static MONITOR: Mutex<Option<Arc<MonitorState>>> = Mutex::new(None);

extern "C" fn tap_callback(
    _proxy: *mut c_void,
    event_kind: u32,
    event: CGEventRef,
    info: *mut c_void,
) -> CGEventRef {
    if info.is_null() {
        return event;
    }
    let state = unsafe { &*(info as *const MonitorState) };
    if event_kind == TAP_DISABLED_BY_TIMEOUT || event_kind == TAP_DISABLED_BY_USER_INPUT {
        state.interrupted.fetch_add(1, Ordering::Relaxed);
        let tap = state.tap.load(Ordering::Acquire);
        if tap != 0 && !state.cancelled.load(Ordering::Acquire) {
            unsafe { CGEventTapEnable(tap as CFMachPortRef, true) };
        }
        return event;
    }
    let user_data = if event.is_null() {
        0
    } else {
        unsafe { CGEventGetIntegerValueField(event, field::USER_DATA) }
    };
    if MONITORED.contains(&event_kind) && user_data != TAG {
        state.foreign.fetch_add(1, Ordering::Relaxed);
    }
    event
}

pub fn monitor_start() -> Result<()> {
    if !unsafe { CGPreflightListenEventAccess() } {
        bail!("screen_takeover_unavailable");
    }
    let mut slot = MONITOR.lock().unwrap();
    if let Some(old) = slot.take() {
        old.cancelled.store(true, Ordering::Release);
    }
    let state = Arc::new(MonitorState::default());
    let thread_state = state.clone();
    std::thread::Builder::new()
        .name("tarodesk-takeover-monitor".into())
        .spawn(move || unsafe {
            let mask = MONITORED.iter().fold(0u64, |m, k| m | (1u64 << k));
            let tap = CGEventTapCreate(
                1,
                0,
                0,
                mask,
                tap_callback,
                Arc::as_ptr(&thread_state) as *mut c_void,
            );
            if tap.is_null() {
                thread_state.failed.store(true, Ordering::Release);
                return;
            }
            let source = CFMachPortCreateRunLoopSource(null(), tap, 0);
            if source.is_null() || thread_state.cancelled.load(Ordering::Acquire) {
                CFMachPortInvalidate(tap);
                if !source.is_null() {
                    CFRelease(source);
                }
                CFRelease(tap as CFTypeRef);
                if source.is_null() {
                    thread_state.failed.store(true, Ordering::Release);
                }
                return;
            }
            CFRunLoopAddSource(CFRunLoopGetCurrent(), source, kCFRunLoopCommonModes);
            CGEventTapEnable(tap, true);
            thread_state.tap.store(tap as usize, Ordering::Release);
            thread_state.alive.store(true, Ordering::Release);
            while !thread_state.cancelled.load(Ordering::Acquire) {
                CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.1, false);
            }
            thread_state.alive.store(false, Ordering::Release);
            thread_state.tap.store(0, Ordering::Release);
            CGEventTapEnable(tap, false);
            CFMachPortInvalidate(tap);
            CFRelease(source);
            CFRelease(tap as CFTypeRef);
        })?;
    *slot = Some(state);
    Ok(())
}

pub fn monitor_poll() -> TakeoverPoll {
    let Some(state) = MONITOR.lock().ok().and_then(|c| c.clone()) else {
        return TakeoverPoll::default();
    };
    TakeoverPoll {
        alive: state.alive.load(Ordering::Acquire),
        failed: state.failed.load(Ordering::Acquire),
        foreign_events: state.foreign.swap(0, Ordering::Relaxed),
        interrupted: state.interrupted.swap(0, Ordering::Relaxed),
    }
}

pub fn monitor_stop() {
    if let Some(state) = MONITOR.lock().ok().and_then(|mut c| c.take()) {
        state.cancelled.store(true, Ordering::Release);
    }
}

// ---------------- Cursor shape (from TaroBird cursor_macos.rs) ----------------

#[derive(PartialEq)]
struct CursorImage {
    hotspot: NSPoint,
    size: NSSize,
    pixels: Vec<u8>,
}

fn cursor_image(cursor: &AnyObject) -> Option<CursorImage> {
    let hotspot: NSPoint = unsafe { msg_send![cursor, hotSpot] };
    let image: Option<Retained<AnyObject>> = unsafe { msg_send![cursor, image] };
    let image = image?;
    let bitmap: *const CGImage = unsafe {
        msg_send![&image, CGImageForProposedRect: null_mut::<NSRect>(), context: null::<AnyObject>(), hints: null::<AnyObject>()]
    };
    if bitmap.is_null() {
        return None;
    }
    let width = unsafe { CGImageGetWidth(bitmap) };
    let height = unsafe { CGImageGetHeight(bitmap) };
    if !(1..=256).contains(&width) || !(1..=256).contains(&height) {
        return None;
    }
    let mut pixels = vec![0u8; width * height * 4];
    let space = unsafe { CGColorSpaceCreateDeviceRGB() };
    if space.is_null() {
        return None;
    }
    let ctx = unsafe {
        CGBitmapContextCreate(
            pixels.as_mut_ptr().cast(),
            width,
            height,
            8,
            width * 4,
            space,
            1,
        )
    };
    unsafe { CGColorSpaceRelease(space) };
    if ctx.is_null() {
        return None;
    }
    let rect = NSRect::new(NSPoint::ZERO, NSSize::new(width as f64, height as f64));
    unsafe {
        CGContextDrawImage(ctx, rect, bitmap);
        CGContextRelease(ctx);
    }
    Some(CursorImage {
        hotspot,
        size: rect.size,
        pixels,
    })
}

fn standard_cursors(class: &AnyClass) -> Vec<(CursorImage, &'static str)> {
    let mut standard = Vec::new();
    for (selector, shape) in [
        (sel!(arrowCursor), "default"),
        (sel!(IBeamCursor), "text"),
        (sel!(pointingHandCursor), "pointer"),
        (sel!(crosshairCursor), "crosshair"),
        (sel!(openHandCursor), "grab"),
        (sel!(closedHandCursor), "grabbing"),
        (sel!(operationNotAllowedCursor), "not-allowed"),
        (sel!(resizeLeftRightCursor), "ew-resize"),
        (sel!(resizeUpDownCursor), "ns-resize"),
    ] {
        let supported: Bool = unsafe { msg_send![class, respondsToSelector: selector] };
        if supported.as_bool() {
            let cursor: *mut AnyObject = unsafe { class.send_message(selector, ()) };
            if let Some(img) = unsafe { cursor.as_ref() }.and_then(cursor_image) {
                standard.push((img, shape));
            }
        }
    }
    standard
}

pub fn cursor_shape() -> &'static str {
    if MainThreadMarker::new().is_none() {
        return "embedded";
    }
    autoreleasepool(|_| {
        let class = objc2::class!(NSCursor);
        let current: Option<Retained<AnyObject>> = unsafe { msg_send![class, currentSystemCursor] };
        let Some(image) = current.as_deref().and_then(cursor_image) else {
            return "default";
        };
        static STANDARD: OnceLock<Vec<(CursorImage, &'static str)>> = OnceLock::new();
        STANDARD
            .get_or_init(|| standard_cursors(class))
            .iter()
            .find(|(known, _)| *known == image)
            .map_or("default", |(_, shape)| shape)
    })
}

// ---------------- Pure-Rust ScreenCaptureKit Capturer ----------------

struct CaptureInbox {
    latest: Mutex<Option<CapturedFrame>>,
    cond: Condvar,
    closed: AtomicBool,
    failed: AtomicBool,
}

impl CaptureInbox {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            latest: Mutex::new(None),
            cond: Condvar::new(),
            closed: AtomicBool::new(false),
            failed: AtomicBool::new(false),
        })
    }

    fn push(&self, frame: CapturedFrame) {
        if let Ok(mut slot) = self.latest.lock() {
            *slot = Some(frame);
            self.cond.notify_one();
        }
    }

    fn mark_failed(&self) {
        self.failed.store(true, Ordering::Release);
        self.cond.notify_all();
    }
}

struct DelegateIvars {
    inbox: Arc<CaptureInbox>,
    expected_w: usize,
    expected_h: usize,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[name = "TaroDeskSCStreamDelegate"]
    #[ivars = DelegateIvars]
    struct TaroDeskSCDelegate;

    unsafe impl NSObjectProtocol for TaroDeskSCDelegate {}

    impl TaroDeskSCDelegate {
        #[unsafe(method(stream:didOutputSampleBuffer:ofType:))]
        fn did_output_sample_buffer(
            &self,
            _stream: *mut AnyObject,
            sample: *mut c_void,
            output_type: isize,
        ) {
            // SCStreamOutputTypeScreen == 0
            if output_type != 0 || sample.is_null() {
                return;
            }
            let sbuf = sample as CMSampleBufferRef;
            if !unsafe { CMSampleBufferIsValid(sbuf) } {
                return;
            }
            let pix = unsafe { CMSampleBufferGetImageBuffer(sbuf) };
            if pix.is_null() {
                return;
            }
            unsafe {
                if CVPixelBufferLockBaseAddress(pix, 1) != 0 {
                    return;
                }
                let w = CVPixelBufferGetWidth(pix);
                let h = CVPixelBufferGetHeight(pix);
                let stride = CVPixelBufferGetBytesPerRow(pix);
                let base = CVPixelBufferGetBaseAddress(pix);
                if !base.is_null() && w > 0 && h > 0 && stride >= w * 4 {
                    let _ = (self.ivars().expected_w, self.ivars().expected_h);
                    let mut rgba = vec![255u8; w * h * 4];
                    for y in 0..h {
                        let src = std::slice::from_raw_parts(base.add(y * stride), w * 4);
                        let dst = &mut rgba[y * w * 4..(y + 1) * w * 4];
                        for (s, d) in src.as_chunks::<4>().0.iter().zip(dst.as_chunks_mut::<4>().0.iter_mut()) {
                            d[0] = s[2];
                            d[1] = s[1];
                            d[2] = s[0];
                            d[3] = 255;
                        }
                    }
                    self.ivars().inbox.push(CapturedFrame {
                        width: w as u32,
                        height: h as u32,
                        rgba,
                        capture_ms: now_unix_ms(),
                    });
                }
                CVPixelBufferUnlockBaseAddress(pix, 1);
            }
        }

        #[unsafe(method(stream:didStopWithError:))]
        fn did_stop_with_error(&self, _stream: *mut AnyObject, _error: *mut NSError) {
            self.ivars().inbox.mark_failed();
        }
    }
);

impl TaroDeskSCDelegate {
    fn new(inbox: Arc<CaptureInbox>, expected_w: usize, expected_h: usize) -> Retained<Self> {
        let this = Self::alloc().set_ivars(DelegateIvars {
            inbox,
            expected_w,
            expected_h,
        });
        unsafe { msg_send![super(this), init] }
    }
}

pub struct MacScreenCapturer {
    inbox: Arc<CaptureInbox>,
    stream: Retained<AnyObject>,
    _delegate: Retained<TaroDeskSCDelegate>,
    queue: *mut AnyObject,
    last_frame: Option<CapturedFrame>,
}

unsafe impl Send for MacScreenCapturer {}

impl MacScreenCapturer {
    pub fn new(display_id: u32, width: u32, height: u32, fps: u32) -> Result<Self> {
        if !unsafe { CGPreflightScreenCaptureAccess() } {
            bail!("screen_capture_permission_denied");
        }
        let shareable_cls = AnyClass::get(c"SCShareableContent")
            .ok_or_else(|| anyhow::anyhow!("screencapturekit_unavailable"))?;

        let (tx, rx) = std::sync::mpsc::sync_channel::<Result<usize, String>>(1);
        let tx = Arc::new(Mutex::new(Some(tx)));

        let handler = RcBlock::new(move |content: *mut AnyObject, err: *mut NSError| {
            let sender = tx.lock().unwrap().take();
            let Some(sender) = sender else { return };
            if !err.is_null() || content.is_null() {
                let _ = sender.send(Err("sc_shareable_content_failed".into()));
                return;
            }
            let displays: Option<Retained<NSArray<AnyObject>>> =
                unsafe { msg_send![content, displays] };
            let Some(displays) = displays else {
                let _ = sender.send(Err("sc_no_displays".into()));
                return;
            };
            let mut matched: *mut AnyObject = null_mut();
            for i in 0..displays.count() {
                let d = displays.objectAtIndex(i);
                let did: u32 = unsafe { msg_send![&*d, displayID] };
                if did == display_id || matched.is_null() {
                    matched = (&*d as *const AnyObject) as *mut AnyObject;
                    if did == display_id {
                        break;
                    }
                }
            }
            if matched.is_null() {
                let _ = sender.send(Err("sc_display_not_found".into()));
                return;
            }
            let empty_windows: Retained<NSArray<AnyObject>> = NSArray::new();
            let filter_cls = AnyClass::get(c"SCContentFilter").unwrap();
            let alloc: *mut AnyObject = unsafe { msg_send![filter_cls, alloc] };
            let filter: *mut AnyObject = unsafe {
                msg_send![alloc, initWithDisplay: matched, excludingWindows: &*empty_windows]
            };
            if filter.is_null() {
                let _ = sender.send(Err("sc_filter_failed".into()));
                return;
            }
            let _ = sender.send(Ok(filter as usize));
        });

        unsafe {
            let _: () = msg_send![
                shareable_cls,
                getShareableContentExcludingDesktopWindows: Bool::YES,
                onScreenWindowsOnly: Bool::YES,
                completionHandler: &*handler
            ];
        }

        let filter_ptr = rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| anyhow::anyhow!("sc_shareable_timeout"))?
            .map_err(|e| anyhow::anyhow!(e))? as *mut AnyObject;
        let filter: Retained<AnyObject> = unsafe {
            Retained::from_raw(filter_ptr).ok_or_else(|| anyhow::anyhow!("sc_filter_null"))?
        };

        let cfg_cls = AnyClass::get(c"SCStreamConfiguration")
            .ok_or_else(|| anyhow::anyhow!("sc_config_unavailable"))?;
        let config: Retained<AnyObject> = unsafe { msg_send![cfg_cls, new] };
        unsafe {
            let _: () = msg_send![&*config, setWidth: width as usize];
            let _: () = msg_send![&*config, setHeight: height as usize];
            let _: () = msg_send![&*config, setPixelFormat: 0x4247_5241u32]; // BGRA
            let _: () = msg_send![&*config, setQueueDepth: 5isize];
            let _: () = msg_send![&*config, setShowsCursor: Bool::YES];
            let _: () = msg_send![&*config, setCapturesAudio: Bool::NO];
            let interval = CMTime {
                value: 1,
                timescale: (fps.clamp(5, 120) + 4) as i32,
                flags: 1,
                epoch: 0,
            };
            let _: () = msg_send![&*config, setMinimumFrameInterval: interval];
        }

        let inbox = CaptureInbox::new();
        let delegate = TaroDeskSCDelegate::new(inbox.clone(), width as usize, height as usize);

        let stream_cls =
            AnyClass::get(c"SCStream").ok_or_else(|| anyhow::anyhow!("sc_stream_unavailable"))?;
        let stream_alloc: *mut AnyObject = unsafe { msg_send![stream_cls, alloc] };
        let stream_ptr: *mut AnyObject = unsafe {
            msg_send![
                stream_alloc,
                initWithFilter: &*filter,
                configuration: &*config,
                delegate: &*delegate
            ]
        };
        let stream: Retained<AnyObject> = unsafe {
            Retained::from_raw(stream_ptr)
                .ok_or_else(|| anyhow::anyhow!("sc_stream_init_failed"))?
        };

        let queue_name = CString::new("tarodesk.screen.capture").unwrap();
        let queue = unsafe { dispatch_queue_create(queue_name.as_ptr(), null()) };
        let mut add_err: *mut NSError = null_mut();
        let added: Bool = unsafe {
            msg_send![
                &*stream,
                addStreamOutput: &*delegate,
                type: 0isize,
                sampleHandlerQueue: queue,
                error: &mut add_err
            ]
        };
        if !added.as_bool() {
            if !queue.is_null() {
                unsafe { dispatch_release(queue) };
            }
            bail!("sc_add_stream_output_failed");
        }

        let (start_tx, start_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
        let start_tx = Arc::new(Mutex::new(Some(start_tx)));
        let start_cb = RcBlock::new(move |err: *mut NSError| {
            if let Some(tx) = start_tx.lock().unwrap().take() {
                if err.is_null() {
                    let _ = tx.send(Ok(()));
                } else {
                    let _ = tx.send(Err("sc_start_capture_failed".into()));
                }
            }
        });
        unsafe {
            let _: () = msg_send![&*stream, startCaptureWithCompletionHandler: &*start_cb];
        }
        if let Err(err) = start_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| anyhow::anyhow!("sc_start_timeout"))
            .and_then(|r| r.map_err(|e| anyhow::anyhow!(e)))
        {
            if !queue.is_null() {
                unsafe { dispatch_release(queue) };
            }
            return Err(err);
        }

        let _ = ProtocolObject::<dyn NSObjectProtocol>::from_ref(&*delegate);
        let _ = NonNull::new(queue);

        Ok(Self {
            inbox,
            stream,
            _delegate: delegate,
            queue,
            last_frame: None,
        })
    }
}

impl ScreenCapturer for MacScreenCapturer {
    fn next_frame(&mut self) -> Result<Option<CapturedFrame>> {
        if self.inbox.failed.load(Ordering::Acquire) {
            bail!("sc_stream_stopped");
        }
        let mut guard = self.inbox.latest.lock().unwrap();
        if guard.is_none() {
            let (g, _) = self
                .inbox
                .cond
                .wait_timeout(guard, Duration::from_millis(30))
                .unwrap();
            guard = g;
        }
        if let Some(frame) = guard.take() {
            self.last_frame = Some(frame.clone());
            return Ok(Some(frame));
        }
        // Static desktop keepalive: return None so host decides idle cadence.
        Ok(None)
    }

    fn backend_name(&self) -> &'static str {
        "macOS ScreenCaptureKit (Pure Rust)"
    }
}

impl Drop for MacScreenCapturer {
    fn drop(&mut self) {
        self.inbox.closed.store(true, Ordering::Release);
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let done_tx = Arc::new(Mutex::new(Some(done_tx)));
        let cb = RcBlock::new(move |_err: *mut NSError| {
            if let Some(tx) = done_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
        });
        unsafe {
            let _: () = msg_send![&*self.stream, stopCaptureWithCompletionHandler: &*cb];
        }
        let _ = done_rx.recv_timeout(Duration::from_millis(500));
        if !self.queue.is_null() {
            unsafe { dispatch_release(self.queue) };
            self.queue = null_mut();
        }
    }
}
