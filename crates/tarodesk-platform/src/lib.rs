//! Pure-Rust cross-platform OS layer extracted from TaroBird's native desktop engine.
//!
//! Covers:
//! - Display enumeration (CoreGraphics / Win32 / X11 RandR)
//! - Hardware screen capture (macOS ScreenCaptureKit via pure Rust `objc2`, Windows GDI/WGC, Linux X11)
//! - Input injection with held-key tracking, crash recovery journal, and local-takeover monitor
//! - OS cursor shape detection without pixel capture
//! - Session lock/console state detection & remote lock screen
//! - Bidirectional clipboard sync, system audio I/O, and POSIX PTY remote terminal

pub mod audio;
pub mod clipboard;
pub mod held_journal;
pub mod terminal;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tarodesk_protocol::{
    CursorShape, DisplayInfo, InputEvent, KeyCode, TargetPlatform, WheelCarry,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemPermissions {
    pub platform: TargetPlatform,
    pub screen_capture: bool,
    pub accessibility: bool,
    pub input_monitoring: bool,
    pub note: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SessionState {
    pub available: bool,
    pub on_console: bool,
    pub locked: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TakeoverPoll {
    pub alive: bool,
    pub failed: bool,
    pub foreign_events: u64,
    pub interrupted: u64,
}

#[derive(Debug, Clone)]
pub struct CapturedFrame {
    pub width: u32,
    pub height: u32,
    /// Tightly packed RGBA8888 pixels.
    pub rgba: Vec<u8>,
    pub capture_ms: u64,
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn check_permissions(request_prompts: bool) -> SystemPermissions {
    #[cfg(target_os = "macos")]
    {
        macos::check_permissions(request_prompts)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = request_prompts;
        windows::check_permissions()
    }
    #[cfg(target_os = "linux")]
    {
        let _ = request_prompts;
        linux::check_permissions()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = request_prompts;
        SystemPermissions {
            platform: TargetPlatform::current(),
            screen_capture: false,
            accessibility: false,
            input_monitoring: false,
            note: "Unsupported OS".into(),
        }
    }
}

pub fn open_permission_settings(kind: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        macos::open_permission_settings(kind)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = kind;
        Ok(())
    }
}

pub fn session_state() -> SessionState {
    #[cfg(target_os = "macos")]
    {
        macos::session_state()
    }
    #[cfg(target_os = "windows")]
    {
        windows::session_state()
    }
    #[cfg(target_os = "linux")]
    {
        linux::session_state()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        SessionState {
            available: false,
            on_console: false,
            locked: false,
        }
    }
}

pub fn list_displays() -> Vec<DisplayInfo> {
    #[cfg(target_os = "macos")]
    {
        macos::list_displays()
    }
    #[cfg(target_os = "windows")]
    {
        windows::list_displays()
    }
    #[cfg(target_os = "linux")]
    {
        linux::list_displays()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        vec![synthetic_display()]
    }
}

pub fn synthetic_display() -> DisplayInfo {
    DisplayInfo {
        id: "virtual-1".into(),
        native_id: 1,
        name: "Virtual Display (1280×720)".into(),
        revision: 1,
        is_primary: true,
        x: 0,
        y: 0,
        width: 1280,
        height: 720,
        scale: 1.0,
        rotation: 0,
    }
}

pub fn lock_host_screen() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        macos::lock_screen()
    }
    #[cfg(target_os = "windows")]
    {
        windows::lock_screen()
    }
    #[cfg(target_os = "linux")]
    {
        linux::lock_screen()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Ok(())
    }
}

pub fn cursor_shape() -> CursorShape {
    #[cfg(target_os = "macos")]
    {
        CursorShape::from_str_name(macos::cursor_shape())
    }
    #[cfg(target_os = "windows")]
    {
        CursorShape::from_str_name(windows::cursor_shape())
    }
    #[cfg(target_os = "linux")]
    {
        CursorShape::from_str_name(linux::cursor_shape())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        CursorShape::Default
    }
}

pub fn takeover_monitor_start() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        macos::monitor_start()
    }
    #[cfg(target_os = "windows")]
    {
        windows::monitor_start()
    }
    #[cfg(target_os = "linux")]
    {
        linux::monitor_start()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Ok(())
    }
}

pub fn takeover_monitor_poll() -> TakeoverPoll {
    #[cfg(target_os = "macos")]
    {
        macos::monitor_poll()
    }
    #[cfg(target_os = "windows")]
    {
        windows::monitor_poll()
    }
    #[cfg(target_os = "linux")]
    {
        linux::monitor_poll()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        TakeoverPoll::default()
    }
}

pub fn takeover_monitor_stop() {
    #[cfg(target_os = "macos")]
    {
        macos::monitor_stop();
    }
    #[cfg(target_os = "windows")]
    {
        windows::monitor_stop();
    }
    #[cfg(target_os = "linux")]
    {
        linux::monitor_stop();
    }
}

/// Stateful host-side input injector tracking pressed modifiers, wheel carry,
/// and crash-recovery release.
pub struct InputInjector {
    wheel_carry: Mutex<WheelCarry>,
    mac_modifiers: Mutex<u64>,
    held_button: Mutex<Option<tarodesk_protocol::session::MouseButton>>,
    journal: Mutex<held_journal::HeldJournal>,
}

impl Default for InputInjector {
    fn default() -> Self {
        Self::new()
    }
}

fn button_journal_name(button: tarodesk_protocol::session::MouseButton) -> &'static str {
    match button {
        tarodesk_protocol::session::MouseButton::Left => "left",
        tarodesk_protocol::session::MouseButton::Right => "right",
        tarodesk_protocol::session::MouseButton::Middle => "other",
    }
}

fn key_journal_code(code: KeyCode) -> u16 {
    (code.mac_keycode() + 1).clamp(1, 0x17f)
}

impl InputInjector {
    pub fn new() -> Self {
        let journal_path = std::env::temp_dir().join(format!(
            "tarodesk-held-{}-{}.journal",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = std::fs::remove_file(&journal_path);
        Self {
            wheel_carry: Mutex::new(WheelCarry::default()),
            mac_modifiers: Mutex::new(0),
            held_button: Mutex::new(None),
            journal: Mutex::new(held_journal::HeldJournal::new(journal_path, "tarodesk")),
        }
    }

    pub fn inject(&self, display: &DisplayInfo, event: &InputEvent) -> Result<()> {
        match event {
            InputEvent::MouseMove { nx, ny } => {
                let (x, y) = display
                    .to_global_point(*nx, *ny)
                    .ok_or_else(|| anyhow::anyhow!("screen_point_out_of_bounds"))?;
                let flags = *self.mac_modifiers.lock().unwrap();
                let dragging = *self.held_button.lock().unwrap();
                self.post_mouse_move(x, y, flags, dragging)
            }
            InputEvent::MouseButton {
                nx,
                ny,
                button,
                down,
                clicks,
            } => {
                let (x, y) = display
                    .to_global_point(*nx, *ny)
                    .ok_or_else(|| anyhow::anyhow!("screen_point_out_of_bounds"))?;
                {
                    let mut held = self.held_button.lock().unwrap();
                    let name = button_journal_name(*button);
                    if *down {
                        *held = Some(*button);
                        let _ = self.journal.lock().unwrap().add_button(name);
                    } else if *held == Some(*button) {
                        *held = None;
                        let _ = self.journal.lock().unwrap().remove_button(name);
                    }
                }
                let flags = *self.mac_modifiers.lock().unwrap();
                self.post_mouse_button(*button, *down, x, y, (*clicks).clamp(1, 3), flags)
            }
            InputEvent::MouseWheel { nx, ny, dx, dy } => {
                let (x, y) = display
                    .to_global_point(*nx, *ny)
                    .ok_or_else(|| anyhow::anyhow!("screen_point_out_of_bounds"))?;
                let flags = *self.mac_modifiers.lock().unwrap();
                let mut carry = self.wheel_carry.lock().unwrap();
                self.post_scroll(x, y, *dx, *dy, &mut carry, flags)
            }
            InputEvent::Key { code, down, repeat } => {
                if !repeat {
                    let jcode = key_journal_code(*code);
                    if *down {
                        let _ = self.journal.lock().unwrap().add_key(jcode);
                    } else {
                        let _ = self.journal.lock().unwrap().remove_key(jcode);
                    }
                }
                self.post_key(*code, *down, *repeat)
            }
            InputEvent::Text { text } => self.post_text(text),
            InputEvent::Shortcut { codes } => {
                for (code, down) in tarodesk_protocol::keys::expand_shortcut(codes) {
                    self.post_key(code, down, false)?;
                }
                Ok(())
            }
        }
    }

    pub fn release_all(&self) -> Result<u32> {
        *self.mac_modifiers.lock().unwrap() = 0;
        *self.held_button.lock().unwrap() = None;
        let _ = self.journal.lock().unwrap().clear();
        #[cfg(target_os = "macos")]
        {
            macos::release_all().map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(target_os = "windows")]
        {
            windows::release_all().map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(target_os = "linux")]
        {
            linux::release_all().map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            Ok(0)
        }
    }

    fn post_mouse_move(
        &self,
        x: f64,
        y: f64,
        flags: u64,
        dragging: Option<tarodesk_protocol::session::MouseButton>,
    ) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            let (action, btn) = match dragging {
                Some(tarodesk_protocol::session::MouseButton::Left) => {
                    (macos::MouseAction::Drag, macos::MouseBtn::Left)
                }
                Some(tarodesk_protocol::session::MouseButton::Right) => {
                    (macos::MouseAction::Drag, macos::MouseBtn::Right)
                }
                Some(tarodesk_protocol::session::MouseButton::Middle) => {
                    (macos::MouseAction::Drag, macos::MouseBtn::Other)
                }
                None => (macos::MouseAction::Move, macos::MouseBtn::Left),
            };
            macos::post_mouse(action, btn, macos::CGPoint { x, y }, 1, flags)
                .map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(target_os = "windows")]
        {
            let _ = (flags, dragging);
            windows::post_mouse(windows::MouseAction::Move, windows::MouseBtn::Left, x, y, 1)
                .map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(target_os = "linux")]
        {
            let _ = (flags, dragging);
            linux::post_mouse(linux::MouseAction::Move, linux::MouseBtn::Left, x, y, 1)
                .map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = (x, y, flags, dragging);
            Ok(())
        }
    }

    fn post_mouse_button(
        &self,
        button: tarodesk_protocol::session::MouseButton,
        down: bool,
        x: f64,
        y: f64,
        clicks: u8,
        flags: u64,
    ) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            let btn = match button {
                tarodesk_protocol::session::MouseButton::Left => macos::MouseBtn::Left,
                tarodesk_protocol::session::MouseButton::Right => macos::MouseBtn::Right,
                tarodesk_protocol::session::MouseButton::Middle => macos::MouseBtn::Other,
            };
            let act = if down {
                macos::MouseAction::Down
            } else {
                macos::MouseAction::Up
            };
            macos::post_mouse(act, btn, macos::CGPoint { x, y }, clicks as i64, flags)
                .map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(target_os = "windows")]
        {
            let _ = flags;
            let btn = match button {
                tarodesk_protocol::session::MouseButton::Left => windows::MouseBtn::Left,
                tarodesk_protocol::session::MouseButton::Right => windows::MouseBtn::Right,
                tarodesk_protocol::session::MouseButton::Middle => windows::MouseBtn::Other,
            };
            let act = if down {
                windows::MouseAction::Down
            } else {
                windows::MouseAction::Up
            };
            windows::post_mouse(act, btn, x, y, clicks as i64).map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(target_os = "linux")]
        {
            let _ = flags;
            let btn = match button {
                tarodesk_protocol::session::MouseButton::Left => linux::MouseBtn::Left,
                tarodesk_protocol::session::MouseButton::Right => linux::MouseBtn::Right,
                tarodesk_protocol::session::MouseButton::Middle => linux::MouseBtn::Other,
            };
            let act = if down {
                linux::MouseAction::Down
            } else {
                linux::MouseAction::Up
            };
            linux::post_mouse(act, btn, x, y, clicks as i64).map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = (button, down, x, y, clicks, flags);
            Ok(())
        }
    }

    fn post_scroll(
        &self,
        x: f64,
        y: f64,
        dx: f64,
        dy: f64,
        carry: &mut WheelCarry,
        flags: u64,
    ) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            let _ = carry;
            let (w1, w2) = tarodesk_protocol::keys::wheel_to_mac(dx, dy);
            macos::post_scroll(macos::CGPoint { x, y }, w1, w2, flags)
                .map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(target_os = "windows")]
        {
            let _ = flags;
            let (v, h) = tarodesk_protocol::keys::wheel_to_windows(dx, dy, carry);
            windows::post_scroll(x, y, v, h).map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(target_os = "linux")]
        {
            let _ = flags;
            let (v, h) = tarodesk_protocol::keys::wheel_to_linux(dx, dy, carry);
            linux::post_scroll(x, y, v, h).map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = (x, y, dx, dy, carry, flags);
            Ok(())
        }
    }

    fn post_key(&self, code: KeyCode, down: bool, repeat: bool) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            let mut flags = self.mac_modifiers.lock().unwrap();
            if let Some((flag, device)) = code.mac_modifier_bits() {
                if down {
                    *flags |= flag | device;
                } else {
                    *flags &= !device;
                    // Clear shared flag only if neither left nor right of this modifier remains set.
                    let pair_mask = match flag {
                        tarodesk_protocol::keys::mac_flag::CONTROL => 0x0001 | 0x2000,
                        tarodesk_protocol::keys::mac_flag::SHIFT => 0x0002 | 0x0004,
                        tarodesk_protocol::keys::mac_flag::COMMAND => 0x0008 | 0x0010,
                        tarodesk_protocol::keys::mac_flag::OPTION => 0x0020 | 0x0040,
                        _ => 0,
                    };
                    if (*flags & pair_mask) == 0 {
                        *flags &= !flag;
                    }
                }
            }
            let effective_flags = *flags | code.mac_extra_flags();
            drop(flags);
            macos::post_key(
                code.mac_keycode(),
                down,
                effective_flags,
                code.is_modifier(),
                repeat,
            )
            .map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(target_os = "windows")]
        {
            let _ = repeat;
            windows::post_key(code.windows_scancode(), down, code.is_modifier())
                .map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(target_os = "linux")]
        {
            let _ = repeat;
            linux::post_key(code.linux_keycode(), down, code.is_modifier())
                .map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = (code, down, repeat);
            Ok(())
        }
    }

    fn post_text(&self, text: &str) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            macos::post_text(text).map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(target_os = "windows")]
        {
            windows::post_text(text).map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(target_os = "linux")]
        {
            linux::post_text(text).map_err(|e| anyhow::anyhow!(e))
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = text;
            Ok(())
        }
    }
}

/// Abstract screen capturer producing RGBA8888 frames.
pub trait ScreenCapturer: Send {
    fn next_frame(&mut self) -> Result<Option<CapturedFrame>>;
    fn backend_name(&self) -> &'static str;
}

/// Open the best available screen capturer for `display`.
/// Falls back cleanly to `SyntheticCapturer` when `allow_synthetic_fallback` is true
/// (e.g., headless CI or before macOS Screen Recording permission is granted).
pub fn open_capturer(
    display: &DisplayInfo,
    width: u32,
    height: u32,
    fps: u32,
    allow_synthetic_fallback: bool,
) -> Result<Box<dyn ScreenCapturer>> {
    if allow_synthetic_fallback {
        let scripted = SCRIPT_CAPTURE_FRAMES.load(std::sync::atomic::Ordering::SeqCst);
        if scripted > 0 {
            return Ok(Box::new(ScriptCapturer {
                width: width.max(320),
                height: height.max(180),
                tick: 0,
                total: scripted,
            }));
        }
    }
    #[cfg(target_os = "macos")]
    {
        match macos::MacScreenCapturer::new(display.native_id, width, height, fps) {
            Ok(cap) => return Ok(Box::new(cap)),
            Err(err) => {
                if !allow_synthetic_fallback {
                    return Err(err);
                }
                tracing::warn!(
                    "macOS ScreenCaptureKit unavailable ({err}), using synthetic test surface"
                );
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        match windows::WinScreenCapturer::new(display, width, height) {
            Ok(cap) => return Ok(Box::new(cap)),
            Err(err) => {
                if !allow_synthetic_fallback {
                    return Err(err);
                }
                tracing::warn!("Windows capture unavailable ({err}), using synthetic test surface");
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        match linux::LinuxScreenCapturer::new(display) {
            Ok(cap) => return Ok(Box::new(cap)),
            Err(err) => {
                if !allow_synthetic_fallback {
                    return Err(err);
                }
                tracing::warn!(
                    "Linux X11 capture unavailable ({err}), using synthetic test surface"
                );
            }
        }
    }
    let _ = (display, fps);
    Ok(Box::new(SyntheticCapturer::new(
        width.max(320),
        height.max(180),
    )))
}

/// High-contrast animated synthetic desktop surface for headless testing & demo mode.
pub struct SyntheticCapturer {
    width: u32,
    height: u32,
    tick: u64,
    frame_buf: Arc<Mutex<Vec<u8>>>,
}

impl SyntheticCapturer {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            tick: 0,
            frame_buf: Arc::new(Mutex::new(vec![
                255u8;
                (width as usize) * (height as usize) * 4
            ])),
        }
    }
}

impl ScreenCapturer for SyntheticCapturer {
    fn next_frame(&mut self) -> Result<Option<CapturedFrame>> {
        self.tick = self.tick.wrapping_add(1);
        let w = self.width as usize;
        let h = self.height as usize;
        let mut rgba = self.frame_buf.lock().unwrap();
        let shift = (self.tick * 4) as usize % w.max(1);

        for y in 0..h {
            let row = y * w * 4;
            let grad_b = 26 + ((y * 32) / h.max(1)) as u8;
            for x in 0..w {
                let p = row + x * 4;
                let grid = (x % 64 == 0) || (y % 64 == 0);
                if grid {
                    rgba[p] = 34;
                    rgba[p + 1] = 42;
                    rgba[p + 2] = 62;
                } else {
                    rgba[p] = 15 + ((x * 20) / w.max(1)) as u8;
                    rgba[p + 1] = 20 + ((y * 18) / h.max(1)) as u8;
                    rgba[p + 2] = grad_b;
                }
                rgba[p + 3] = 255;
            }
        }

        // Draw a smooth moving indicator bar so live FPS & dirty-tile delta are visible.
        let bar_y0 = h / 2 - 24;
        let bar_y1 = (h / 2 + 24).min(h);
        let bar_x0 = shift.min(w.saturating_sub(120));
        let bar_x1 = (bar_x0 + 120).min(w);
        for y in bar_y0..bar_y1 {
            let row = y * w * 4;
            for x in bar_x0..bar_x1 {
                let p = row + x * 4;
                rgba[p] = 56;
                rgba[p + 1] = 189;
                rgba[p + 2] = 248;
                rgba[p + 3] = 255;
            }
        }

        Ok(Some(CapturedFrame {
            width: self.width,
            height: self.height,
            rgba: rgba.clone(),
            capture_ms: now_unix_ms(),
        }))
    }

    fn backend_name(&self) -> &'static str {
        "Synthetic Test Surface"
    }
}

/// Deterministic scripted frame-count hook for integration tests verifying
/// motion-then-static final-frame delivery and quality-switch resilience.
/// Only active when `allow_synthetic_fallback == true` and value > 0.
pub static SCRIPT_CAPTURE_FRAMES: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(0);
pub static SCRIPT_CAPTURE_LAST_TICK: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(0);

struct ScriptCapturer {
    width: u32,
    height: u32,
    tick: u32,
    total: u32,
}

impl ScreenCapturer for ScriptCapturer {
    fn next_frame(&mut self) -> Result<Option<CapturedFrame>> {
        if self.tick >= self.total {
            return Ok(None);
        }
        self.tick += 1;
        SCRIPT_CAPTURE_LAST_TICK.store(self.tick, std::sync::atomic::Ordering::SeqCst);
        let w = self.width as usize;
        let h = self.height as usize;
        let mut rgba = vec![255u8; w * h * 4];
        for y in 0..h {
            let row = y * w * 4;
            for x in 0..w {
                let bit = (x * 12) / w.max(1);
                let v = if ((self.tick >> bit) & 1) == 1 {
                    255u8
                } else {
                    0u8
                };
                let p = row + x * 4;
                rgba[p] = v;
                rgba[p + 1] = v;
                rgba[p + 2] = v;
            }
        }
        Ok(Some(CapturedFrame {
            width: self.width,
            height: self.height,
            rgba,
            capture_ms: now_unix_ms(),
        }))
    }

    fn backend_name(&self) -> &'static str {
        "Deterministic Test Surface"
    }
}
