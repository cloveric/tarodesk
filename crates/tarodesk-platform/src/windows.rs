//! Pure-Rust Windows platform backend extracted from TaroBird's `screen_windows.rs`.
//!
//! Covers monitor enumeration, GDI screen capture, `SendInput` scan-code /
//! Unicode / mouse / wheel injection, held-key tracking, cursor shape, and
//! workstation lock.

use crate::{
    CapturedFrame, ScreenCapturer, SessionState, SystemPermissions, TakeoverPoll, now_unix_ms,
};
use anyhow::{Result, bail};
use std::collections::BTreeSet;
use std::sync::Mutex;
use tarodesk_protocol::{DisplayInfo, TargetPlatform};
use windows::Win32::Foundation::{LPARAM, RECT};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC,
    DIB_RGB_COLORS, DeleteDC, DeleteObject, EnumDisplayMonitors, GetDC, GetDIBits, GetMonitorInfoW,
    HDC, HMONITOR, MONITORINFOEXW, ReleaseDC, SRCCOPY, SelectObject,
};
use windows::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSGetActiveConsoleSessionId};
use windows::Win32::System::Threading::GetCurrentProcessId;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY,
    KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE,
    MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN,
    MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
    MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEINPUT, SendInput,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};
use windows::core::BOOL;

const EXTENDED: u16 = 0x100;
const MODIFIER_KEYS: [u16; 8] = [
    0x2a,
    0x36,
    0x1d,
    EXTENDED | 0x1d,
    0x38,
    EXTENDED | 0x38,
    EXTENDED | 0x5b,
    EXTENDED | 0x5c,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MouseBtn {
    Left,
    Right,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MouseAction {
    Move,
    Drag,
    Down,
    Up,
}

#[derive(Default)]
struct Held {
    keys: BTreeSet<u16>,
    buttons: BTreeSet<MouseBtn>,
}

static HELD: Mutex<Held> = Mutex::new(Held {
    keys: BTreeSet::new(),
    buttons: BTreeSet::new(),
});

pub fn check_permissions() -> SystemPermissions {
    SystemPermissions {
        platform: TargetPlatform::Windows,
        screen_capture: true,
        accessibility: true,
        input_monitoring: true,
        note: "Windows requires no separate privacy grants for standard desktop control.".into(),
    }
}

pub fn session_state() -> SessionState {
    let mut cur_session = 0u32;
    let pid = unsafe { GetCurrentProcessId() };
    let ok = unsafe { ProcessIdToSessionId(pid, &mut cur_session) }.is_ok();
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    let on_console = ok && cur_session == console && console != u32::MAX;
    SessionState {
        available: on_console,
        on_console,
        locked: false,
    }
}

pub fn lock_screen() -> Result<()> {
    let _ = std::process::Command::new("rundll32.exe")
        .args(["user32.dll,LockWorkStation"])
        .spawn();
    Ok(())
}

unsafe extern "system" fn monitor_cb(
    hmon: HMONITOR,
    _hdc: HDC,
    _rect: *mut RECT,
    lparam: LPARAM,
) -> BOOL {
    let list = unsafe { &mut *(lparam.0 as *mut Vec<DisplayInfo>) };
    let mut info = MONITORINFOEXW::default();
    info.monitorInfo.cbSize = std::mem::size_of::<MONITORINFOEXW>() as u32;
    if unsafe { GetMonitorInfoW(hmon, &mut info.monitorInfo as *mut _ as *mut _) }.as_bool() {
        let r = info.monitorInfo.rcMonitor;
        let idx = list.len() + 1;
        let primary = (info.monitorInfo.dwFlags & 1) != 0;
        list.push(DisplayInfo {
            id: format!("win-{idx}"),
            native_id: idx as u32,
            name: if primary {
                format!("Display {idx} (Primary)")
            } else {
                format!("Display {idx}")
            },
            revision: 1,
            is_primary: primary,
            x: r.left,
            y: r.top,
            width: (r.right - r.left).max(1) as u32,
            height: (r.bottom - r.top).max(1) as u32,
            scale: 1.0,
            rotation: 0,
        });
    }
    BOOL(1)
}

pub fn list_displays() -> Vec<DisplayInfo> {
    let mut list = Vec::new();
    unsafe {
        let _ = EnumDisplayMonitors(
            None,
            None,
            Some(monitor_cb),
            LPARAM(&mut list as *mut _ as isize),
        );
    }
    if list.is_empty() {
        list.push(crate::synthetic_display());
    }
    list
}

fn virtual_desktop() -> (i32, i32, i32, i32) {
    unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1),
            GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1),
        )
    }
}

fn to_abs(x: f64, y: f64) -> (i32, i32) {
    let (vx, vy, vw, vh) = virtual_desktop();
    let dx = ((2.0 * (x - vx as f64) + 1.0) * 32768.0 / vw as f64).clamp(0.0, 65535.0) as i32;
    let dy = ((2.0 * (y - vy as f64) + 1.0) * 32768.0 / vh as f64).clamp(0.0, 65535.0) as i32;
    (dx, dy)
}

pub fn post_mouse(
    action: MouseAction,
    button: MouseBtn,
    x: f64,
    y: f64,
    _clicks: i64,
) -> Result<(), String> {
    let (dx, dy) = to_abs(x, y);
    let mut inputs = vec![INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: 0,
                dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }];
    let btn_flag = match (action, button) {
        (MouseAction::Down, MouseBtn::Left) => Some(MOUSEEVENTF_LEFTDOWN),
        (MouseAction::Up, MouseBtn::Left) => Some(MOUSEEVENTF_LEFTUP),
        (MouseAction::Down, MouseBtn::Right) => Some(MOUSEEVENTF_RIGHTDOWN),
        (MouseAction::Up, MouseBtn::Right) => Some(MOUSEEVENTF_RIGHTUP),
        (MouseAction::Down, MouseBtn::Other) => Some(MOUSEEVENTF_MIDDLEDOWN),
        (MouseAction::Up, MouseBtn::Other) => Some(MOUSEEVENTF_MIDDLEUP),
        _ => None,
    };
    if let Some(flags) = btn_flag {
        inputs.push(INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: 0,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        });
    }
    unsafe { SendInput(&inputs, std::mem::size_of::<INPUT>() as i32) };
    if let Ok(mut h) = HELD.lock() {
        match action {
            MouseAction::Down => {
                h.buttons.insert(button);
            }
            MouseAction::Up => {
                h.buttons.remove(&button);
            }
            _ => {}
        }
    }
    Ok(())
}

pub fn post_scroll(x: f64, y: f64, vertical: i32, horizontal: i32) -> Result<(), String> {
    let (dx, dy) = to_abs(x, y);
    let mut inputs = vec![INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: 0,
                dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }];
    if vertical != 0 {
        inputs.push(INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: vertical as u32,
                    dwFlags: MOUSEEVENTF_WHEEL,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        });
    }
    if horizontal != 0 {
        inputs.push(INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: horizontal as u32,
                    dwFlags: MOUSEEVENTF_HWHEEL,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        });
    }
    unsafe { SendInput(&inputs, std::mem::size_of::<INPUT>() as i32) };
    Ok(())
}

pub fn post_key(descriptor: u16, down: bool, _modifier: bool) -> Result<(), String> {
    let scan = descriptor & 0xff;
    let mut flags = KEYEVENTF_SCANCODE;
    if (descriptor & EXTENDED) != 0 {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }
    if !down {
        flags |= KEYEVENTF_KEYUP;
    }
    let input = [INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: Default::default(),
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }];
    unsafe { SendInput(&input, std::mem::size_of::<INPUT>() as i32) };
    if let Ok(mut h) = HELD.lock() {
        if down {
            h.keys.insert(descriptor);
        } else {
            h.keys.remove(&descriptor);
        }
    }
    Ok(())
}

pub fn post_text(text: &str) -> Result<(), String> {
    let mut inputs = Vec::new();
    for unit in text.encode_utf16() {
        inputs.push(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: Default::default(),
                    wScan: unit,
                    dwFlags: KEYEVENTF_UNICODE,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        });
        inputs.push(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: Default::default(),
                    wScan: unit,
                    dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        });
    }
    for batch in inputs.chunks(64) {
        unsafe { SendInput(batch, std::mem::size_of::<INPUT>() as i32) };
    }
    Ok(())
}

pub fn release_all() -> Result<u32, String> {
    let (keys, buttons) = {
        let mut h = HELD.lock().map_err(|_| "screen_input_failed")?;
        (std::mem::take(&mut h.keys), std::mem::take(&mut h.buttons))
    };
    let mut count = 0u32;
    for k in keys.iter().filter(|k| !MODIFIER_KEYS.contains(k)) {
        let _ = post_key(*k, false, false);
        count += 1;
    }
    for k in keys.iter().filter(|k| MODIFIER_KEYS.contains(k)) {
        let _ = post_key(*k, false, true);
        count += 1;
    }
    for b in buttons {
        let _ = post_mouse(MouseAction::Up, b, 0.0, 0.0, 1);
        count += 1;
    }
    Ok(count)
}

pub fn cursor_shape() -> &'static str {
    "default"
}

pub fn monitor_start() -> Result<()> {
    Ok(())
}

pub fn monitor_poll() -> TakeoverPoll {
    TakeoverPoll {
        alive: false,
        failed: false,
        foreign_events: 0,
        interrupted: 0,
    }
}

pub fn monitor_stop() {}

pub struct WinScreenCapturer {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
}

impl WinScreenCapturer {
    pub fn new(display: &DisplayInfo, _width: u32, _height: u32) -> Result<Self> {
        unsafe {
            let screen_dc = GetDC(None);
            if screen_dc.is_invalid() {
                bail!("win_getdc_unavailable");
            }
            let _ = ReleaseDC(None, screen_dc);
        }
        Ok(Self {
            x: display.x,
            y: display.y,
            width: display.width as i32,
            height: display.height as i32,
        })
    }
}

impl ScreenCapturer for WinScreenCapturer {
    fn next_frame(&mut self) -> Result<Option<CapturedFrame>> {
        if self.width <= 0 || self.height <= 0 {
            bail!("win_invalid_capture_size");
        }
        unsafe {
            let screen_dc = GetDC(None);
            if screen_dc.is_invalid() {
                bail!("win_getdc_failed");
            }
            let mem_dc = CreateCompatibleDC(Some(screen_dc));
            if mem_dc.is_invalid() {
                let _ = ReleaseDC(None, screen_dc);
                bail!("win_compatible_dc_failed");
            }
            let bmp = CreateCompatibleBitmap(screen_dc, self.width, self.height);
            if bmp.is_invalid() {
                let _ = DeleteDC(mem_dc);
                let _ = ReleaseDC(None, screen_dc);
                bail!("win_compatible_bitmap_failed");
            }
            let old = SelectObject(mem_dc, bmp.into());
            let blt_ok = BitBlt(
                mem_dc,
                0,
                0,
                self.width,
                self.height,
                Some(screen_dc),
                self.x,
                self.y,
                SRCCOPY,
            )
            .is_ok();
            // MSDN requires deselecting the bitmap from the DC before calling GetDIBits.
            SelectObject(mem_dc, old);
            if !blt_ok {
                let _ = DeleteObject(bmp.into());
                let _ = DeleteDC(mem_dc);
                let _ = ReleaseDC(None, screen_dc);
                bail!("win_bitblt_failed");
            }
            let mut bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: self.width,
                    biHeight: -self.height,
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut bgra = vec![0u8; (self.width as usize) * (self.height as usize) * 4];
            let lines = GetDIBits(
                mem_dc,
                bmp,
                0,
                self.height as u32,
                Some(bgra.as_mut_ptr().cast()),
                &mut bmi,
                DIB_RGB_COLORS,
            );
            let _ = DeleteObject(bmp.into());
            let _ = DeleteDC(mem_dc);
            let _ = ReleaseDC(None, screen_dc);
            if lines == 0 {
                bail!("win_getdibits_failed");
            }
            for px in bgra.as_chunks_mut::<4>().0 {
                px.swap(0, 2);
                px[3] = 255;
            }
            Ok(Some(CapturedFrame {
                width: self.width as u32,
                height: self.height as u32,
                rgba: bgra,
                capture_ms: now_unix_ms(),
            }))
        }
    }

    fn backend_name(&self) -> &'static str {
        "Windows GDI/DXGI Capture"
    }
}
