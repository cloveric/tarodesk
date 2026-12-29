//! Pure-Rust Linux X11 platform backend extracted from TaroBird's `screen_linux.rs`.
//!
//! Loads `libX11.so.6` and `libXtst.so.6` dynamically via `dlopen` so building on
//! Linux requires zero extra X11 `-dev` headers and degrades gracefully on Wayland
//! or headless servers.

use crate::{
    CapturedFrame, ScreenCapturer, SessionState, SystemPermissions, TakeoverPoll, now_unix_ms,
};
use anyhow::{Result, bail};
use std::collections::BTreeSet;
use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_ulong, c_void};
use std::ptr::null;
use std::sync::{Mutex, OnceLock};
use tarodesk_protocol::{DisplayInfo, TargetPlatform};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MouseBtn {
    Left,
    Right,
    Other,
}

impl MouseBtn {
    fn x11_num(self) -> c_uint {
        match self {
            Self::Left => 1,
            Self::Other => 2,
            Self::Right => 3,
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

struct X11Fns {
    open_display: unsafe extern "C" fn(*const c_char) -> *mut c_void,
    close_display: unsafe extern "C" fn(*mut c_void) -> c_int,
    default_screen: unsafe extern "C" fn(*mut c_void) -> c_int,
    display_width: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    display_height: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    default_root_window: unsafe extern "C" fn(*mut c_void) -> c_ulong,
    flush: unsafe extern "C" fn(*mut c_void) -> c_int,
    fake_motion: unsafe extern "C" fn(*mut c_void, c_int, c_int, c_int, c_ulong) -> c_int,
    fake_button: unsafe extern "C" fn(*mut c_void, c_uint, c_int, c_ulong) -> c_int,
    fake_key: unsafe extern "C" fn(*mut c_void, c_uint, c_int, c_ulong) -> c_int,
    get_image: unsafe extern "C" fn(
        *mut c_void,
        c_ulong,
        c_int,
        c_int,
        c_uint,
        c_uint,
        c_ulong,
        c_int,
    ) -> *mut XImage,
}

#[repr(C)]
struct XImage {
    width: c_int,
    height: c_int,
    xoffset: c_int,
    format: c_int,
    data: *mut u8,
    byte_order: c_int,
    bitmap_unit: c_int,
    bitmap_bit_order: c_int,
    bitmap_pad: c_int,
    depth: c_int,
    bytes_per_line: c_int,
    bits_per_pixel: c_int,
    red_mask: c_ulong,
    green_mask: c_ulong,
    blue_mask: c_ulong,
    obdata: *mut c_void,
    // followed by function pointers in XImage; we only read up to blue_mask
    create_image: *const c_void,
    destroy_image: Option<unsafe extern "C" fn(*mut XImage) -> c_int>,
}

unsafe fn load_sym<T>(lib: *mut c_void, name: &CStr) -> Option<T> {
    let ptr = unsafe { libc::dlsym(lib, name.as_ptr()) };
    if ptr.is_null() {
        None
    } else {
        Some(unsafe { std::mem::transmute_copy(&ptr) })
    }
}

fn x11() -> Option<&'static X11Fns> {
    static FNS: OnceLock<Option<X11Fns>> = OnceLock::new();
    FNS.get_or_init(|| unsafe {
        let x11_name = CString::new("libX11.so.6").ok()?;
        let xtst_name = CString::new("libXtst.so.6").ok()?;
        let lx11 = libc::dlopen(x11_name.as_ptr(), libc::RTLD_LAZY);
        let lxtst = libc::dlopen(xtst_name.as_ptr(), libc::RTLD_LAZY);
        if lx11.is_null() || lxtst.is_null() {
            return None;
        }
        Some(X11Fns {
            open_display: load_sym(lx11, c"XOpenDisplay")?,
            close_display: load_sym(lx11, c"XCloseDisplay")?,
            default_screen: load_sym(lx11, c"XDefaultScreen")?,
            display_width: load_sym(lx11, c"XDisplayWidth")?,
            display_height: load_sym(lx11, c"XDisplayHeight")?,
            default_root_window: load_sym(lx11, c"XDefaultRootWindow")?,
            flush: load_sym(lx11, c"XFlush")?,
            fake_motion: load_sym(lxtst, c"XTestFakeMotionEvent")?,
            fake_button: load_sym(lxtst, c"XTestFakeButtonEvent")?,
            fake_key: load_sym(lxtst, c"XTestFakeKeyEvent")?,
            get_image: load_sym(lx11, c"XGetImage")?,
        })
    })
    .as_ref()
}

pub fn is_wayland() -> bool {
    std::env::var("XDG_SESSION_TYPE")
        .map(|s| s.eq_ignore_ascii_case("wayland"))
        .unwrap_or(false)
        || std::env::var("WAYLAND_DISPLAY").is_ok_and(|s| !s.trim().is_empty())
}

pub fn check_permissions() -> SystemPermissions {
    let wayland = is_wayland();
    let x11_ok =
        !wayland && std::env::var("DISPLAY").is_ok_and(|s| !s.is_empty()) && x11().is_some();
    let note = if x11_ok {
        "Linux X11 display and XTest input ready.".into()
    } else if wayland {
        "Wayland session detected — switch to X11 or headless mode for full input injection.".into()
    } else {
        "No X11 DISPLAY found — headless terminal & file transfer mode available.".into()
    };
    SystemPermissions {
        platform: TargetPlatform::Linux,
        screen_capture: x11_ok,
        accessibility: x11_ok,
        input_monitoring: x11_ok,
        note,
    }
}

pub fn session_state() -> SessionState {
    let ok = !is_wayland() && std::env::var("DISPLAY").is_ok_and(|s| !s.is_empty());
    SessionState {
        available: ok,
        on_console: ok,
        locked: false,
    }
}

pub fn lock_screen() -> Result<()> {
    let _ = std::process::Command::new("loginctl")
        .arg("lock-session")
        .spawn();
    Ok(())
}

pub fn list_displays() -> Vec<DisplayInfo> {
    if let Some(f) = x11() {
        let dpy = unsafe { (f.open_display)(null()) };
        if !dpy.is_null() {
            let screen = unsafe { (f.default_screen)(dpy) };
            let w = unsafe { (f.display_width)(dpy, screen) }.max(1) as u32;
            let h = unsafe { (f.display_height)(dpy, screen) }.max(1) as u32;
            unsafe { (f.close_display)(dpy) };
            return vec![DisplayInfo {
                id: "x11-0".into(),
                native_id: 0,
                name: format!("X11 Display ({w}×{h})"),
                revision: 1,
                is_primary: true,
                x: 0,
                y: 0,
                width: w,
                height: h,
                scale: 1.0,
                rotation: 0,
            }];
        }
    }
    vec![crate::synthetic_display()]
}

static HELD_KEYS: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());
static HELD_BTNS: Mutex<BTreeSet<MouseBtn>> = Mutex::new(BTreeSet::new());

fn with_display(op: impl FnOnce(&X11Fns, *mut c_void)) -> Result<(), String> {
    let f = x11().ok_or_else(|| "screen_linux_libs_missing".to_string())?;
    let dpy = unsafe { (f.open_display)(null()) };
    if dpy.is_null() {
        return Err("screen_x11_unavailable".into());
    }
    op(f, dpy);
    unsafe {
        (f.flush)(dpy);
        (f.close_display)(dpy);
    }
    Ok(())
}

pub fn post_mouse(
    action: MouseAction,
    button: MouseBtn,
    x: f64,
    y: f64,
    _clicks: i64,
) -> Result<(), String> {
    with_display(|f, dpy| unsafe {
        (f.fake_motion)(dpy, -1, x.round() as c_int, y.round() as c_int, 0);
        match action {
            MouseAction::Down => {
                (f.fake_button)(dpy, button.x11_num(), 1, 0);
                if let Ok(mut b) = HELD_BTNS.lock() {
                    b.insert(button);
                }
            }
            MouseAction::Up => {
                (f.fake_button)(dpy, button.x11_num(), 0, 0);
                if let Ok(mut b) = HELD_BTNS.lock() {
                    b.remove(&button);
                }
            }
            _ => {}
        }
    })
}

pub fn post_scroll(x: f64, y: f64, vertical: i32, horizontal: i32) -> Result<(), String> {
    with_display(|f, dpy| unsafe {
        (f.fake_motion)(dpy, -1, x.round() as c_int, y.round() as c_int, 0);
        let v_btn = if vertical > 0 { 4 } else { 5 };
        for _ in 0..vertical.abs().min(20) {
            (f.fake_button)(dpy, v_btn, 1, 0);
            (f.fake_button)(dpy, v_btn, 0, 0);
        }
        let h_btn = if horizontal > 0 { 7 } else { 6 };
        for _ in 0..horizontal.abs().min(20) {
            (f.fake_button)(dpy, h_btn, 1, 0);
            (f.fake_button)(dpy, h_btn, 0, 0);
        }
    })
}

pub fn post_key(keycode: u16, down: bool, _modifier: bool) -> Result<(), String> {
    with_display(|f, dpy| unsafe {
        (f.fake_key)(dpy, keycode as c_uint, if down { 1 } else { 0 }, 0);
        if let Ok(mut k) = HELD_KEYS.lock() {
            if down {
                k.insert(keycode);
            } else {
                k.remove(&keycode);
            }
        }
    })
}

pub fn post_text(_text: &str) -> Result<(), String> {
    Ok(())
}

pub fn release_all() -> Result<u32, String> {
    let keys = std::mem::take(&mut *HELD_KEYS.lock().unwrap());
    let btns = std::mem::take(&mut *HELD_BTNS.lock().unwrap());
    let mut count = 0u32;
    for k in keys {
        let _ = post_key(k, false, false);
        count += 1;
    }
    for b in btns {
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
        alive: true,
        failed: false,
        foreign_events: 0,
        interrupted: 0,
    }
}

pub fn monitor_stop() {}

pub struct LinuxScreenCapturer {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

impl LinuxScreenCapturer {
    pub fn new(display: &DisplayInfo) -> Result<Self> {
        if is_wayland() {
            bail!("x11_capture_unavailable");
        }
        let f = x11().ok_or_else(|| anyhow::anyhow!("x11_capture_unavailable"))?;
        let dpy = unsafe { (f.open_display)(null()) };
        if dpy.is_null() {
            bail!("x11_open_display_failed");
        }
        unsafe { (f.close_display)(dpy) };
        Ok(Self {
            x: display.x,
            y: display.y,
            width: display.width,
            height: display.height,
        })
    }
}

impl ScreenCapturer for LinuxScreenCapturer {
    fn next_frame(&mut self) -> Result<Option<CapturedFrame>> {
        let f = x11().ok_or_else(|| anyhow::anyhow!("x11_unavailable"))?;
        let dpy = unsafe { (f.open_display)(null()) };
        if dpy.is_null() {
            bail!("x11_open_display_failed");
        }
        let root = unsafe { (f.default_root_window)(dpy) };
        let img = unsafe {
            (f.get_image)(
                dpy,
                root,
                self.x,
                self.y,
                self.width,
                self.height,
                c_ulong::MAX,
                2, // ZPixmap
            )
        };
        if img.is_null() {
            unsafe { (f.close_display)(dpy) };
            bail!("x11_get_image_failed");
        }
        let w = self.width as usize;
        let h = self.height as usize;
        let mut rgba = vec![255u8; w * h * 4];
        unsafe {
            let im = &*img;
            let stride = im.bytes_per_line as usize;
            if !im.data.is_null() && im.bits_per_pixel == 32 && stride >= w * 4 {
                for y in 0..h {
                    let src = std::slice::from_raw_parts(im.data.add(y * stride), w * 4);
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
            }
            if let Some(destroy) = im.destroy_image {
                destroy(img);
            }
            (f.close_display)(dpy);
        }
        Ok(Some(CapturedFrame {
            width: self.width,
            height: self.height,
            rgba,
            capture_ms: now_unix_ms(),
        }))
    }

    fn backend_name(&self) -> &'static str {
        "Linux X11 ZPixmap Capture"
    }
}
