//! Cross-platform keyboard position codes, modifier remapping, target-platform
//! shortcut palettes, and fractional-carry scroll wheel conversion.
//!
//! Ported directly from TaroBird's `src/client-protocol/screen-keys.ts`.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetPlatform {
    Macos,
    Windows,
    Linux,
}

impl TargetPlatform {
    pub fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::Macos
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            Self::Linux
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Macos => "macOS",
            Self::Windows => "Windows",
            Self::Linux => "Linux",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControllerPlatform {
    Mac,
    Windows,
}

impl ControllerPlatform {
    pub fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::Mac
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self::Windows
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ModifierMode {
    /// Smart cross-platform mapping: Mac ⌘ <-> Windows/Linux Ctrl so Cmd+C / Ctrl+C works naturally.
    #[default]
    Command,
    /// Exact physical key position without swapping Ctrl and Super/Cmd.
    Physical,
}

pub const WINDOWS_EXTENDED: u16 = 0x100;

/// macOS CGEventFlags bits (including left/right device bits).
pub mod mac_flag {
    pub const CAPS_LOCK: u64 = 0x0001_0000;
    pub const SHIFT: u64 = 0x0002_0000;
    pub const CONTROL: u64 = 0x0004_0000;
    pub const OPTION: u64 = 0x0008_0000;
    pub const COMMAND: u64 = 0x0010_0000;
    pub const NUMERIC_PAD: u64 = 0x0020_0000;
    pub const SECONDARY_FN: u64 = 0x0080_0000;
}

/// Position-based W3C `KeyboardEvent.code` identifiers shared across macOS,
/// Windows, and Linux targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyCode {
    KeyA,
    KeyS,
    KeyD,
    KeyF,
    KeyH,
    KeyG,
    KeyZ,
    KeyX,
    KeyC,
    KeyV,
    KeyB,
    KeyQ,
    KeyW,
    KeyE,
    KeyR,
    KeyY,
    KeyT,
    KeyO,
    KeyU,
    KeyI,
    KeyP,
    KeyL,
    KeyJ,
    KeyK,
    KeyN,
    KeyM,
    Digit1,
    Digit2,
    Digit3,
    Digit4,
    Digit5,
    Digit6,
    Digit7,
    Digit8,
    Digit9,
    Digit0,
    Equal,
    Minus,
    BracketRight,
    BracketLeft,
    Quote,
    Semicolon,
    Backslash,
    Comma,
    Slash,
    Period,
    Backquote,
    IntlBackslash,
    Enter,
    Tab,
    Space,
    Backspace,
    Escape,
    Delete,
    Insert,
    Home,
    End,
    PageUp,
    PageDown,
    ArrowLeft,
    ArrowRight,
    ArrowDown,
    ArrowUp,
    MetaRight,
    MetaLeft,
    ShiftLeft,
    CapsLock,
    AltLeft,
    ControlLeft,
    ShiftRight,
    AltRight,
    ControlRight,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
    F13,
    F14,
    F15,
    F16,
    F17,
    F18,
    F19,
    Numpad0,
    Numpad1,
    Numpad2,
    Numpad3,
    Numpad4,
    Numpad5,
    Numpad6,
    Numpad7,
    Numpad8,
    Numpad9,
    NumpadDecimal,
    NumpadMultiply,
    NumpadAdd,
    NumpadDivide,
    NumpadEnter,
    NumpadSubtract,
    NumpadEqual,
    NumLock,
}

impl KeyCode {
    /// HIToolbox virtual key code (ANSI position) for macOS.
    pub fn mac_keycode(self) -> u16 {
        use KeyCode::*;
        match self {
            KeyA => 0x00,
            KeyS => 0x01,
            KeyD => 0x02,
            KeyF => 0x03,
            KeyH => 0x04,
            KeyG => 0x05,
            KeyZ => 0x06,
            KeyX => 0x07,
            KeyC => 0x08,
            KeyV => 0x09,
            KeyB => 0x0b,
            KeyQ => 0x0c,
            KeyW => 0x0d,
            KeyE => 0x0e,
            KeyR => 0x0f,
            KeyY => 0x10,
            KeyT => 0x11,
            KeyO => 0x1f,
            KeyU => 0x20,
            KeyI => 0x22,
            KeyP => 0x23,
            KeyL => 0x25,
            KeyJ => 0x26,
            KeyK => 0x28,
            KeyN => 0x2d,
            KeyM => 0x2e,
            Digit1 => 0x12,
            Digit2 => 0x13,
            Digit3 => 0x14,
            Digit4 => 0x15,
            Digit6 => 0x16,
            Digit5 => 0x17,
            Digit9 => 0x19,
            Digit7 => 0x1a,
            Digit8 => 0x1c,
            Digit0 => 0x1d,
            Equal => 0x18,
            Minus => 0x1b,
            BracketRight => 0x1e,
            BracketLeft => 0x21,
            Quote => 0x27,
            Semicolon => 0x29,
            Backslash => 0x2a,
            Comma => 0x2b,
            Slash => 0x2c,
            Period => 0x2f,
            Backquote => 0x32,
            IntlBackslash => 0x0a,
            Enter => 0x24,
            Tab => 0x30,
            Space => 0x31,
            Backspace => 0x33,
            Escape => 0x35,
            Delete => 0x75,
            Insert => 0x72,
            Home => 0x73,
            End => 0x77,
            PageUp => 0x74,
            PageDown => 0x79,
            ArrowLeft => 0x7b,
            ArrowRight => 0x7c,
            ArrowDown => 0x7d,
            ArrowUp => 0x7e,
            MetaRight => 0x36,
            MetaLeft => 0x37,
            ShiftLeft => 0x38,
            CapsLock => 0x39,
            AltLeft => 0x3a,
            ControlLeft => 0x3b,
            ShiftRight => 0x3c,
            AltRight => 0x3d,
            ControlRight => 0x3e,
            F1 => 0x7a,
            F2 => 0x78,
            F3 => 0x63,
            F4 => 0x76,
            F5 => 0x60,
            F6 => 0x61,
            F7 => 0x62,
            F8 => 0x64,
            F9 => 0x65,
            F10 => 0x6d,
            F11 => 0x67,
            F12 => 0x6f,
            F13 => 0x69,
            F14 => 0x6b,
            F15 => 0x71,
            F16 => 0x6a,
            F17 => 0x40,
            F18 => 0x4f,
            F19 => 0x50,
            Numpad0 => 0x52,
            Numpad1 => 0x53,
            Numpad2 => 0x54,
            Numpad3 => 0x55,
            Numpad4 => 0x56,
            Numpad5 => 0x57,
            Numpad6 => 0x58,
            Numpad7 => 0x59,
            Numpad8 => 0x5b,
            Numpad9 => 0x5c,
            NumpadDecimal => 0x41,
            NumpadMultiply => 0x43,
            NumpadAdd => 0x45,
            NumpadDivide => 0x4b,
            NumpadEnter => 0x4c,
            NumpadSubtract => 0x4e,
            NumpadEqual => 0x51,
            NumLock => 0x47,
        }
    }

    /// Windows Set 1 scan code (`| WINDOWS_EXTENDED` for E0-prefixed keys).
    pub fn windows_scancode(self) -> u16 {
        use KeyCode::*;
        let e0 = WINDOWS_EXTENDED;
        match self {
            KeyA => 0x1e,
            KeyS => 0x1f,
            KeyD => 0x20,
            KeyF => 0x21,
            KeyH => 0x23,
            KeyG => 0x22,
            KeyZ => 0x2c,
            KeyX => 0x2d,
            KeyC => 0x2e,
            KeyV => 0x2f,
            KeyB => 0x30,
            KeyQ => 0x10,
            KeyW => 0x11,
            KeyE => 0x12,
            KeyR => 0x13,
            KeyY => 0x15,
            KeyT => 0x14,
            KeyO => 0x18,
            KeyU => 0x16,
            KeyI => 0x17,
            KeyP => 0x19,
            KeyL => 0x26,
            KeyJ => 0x24,
            KeyK => 0x25,
            KeyN => 0x31,
            KeyM => 0x32,
            Digit1 => 0x02,
            Digit2 => 0x03,
            Digit3 => 0x04,
            Digit4 => 0x05,
            Digit6 => 0x07,
            Digit5 => 0x06,
            Digit9 => 0x0a,
            Digit7 => 0x08,
            Digit8 => 0x09,
            Digit0 => 0x0b,
            Equal => 0x0d,
            Minus => 0x0c,
            BracketRight => 0x1b,
            BracketLeft => 0x1a,
            Quote => 0x28,
            Semicolon => 0x27,
            Backslash => 0x2b,
            Comma => 0x33,
            Slash => 0x35,
            Period => 0x34,
            Backquote => 0x29,
            IntlBackslash => 0x56,
            Enter => 0x1c,
            Tab => 0x0f,
            Space => 0x39,
            Backspace => 0x0e,
            Escape => 0x01,
            Delete => e0 | 0x53,
            Insert => e0 | 0x52,
            Home => e0 | 0x47,
            End => e0 | 0x4f,
            PageUp => e0 | 0x49,
            PageDown => e0 | 0x51,
            ArrowLeft => e0 | 0x4b,
            ArrowRight => e0 | 0x4d,
            ArrowDown => e0 | 0x50,
            ArrowUp => e0 | 0x48,
            MetaRight => e0 | 0x5c,
            MetaLeft => e0 | 0x5b,
            ShiftLeft => 0x2a,
            CapsLock => 0x3a,
            AltLeft => 0x38,
            ControlLeft => 0x1d,
            ShiftRight => 0x36,
            AltRight => e0 | 0x38,
            ControlRight => e0 | 0x1d,
            F1 => 0x3b,
            F2 => 0x3c,
            F3 => 0x3d,
            F4 => 0x3e,
            F5 => 0x3f,
            F6 => 0x40,
            F7 => 0x41,
            F8 => 0x42,
            F9 => 0x43,
            F10 => 0x44,
            F11 => 0x57,
            F12 => 0x58,
            F13 => 0x64,
            F14 => 0x65,
            F15 => 0x66,
            F16 => 0x67,
            F17 => 0x68,
            F18 => 0x69,
            F19 => 0x6a,
            Numpad0 => 0x52,
            Numpad1 => 0x4f,
            Numpad2 => 0x50,
            Numpad3 => 0x51,
            Numpad4 => 0x4b,
            Numpad5 => 0x4c,
            Numpad6 => 0x4d,
            Numpad7 => 0x47,
            Numpad8 => 0x48,
            Numpad9 => 0x49,
            NumpadDecimal => 0x53,
            NumpadMultiply => 0x37,
            NumpadAdd => 0x4e,
            NumpadDivide => e0 | 0x35,
            NumpadEnter => e0 | 0x1c,
            NumpadSubtract => 0x4a,
            NumpadEqual => 0x59,
            NumLock => 0x45,
        }
    }

    /// Linux X11 XKB/evdev keycode (evdev + 8).
    pub fn linux_keycode(self) -> u16 {
        use KeyCode::*;
        match self {
            KeyA => 0x26,
            KeyS => 0x27,
            KeyD => 0x28,
            KeyF => 0x29,
            KeyH => 0x2b,
            KeyG => 0x2a,
            KeyZ => 0x34,
            KeyX => 0x35,
            KeyC => 0x36,
            KeyV => 0x37,
            KeyB => 0x38,
            KeyQ => 0x18,
            KeyW => 0x19,
            KeyE => 0x1a,
            KeyR => 0x1b,
            KeyY => 0x1d,
            KeyT => 0x1c,
            KeyO => 0x20,
            KeyU => 0x1e,
            KeyI => 0x1f,
            KeyP => 0x21,
            KeyL => 0x2e,
            KeyJ => 0x2c,
            KeyK => 0x2d,
            KeyN => 0x39,
            KeyM => 0x3a,
            Digit1 => 0x0a,
            Digit2 => 0x0b,
            Digit3 => 0x0c,
            Digit4 => 0x0d,
            Digit6 => 0x0f,
            Digit5 => 0x0e,
            Digit9 => 0x12,
            Digit7 => 0x10,
            Digit8 => 0x11,
            Digit0 => 0x13,
            Equal => 0x15,
            Minus => 0x14,
            BracketRight => 0x23,
            BracketLeft => 0x22,
            Quote => 0x30,
            Semicolon => 0x2f,
            Backslash => 0x33,
            Comma => 0x3b,
            Slash => 0x3d,
            Period => 0x3c,
            Backquote => 0x31,
            IntlBackslash => 0x5e,
            Enter => 0x24,
            Tab => 0x17,
            Space => 0x41,
            Backspace => 0x16,
            Escape => 0x09,
            Delete => 0x77,
            Insert => 0x76,
            Home => 0x6e,
            End => 0x73,
            PageUp => 0x70,
            PageDown => 0x75,
            ArrowLeft => 0x71,
            ArrowRight => 0x72,
            ArrowDown => 0x74,
            ArrowUp => 0x6f,
            MetaRight => 0x86,
            MetaLeft => 0x85,
            ShiftLeft => 0x32,
            CapsLock => 0x42,
            AltLeft => 0x40,
            ControlLeft => 0x25,
            ShiftRight => 0x3e,
            AltRight => 0x6c,
            ControlRight => 0x69,
            F1 => 0x43,
            F2 => 0x44,
            F3 => 0x45,
            F4 => 0x46,
            F5 => 0x47,
            F6 => 0x48,
            F7 => 0x49,
            F8 => 0x4a,
            F9 => 0x4b,
            F10 => 0x4c,
            F11 => 0x5f,
            F12 => 0x60,
            F13 => 0xbf,
            F14 => 0xc0,
            F15 => 0xc1,
            F16 => 0xc2,
            F17 => 0xc3,
            F18 => 0xc4,
            F19 => 0xc5,
            Numpad0 => 0x5a,
            Numpad1 => 0x57,
            Numpad2 => 0x58,
            Numpad3 => 0x59,
            Numpad4 => 0x53,
            Numpad5 => 0x54,
            Numpad6 => 0x55,
            Numpad7 => 0x4f,
            Numpad8 => 0x50,
            Numpad9 => 0x51,
            NumpadDecimal => 0x5b,
            NumpadMultiply => 0x3f,
            NumpadAdd => 0x56,
            NumpadDivide => 0x6a,
            NumpadEnter => 0x68,
            NumpadSubtract => 0x52,
            NumpadEqual => 0x7d,
            NumLock => 0x4d,
        }
    }

    pub fn is_modifier(self) -> bool {
        matches!(
            self,
            Self::ControlLeft
                | Self::ControlRight
                | Self::ShiftLeft
                | Self::ShiftRight
                | Self::MetaLeft
                | Self::MetaRight
                | Self::AltLeft
                | Self::AltRight
        )
    }

    /// macOS modifier `(flag, device_bit)` pair.
    pub fn mac_modifier_bits(self) -> Option<(u64, u64)> {
        match self {
            Self::ControlLeft => Some((mac_flag::CONTROL, 0x0001)),
            Self::ControlRight => Some((mac_flag::CONTROL, 0x2000)),
            Self::ShiftLeft => Some((mac_flag::SHIFT, 0x0002)),
            Self::ShiftRight => Some((mac_flag::SHIFT, 0x0004)),
            Self::MetaLeft => Some((mac_flag::COMMAND, 0x0008)),
            Self::MetaRight => Some((mac_flag::COMMAND, 0x0010)),
            Self::AltLeft => Some((mac_flag::OPTION, 0x0020)),
            Self::AltRight => Some((mac_flag::OPTION, 0x0040)),
            _ => None,
        }
    }

    /// Extra CGEventFlags stamped by macOS hardware keyboards on navigation/function/numpad keys.
    pub fn mac_extra_flags(self) -> u64 {
        use KeyCode::*;
        match self {
            ArrowLeft | ArrowRight | ArrowDown | ArrowUp => {
                mac_flag::NUMERIC_PAD | mac_flag::SECONDARY_FN
            }
            Home | End | PageUp | PageDown | Delete | Insert | F1 | F2 | F3 | F4 | F5 | F6 | F7
            | F8 | F9 | F10 | F11 | F12 | F13 | F14 | F15 | F16 | F17 | F18 | F19 => {
                mac_flag::SECONDARY_FN
            }
            Numpad0 | Numpad1 | Numpad2 | Numpad3 | Numpad4 | Numpad5 | Numpad6 | Numpad7
            | Numpad8 | Numpad9 | NumpadDecimal | NumpadMultiply | NumpadAdd | NumpadDivide
            | NumpadEnter | NumpadSubtract | NumpadEqual | NumLock => mac_flag::NUMERIC_PAD,
            _ => 0,
        }
    }

    /// Map a controller key for a target platform using `ModifierMode`.
    pub fn map_for_target(
        self,
        controller: ControllerPlatform,
        target: TargetPlatform,
        mode: ModifierMode,
    ) -> Self {
        let should_swap = mode == ModifierMode::Command
            && ((controller == ControllerPlatform::Windows && target == TargetPlatform::Macos)
                || (controller == ControllerPlatform::Mac && target != TargetPlatform::Macos));
        if !should_swap {
            return self;
        }
        match self {
            Self::ControlLeft => Self::MetaLeft,
            Self::ControlRight => Self::MetaRight,
            Self::MetaLeft => Self::ControlLeft,
            Self::MetaRight => Self::ControlRight,
            other => other,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ScreenShortcut {
    pub id: &'static str,
    pub codes: &'static [KeyCode],
    pub label_en: &'static str,
    pub label_zh: &'static str,
}

pub const MAC_SHORTCUTS: &[ScreenShortcut] = &[
    ScreenShortcut {
        id: "escape",
        codes: &[KeyCode::Escape],
        label_en: "Esc",
        label_zh: "Esc",
    },
    ScreenShortcut {
        id: "app-switcher",
        codes: &[KeyCode::MetaLeft, KeyCode::Tab],
        label_en: "Switch app ⌘Tab",
        label_zh: "切换应用 ⌘Tab",
    },
    ScreenShortcut {
        id: "spotlight",
        codes: &[KeyCode::MetaLeft, KeyCode::Space],
        label_en: "Spotlight ⌘Space",
        label_zh: "聚焦搜索 ⌘空格",
    },
    ScreenShortcut {
        id: "input-source",
        codes: &[KeyCode::ControlLeft, KeyCode::Space],
        label_en: "Input source ⌃Space",
        label_zh: "切换输入法 ⌃空格",
    },
    ScreenShortcut {
        id: "force-quit",
        codes: &[KeyCode::MetaLeft, KeyCode::AltLeft, KeyCode::Escape],
        label_en: "Force Quit ⌘⌥Esc",
        label_zh: "强制退出 ⌘⌥Esc",
    },
    ScreenShortcut {
        id: "quit-app",
        codes: &[KeyCode::MetaLeft, KeyCode::KeyQ],
        label_en: "Quit app ⌘Q",
        label_zh: "退出应用 ⌘Q",
    },
    ScreenShortcut {
        id: "close-window",
        codes: &[KeyCode::MetaLeft, KeyCode::KeyW],
        label_en: "Close window ⌘W",
        label_zh: "关闭窗口 ⌘W",
    },
    ScreenShortcut {
        id: "mission-control",
        codes: &[KeyCode::ControlLeft, KeyCode::ArrowUp],
        label_en: "Mission Control ⌃↑",
        label_zh: "调度中心 ⌃↑",
    },
    ScreenShortcut {
        id: "show-desktop",
        codes: &[KeyCode::MetaLeft, KeyCode::F3],
        label_en: "Show desktop ⌘F3",
        label_zh: "显示桌面 ⌘F3",
    },
];

pub const WINDOWS_SHORTCUTS: &[ScreenShortcut] = &[
    ScreenShortcut {
        id: "escape",
        codes: &[KeyCode::Escape],
        label_en: "Esc",
        label_zh: "Esc",
    },
    ScreenShortcut {
        id: "app-switcher",
        codes: &[KeyCode::AltLeft, KeyCode::Tab],
        label_en: "Switch window Alt+Tab",
        label_zh: "切换窗口 Alt+Tab",
    },
    ScreenShortcut {
        id: "start-menu",
        codes: &[KeyCode::MetaLeft],
        label_en: "Start menu Win",
        label_zh: "开始菜单 Win",
    },
    ScreenShortcut {
        id: "task-view",
        codes: &[KeyCode::MetaLeft, KeyCode::Tab],
        label_en: "Task view Win+Tab",
        label_zh: "任务视图 Win+Tab",
    },
    ScreenShortcut {
        id: "input-source",
        codes: &[KeyCode::MetaLeft, KeyCode::Space],
        label_en: "Input language Win+Space",
        label_zh: "切换输入法 Win+空格",
    },
    ScreenShortcut {
        id: "close-window",
        codes: &[KeyCode::AltLeft, KeyCode::F4],
        label_en: "Close window Alt+F4",
        label_zh: "关闭窗口 Alt+F4",
    },
    ScreenShortcut {
        id: "close-tab",
        codes: &[KeyCode::ControlLeft, KeyCode::F4],
        label_en: "Close tab Ctrl+F4",
        label_zh: "关闭标签页 Ctrl+F4",
    },
];

pub const LINUX_SHORTCUTS: &[ScreenShortcut] = &[
    ScreenShortcut {
        id: "escape",
        codes: &[KeyCode::Escape],
        label_en: "Esc",
        label_zh: "Esc",
    },
    ScreenShortcut {
        id: "app-switcher",
        codes: &[KeyCode::AltLeft, KeyCode::Tab],
        label_en: "Switch window Alt+Tab",
        label_zh: "切换窗口 Alt+Tab",
    },
    ScreenShortcut {
        id: "activities",
        codes: &[KeyCode::MetaLeft],
        label_en: "Activities Super",
        label_zh: "应用概览 Super",
    },
    ScreenShortcut {
        id: "input-source",
        codes: &[KeyCode::MetaLeft, KeyCode::Space],
        label_en: "Input source Super+Space",
        label_zh: "切换输入法 Super+空格",
    },
    ScreenShortcut {
        id: "close-window",
        codes: &[KeyCode::AltLeft, KeyCode::F4],
        label_en: "Close window Alt+F4",
        label_zh: "关闭窗口 Alt+F4",
    },
    ScreenShortcut {
        id: "close-tab",
        codes: &[KeyCode::ControlLeft, KeyCode::F4],
        label_en: "Close tab Ctrl+F4",
        label_zh: "关闭标签页 Ctrl+F4",
    },
];

pub fn target_shortcuts(target: TargetPlatform) -> &'static [ScreenShortcut] {
    match target {
        TargetPlatform::Macos => MAC_SHORTCUTS,
        TargetPlatform::Windows => WINDOWS_SHORTCUTS,
        TargetPlatform::Linux => LINUX_SHORTCUTS,
    }
}

/// Expand a shortcut chord into ordered press/release events (down..., up reversed).
pub fn expand_shortcut(codes: &[KeyCode]) -> Vec<(KeyCode, bool)> {
    let mut events = Vec::with_capacity(codes.len() * 2);
    for &c in codes {
        events.push((c, true));
    }
    for &c in codes.iter().rev() {
        events.push((c, false));
    }
    events
}

/// Fractional remainder state for gentle trackpad scrolling on Windows / Linux.
#[derive(Debug, Clone, Copy, Default)]
pub struct WheelCarry {
    pub vertical: f64,
    pub horizontal: f64,
}

/// Convert W3C pixel wheel deltas (`dy > 0` scrolls content down) to macOS
/// CGScrollWheel pixel deltas (`wheel1 > 0` scrolls up).
pub fn wheel_to_mac(dx: f64, dy: f64) -> (i32, i32) {
    let clamp = |v: f64| v.round().clamp(-2000.0, 2000.0) as i32;
    (clamp(-dy), clamp(-dx))
}

/// Convert W3C pixel wheel deltas to Windows `WHEEL_DELTA` units (120 per 100px notch).
pub fn wheel_to_windows(dx: f64, dy: f64, carry: &mut WheelCarry) -> (i32, i32) {
    const PER_PX: f64 = 1.2;
    const MAX: f64 = 2400.0;
    let step = |pixels: f64, rest: &mut f64| -> i32 {
        if pixels == 0.0 {
            return 0;
        }
        let carry_val = if rest.signum() == pixels.signum() {
            *rest
        } else {
            0.0
        };
        let exact = ((pixels * PER_PX + carry_val) * 1e6).round() / 1e6;
        let whole = exact.trunc().clamp(-MAX, MAX);
        *rest = if exact.abs() > MAX {
            0.0
        } else {
            ((exact - whole) * 1e6).round() / 1e6
        };
        whole as i32
    };
    (
        step(-dy, &mut carry.vertical),
        step(dx, &mut carry.horizontal),
    )
}

/// Convert W3C pixel wheel deltas to Linux X11 discrete clicks (1 click per 100px).
pub fn wheel_to_linux(dx: f64, dy: f64, carry: &mut WheelCarry) -> (i32, i32) {
    const PX_PER_NOTCH: f64 = 100.0;
    const MAX: f64 = 20.0;
    let step = |pixels: f64, rest: &mut f64| -> i32 {
        if pixels == 0.0 {
            return 0;
        }
        let carry_val = if rest.signum() == pixels.signum() {
            *rest
        } else {
            0.0
        };
        let exact = ((pixels / PX_PER_NOTCH + carry_val) * 1e6).round() / 1e6;
        let whole = exact.trunc().clamp(-MAX, MAX);
        *rest = if exact.abs() > MAX {
            0.0
        } else {
            ((exact - whole) * 1e6).round() / 1e6
        };
        whole as i32
    };
    (
        step(-dy, &mut carry.vertical),
        step(dx, &mut carry.horizontal),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_mode_swaps_ctrl_and_meta_across_os_families() {
        assert_eq!(
            KeyCode::MetaLeft.map_for_target(
                ControllerPlatform::Mac,
                TargetPlatform::Windows,
                ModifierMode::Command
            ),
            KeyCode::ControlLeft
        );
        assert_eq!(
            KeyCode::ControlLeft.map_for_target(
                ControllerPlatform::Windows,
                TargetPlatform::Macos,
                ModifierMode::Command
            ),
            KeyCode::MetaLeft
        );
        assert_eq!(
            KeyCode::MetaLeft.map_for_target(
                ControllerPlatform::Mac,
                TargetPlatform::Macos,
                ModifierMode::Command
            ),
            KeyCode::MetaLeft
        );
        assert_eq!(
            KeyCode::MetaLeft.map_for_target(
                ControllerPlatform::Mac,
                TargetPlatform::Windows,
                ModifierMode::Physical
            ),
            KeyCode::MetaLeft
        );
    }

    #[test]
    fn wheel_carry_preserves_gentle_scrolling() {
        let mut carry = WheelCarry::default();
        assert_eq!(wheel_to_linux(0.0, 40.0, &mut carry), (0, 0));
        assert_eq!(wheel_to_linux(0.0, 40.0, &mut carry), (0, 0));
        assert_eq!(wheel_to_linux(0.0, 40.0, &mut carry), (-1, 0));
    }
}
