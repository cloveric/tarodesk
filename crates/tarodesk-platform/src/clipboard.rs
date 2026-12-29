//! Cross-platform bidirectional clipboard sync with FNV-1a loop guard and
//! process-wide serialization (prevents concurrent NSPasteboard / Win32 OpenClipboard
//! races across simultaneous sessions).

use anyhow::Result;
use std::sync::Mutex;

static OS_CLIPBOARD_LOCK: Mutex<()> = Mutex::new(());

pub fn hash_clipboard(text: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x1000_0000_01b3);
    }
    h
}

pub struct ClipboardSync {
    /// `None` until the first poll seeds the baseline hash (lazy so sessions
    /// with clipboard disabled never touch OS pasteboard APIs).
    last_hash: Mutex<Option<u64>>,
}

impl Default for ClipboardSync {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipboardSync {
    pub fn new() -> Self {
        Self {
            last_hash: Mutex::new(None),
        }
    }

    pub fn read_raw() -> Result<String> {
        let _lock = OS_CLIPBOARD_LOCK.lock().unwrap();
        let mut cb = arboard::Clipboard::new()?;
        Ok(cb.get_text()?)
    }

    /// Poll local OS clipboard; returns `Some((text, hash))` only when content changed.
    pub fn poll_changed(&self) -> Option<(String, u64)> {
        let text = Self::read_raw().ok()?;
        if text.is_empty() || text.len() > 256 * 1024 {
            return None;
        }
        let h = hash_clipboard(&text);
        let mut guard = self.last_hash.lock().ok()?;
        match *guard {
            None => {
                // First observation seeds baseline so connecting doesn't blast old clipboard text.
                *guard = Some(h);
                None
            }
            Some(prev) if prev == h => None,
            Some(_) => {
                *guard = Some(h);
                Some((text, h))
            }
        }
    }

    /// Apply remote clipboard text and record its hash to prevent echo loops.
    pub fn apply_remote(&self, text: &str, hash: u64) -> Result<()> {
        if text.len() > 256 * 1024 {
            anyhow::bail!("clipboard_too_large");
        }
        {
            let mut guard = self.last_hash.lock().unwrap();
            if *guard == Some(hash) {
                return Ok(());
            }
            *guard = Some(hash);
        }
        let _lock = OS_CLIPBOARD_LOCK.lock().unwrap();
        let mut cb = arboard::Clipboard::new()?;
        cb.set_text(text.to_string())?;
        Ok(())
    }
}
