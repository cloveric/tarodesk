//! Cross-platform bidirectional clipboard sync with FNV-1a loop guard.

use anyhow::Result;
use std::sync::Mutex;

pub fn hash_clipboard(text: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x1000_0000_01b3);
    }
    h
}

pub struct ClipboardSync {
    last_hash: Mutex<u64>,
}

impl Default for ClipboardSync {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipboardSync {
    pub fn new() -> Self {
        let initial = Self::read_raw().map(|s| hash_clipboard(&s)).unwrap_or(0);
        Self {
            last_hash: Mutex::new(initial),
        }
    }

    pub fn read_raw() -> Result<String> {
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
        if *guard == h {
            return None;
        }
        *guard = h;
        Some((text, h))
    }

    /// Apply remote clipboard text and record its hash to prevent echo loops.
    pub fn apply_remote(&self, text: &str, hash: u64) -> Result<()> {
        if text.len() > 256 * 1024 {
            anyhow::bail!("clipboard_too_large");
        }
        {
            let mut guard = self.last_hash.lock().unwrap();
            if *guard == hash {
                return Ok(());
            }
            *guard = hash;
        }
        let mut cb = arboard::Clipboard::new()?;
        cb.set_text(text.to_string())?;
        Ok(())
    }
}
