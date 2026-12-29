//! Append-only crash-recovery journal for held keys and mouse buttons.
//!
//! Ported directly from TaroBird's `client/electron/screen-held-journal.mjs`.
//! Records `+key <code_dec>` / `+button <name>` BEFORE pressing and `-key` / `-button`
//! AFTER releasing so an unclean crash never leaves stuck modifier keys or buttons.

use anyhow::{Result, bail};
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const HEADER_PREFIX: &str = "tarodesk-held 1 ";
const COMPACT_BYTES: usize = 64 * 1024;
const MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalRead {
    Missing,
    Valid {
        login: String,
        keys: Vec<u16>,
        buttons: Vec<String>,
    },
    Corrupt {
        login: Option<String>,
    },
}

pub struct HeldJournal {
    path: PathBuf,
    login: String,
    file: Option<File>,
    bytes_written: usize,
    keys: BTreeSet<u16>,
    buttons: BTreeSet<String>,
    broken: bool,
}

impl HeldJournal {
    pub fn new(path: impl Into<PathBuf>, login: impl Into<String>) -> Self {
        let raw_login = login.into();
        let safe_login = if !raw_login.is_empty()
            && raw_login.len() <= 128
            && raw_login
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            raw_login
        } else {
            "unknown".into()
        };
        Self {
            path: path.into(),
            login: safe_login,
            file: None,
            bytes_written: 0,
            keys: BTreeSet::new(),
            buttons: BTreeSet::new(),
            broken: false,
        }
    }

    pub fn held_count(&self) -> usize {
        self.keys.len() + self.buttons.len()
    }

    fn append(&mut self, line: &str) -> Result<()> {
        if self.broken {
            bail!("screen_held_record_failed");
        }
        let mut payload = String::new();
        if self.file.is_none() {
            if let Some(parent) = self.path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&self.path)
                .map_err(|_| {
                    self.broken = true;
                    anyhow::anyhow!("screen_held_record_failed")
                })?;
            self.file = Some(f);
            payload.push_str(HEADER_PREFIX);
            payload.push_str(&self.login);
            payload.push('\n');
        }
        payload.push_str(line);
        if let Some(f) = &mut self.file {
            if f.write_all(payload.as_bytes()).is_err() {
                self.broken = true;
                bail!("screen_held_record_failed");
            }
            self.bytes_written += payload.len();
        }
        Ok(())
    }

    pub fn add_key(&mut self, code: u16) -> Result<()> {
        if code == 0 || code > 0x17f {
            bail!("screen_held_record_failed");
        }
        if self.keys.contains(&code) {
            return Ok(());
        }
        self.append(&format!("+key {code}\n"))?;
        self.keys.insert(code);
        Ok(())
    }

    pub fn remove_key(&mut self, code: u16) -> Result<()> {
        if !self.keys.contains(&code) {
            return Ok(());
        }
        self.append(&format!("-key {code}\n"))?;
        self.keys.remove(&code);
        if self.held_count() == 0 && self.bytes_written > COMPACT_BYTES {
            self.clear()?;
        }
        Ok(())
    }

    pub fn add_button(&mut self, button: &str) -> Result<()> {
        if !matches!(button, "left" | "right" | "other") {
            bail!("screen_held_record_failed");
        }
        if self.buttons.contains(button) {
            return Ok(());
        }
        self.append(&format!("+button {button}\n"))?;
        self.buttons.insert(button.to_string());
        Ok(())
    }

    pub fn remove_button(&mut self, button: &str) -> Result<()> {
        if !self.buttons.contains(button) {
            return Ok(());
        }
        self.append(&format!("-button {button}\n"))?;
        self.buttons.remove(button);
        if self.held_count() == 0 && self.bytes_written > COMPACT_BYTES {
            self.clear()?;
        }
        Ok(())
    }

    pub fn clear(&mut self) -> Result<()> {
        self.file = None;
        if self.path.exists() {
            std::fs::remove_file(&self.path)?;
        }
        self.keys.clear();
        self.buttons.clear();
        self.bytes_written = 0;
        self.broken = false;
        Ok(())
    }
}

pub fn read_held_journal(path: &Path) -> Result<JournalRead> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(JournalRead::Missing),
        Err(e) => return Err(e.into()),
    };
    if text.len() > MAX_BYTES {
        return Ok(JournalRead::Corrupt { login: None });
    }
    let Some(end) = text.rfind('\n') else {
        return Ok(
            if HEADER_PREFIX.starts_with(&text) || text.starts_with(HEADER_PREFIX) {
                JournalRead::Valid {
                    login: String::new(),
                    keys: vec![],
                    buttons: vec![],
                }
            } else {
                JournalRead::Corrupt { login: None }
            },
        );
    };
    let mut lines = text[..end].split('\n');
    let Some(first) = lines.next() else {
        return Ok(JournalRead::Corrupt { login: None });
    };
    let Some(login) = first.strip_prefix(HEADER_PREFIX) else {
        return Ok(JournalRead::Corrupt { login: None });
    };
    if login.is_empty()
        || login.len() > 128
        || !login
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Ok(JournalRead::Corrupt { login: None });
    }
    let mut keys = BTreeSet::new();
    let mut buttons = BTreeSet::new();
    for line in lines {
        let mut parts = line.split(' ');
        let Some(op) = parts.next() else {
            return Ok(JournalRead::Corrupt {
                login: Some(login.into()),
            });
        };
        let Some(val) = parts.next() else {
            return Ok(JournalRead::Corrupt {
                login: Some(login.into()),
            });
        };
        if parts.next().is_some() {
            return Ok(JournalRead::Corrupt {
                login: Some(login.into()),
            });
        }
        match op {
            "+key" => {
                let Ok(code) = val.parse::<u16>() else {
                    return Ok(JournalRead::Corrupt {
                        login: Some(login.into()),
                    });
                };
                keys.insert(code);
            }
            "-key" => {
                let Ok(code) = val.parse::<u16>() else {
                    return Ok(JournalRead::Corrupt {
                        login: Some(login.into()),
                    });
                };
                keys.remove(&code);
            }
            "+button" if matches!(val, "left" | "right" | "other") => {
                buttons.insert(val.to_string());
            }
            "-button" if matches!(val, "left" | "right" | "other") => {
                buttons.remove(val);
            }
            _ => {
                return Ok(JournalRead::Corrupt {
                    login: Some(login.into()),
                });
            }
        }
    }
    Ok(JournalRead::Valid {
        login: login.into(),
        keys: keys.into_iter().collect(),
        buttons: buttons.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_tracks_unreleased_inputs_across_crash() {
        let dir = std::env::temp_dir().join(format!("tarodesk-journal-{}", std::process::id()));
        let path = dir.join("held.log");
        let _ = std::fs::remove_file(&path);
        {
            let mut j = HeldJournal::new(&path, "sess-1");
            j.add_key(29).unwrap();
            j.add_key(30).unwrap();
            j.remove_key(30).unwrap();
            j.add_button("left").unwrap();
            // Simulate crash without calling clear()
        }
        let read = read_held_journal(&path).unwrap();
        assert_eq!(
            read,
            JournalRead::Valid {
                login: "sess-1".into(),
                keys: vec![29],
                buttons: vec!["left".into()],
            }
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }
}
