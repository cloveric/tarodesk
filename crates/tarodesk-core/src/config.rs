//! Persistent TOML configuration, Ed25519 identity store, saved address book,
//! trusted device grants, and connection audit log.

use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use directories::ProjectDirs;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tarodesk_platform::now_unix_ms;
use tarodesk_protocol::{
    AccessPermission, DEFAULT_HOST_PORT, DeviceIdentity, ModifierMode, QualityPreset,
    TargetPlatform, VideoCodec,
};
use tarodesk_transport::TaroBirdRelayConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    #[default]
    Auto,
    En,
    ZhCn,
}

impl Language {
    pub fn is_zh(self) -> bool {
        match self {
            Self::ZhCn => true,
            Self::En => false,
            Self::Auto => std::env::var("LANG")
                .or_else(|_| std::env::var("LC_ALL"))
                .map(|l| l.to_ascii_lowercase().starts_with("zh"))
                .unwrap_or(false),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AccessCodeRotation {
    Manual,
    #[default]
    AfterSession,
    Every24h,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LocalTakeoverMode {
    /// TaroBird default: local physical mouse/keyboard immediately revokes remote control lease.
    #[default]
    Immediate,
    Pause3s,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CodecPreference {
    #[default]
    Auto,
    TileLz4,
    H264,
}

impl CodecPreference {
    pub fn to_wire(self) -> Option<VideoCodec> {
        match self {
            Self::Auto => None,
            Self::TileLz4 => Some(VideoCodec::TileLz4),
            Self::H264 => Some(VideoCodec::H264),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    #[default]
    Auto,
    DirectOnly,
    RelayOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedDevice {
    pub device_id: String,
    pub name: String,
    pub public_key_b64: String,
    pub fingerprint: String,
    pub permission: AccessPermission,
    pub added_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedDevice {
    pub id: String,
    pub name: String,
    /// `ip:port` or 9-digit Device ID.
    pub target: String,
    pub device_id: Option<String>,
    pub platform: TargetPlatform,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub last_connected_ms: u64,
    pub preferred_quality: QualityPreset,
    pub access_code: Option<String>,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp_ms: u64,
    pub event: String,
    pub peer_name: String,
    pub peer_id: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecuritySettings {
    pub host_enabled: bool,
    pub ask_before_allowing: bool,
    pub allow_unattended: bool,
    pub permanent_password: String,
    pub access_code_rotation: AccessCodeRotation,
    pub allow_control: bool,
    pub allow_file_transfer: bool,
    pub allow_clipboard: bool,
    pub allow_audio: bool,
    pub allow_terminal: bool,
    pub local_takeover_mode: LocalTakeoverMode,
    pub lock_on_disconnect: bool,
    pub privacy_mode_default: bool,
    pub mcp_enabled: bool,
    pub trusted_devices: Vec<TrustedDevice>,
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            host_enabled: true,
            ask_before_allowing: false,
            allow_unattended: false,
            permanent_password: String::new(),
            access_code_rotation: AccessCodeRotation::AfterSession,
            allow_control: true,
            allow_file_transfer: true,
            allow_clipboard: true,
            allow_audio: false,
            allow_terminal: false,
            local_takeover_mode: LocalTakeoverMode::Immediate,
            lock_on_disconnect: false,
            privacy_mode_default: false,
            mcp_enabled: false,
            trusted_devices: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DisplaySettings {
    pub default_quality: QualityPreset,
    pub preferred_codec: CodecPreference,
    pub max_fps: u32,
    pub adaptive_resolution: bool,
    pub modifier_mode: ModifierMode,
    pub fullscreen_shortcuts: bool,
    pub show_hud_by_default: bool,
    pub sync_cursor_shape: bool,
}

impl Default for DisplaySettings {
    fn default() -> Self {
        Self {
            default_quality: QualityPreset::Balanced,
            preferred_codec: CodecPreference::Auto,
            max_fps: 60,
            adaptive_resolution: true,
            modifier_mode: ModifierMode::Command,
            fullscreen_shortcuts: true,
            show_hud_by_default: true,
            sync_cursor_shape: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkSettings {
    pub listen_port: u16,
    pub lan_discovery: bool,
    pub transport_mode: TransportMode,
    /// Optional `tarodesk-relay` zero-config rendezvous & bridge address (`host:7443`).
    pub relay_server: String,
    pub relay_cert_fingerprint: String,
    /// Native `cloveric/tarobird-relay` mTLS reverse tunnel configuration.
    pub tarobird_relay: TaroBirdRelayConfig,
}

impl Default for NetworkSettings {
    fn default() -> Self {
        Self {
            listen_port: DEFAULT_HOST_PORT,
            lan_discovery: true,
            transport_mode: TransportMode::Auto,
            relay_server: String::new(),
            relay_cert_fingerprint: String::new(),
            tarobird_relay: TaroBirdRelayConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub device_name: String,
    pub language: Language,
    pub theme: ThemeMode,
    pub start_host_on_launch: bool,
    pub minimize_to_tray: bool,
    pub identity_pkcs8_b64: String,
    pub security: SecuritySettings,
    pub display: DisplaySettings,
    pub network: NetworkSettings,
    pub saved_devices: Vec<SavedDevice>,
    pub audit_log: Vec<AuditEntry>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            device_name: default_hostname(),
            language: Language::Auto,
            theme: ThemeMode::Dark,
            start_host_on_launch: true,
            minimize_to_tray: false,
            identity_pkcs8_b64: String::new(),
            security: SecuritySettings::default(),
            display: DisplaySettings::default(),
            network: NetworkSettings::default(),
            saved_devices: Vec::new(),
            audit_log: Vec::new(),
        }
    }
}

fn default_hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().trim_end_matches(".local").to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| format!("TaroDesk-{}", TargetPlatform::current().display_name()))
}

pub fn generate_access_code() -> String {
    let mut bytes = [0u8; 4];
    let _ = SystemRandom::new().fill(&mut bytes);
    let num = u32::from_be_bytes(bytes) % 900_000 + 100_000;
    format!("{:06}", num)
}

pub struct ConfigStore {
    path: PathBuf,
    pub config: AppConfig,
    pub identity: DeviceIdentity,
    pub pkcs8: Vec<u8>,
}

impl ConfigStore {
    pub fn default_path() -> PathBuf {
        ProjectDirs::from("io", "cloveric", "TaroDesk")
            .map(|d| d.config_dir().join("config.toml"))
            .unwrap_or_else(|| PathBuf::from("tarodesk-config.toml"))
    }

    pub fn load_default() -> Result<Self> {
        Self::load_from(Self::default_path())
    }

    pub fn load_from(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut config = if path.exists() {
            let text = std::fs::read_to_string(&path)?;
            match toml::from_str::<AppConfig>(&text) {
                Ok(parsed) => parsed,
                Err(err) => {
                    // Never silently overwrite a corrupt config (and its Ed25519 identity key):
                    // preserve a timestamped backup copy first.
                    let backup = path.with_extension(format!("toml.corrupt-{}", now_unix_ms()));
                    let _ = std::fs::copy(&path, &backup);
                    tracing::warn!(
                        "Failed to parse config at {} ({err}); backed up to {}",
                        path.display(),
                        backup.display()
                    );
                    AppConfig::default()
                }
            }
        } else {
            AppConfig::default()
        };

        let (identity, pkcs8, needs_save) = if !config.identity_pkcs8_b64.is_empty() {
            if let Ok(raw) = STANDARD.decode(&config.identity_pkcs8_b64) {
                if let Ok(id) = DeviceIdentity::from_pkcs8(&raw, &config.device_name) {
                    (id, raw, false)
                } else {
                    let (id, raw) = DeviceIdentity::generate(&config.device_name)?;
                    config.identity_pkcs8_b64 = STANDARD.encode(&raw);
                    (id, raw, true)
                }
            } else {
                let (id, raw) = DeviceIdentity::generate(&config.device_name)?;
                config.identity_pkcs8_b64 = STANDARD.encode(&raw);
                (id, raw, true)
            }
        } else {
            let (id, raw) = DeviceIdentity::generate(&config.device_name)?;
            config.identity_pkcs8_b64 = STANDARD.encode(&raw);
            (id, raw, true)
        };

        let store = Self {
            path,
            config,
            identity,
            pkcs8,
        };
        if needs_save {
            let _ = store.save();
        }
        Ok(store)
    }

    pub fn save(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = toml::to_string_pretty(&self.config)?;
        let tmp_name = format!(
            ".{}.tmp-{}-{}",
            self.path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("config.toml"),
            std::process::id(),
            now_unix_ms()
        );
        let tmp_path = self.path.with_file_name(tmp_name);
        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.create(true).write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn push_audit(&mut self, event: &str, peer_name: &str, peer_id: &str, detail: &str) {
        self.config.audit_log.insert(
            0,
            AuditEntry {
                timestamp_ms: now_unix_ms(),
                event: event.to_string(),
                peer_name: peer_name.to_string(),
                peer_id: peer_id.to_string(),
                detail: detail.to_string(),
            },
        );
        self.config.audit_log.truncate(100);
        let _ = self.save();
    }

    pub fn upsert_saved_device(&mut self, device: SavedDevice) {
        if let Some(existing) = self.config.saved_devices.iter_mut().find(|d| {
            d.target == device.target || (d.device_id.is_some() && d.device_id == device.device_id)
        }) {
            existing.name = device.name;
            existing.target = device.target;
            existing.platform = device.platform;
            existing.last_connected_ms = device.last_connected_ms;
            if device.device_id.is_some() {
                existing.device_id = device.device_id;
            }
        } else {
            self.config.saved_devices.insert(0, device);
        }
        let _ = self.save();
    }
}
