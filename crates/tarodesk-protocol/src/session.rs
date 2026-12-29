//! Cryptographic device identity, session auth, renewable control leases,
//! input events, cursor shapes, file transfer, remote terminal, LAN discovery,
//! and relay rendezvous signaling messages.

use crate::geometry::DisplayInfo;
use crate::keys::{KeyCode, TargetPlatform};
use crate::quality::QualityPreset;
use crate::wire::VideoCodec;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    digest::{SHA256, digest},
    rand::SystemRandom,
    signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const CONTROL_LEASE_MS: u64 = 6_000;
pub const FRAME_FRESH_MS: u64 = 2_000;
pub const MAX_TEXT_LEN: usize = 2048;

/// Persistent Ed25519 device identity with deterministic 9-digit Device ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceIdentity {
    pub device_id: String,
    pub display_name: String,
    /// URL-safe base64 Ed25519 public key (32 bytes).
    pub public_key_b64: String,
    /// Colon-separated SHA-256 fingerprint of the public key (first 16 bytes for short display).
    pub fingerprint: String,
}

impl DeviceIdentity {
    /// Generate a fresh Ed25519 PKCS#8 keypair and derive its deterministic
    /// 9-digit Device ID (`XXX XXX XXX` format).
    pub fn generate(display_name: impl Into<String>) -> anyhow::Result<(Self, Vec<u8>)> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| anyhow::anyhow!("ed25519_keygen_failed"))?;
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| anyhow::anyhow!("ed25519_parse_failed"))?;
        let identity = Self::from_public_key(keypair.public_key().as_ref(), display_name);
        Ok((identity, pkcs8.as_ref().to_vec()))
    }

    pub fn from_pkcs8(pkcs8: &[u8], display_name: impl Into<String>) -> anyhow::Result<Self> {
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8)
            .map_err(|_| anyhow::anyhow!("ed25519_parse_failed"))?;
        Ok(Self::from_public_key(
            keypair.public_key().as_ref(),
            display_name,
        ))
    }

    pub fn from_public_key(pub_bytes: &[u8], display_name: impl Into<String>) -> Self {
        let hash = digest(&SHA256, pub_bytes);
        let bytes = hash.as_ref();
        // Deterministic 9-digit numeric ID (100_000_000..=999_999_999)
        let num = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
        let id_num = 100_000_000 + (num % 900_000_000);
        let device_id = format!("{:09}", id_num);
        let fingerprint = bytes[..16]
            .iter()
            .map(|b| format!("{:02X}", b))
            .collect::<Vec<_>>()
            .join(":");
        Self {
            device_id,
            display_name: display_name.into(),
            public_key_b64: URL_SAFE_NO_PAD.encode(pub_bytes),
            fingerprint,
        }
    }

    pub fn formatted_id(&self) -> String {
        if self.device_id.len() == 9 {
            format!(
                "{} {} {}",
                &self.device_id[0..3],
                &self.device_id[3..6],
                &self.device_id[6..9]
            )
        } else {
            self.device_id.clone()
        }
    }
}

pub fn sign_ed25519(pkcs8: &[u8], message: &[u8]) -> anyhow::Result<String> {
    let keypair =
        Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| anyhow::anyhow!("ed25519_parse_failed"))?;
    Ok(URL_SAFE_NO_PAD.encode(keypair.sign(message).as_ref()))
}

pub fn verify_ed25519(public_key_b64: &str, message: &[u8], signature_b64: &str) -> bool {
    let Ok(pk) = URL_SAFE_NO_PAD.decode(public_key_b64) else {
        return false;
    };
    let Ok(sig) = URL_SAFE_NO_PAD.decode(signature_b64) else {
        return false;
    };
    UnparsedPublicKey::new(&ED25519, pk)
        .verify(message, &sig)
        .is_ok()
}

/// Deterministically derive the 9-digit numeric Device ID from a base64url-encoded
/// 32-byte Ed25519 public key. Used by both peers and `tarodesk-relay` to prevent
/// Device ID spoofing / hijacking.
pub fn derive_device_id(public_key_b64: &str) -> anyhow::Result<String> {
    let pub_bytes = URL_SAFE_NO_PAD
        .decode(public_key_b64)
        .map_err(|_| anyhow::anyhow!("invalid_public_key_b64"))?;
    anyhow::ensure!(pub_bytes.len() == 32, "invalid_ed25519_key_len");
    let hash = digest(&SHA256, &pub_bytes);
    let bytes = hash.as_ref();
    let num = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
    let id_num = 100_000_000 + (num % 900_000_000);
    Ok(format!("{:09}", id_num))
}

/// Deterministic cryptographic authentication transcript bound to BOTH peers'
/// Ed25519 public keys, the current TLS 1.3 connection's exported keying
/// material (`tarodesk-auth/v2`), both fresh nonces, the requested session
/// mode, and `request_trust`. Prevents replay, cross-host forwarding, and
/// ViewOnly -> Control mode tampering.
#[allow(clippy::too_many_arguments)]
pub fn auth_transcript(
    role: &str,
    host_public_key_b64: &str,
    controller_public_key_b64: &str,
    tls_binding: &[u8],
    host_nonce: &str,
    controller_nonce: &str,
    mode: SessionMode,
    request_trust: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"tarodesk-auth/v2|");
    out.extend_from_slice(role.as_bytes());
    out.push(b'|');
    out.extend_from_slice(host_public_key_b64.as_bytes());
    out.push(b'|');
    out.extend_from_slice(controller_public_key_b64.as_bytes());
    out.push(b'|');
    out.extend_from_slice(URL_SAFE_NO_PAD.encode(tls_binding).as_bytes());
    out.push(b'|');
    out.extend_from_slice(host_nonce.as_bytes());
    out.push(b'|');
    out.extend_from_slice(controller_nonce.as_bytes());
    out.push(b'|');
    let mode_tag = match mode {
        SessionMode::Control => "control",
        SessionMode::ViewOnly => "view_only",
        SessionMode::FilesOnly => "files_only",
        SessionMode::Terminal => "terminal",
    };
    out.extend_from_slice(mode_tag.as_bytes());
    out.push(b'|');
    out.push(if request_trust { b'1' } else { b'0' });
    out
}

/// Format a user-supplied device ID by stripping spaces and dashes.
pub fn normalize_device_id(raw: &str) -> String {
    raw.chars().filter(|c| c.is_ascii_digit()).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AccessPermission {
    #[default]
    None,
    ViewOnly,
    FilesOnly,
    Control,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SessionMode {
    #[default]
    Control,
    ViewOnly,
    FilesOnly,
    Terminal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    /// Pair via rotating 6-digit access code or permanent password.
    #[default]
    AccessCode,
    /// Ask the local user on the host for interactive approval.
    InteractiveApproval,
    /// Authenticate via previously pinned trusted Ed25519 identity.
    TrustedDevice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CursorShape {
    #[default]
    Default,
    Text,
    Pointer,
    Crosshair,
    Move,
    EwResize,
    NsResize,
    NwseResize,
    NeswResize,
    Wait,
    Progress,
    NotAllowed,
    Grab,
    Grabbing,
    None,
    Embedded,
}

impl CursorShape {
    pub fn from_str_name(s: &str) -> Self {
        match s {
            "default" => Self::Default,
            "text" => Self::Text,
            "pointer" => Self::Pointer,
            "crosshair" => Self::Crosshair,
            "move" => Self::Move,
            "ew-resize" => Self::EwResize,
            "ns-resize" => Self::NsResize,
            "nwse-resize" => Self::NwseResize,
            "nesw-resize" => Self::NeswResize,
            "wait" => Self::Wait,
            "progress" => Self::Progress,
            "not-allowed" => Self::NotAllowed,
            "grab" => Self::Grab,
            "grabbing" => Self::Grabbing,
            "none" => Self::None,
            "embedded" => Self::Embedded,
            _ => Self::Default,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlLease {
    pub lease_id: String,
    pub expires_at_ms: u64,
    pub challenge: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostCapabilities {
    pub protocol_version: u16,
    pub device_id: String,
    pub host_name: String,
    pub platform: TargetPlatform,
    pub displays: Vec<DisplayInfo>,
    pub supported_codecs: Vec<VideoCodec>,
    pub audio_supported: bool,
    pub file_transfer_supported: bool,
    pub terminal_supported: bool,
    pub privacy_mode_supported: bool,
    pub locked: bool,
    pub server_time_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButton {
    Left,
    Middle,
    Right,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InputEvent {
    MouseMove {
        nx: f64,
        ny: f64,
    },
    MouseButton {
        nx: f64,
        ny: f64,
        button: MouseButton,
        down: bool,
        clicks: u8,
    },
    MouseWheel {
        nx: f64,
        ny: f64,
        dx: f64,
        dy: f64,
    },
    Key {
        code: KeyCode,
        down: bool,
        repeat: bool,
    },
    Text {
        text: String,
    },
    Shortcut {
        codes: Vec<KeyCode>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FileOp {
    List {
        path: Option<String>,
    },
    Mkdir {
        path: String,
    },
    Delete {
        path: String,
    },
    DownloadRequest {
        transfer_id: Uuid,
        path: String,
    },
    UploadStart {
        transfer_id: Uuid,
        path: String,
        total_bytes: u64,
    },
    Chunk {
        transfer_id: Uuid,
        offset: u64,
        data_b64: String,
        eof: bool,
    },
    Cancel {
        transfer_id: Uuid,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TerminalOp {
    Open {
        term_id: Uuid,
        cols: u16,
        rows: u16,
        shell: Option<String>,
    },
    Input {
        term_id: Uuid,
        data_b64: String,
    },
    Resize {
        term_id: Uuid,
        cols: u16,
        rows: u16,
    },
    Close {
        term_id: Uuid,
    },
}

/// Messages sent from Controller -> Host over the reliable QUIC control stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    Hello {
        protocol_version: u16,
        controller: DeviceIdentity,
        mode: SessionMode,
        auth_mode: AuthMode,
        access_code: Option<String>,
        nonce: String,
        signature: String,
        #[serde(default)]
        supported_codecs: Vec<VideoCodec>,
        preferred_codec: Option<VideoCodec>,
        quality: QualityPreset,
        max_fps: u32,
        flight_capacity: u32,
        adaptive_resolution: bool,
        request_trust: bool,
    },
    SelectDisplay {
        display_id: String,
    },
    SetQuality {
        quality: QualityPreset,
        codec: Option<VideoCodec>,
        max_fps: u32,
        adaptive_resolution: bool,
    },
    RequestControl {
        frame_sequence: u32,
    },
    RenewControl {
        lease_id: String,
        frame_sequence: u32,
        challenge: String,
    },
    ReleaseControl,
    Input {
        lease_id: String,
        sequence: u32,
        frame_sequence: u32,
        event: InputEvent,
    },
    FrameAck {
        #[serde(default)]
        stream_generation: u32,
        frame_sequence: u32,
        held_ms: Option<u64>,
    },
    RequestKeyframe,
    SetAudio {
        enabled: bool,
    },
    SetPrivacyMode {
        enabled: bool,
    },
    LockHostScreen,
    ClipboardText {
        text: String,
        hash: u64,
    },
    File(FileOp),
    Terminal(TerminalOp),
    Ping {
        client_ms: u64,
    },
    Disconnect,
}

/// Events sent from Host -> Controller over the reliable QUIC control stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostEvent {
    /// Sent immediately by Host upon transport open to anchor mutual Ed25519
    /// authentication to THIS exact TLS 1.3 connection and host identity.
    ServerChallenge {
        protocol_version: u16,
        host_device_id: String,
        host_public_key_b64: String,
        host_nonce: String,
    },
    Welcome {
        session_id: Uuid,
        capabilities: HostCapabilities,
        granted_permission: AccessPermission,
        active_display_id: String,
        active_codec: VideoCodec,
        quality: QualityPreset,
        encoder_impl: String,
        #[serde(default)]
        host_signature: String,
    },
    AuthPending {
        message: String,
        timeout_secs: u32,
    },
    AuthDenied {
        reason: String,
    },
    StreamInfo {
        stream_generation: u32,
        geometry_revision: u32,
        display_id: String,
        codec: VideoCodec,
        width: u32,
        height: u32,
        encoder_impl: String,
    },
    DisplaysUpdated {
        displays: Vec<DisplayInfo>,
        active_display_id: String,
    },
    ControlGranted {
        lease: ControlLease,
    },
    ControlRevoked {
        reason: String,
    },
    CursorUpdate {
        shape: CursorShape,
    },
    ClipboardText {
        text: String,
        hash: u64,
    },
    AudioState {
        active: bool,
        reason: Option<String>,
    },
    PrivacyState {
        active: bool,
    },
    FileList {
        path: String,
        entries: Vec<FileEntry>,
    },
    FileChunk {
        transfer_id: Uuid,
        offset: u64,
        total_bytes: u64,
        data_b64: String,
        eof: bool,
    },
    FileAck {
        transfer_id: Uuid,
        ok: bool,
        message: Option<String>,
    },
    TerminalOutput {
        term_id: Uuid,
        data_b64: String,
    },
    TerminalExited {
        term_id: Uuid,
        code: Option<i32>,
    },
    Pong {
        client_ms: u64,
        server_ms: u64,
    },
    Notice {
        code: String,
        message: String,
    },
    SessionEnded {
        reason: String,
    },
}

/// UDP broadcast/multicast beacon for zero-config LAN device discovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryBeacon {
    pub magic: String,
    pub protocol_version: u16,
    pub device_id: String,
    pub host_name: String,
    pub platform: TargetPlatform,
    pub quic_port: u16,
    pub fingerprint: String,
    pub hosting: bool,
    pub display_count: usize,
}

impl DiscoveryBeacon {
    pub const MAGIC: &'static str = "tarodesk-lan-v1";
}

/// Relay rendezvous control messages between Host/Controller and `tarodesk-relay`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RelayMessage {
    /// Host registers its 9-digit Device ID on the self-hosted relay.
    RegisterHost {
        device_id: String,
        public_key_b64: String,
        host_name: String,
        platform: TargetPlatform,
        local_addrs: Vec<String>,
        timestamp_ms: u64,
        signature: String,
    },
    RegisterAck {
        ok: bool,
        observed_addr: String,
        reason: Option<String>,
    },
    /// Controller requests a rendezvous/relay bridge to `target_device_id`.
    ConnectRequest {
        target_device_id: String,
        controller_device_id: String,
        session_token: String,
    },
    /// Relay tells Host to open a data tunnel for `session_token`.
    IncomingBridge {
        session_token: String,
        controller_device_id: String,
        controller_addr: String,
    },
    /// Host or Controller attaches a raw TCP/TLS byte stream to a paired bridge.
    AttachBridge {
        session_token: String,
        role: String,
    },
    BridgeReady {
        session_token: String,
        host_addrs: Vec<String>,
    },
    BridgeError {
        reason: String,
    },
    Ping,
    Pong,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_generation_and_ed25519_signing() {
        let (id, pkcs8) = DeviceIdentity::generate("MacBook Pro").unwrap();
        assert_eq!(id.device_id.len(), 9);
        assert!(id.device_id.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(id.formatted_id().len(), 11);

        let sig = sign_ed25519(&pkcs8, b"hello tarodesk").unwrap();
        assert!(verify_ed25519(&id.public_key_b64, b"hello tarodesk", &sig));
        assert!(!verify_ed25519(&id.public_key_b64, b"tampered", &sig));

        let id2 = DeviceIdentity::from_pkcs8(&pkcs8, "MacBook Pro").unwrap();
        assert_eq!(id.device_id, id2.device_id);
        assert_eq!(id.fingerprint, id2.fingerprint);
    }

    #[test]
    fn control_message_json_roundtrip() {
        let msg = ControlMessage::Input {
            lease_id: "lease-1".into(),
            sequence: 10,
            frame_sequence: 5,
            event: InputEvent::Key {
                code: KeyCode::KeyA,
                down: true,
                repeat: false,
            },
        };
        let encoded = serde_json::to_string(&msg).unwrap();
        let decoded: ControlMessage = serde_json::from_str(&encoded).unwrap();
        assert!(matches!(
            decoded,
            ControlMessage::Input { sequence: 10, .. }
        ));
    }
}
