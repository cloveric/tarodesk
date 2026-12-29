//! TaroDesk core protocol library.
//!
//! Extracted and evolved in pure Rust from TaroBird's remote screen protocol,
//! quality profiles, cross-platform key/scroll model, geometry mapping,
//! credit/pacing controller, telemetry tracker, and lease-based access control.

pub mod geometry;
pub mod keys;
pub mod metrics;
pub mod pacing;
pub mod quality;
pub mod session;
pub mod wire;

pub use geometry::{DisplayInfo, PhysicalRect, Size2D};
pub use keys::{
    ControllerPlatform, KeyCode, ModifierMode, ScreenShortcut, TargetPlatform, WheelCarry,
};
pub use metrics::{MetricsTracker, PerformanceSnapshot, RouteKind};
pub use pacing::{FlightController, TokenBucket};
pub use quality::{BitrateBudget, LanGuardReport, LanGuardState, QualityPreset, QualityProfile};
pub use session::{
    AccessPermission, AuthMode, ControlLease, ControlMessage, CursorShape, DeviceIdentity,
    DiscoveryBeacon, FileEntry, FileOp, HostCapabilities, HostEvent, InputEvent, RelayMessage,
    SessionMode, TerminalOp,
};
pub use wire::{AudioFrameHeader, SCREEN_HEADER_BYTES, ScreenFrameHeader, VideoCodec};

/// Current TaroDesk wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Default UDP/QUIC port for direct LAN / Tailscale connections.
pub const DEFAULT_HOST_PORT: u16 = 47820;

/// Default UDP port for LAN zero-config discovery beacons.
pub const DEFAULT_DISCOVERY_PORT: u16 = 47821;

/// Default QUIC ALPN identifier for TaroDesk direct & relayed sessions.
pub const ALPN_TARODESK: &[u8] = b"tarodesk/1";

/// Default QUIC ALPN identifier for TaroDesk relay rendezvous control.
pub const ALPN_RELAY_CONTROL: &[u8] = b"tarodesk-relay/1";
