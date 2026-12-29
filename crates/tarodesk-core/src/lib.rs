//! TaroDesk core application engine: persistent configuration & identity,
//! Host daemon service, multi-session Controller & Screen Wall orchestrator.

pub mod config;
pub mod controller;
pub mod host;

pub use config::{
    AccessCodeRotation, AppConfig, AuditEntry, CodecPreference, ConfigStore, DisplaySettings,
    Language, LocalTakeoverMode, NetworkSettings, SavedDevice, SecuritySettings, ThemeMode,
    TransportMode, TrustedDevice,
};
pub use controller::{
    ConnectOptions, FileTransferProgress, RemoteSession, SessionStateKind, SessionViewState,
};
pub use host::{ActiveHostSession, ApprovalDecision, HostService, HostSnapshot, PendingApproval};
