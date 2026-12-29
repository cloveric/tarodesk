//! TaroDesk transport layer: QUIC (TLS 1.3 + BBR), End-to-End TLS 1.3 relayed
//! stream transport, native `cloveric/tarobird-relay` mTLS client tunnel,
//! `tarodesk-relay` rendezvous & bridge client, LAN auto-discovery, Tailscale
//! detection, and real network diagnostics (`doctor`).

pub mod cert;
pub mod discovery;
pub mod doctor;
pub mod quic;
pub mod relay_client;
pub mod session_transport;
pub mod tarobird_relay;
pub mod turn_quic;

pub use cert::{TlsIdentity, cert_sha256_fingerprint};
pub use discovery::{DiscoveredPeer, LanDiscovery, LocalNetworkInfo, detect_local_network};
pub use doctor::{DiagnosticCheck, DiagnosticReport, run_diagnostics};
pub use quic::{
    QuicClient, QuicServer, read_binary_frame, read_json_frame, write_binary_frame,
    write_json_frame,
};
pub use relay_client::{
    IncomingBridgeRequest, RelayBridgeOffer, RelayRegistration, attach_relay_bridge,
    connect_via_relay, register_host_on_relay,
};
pub use session_transport::{
    ControlReceiver, ControlSender, MediaPacket, MediaReceiver, MediaSender, SessionCloser,
    SessionTransport, accept_e2e_tls, build_e2e_tls_acceptor, connect_e2e_tls,
};
pub use tarobird_relay::{
    IncomingTaroBirdConnection, ScreenUdpLease, ScreenUdpPeerCreds, TAROBIRD_CONTROL_ALPNS,
    TAROBIRD_DATA_ALPN, TAROBIRD_POOL_ALPN, TaroBirdRelayConfig, TaroBirdRelayStatus,
    TaroBirdRelayTunnel, pem_cert_fingerprint256,
};
pub use turn_quic::{TURN_CHANNEL_NUM, TURN_QUIC_MAX_MTU, TurnUdpSocket};
