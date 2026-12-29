//! Library surface of `tarodesk-relay`, exposing both:
//! - `rendezvous`: Zero-config 9-digit Device ID rendezvous & encrypted bridge.
//! - `tarobird_compat`: Native `cloveric/tarobird-relay` (`relay.json`) mTLS +
//!   TLS SNI passthrough + standby pool server.
//! - `screen_udp` & `stun`: RFC 5389 STUN / UDP screen relay primitives.

pub mod rendezvous;
pub mod screen_udp;
pub mod stun;
pub mod tarobird_compat;
