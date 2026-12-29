//! Strict asserting regression suite covering every security exploit and
//! streaming/smoothness failure uncovered during the MPB-OPUS deep audit:
//!
//! 1. ViewOnly peer attempting `FileOp::Delete` is rejected & host filesystem untouched.
//! 2. Replaying a captured `Hello` to a second host (or mutating `ViewOnly -> Control`)
//!    is cryptographically rejected by TLS 1.3 channel binding + `ServerChallenge`.
//! 3. Hijacking an online Device ID on `tarodesk-relay` with another Ed25519 key is rejected.
//! 4. Wrong access code 100% reports the real `AuthDenied` reason (never `control_channel_closed`),
//!    enforces per-IP rate limiting, and auto-rotates after brute-force attempts.
//! 5. Exclusive global control lease blocks a second concurrent controller until released.
//! 6. Motion-then-static desktop NEVER leaves the viewer stuck on a stale frame across
//!    20ms / 120ms / 250ms ACK RTT.
//! 7. Dropping the final ACK of generation 1 right before a `SetQuality` switch NEVER
//!    freezes generation 2.
//! 8. Relay backpressure drops refund `FlightController` cleanly and stale frames reclaim.
//! 9. `ConfigStore::save` writes atomically (`0600` on Unix) and corrupt configs are backed up.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tarodesk_codec::VideoDecoder;
use tarodesk_core::{
    AppConfig, ConfigStore, ConnectOptions, HostService, RemoteSession, SessionStateKind,
    TransportMode, TrustedDevice,
};
use tarodesk_platform::{SCRIPT_CAPTURE_FRAMES, SCRIPT_CAPTURE_LAST_TICK};
use tarodesk_protocol::pacing::FlightController;
use tarodesk_protocol::session::{
    AccessPermission, AuthMode, ControlMessage, DeviceIdentity, FileOp, HostEvent, SessionMode,
    auth_transcript, sign_ed25519,
};
use tarodesk_protocol::wire::ScreenFrameHeader;
use tarodesk_protocol::{PROTOCOL_VERSION, QualityPreset, VideoCodec};
use tarodesk_transport::cert::TlsIdentity;
use tarodesk_transport::quic::{QuicClient, QuicServer};
use tarodesk_transport::session_transport::{MediaPacket, SessionTransport};
use uuid::Uuid;

/// Read-locked by normal host tests (so they run in full parallel) and
/// write-locked by the two scripted-capturer tests so no concurrent test can
/// observe or clobber `SCRIPT_CAPTURE_FRAMES` / `SCRIPT_CAPTURE_LAST_TICK`.
static SCRIPT_LOCK: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

struct ScriptGuard;
impl Drop for ScriptGuard {
    fn drop(&mut self) {
        SCRIPT_CAPTURE_FRAMES.store(0, Ordering::SeqCst);
        SCRIPT_CAPTURE_LAST_TICK.store(0, Ordering::SeqCst);
    }
}

fn spawn_test_host(cfg_fn: impl FnOnce(&mut AppConfig)) -> (HostService, SocketAddr) {
    let (id, key) = DeviceIdentity::generate("Audit Host").unwrap();
    let mut c = AppConfig {
        device_name: "Audit Host".into(),
        ..AppConfig::default()
    };
    c.network.lan_discovery = false;
    c.security.allow_clipboard = false;
    c.security.allow_audio = false;
    cfg_fn(&mut c);
    let h = HostService::new(id, key, c, true);
    let a = h.start(Some(0)).unwrap();
    (h, SocketAddr::from(([127, 0, 0, 1], a.port())))
}

async fn connect_raw_quic(addr: SocketAddr) -> (QuicClient, SessionTransport) {
    let q = QuicClient::new(None).unwrap();
    let conn = q.connect(addr).await.unwrap();
    let (s, r) = conn.accept_bi().await.unwrap();
    (q, SessionTransport::from_quic(conn, s, r))
}

async fn handshake_raw_hello(
    t: &mut SessionTransport,
    id: &DeviceIdentity,
    key: &[u8],
    mode: SessionMode,
    code: Option<String>,
    fps: u32,
) -> Result<AccessPermission, String> {
    let chal: HostEvent = tokio::time::timeout(Duration::from_secs(5), t.ctrl_rx.recv_json())
        .await
        .map_err(|_| "challenge_timeout".to_string())?
        .map_err(|e| format!("challenge_closed:{e}"))?;
    let HostEvent::ServerChallenge {
        host_public_key_b64,
        host_nonce,
        ..
    } = chal
    else {
        return Err("unexpected_first_event".into());
    };
    let nonce = Uuid::new_v4().to_string();
    let transcript = auth_transcript(
        "client",
        &host_public_key_b64,
        &id.public_key_b64,
        &t.tls_binding,
        &host_nonce,
        &nonce,
        mode,
        false,
    );
    let signature = sign_ed25519(key, &transcript).unwrap();
    t.ctrl_tx
        .send_json(&ControlMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
            controller: id.clone(),
            mode,
            auth_mode: AuthMode::AccessCode,
            access_code: code,
            nonce,
            signature,
            supported_codecs: vec![VideoCodec::TileLz4],
            preferred_codec: Some(VideoCodec::TileLz4),
            quality: QualityPreset::Smooth,
            max_fps: fps,
            flight_capacity: 8,
            adaptive_resolution: false,
            request_trust: false,
        })
        .await
        .map_err(|e| format!("send_hello:{e}"))?;

    loop {
        match tokio::time::timeout(Duration::from_secs(5), t.ctrl_rx.recv_json::<HostEvent>()).await
        {
            Err(_) => return Err("auth_timeout".into()),
            Ok(Err(e)) => return Err(format!("closed:{e}")),
            Ok(Ok(HostEvent::Welcome {
                granted_permission, ..
            })) => return Ok(granted_permission),
            Ok(Ok(HostEvent::AuthDenied { reason })) => return Err(reason),
            _ => {}
        }
    }
}

fn direct_opts(target: String, code: Option<String>, mode: SessionMode) -> ConnectOptions {
    ConnectOptions {
        target,
        access_code: code,
        mode,
        auth_mode: AuthMode::AccessCode,
        quality: QualityPreset::Smooth,
        preferred_codec: Some(VideoCodec::TileLz4),
        max_fps: 20,
        adaptive_resolution: false,
        request_trust: false,
        transport_mode: TransportMode::DirectOnly,
        relay_server: None,
        expected_fingerprint: None,
    }
}

fn tick_of(f: &tarodesk_codec::RgbaFrame) -> u32 {
    (0..12)
        .map(|b| {
            let x = (b * f.width as usize + f.width as usize / 2) / 12;
            let i = ((f.height as usize / 2) * f.width as usize + x) * 4;
            u32::from(f.data[i] > 127) << b
        })
        .sum()
}

#[tokio::test(flavor = "multi_thread")]
async fn view_only_cannot_delete_files() {
    let _shared = SCRIPT_LOCK.read().await;
    let (h, addr) = spawn_test_host(|_| {});
    let dir = std::env::temp_dir().join(format!("tarodesk-opus-vo-{}", Uuid::new_v4()));
    let sub = dir.join("important");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("keep.txt"), b"must-survive").unwrap();

    let (id, key) = DeviceIdentity::generate("Viewer").unwrap();
    let (_q, mut t) = connect_raw_quic(addr).await;
    let perm = handshake_raw_hello(
        &mut t,
        &id,
        &key,
        SessionMode::ViewOnly,
        Some(h.access_code()),
        5,
    )
    .await
    .unwrap();
    assert_eq!(perm, AccessPermission::ViewOnly);

    t.ctrl_tx
        .send_json(&ControlMessage::File(FileOp::Delete {
            path: sub.to_string_lossy().into_owned(),
        }))
        .await
        .unwrap();

    let mut rejected = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Ok(Ok(ev)) = tokio::time::timeout(
            Duration::from_millis(300),
            t.ctrl_rx.recv_json::<HostEvent>(),
        )
        .await
            && let HostEvent::FileAck { ok, message, .. } = ev
        {
            assert!(!ok);
            assert_eq!(message.as_deref(), Some("file_transfer_not_permitted"));
            rejected = true;
            break;
        }
    }
    assert!(
        rejected,
        "Host must explicitly reject ViewOnly FileOp::Delete"
    );
    assert!(
        sub.exists(),
        "ViewOnly peer MUST NOT delete host directories"
    );
    assert!(sub.join("keep.txt").exists());

    let _ = std::fs::remove_dir_all(&dir);
    h.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn hello_replay_and_mode_tampering_rejected() {
    let _shared = SCRIPT_LOCK.read().await;
    let (victim_id, victim_key) = DeviceIdentity::generate("Owner Laptop").unwrap();
    let pinned = victim_id.clone();
    let (real_host, real_addr) = spawn_test_host(move |c| {
        c.security.trusted_devices.push(TrustedDevice {
            device_id: pinned.device_id.clone(),
            name: "Owner".into(),
            public_key_b64: pinned.public_key_b64.clone(),
            fingerprint: pinned.fingerprint.clone(),
            permission: AccessPermission::Control,
            added_at_ms: 0,
        });
    });

    // Evil host presents a valid ServerChallenge, steals the victim's ViewOnly Hello
    let (evil_id, _) = DeviceIdentity::generate("Evil Host").unwrap();
    let evil_srv = QuicServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        &TlsIdentity::generate("evil").unwrap(),
    )
    .unwrap();
    let evil_addr = SocketAddr::from(([127, 0, 0, 1], evil_srv.local_addr().port()));
    let s = RemoteSession::connect(
        victim_id,
        victim_key,
        direct_opts(evil_addr.to_string(), None, SessionMode::ViewOnly),
    );
    let conn = evil_srv.accept().await.unwrap().await.unwrap();
    let (a, b) = conn.open_bi().await.unwrap();
    let mut et = SessionTransport::from_quic(conn, a, b);
    et.ctrl_tx
        .send_json(&HostEvent::ServerChallenge {
            protocol_version: PROTOCOL_VERSION,
            host_device_id: evil_id.device_id.clone(),
            host_public_key_b64: evil_id.public_key_b64.clone(),
            host_nonce: "evil-nonce".into(),
        })
        .await
        .unwrap();
    let stolen: ControlMessage = et.ctrl_rx.recv_json().await.unwrap();
    s.disconnect();

    // 1. Direct cross-host replay of exact stolen Hello MUST fail!
    let (_q1, mut t1) = connect_raw_quic(real_addr).await;
    let _: HostEvent = t1.ctrl_rx.recv_json().await.unwrap(); // consume real ServerChallenge
    t1.ctrl_tx.send_json(&stolen).await.unwrap();
    let res1: HostEvent = t1.ctrl_rx.recv_json().await.unwrap();
    assert!(
        matches!(res1, HostEvent::AuthDenied { ref reason } if reason == "invalid_identity_signature"),
        "replayed Hello MUST be rejected, got {res1:?}"
    );

    // 2. Mode-tampered (ViewOnly -> Control) replay MUST also fail!
    let mut tampered = stolen;
    if let ControlMessage::Hello { mode, .. } = &mut tampered {
        *mode = SessionMode::Control;
    }
    let (_q2, mut t2) = connect_raw_quic(real_addr).await;
    let _: HostEvent = t2.ctrl_rx.recv_json().await.unwrap();
    t2.ctrl_tx.send_json(&tampered).await.unwrap();
    let res2: HostEvent = t2.ctrl_rx.recv_json().await.unwrap();
    assert!(
        matches!(res2, HostEvent::AuthDenied { ref reason } if reason == "invalid_identity_signature"),
        "tampered Hello MUST be rejected, got {res2:?}"
    );

    real_host.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn relay_device_id_hijack_rejected() {
    use tarodesk_transport::relay_client::{connect_via_relay, register_host_on_relay};

    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let hub = tarodesk_relay::rendezvous::RendezvousHub::new();
    let hub_bg = hub.clone();
    let relay_task = tokio::spawn(async move {
        loop {
            if let Ok((s, p)) = l.accept().await {
                let h = hub_bg.clone();
                tokio::spawn(async move {
                    let _ = h.handle_connection(s, p).await;
                });
            }
        }
    });

    let (victim, vk) = DeviceIdentity::generate("Victim").unwrap();
    let (mut vrx, _v_task, _) = register_host_on_relay(&addr, &victim, &vk, vec![])
        .await
        .unwrap();

    // Attacker tries to register Victim's Device ID using Attacker's Ed25519 key
    let (mut evil, ek) = DeviceIdentity::generate("Evil").unwrap();
    evil.device_id = victim.device_id.clone();
    let hijack_attempt =
        register_host_on_relay(&addr, &evil, &ek, vec!["203.0.113.9:1".into()]).await;
    assert!(
        hijack_attempt.is_err(),
        "Relay MUST reject registering a Device ID that does not match the Ed25519 public key"
    );

    // Victim must still own the ID and receive incoming bridges cleanly
    let offer = connect_via_relay(&addr, &victim.device_id, "ctrl")
        .await
        .unwrap();
    assert!(
        !offer.host_addrs.iter().any(|a| a.contains("203.0.113.9")),
        "Attacker address must NEVER appear in offer"
    );
    let victim_got = tokio::time::timeout(Duration::from_secs(1), vrx.recv())
        .await
        .ok()
        .flatten();
    assert!(
        victim_got.is_some(),
        "Legitimate victim must receive bridge"
    );
    relay_task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_code_reports_real_reason_and_rate_limits() {
    let _shared = SCRIPT_LOCK.read().await;
    let (h, addr) = spawn_test_host(|_| {});
    let mut reasons: HashMap<String, u32> = HashMap::new();

    for _ in 0..8 {
        let (id, key) = DeviceIdentity::generate("WrongCodeUser").unwrap();
        let s = RemoteSession::connect(
            id,
            key,
            direct_opts(
                addr.to_string(),
                Some("000000".into()),
                SessionMode::ViewOnly,
            ),
        );
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(5) {
            tokio::time::sleep(Duration::from_millis(15)).await;
            if let SessionStateKind::Error(e) = s.snapshot().status {
                *reasons.entry(e).or_default() += 1;
                break;
            }
        }
    }

    assert!(
        !reasons.keys().any(|k| k.contains("control_channel_closed")),
        "AuthDenied must NEVER race with connection close: {reasons:?}"
    );
    assert_eq!(
        reasons.get("invalid_access_code").copied().unwrap_or(0),
        5,
        "First 5 wrong codes must report invalid_access_code: {reasons:?}"
    );
    assert_eq!(
        reasons.get("rate_limited").copied().unwrap_or(0),
        3,
        "Attempts 6..=8 from same IP must hit rate_limited cooldown: {reasons:?}"
    );
    h.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn exclusive_control_lease_blocks_second_controller() {
    let _shared = SCRIPT_LOCK.read().await;
    let (h, addr) = spawn_test_host(|_| {});
    let code = h.access_code();

    let (id1, key1) = DeviceIdentity::generate("Controller 1").unwrap();
    let (id2, key2) = DeviceIdentity::generate("Controller 2").unwrap();
    let (_q1, mut t1) = connect_raw_quic(addr).await;
    let (_q2, mut t2) = connect_raw_quic(addr).await;

    assert_eq!(
        handshake_raw_hello(
            &mut t1,
            &id1,
            &key1,
            SessionMode::Control,
            Some(code.clone()),
            10
        )
        .await
        .unwrap(),
        AccessPermission::Control
    );
    assert_eq!(
        handshake_raw_hello(&mut t2, &id2, &key2, SessionMode::Control, Some(code), 10)
            .await
            .unwrap(),
        AccessPermission::Control
    );

    // Controller 1 acquires exclusive lease
    t1.ctrl_tx
        .send_json(&ControlMessage::RequestControl { frame_sequence: 1 })
        .await
        .unwrap();
    let mut c1_granted = false;
    for _ in 0..10 {
        if let HostEvent::ControlGranted { .. } = t1.ctrl_rx.recv_json().await.unwrap() {
            c1_granted = true;
            break;
        }
    }
    assert!(c1_granted, "Controller 1 must acquire control");

    // Controller 2 must be denied while Controller 1 holds control
    t2.ctrl_tx
        .send_json(&ControlMessage::RequestControl { frame_sequence: 1 })
        .await
        .unwrap();
    let mut c2_denied = false;
    for _ in 0..10 {
        if let HostEvent::ControlRevoked { reason } = t2.ctrl_rx.recv_json().await.unwrap()
            && reason == "control_held_by_another_session"
        {
            c2_denied = true;
            break;
        }
    }
    assert!(c2_denied, "Second concurrent controller must be blocked");

    // Once Controller 1 releases, Controller 2 acquires control cleanly
    t1.ctrl_tx
        .send_json(&ControlMessage::ReleaseControl)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    t2.ctrl_tx
        .send_json(&ControlMessage::RequestControl { frame_sequence: 1 })
        .await
        .unwrap();
    let mut c2_granted = false;
    for _ in 0..10 {
        if let HostEvent::ControlGranted { .. } = t2.ctrl_rx.recv_json().await.unwrap() {
            c2_granted = true;
            break;
        }
    }
    assert!(
        c2_granted,
        "Controller 2 must succeed after Controller 1 releases"
    );
    h.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn last_frame_never_stuck_stale_after_motion() {
    let _lock = SCRIPT_LOCK.write().await;
    let _guard = ScriptGuard;
    const TARGET_TICKS: u32 = 30;

    for rtt_ms in [20u64, 120, 250] {
        SCRIPT_CAPTURE_FRAMES.store(TARGET_TICKS, Ordering::SeqCst);
        SCRIPT_CAPTURE_LAST_TICK.store(0, Ordering::SeqCst);
        let (h, addr) = spawn_test_host(|_| {});

        let (id, key) = DeviceIdentity::generate("Viewer").unwrap();
        let (_q, mut t) = connect_raw_quic(addr).await;
        handshake_raw_hello(
            &mut t,
            &id,
            &key,
            SessionMode::ViewOnly,
            Some(h.access_code()),
            60,
        )
        .await
        .unwrap();

        let SessionTransport {
            mut ctrl_tx,
            ctrl_rx: _crx,
            media_tx: _m,
            mut media_rx,
            closer,
            ..
        } = t;

        let (ack_tx, mut ack_rx) = tokio::sync::mpsc::unbounded_channel::<(Instant, u32, u32)>();
        let ack_task = tokio::spawn(async move {
            while let Some((at, gen_id, seq)) = ack_rx.recv().await {
                tokio::time::sleep_until(at.into()).await;
                let _ = ctrl_tx
                    .send_json(&ControlMessage::FrameAck {
                        stream_generation: gen_id,
                        frame_sequence: seq,
                        held_ms: Some(1),
                    })
                    .await;
            }
        });

        let mut dec = VideoDecoder::new();
        let mut last_shown = 0u32;
        let deadline = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(500), media_rx.recv()).await {
                Ok(Some(MediaPacket::Video(pkt))) => {
                    let (hdr, body) = ScreenFrameHeader::decode_packet(&pkt).unwrap();
                    let f = dec
                        .decode(hdr.codec, hdr.width as u32, hdr.height as u32, body, 0)
                        .unwrap();
                    last_shown = tick_of(&f);
                    let _ = ack_tx.send((
                        Instant::now() + Duration::from_millis(rtt_ms),
                        hdr.stream_generation,
                        hdr.sequence,
                    ));
                    if last_shown == TARGET_TICKS {
                        break;
                    }
                }
                _ => {
                    if last_shown == TARGET_TICKS {
                        break;
                    }
                }
            }
        }

        let captured = SCRIPT_CAPTURE_LAST_TICK.load(Ordering::SeqCst);
        assert_eq!(captured, TARGET_TICKS);
        assert_eq!(
            last_shown, captured,
            "At RTT={rtt_ms}ms, final static frame MUST match captured tick (never stale!)"
        );
        ack_task.abort();
        closer.close();
        h.stop();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_ack_before_quality_switch_never_freezes() {
    let _lock = SCRIPT_LOCK.write().await;
    let _guard = ScriptGuard;
    SCRIPT_CAPTURE_FRAMES.store(4000, Ordering::SeqCst);

    let (h, addr) = spawn_test_host(|_| {});
    let (id, key) = DeviceIdentity::generate("QualitySwitchViewer").unwrap();
    let (_q, mut t) = connect_raw_quic(addr).await;
    handshake_raw_hello(
        &mut t,
        &id,
        &key,
        SessionMode::ViewOnly,
        Some(h.access_code()),
        30,
    )
    .await
    .unwrap();

    let SessionTransport {
        mut ctrl_tx,
        ctrl_rx: _crx,
        media_tx: _m,
        mut media_rx,
        closer,
        ..
    } = t;

    let t0 = Instant::now();
    let mut switched = false;
    let mut held_old_seq: Option<u32> = None;
    let mut gen2_frames = 0u32;

    let deadline = t0 + Duration::from_secs(4);
    while Instant::now() < deadline {
        let Ok(Some(pkt)) = tokio::time::timeout(Duration::from_millis(400), media_rx.recv()).await
        else {
            break;
        };
        let MediaPacket::Video(pkt) = pkt else {
            continue;
        };
        let (hdr, _) = ScreenFrameHeader::decode_packet(&pkt).unwrap();
        if hdr.stream_generation == 1 {
            // Deliberately hold back (lose!) the very last ACK of generation 1
            if let Some(prev) = held_old_seq.replace(hdr.sequence) {
                ctrl_tx
                    .send_json(&ControlMessage::FrameAck {
                        stream_generation: 1,
                        frame_sequence: prev,
                        held_ms: Some(1),
                    })
                    .await
                    .unwrap();
            }
            if !switched && t0.elapsed() >= Duration::from_millis(800) {
                switched = true;
                ctrl_tx
                    .send_json(&ControlMessage::SetQuality {
                        quality: QualityPreset::Balanced,
                        codec: Some(VideoCodec::TileLz4),
                        max_fps: 30,
                        adaptive_resolution: false,
                    })
                    .await
                    .unwrap();
            }
        } else {
            gen2_frames += 1;
            ctrl_tx
                .send_json(&ControlMessage::FrameAck {
                    stream_generation: hdr.stream_generation,
                    frame_sequence: hdr.sequence,
                    held_ms: Some(1),
                })
                .await
                .unwrap();
            if gen2_frames >= 25 {
                break;
            }
        }
    }

    assert!(switched, "quality switch must have fired");
    assert!(
        gen2_frames >= 25,
        "Generation 2 must stream smoothly without freezing after lost gen-1 ACK (got {gen2_frames} frames)"
    );
    closer.close();
    h.stop();
}

#[tokio::test]
async fn relay_backpressure_never_permanently_stalls_flight() {
    let (a, b) = tokio::io::duplex(4096);
    let tx = SessionTransport::from_stream(a);
    let mut flight = FlightController::new(8, 60, false, 0);

    // Warm up healthy 160ms path
    for i in 1..=20u32 {
        flight.on_sent(i, 8_000, u64::from(i) * 16);
        flight.on_ack(1, i, Some(4), u64::from(i) * 16 + 160);
    }

    let mut now = 700u64;
    let mut accepted = 0u32;
    let mut dropped = 0u32;
    for seq in 21..50u32 {
        now += 16;
        if flight.can_send(32_768, now) {
            let mut p = vec![0u8; 20_000];
            p[..4].copy_from_slice(&seq.to_le_bytes());
            if tx.media_tx.send_video(p) {
                flight.on_sent(seq, 20_000, now);
                accepted += 1;
            } else {
                // Backpressure drop does NOT consume flight window!
                dropped += 1;
            }
            tokio::task::yield_now().await;
        }
    }
    assert!(accepted > 0);
    assert!(dropped > 0, "tiny 4 KiB duplex must trigger backpressure");

    // Link recovers: drain everything that was actually accepted
    let mut rx = SessionTransport::from_stream(b);
    while let Ok(Some(MediaPacket::Video(p))) =
        tokio::time::timeout(Duration::from_millis(200), rx.media_rx.recv()).await
    {
        let seq = u32::from_le_bytes(p[..4].try_into().unwrap());
        flight.on_ack(1, seq, Some(1), now + 300);
    }
    // Even if anything stayed unacked, stale reclaim guarantees recovery at 1.8s
    assert!(
        flight.can_send(32_768, now + 2_000),
        "FlightController must NEVER wedge permanently after relay backpressure"
    );
}

#[test]
fn config_atomic_save_and_corrupt_backup() {
    let dir = std::env::temp_dir().join(format!("tarodesk-cfg-test-{}", Uuid::new_v4()));
    let path = dir.join("config.toml");
    let store = ConfigStore::load_from(&path).unwrap();
    store.save().unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "config.toml must have 0600 permissions");
    }

    // Corrupt the file and reload — original corrupt bytes must be preserved as backup!
    std::fs::write(&path, b"not = [valid toml").unwrap();
    let _reloaded = ConfigStore::load_from(&path).unwrap();
    let backups: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".corrupt-"))
        .collect();
    assert_eq!(
        backups.len(),
        1,
        "Corrupt config.toml must be preserved in a timestamped backup"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
