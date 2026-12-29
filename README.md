<p align="center">
  <img src="assets/hero.svg" width="900" alt="TaroDesk — Pure Rust Remote Desktop extracted from TaroBird" />
</p>

<h1 align="center">TaroDesk</h1>

<p align="center">
  <strong>Pure-Rust, zero-bloat remote desktop extracted from <a href="https://github.com/cloveric/tarobird">TaroBird</a>.</strong><br/>
  QUIC + BBR transport · 4:4:4 lossless text &amp; hardware H.264 · Multi-device Screen Wall · File Transfer · PTY Terminal · Built-in MCP
</p>

<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a> &nbsp;|&nbsp;
  <a href="#quick-start">Quick Start</a> ·
  <a href="#features">Features</a> ·
  <a href="docs/ARCHITECTURE.md">Architecture</a> ·
  <a href="docs/SELF_HOSTING.md">Self-Hosting Relay</a> ·
  <a href="SECURITY.md">Security</a>
</p>

<p align="center">
  <a href="https://github.com/cloveric/tarodesk/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/cloveric/tarodesk/ci.yml?label=CI" alt="CI"/></a>
  <img src="https://img.shields.io/badge/language-100%25%20Pure%20Rust-orange" alt="100% Pure Rust"/>
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-blue" alt="Platforms"/>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--only-green" alt="AGPL-3.0-only"/></a>
</p>

---

**TaroDesk** takes the battle-tested remote control, input injection, local-takeover guard, adaptive quality pacing, telemetry, and self-hosted relay engine from **[TaroBird](https://github.com/cloveric/tarobird)** and **[TaroBird Relay](https://github.com/cloveric/tarobird-relay)** and ships it as an independent, **100% pure Rust** desktop application, headless host daemon, CLI, self-hosted relay, and MCP server — **no Electron, no Flutter, no WebView, no cloud account required**.

## Why TaroDesk?

- **100% Pure Rust Native Stack**: Native GPU-rendered desktop UI (`egui` + `wgpu` on Metal / DX12 / Vulkan), pure-Rust macOS ScreenCaptureKit & VideoToolbox FFI, Windows Win32/SendInput, and zero-header Linux X11 `dlopen`. One single binary acts as both Host and Controller.
- **Built on TaroBird's Battle-Tested Core**:
  - **Local-Takeover Protection**: Real OS input tap (`CGEventTap` stamped with TaroBird's source tag) detects when the human at the controlled computer touches the physical mouse/keyboard and immediately releases held keys and yields control.
  - **Crash-Safe Held-Key Journal**: Append-only recovery journal guarantees no stuck modifier keys (`Ctrl`/`Cmd`/`Shift`) or mouse buttons after an unclean disconnect.
  - **Smart Cross-OS Modifier Mapping & Shortcut Palettes**: Automatically translates `⌘ ↔ Ctrl` between macOS and Windows/Linux (`Command` vs `Physical` mode), plus OS-aware quick shortcuts (`⌘Tab`, `⌘Space`, `Alt+Tab`, `Win`, `Super`) and fractional-carry smooth scrolling.
  - **Adaptive Pacing & Quality Profiles**: `Smooth (720p)` / `Balanced (1080p)` / `QHD (1440p)` / `Sharp (3K)` / `Ultra (4K)` with macroblock-safe sizing, dynamic flight window (`3..16`, stepping down `3→2→1` on congestion, generation-scoped ACKs, latest-frame retention, and automatic stale-flight recovery), `LanGuard` bitrate & resolution-first ladder, and live telemetry HUD (FPS, E2E latency + p95, RTT, bitrate, route, drops).
- **Hybrid Async Hardware H.264 + 4:4:4 Text Codecs**:
  - **Async Hardware H.264 (`VideoToolbox`)**: Direct pure-Rust FFI to Apple VideoToolbox in non-blocking asynchronous zero-B-frame realtime mode (auto-selected on macOS↔macOS for smooth 60–120 fps motion with dynamic live bitrate stepping).
  - **TaroTile (`TileLz4`)**: 64×64 dirty-tile hashing + LZ4 compression. Zero chroma subsampling blur for razor-sharp code/terminal/CJK text, and **near-zero bandwidth** on idle screens.
- **Native TaroBird Relay (mTLS + TURN UDP) + Direct QUIC (TLS 1.3 + BBR)**:
  - **Plug straight into your existing [`cloveric/tarobird-relay`](https://github.com/cloveric/tarobird-relay)** VPS! Speaks the exact `tarocub-relay-control-v4` / standby `pool-v1` / `data-v1` mTLS reverse tunnel + TLS ClientHello SNI passthrough (`tarobird://relay.example.com:443`) + `screenUdp` TURN `ChannelData` QUIC-over-UDP adapter — end-to-end TLS 1.3 encrypted so the relay never sees plaintext.
  - Zero-config **LAN Auto-Discovery** & automatic **Tailscale (`100.64.0.0/10`)** detection with instant **QR Code / `tarobird://` & `tarodesk://` URI** sharing.
  - Parallel per-frame QUIC unidirectional streams on direct links, and 16 KiB mid-frame preemptable multiplexed E2E TLS 1.3 over TCP relays so mouse/keyboard preempts mid-frame without head-of-line input stalls.
  - Also ships `tarodesk-relay` supporting BOTH `--tarobird-config relay.json` (drop-in `tarobird-relay` mTLS mode) and zero-config 9-digit Device ID NAT-to-NAT `AttachBridge` + STUN/UDP.

<a id="features"></a>

## Feature Highlights

| Capability | Details |
| :--- | :--- |
| **Account-Free Pairing** | Deterministic 9-digit Device ID derived from Ed25519 keypair + rotating 6-digit Access Code, permanent unattended password, Trusted Devices (Ed25519 pinned), or Interactive Approval modal |
| **Session Modes** | **Control** · **View Only** · **Files Only** · **Remote Terminal (PTY)** |
| **Multi-Device Screen Wall** | Monitor live streams from multiple machines in an adaptive `1×1` / `2×2` / `3×3` GPU grid; click any tile to expand and take control |
| **Dual-Pane File Transfer** | Browse local & remote directories side by side, create folders, atomic `.tarodesk-part` uploads and chunked downloads with live progress (strictly gated by `Control`/`FilesOnly` permission) |
| **Interactive Remote Terminal** | Built-in low-bandwidth POSIX PTY / shell directly over the encrypted QUIC channel (opt-in via `allow_terminal` security toggle) |
| **Audio Input & Clipboard** | Bidirectional loop-guarded clipboard sync (Control permission only) + low-latency LZ4-PCM16 audio input streaming (microphone or virtual loopback device) |
| **Hardened Security** | Mutual Ed25519 challenge-response bound to TLS 1.3 `export_keying_material`, SHA-256 cert pinning, per-IP brute-force rate limiting + auto-rotating access codes, exclusive global control lease, `0600` atomic config storage, local takeover guard, remote lock screen, lock-on-disconnect *(OS display-blanking privacy screen on roadmap)* |
| **Network Doctor (`tarodesk doctor`)** | One-click diagnostics checking LAN interfaces, Tailscale mesh, UDP/QUIC bind, RFC 5389 STUN NAT mapping, relay RTT, permissions, displays, and codecs |
| **AI-Native MCP Server (`tarodesk mcp`)** | Built-in JSON-RPC 2.0 Model Context Protocol server so Claude Code, Codex, or Antigravity can safely view and operate authorized machines |
| **Bilingual Studio UI** | Dark & Light themes, automatic system CJK font rendering, full English & Simplified Chinese interface |

## How It Compares

| Feature | **TaroDesk** | RustDesk | TailRemote | Airhand | QuickDesk |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **100% Pure Rust (Engine + GUI + Relay)** | **Yes** | Rust + Flutter | C host + Web | Rust + GPUI | C++ / QML |
| **Zero Account / Fully Self-Hostable** | **Yes** | Core only (Pro paid) | Yes (Tailscale/LAN) | Yes | Yes |
| **QUIC + BBR + Per-Frame Streams** | **Yes** | TCP/UDP custom | WebRTC | Yes | WebRTC |
| **4:4:4 Lossless Text + HW H.264** | **Yes** | Yes | HEVC 4:2:0 | Yes (RIV) | H.264/VP9/AV1 |
| **Multi-Device Screen Wall** | **Yes** | Paid / Pro | No | Web console | Yes |
| **Local-Takeover Guard & Held-Key Journal** | **Yes (TaroBird)** | No | No | No | No |
| **Built-in PTY Terminal & Dual-Pane Files** | **Yes** | Files only | No | Terminal + paste | Files only |
| **Built-in MCP Server for AI Agents** | **Yes** | Third-party | CLI + SKILL | No | Yes |

<a id="quick-start"></a>

## Quick Start

### Build from Source

Requires Rust 1.89+ (`rustup`). No CMake, no Node.js, no Flutter, no Electron, no vcpkg.

```bash
git clone https://github.com/cloveric/tarodesk.git
cd tarodesk
cargo build --release
```

This produces two standalone pure-Rust binaries in `target/release/`:
- `tarodesk` — Native Desktop GUI + Headless Host Daemon + CLI + Doctor + MCP Server
- `tarodesk-relay` — Self-Hosted Rendezvous, Zero-Knowledge Relay & STUN UDP Server

### Launch Desktop App (Host + Controller)

```bash
./target/release/tarodesk
```

1. **On macOS**, grant **Screen Recording**, **Accessibility**, and **Input Monitoring** in System Settings (TaroDesk shows live permission badges and one-click Settings links right on the Home screen).
2. **On LAN or Tailscale**, nearby devices appear automatically under **Nearby LAN Devices** — or scan/copy the **QR Code / `tarodesk://` URI** or enter `IP:47820` + the 6-digit Access Code.
3. **Across the Internet via TaroBird Relay**, enter your `cloveric/tarobird-relay` host, ports (`7443`/`443`), `ca.pem`, `client.pem`, and `client.key` under **Settings → Network & Relay** (TaroDesk even computes and copies `clientFingerprint256` for `relay.json`!), then connect from anywhere via `tarobird://relay.example.com:443`. Or deploy zero-config `tarodesk-relay` (see [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md)).

### CLI & Headless Modes

```bash
# Run as a headless host daemon with native TaroBird Relay mTLS tunnel
tarodesk host --port 47820 \
  --tarobird-relay-host relay.example.com \
  --tarobird-ca /etc/tarocub-relay/ca.pem \
  --tarobird-cert /etc/tarocub-relay/client.pem \
  --tarobird-key /etc/tarocub-relay/client.key

# Open GUI connected via TaroBird Relay, LAN QUIC, or 9-digit Device ID
tarodesk connect tarobird://relay.example.com:443 --code 123456
tarodesk connect 192.168.1.20:47820 --code 123456
tarodesk connect 192.168.1.20:47820 --code 123456 --terminal
tarodesk connect 192.168.1.20:47820 --code 123456 --files-only

# Capture a single PNG screenshot from a remote computer
tarodesk shot 192.168.1.20:47820 --code 123456 -o screen.png

# Run system, permissions, STUN, Tailscale & relay diagnostics
tarodesk doctor
tarodesk doctor --json

# Print Device ID, Ed25519 fingerprint, and display info
tarodesk info
```

### AI Agent / MCP Setup

Add TaroDesk as an MCP server in Claude Code, Codex, or Antigravity:

```json
{
  "mcpServers": {
    "tarodesk": {
      "command": "tarodesk",
      "args": ["mcp"]
    }
  }
}
```

Exposed tools: `tarodesk_list_saved_devices`, `tarodesk_connect`, `tarodesk_screenshot` (PNG), `tarodesk_click`, `tarodesk_type_text`, `tarodesk_key`, `tarodesk_disconnect`.

## Architecture

```mermaid
flowchart LR
  subgraph Host["TaroDesk Host (macOS / Windows / Linux)"]
    CAP["Native Capture\n(ScreenCaptureKit / Win32 / X11)"]
    ENC["Hybrid Codec\n(TaroTile 4:4:4 + VideoToolbox H.264)"]
    INP["Input Injector + Takeover Guard\n(TaroBird CGEvent / SendInput / XTest)"]
    PTY["File Server + PTY Terminal + Audio"]
  end

  subgraph Net["Transport"]
    QUIC["QUIC (TLS 1.3 + BBR)\nDirect LAN / Tailscale / P2P"]
    RELAY["tarodesk-relay\nRendezvous + Zero-Knowledge Relay + STUN"]
  end

  subgraph Ctrl["TaroDesk Controller"]
    DEC["Decoder + Flight ACK + Metrics"]
    GUI["Pure Rust GPU GUI (egui + wgpu)\nDesktop · Screen Wall · Files · Terminal"]
    MCP["CLI & MCP Server"]
  end

  CAP --> ENC --> QUIC
  QUIC <--> DEC --> GUI
  GUI --> QUIC --> INP
  PTY <--> QUIC
  Host -.-> RELAY
  Ctrl -.-> RELAY
  MCP <--> DEC
```

## Workspace Crates

| Crate | Purpose |
| :--- | :--- |
| `tarodesk-protocol` | 32-byte binary frame wire format, quality profiles, cross-OS keymap & shortcuts, display geometry, flight pacing, metrics, Ed25519 session & lease protocol |
| `tarodesk-platform` | Pure-Rust OS capture (ScreenCaptureKit / GDI / X11), input injection, local-takeover monitor, held-key journal, cursor shape, clipboard, audio, POSIX PTY |
| `tarodesk-codec` | TaroTile 64×64 4:4:4 dirty-tile LZ4 codec, macOS VideoToolbox HW H.264 FFI, bilinear scaler, LZ4-PCM16 audio codec |
| `tarodesk-transport` | QUIC (TLS 1.3 + BBR), self-signed cert SHA-256 pinning, LAN UDP auto-discovery, Tailscale detection, relay client, STUN network doctor |
| `tarodesk-core` | Persistent TOML config & identity store, Host service, multi-session Controller, approval workflow, file transfer & terminal orchestration |
| `tarodesk-relay` | Standalone self-hosted rendezvous, zero-knowledge relay & STUN/UDP server evolved from `tarobird-relay` |
| `tarodesk-mcp` | Built-in JSON-RPC 2.0 MCP server for AI-native desktop automation |
| `tarodesk-app` | Unified `tarodesk` binary containing the native GPU desktop GUI and CLI |

## License

Copyright © 2026 Cloveric. Licensed under **AGPL-3.0-only** — see [LICENSE](LICENSE).
Core remote-screen protocols, native OS input/takeover/cursor implementations, quality/pacing models, and relay foundations are extracted from our own **[TaroBird](https://github.com/cloveric/tarobird)** and **[TaroBird Relay](https://github.com/cloveric/tarobird-relay)** projects.
