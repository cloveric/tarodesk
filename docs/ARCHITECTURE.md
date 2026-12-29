# TaroDesk Architecture

TaroDesk is organized as a modular 8-crate pure-Rust workspace derived from TaroBird's remote screen and relay subsystems.

## Crate Dependency Graph

```
tarodesk-app (Native GPU GUI + CLI)
 ├── tarodesk-core (Host daemon, Multi-session Controller, ConfigStore, AddressBook)
 │    ├── tarodesk-transport (QUIC TLS 1.3 + BBR, Cert Pinning, LAN Discovery, Relay Client, Doctor)
 │    ├── tarodesk-codec (TaroTile 4:4:4 Dirty-Tile LZ4 + macOS VideoToolbox HW H.264 + Audio)
 │    ├── tarodesk-platform (ScreenCaptureKit / Win32 / X11, Input, Takeover Guard, HeldJournal, PTY, Audio, Clipboard)
 │    └── tarodesk-protocol (32B Wire Header, Quality Profiles, Keymap, Geometry, Pacing, Metrics, Ed25519 Leases)
 └── tarodesk-mcp (Built-in JSON-RPC 2.0 MCP Server over stdio)

tarodesk-relay (Standalone Self-Hosted Rendezvous + Zero-Knowledge Relay + STUN/UDP Server)
 └── tarodesk-protocol
```

## Video Pipeline & Flow Control (from TaroBird)

1. **Capture**: Native OS capture (`SCStream` via pure-Rust `objc2`/`block2` on macOS, GDI/DXGI on Windows, X11 `dlopen` on Linux) outputs tightly packed RGBA/BGRA frames.
2. **Sizing**: `DisplayInfo::encode_size(QualityProfile)` scales physical dimensions to even, aspect-preserving, H.264 macroblock-safe bounds (`Smooth`, `Balanced`, `QHD`, `Sharp`, `Ultra`).
3. **Encoding**:
   - `TaroTile (TileLz4)`: 64×64 dirty-tile hashing + packed 24-bit RGB + LZ4 compression. Preserves exact 4:4:4 text legibility while emitting zero bytes on static desktops.
   - `VideoToolbox H.264`: Pure-Rust FFI to Apple's hardware encoder (`RealTime = true`, `AllowFrameReordering = false`, Annex-B SPS/PPS prepended on IDR frames).
4. **Framing & Delivery**: Each encoded frame is prefixed with TaroBird's 32-byte `ScreenFrameHeader` and transmitted on its own QUIC unidirectional stream (`0x01`), preventing head-of-line blocking under packet loss while BBR manages congestion.
5. **Credit Window**: `FlightController` dynamically adapts the in-flight frame budget (`3..16`, stepping down `3 → 2 → 1` under high delivery delay) paired with a token-bucket byte pacer.

## Input Safety & Control Leases (from TaroBird)

- **Renewable 6-second Control Leases**: Every injected `InputEvent` must carry a valid active `lease_id`. Leases expire automatically if the controller stalls or disconnects.
- **Local-Takeover Monitor**: On macOS, synthetic `CGEvent`s are stamped with `USER_DATA = 0x7461_726f_6273`. A passive `CGEventTap` counts foreign events from the local physical user and revokes the remote lease immediately when local activity occurs.
- **Held-Key Release & Crash Journal**: `InputInjector` tracks every pressed key/button and guarantees release on lease revoke or disconnect, backed by `HeldJournal` for post-crash recovery.
