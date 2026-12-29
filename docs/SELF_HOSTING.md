# Remote Access via TaroBird Relay & Self-Hosting `tarodesk-relay`

TaroDesk supports **two** zero-knowledge, end-to-end TLS 1.3 encrypted relay architectures so remote machines behind any NAT or corporate firewall can be controlled reliably without exposing open ports on the Host:

1. **Native [`cloveric/tarobird-relay`](https://github.com/cloveric/tarobird-relay) Mode (Recommended for TaroBird users)** — plug directly into your existing TaroBird Relay VPS (or run `tarodesk-relay --tarobird-config relay.json`).
2. **Zero-Config `tarodesk-relay` Mode** — single-command Docker/systemd rendezvous & NAT-to-NAT `AttachBridge` using 9-digit Device IDs (no CA/PKI certificate setup required).

In **both** modes, the relay **never** sees your desktop pixels, keystrokes, clipboard, files, or terminal output — all payloads stay end-to-end encrypted inside TLS 1.3 between Host and Controller.

---

## Mode 1: Using Your Existing `cloveric/tarobird-relay` (Native mTLS)

TaroDesk natively implements the exact `cloveric/tarobird-relay` wire protocol:
- Control tunnel ALPN negotiation: `tarocub-relay-control-v4` (graceful fallback to `v3`/`v2`/`v1`)
- Pre-warmed standby tunnel pool (`tarocub-relay-pool-v1`) honoring `pool-ready.maxIdle`
- On-demand data tunnels (`tarocub-relay-data-v1`)
- TLS 1.3 ClientHello SNI passthrough on the public port (`443`) — zero decryption on the VPS
- Optional `screenUdp` STUN/TURN lease signaling

### Host Configuration (Desktop GUI)

1. Open **TaroDesk → Settings → Network & Relay**.
2. Enable **TaroBird Relay (Native mTLS Reverse Tunnel)**.
3. Fill in:
   - **Relay Host**: `relay.example.com`
   - **Tunnel Port / Public Port**: `7443` / `443`
   - **TLS SNI (`serverName`)**: `relay.example.com` (must match `serverName` in `relay.json`)
   - **Tunnel CA (`ca.pem`)**, **Client Cert (`client.pem`)**, **Client Key (`client.key`)**
4. TaroDesk automatically computes **`clientFingerprint256`** from your `client.pem` with a one-click Copy button to paste into your VPS `relay.json`.
5. Once connected, the Home screen displays a green **`TaroBird Relay · Pool N`** pill and a one-click **`Copy Relay URI`** (`tarobird://relay.example.com:443`) + QR code!

### Host Configuration (Headless CLI)

```bash
tarodesk host --port 47820 \
  --tarobird-relay-host relay.example.com \
  --tarobird-tunnel-port 7443 \
  --tarobird-public-port 443 \
  --tarobird-server-name relay.example.com \
  --tarobird-ca /etc/tarocub-relay/ca.pem \
  --tarobird-cert /etc/tarocub-relay/client.pem \
  --tarobird-key /etc/tarocub-relay/client.key
```

### Controller Connection

Enter `tarobird://relay.example.com:443` (or simply `relay.example.com:443`) and your 6-digit Access Code in TaroDesk Home or CLI:

```bash
tarodesk connect tarobird://relay.example.com:443 --code 123456
```

### Running `tarodesk-relay` in Drop-In `tarobird-relay` Mode

```bash
tarodesk-relay --tarobird-config /etc/tarocub-relay/relay.json --check
tarodesk-relay --tarobird-config /etc/tarocub-relay/relay.json
```

---

## Mode 2: Zero-Config `tarodesk-relay` (9-Digit Device ID + `AttachBridge`)

### Option A: Docker Compose

```bash
git clone https://github.com/cloveric/tarodesk.git
cd tarodesk
docker compose up -d
```

Open ports on your VPS firewall / security group:
- `7443/tcp` — Device ID rendezvous & opaque E2E TLS `AttachBridge`
- `7443/udp` — RFC 5389 STUN NAT discovery
- `127.0.0.1:8080/tcp` — Local-only `/health` JSON metrics endpoint

### Option B: Native Binary + systemd

```bash
cargo build --release --bin tarodesk-relay
sudo install -m 0755 target/release/tarodesk-relay /usr/local/bin/tarodesk-relay
sudo cp deploy/tarodesk-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now tarodesk-relay
curl http://127.0.0.1:8080/health
```

### Client Configuration

In TaroDesk → **Settings → Network & Relay → Direct QUIC & Zero-Config TaroDesk Relay**:
1. Enter `your-vps-domain-or-ip:7443` under **TaroDesk Relay Server**.
2. Click **Run Diagnostics** to verify connectivity and RTT.
3. Controllers connect by entering the Host's 9-digit **Device ID**: TaroDesk tries direct LAN/Tailscale QUIC first (1.6s fast race) and seamlessly falls back to End-to-End TLS 1.3 via `AttachBridge` across any NAT!
