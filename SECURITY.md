# Security Policy & Guidance

Remote desktop access grants control over your computer. TaroDesk is engineered with defense-in-depth inherited from TaroBird:

1. **End-to-End Encryption (TLS 1.3 over QUIC)**: Every direct LAN, Tailscale, P2P, and relayed session is encrypted end-to-end with TLS 1.3 and supports SHA-256 certificate pinning.
2. **Ed25519 Device Identities**: Every device generates a persistent Ed25519 keypair and signs its `Hello` handshake. Trusted devices are pinned by exact public key, not merely hostname or IP.
3. **Explicit Access Controls**:
   - Rotate temporary 6-digit access codes automatically after every session (default).
   - Enable **Always ask before allowing remote access** to require interactive confirmation for every connection.
   - Fine-grained host toggles for control, clipboard sync, file transfer, audio, remote terminal, and MCP automation.
4. **Local-Takeover Protection**: Moving the physical mouse or typing on the host immediately yields remote control and releases all held keys/buttons.
5. **Lock-on-Disconnect**: Optional automatic screen lock when a remote control session ends.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories at <https://github.com/cloveric/tarodesk/security/advisories/new>. Do not open public issues with exploit details.
