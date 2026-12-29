//! `tarodesk` — Pure Rust Remote Desktop GUI, Headless Host Daemon, CLI,
//! Network Doctor, and Built-in MCP Server.

mod gui;
mod i18n;
mod keymap;
mod theme;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;
use tarodesk_core::{ConfigStore, ConnectOptions, HostService, SessionStateKind};
use tarodesk_platform::{check_permissions, list_displays};
use tarodesk_protocol::{AuthMode, SessionMode};
use tarodesk_transport::run_diagnostics;
use tokio::sync::mpsc;

#[derive(Parser, Debug)]
#[command(
    name = "tarodesk",
    version,
    about = "TaroDesk — Pure Rust remote desktop extracted from TaroBird (QUIC BBR · 4:4:4 · HW H.264 · Self-Hostable)"
)]
struct Cli {
    /// Custom config.toml path.
    #[arg(long)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Launch the native pure-Rust desktop GUI (default when no subcommand is given).
    Gui,
    /// Run TaroDesk as a headless host daemon (ideal for Linux servers / systemd / launchd).
    Host {
        /// UDP/QUIC listen port override.
        #[arg(long)]
        port: Option<u16>,
        /// Optional fixed access code for this headless host run.
        #[arg(long)]
        code: Option<String>,
        /// Optional `tarodesk-relay` server (`host:7443`) for 9-digit Device ID NAT traversal.
        #[arg(long)]
        relay: Option<String>,
        /// Optional native `cloveric/tarobird-relay` host (enables mTLS reverse tunnel).
        #[arg(long)]
        tarobird_relay_host: Option<String>,
        /// `tarobird-relay` mTLS tunnel port (default 7443).
        #[arg(long, default_value_t = 7443)]
        tarobird_tunnel_port: u16,
        /// `tarobird-relay` public TLS port (default 443).
        #[arg(long, default_value_t = 443)]
        tarobird_public_port: u16,
        /// `tarobird-relay` TLS SNI `serverName` (defaults to `--tarobird-relay-host`).
        #[arg(long)]
        tarobird_server_name: Option<String>,
        /// Path to `tarobird-relay` CA PEM (`ca.pem`).
        #[arg(long)]
        tarobird_ca: Option<PathBuf>,
        /// Path to `tarobird-relay` Host client cert PEM (`client.pem`).
        #[arg(long)]
        tarobird_cert: Option<PathBuf>,
        /// Path to `tarobird-relay` Host client private key PEM (`client.key`).
        #[arg(long)]
        tarobird_key: Option<PathBuf>,
        /// Allow synthetic test surface fallback when no physical display is attached (CI / headless tests only).
        #[arg(long, default_value_t = false)]
        synthetic_fallback: bool,
    },
    /// Open the GUI directly connected to a remote target (`ip:port` or 9-digit Device ID).
    Connect {
        target: String,
        #[arg(long)]
        code: Option<String>,
        #[arg(long)]
        view_only: bool,
        #[arg(long)]
        files_only: bool,
        #[arg(long)]
        terminal: bool,
    },
    /// Run full network, STUN, Tailscale, capture, codec, and permission self-diagnostics.
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Run the built-in Model Context Protocol (MCP) server over stdio for AI agents.
    Mcp,
    /// Print local Device ID, Ed25519 fingerprint, displays, and permissions.
    Info,
    /// Capture a single PNG screenshot from a remote TaroDesk host via CLI.
    Shot {
        target: String,
        #[arg(long)]
        code: Option<String>,
        #[arg(short, long, default_value = "tarodesk-shot.png")]
        output: PathBuf,
    },
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "warn,tarodesk=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let store = match &cli.config {
        Some(p) => ConfigStore::load_from(p)?,
        None => ConfigStore::load_default()?,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    match cli.command.unwrap_or(Commands::Gui) {
        Commands::Gui => {
            let (trusted_tx, trusted_rx) = mpsc::unbounded_channel();
            let host = Arc::new(HostService::new(
                store.identity.clone(),
                store.pkcs8.clone(),
                store.config.clone(),
                false,
            ));
            host.set_trusted_device_callback(trusted_tx);
            {
                let _g = rt.enter();
                host.ensure_discovery_started();
                if store.config.start_host_on_launch
                    && store.config.security.host_enabled
                    && let Err(err) = host.start(None)
                {
                    tracing::warn!("host start warning: {err}");
                }
            }
            gui::launch_gui(rt.handle().clone(), store, host, trusted_rx, None)?;
        }
        Commands::Connect {
            target,
            code,
            view_only,
            files_only,
            terminal,
        } => {
            let (trusted_tx, trusted_rx) = mpsc::unbounded_channel();
            let host = Arc::new(HostService::new(
                store.identity.clone(),
                store.pkcs8.clone(),
                store.config.clone(),
                false,
            ));
            host.set_trusted_device_callback(trusted_tx);
            {
                let _g = rt.enter();
                host.ensure_discovery_started();
            }
            let mode = if terminal {
                SessionMode::Terminal
            } else if files_only {
                SessionMode::FilesOnly
            } else if view_only {
                SessionMode::ViewOnly
            } else {
                SessionMode::Control
            };
            let auth_mode = if code.is_some() {
                AuthMode::AccessCode
            } else {
                AuthMode::InteractiveApproval
            };
            let opts = ConnectOptions {
                target,
                access_code: code,
                mode,
                auth_mode,
                quality: store.config.display.default_quality,
                preferred_codec: store.config.display.preferred_codec.to_wire(),
                max_fps: store.config.display.max_fps,
                adaptive_resolution: store.config.display.adaptive_resolution,
                request_trust: false,
                transport_mode: store.config.network.transport_mode,
                relay_server: (!store.config.network.relay_server.trim().is_empty())
                    .then(|| store.config.network.relay_server.clone()),
                expected_fingerprint: None,
            };
            gui::launch_gui(rt.handle().clone(), store, host, trusted_rx, Some(opts))?;
        }
        Commands::Host {
            port,
            code,
            relay,
            tarobird_relay_host,
            tarobird_tunnel_port,
            tarobird_public_port,
            tarobird_server_name,
            tarobird_ca,
            tarobird_cert,
            tarobird_key,
            synthetic_fallback,
        } => {
            let mut cfg = store.config.clone();
            cfg.security.host_enabled = true;
            let fixed_code = code.clone();
            if let Some(fixed) = code {
                cfg.security.allow_unattended = true;
                cfg.security.permanent_password = fixed;
            }
            if let Some(r) = relay {
                cfg.network.relay_server = r;
            }
            if let Some(tb_host) = tarobird_relay_host {
                cfg.network.tarobird_relay.enabled = true;
                cfg.network.tarobird_relay.host = tb_host;
                cfg.network.tarobird_relay.tunnel_port = tarobird_tunnel_port;
                cfg.network.tarobird_relay.public_port = tarobird_public_port;
                if let Some(sni) = tarobird_server_name {
                    cfg.network.tarobird_relay.server_name = sni;
                }
                if let Some(ca) = tarobird_ca {
                    cfg.network.tarobird_relay.ca_cert_path = ca.to_string_lossy().into_owned();
                }
                if let Some(cert) = tarobird_cert {
                    cfg.network.tarobird_relay.client_cert_path =
                        cert.to_string_lossy().into_owned();
                }
                if let Some(key) = tarobird_key {
                    cfg.network.tarobird_relay.client_key_path = key.to_string_lossy().into_owned();
                }
            }
            let tb_uri = cfg.network.tarobird_relay.public_connect_uri();
            let tb_enabled = cfg.network.tarobird_relay.is_configured();
            let host = HostService::new(
                store.identity.clone(),
                store.pkcs8.clone(),
                cfg,
                synthetic_fallback,
            );
            if let Some(fixed) = fixed_code {
                host.set_access_code(fixed);
            }
            rt.block_on(async {
                let addr = host.start(port)?;
                let snap = host.snapshot();
                println!("TaroDesk Host Ready");
                println!("  Device ID:   {}", store.identity.formatted_id());
                println!("  Access Code: {}", snap.access_code);
                println!("  QUIC Listen: {addr}");
                if let Some(lan) = snap.network.primary_lan_ip {
                    println!("  LAN Direct:  {lan}:{}", addr.port());
                }
                if let Some(ts) = snap.network.tailscale_ip {
                    println!("  Tailscale:   {ts}:{}", addr.port());
                }
                if tb_enabled && let Some(uri) = tb_uri {
                    println!("  TaroBird Relay: {uri}");
                }
                println!("  TLS SHA-256: {}", snap.tls_fingerprint);
                println!("Press Ctrl+C to stop.");
                tokio::signal::ctrl_c().await?;
                host.stop();
                Ok::<(), anyhow::Error>(())
            })?;
        }
        Commands::Doctor { json } => {
            let relay = (!store.config.network.relay_server.trim().is_empty())
                .then(|| store.config.network.relay_server.clone());
            let report = rt.block_on(run_diagnostics(
                store.config.network.listen_port,
                relay.as_deref(),
            ));
            let perms = check_permissions(false);
            let displays = list_displays();
            let codecs = tarodesk_codec::supported_codecs();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "device_id": store.identity.device_id,
                        "fingerprint": store.identity.fingerprint,
                        "permissions": perms,
                        "displays": displays,
                        "codecs": codecs,
                        "network": report,
                    }))?
                );
            } else {
                println!("TaroDesk Doctor — System & Network Diagnostics");
                println!("  Device ID:    {}", store.identity.formatted_id());
                println!("  Platform:     {}", perms.platform.display_name());
                println!(
                    "  Permissions:  capture={} accessibility={} takeover_guard={}",
                    perms.screen_capture, perms.accessibility, perms.input_monitoring
                );
                println!("  Displays:     {}", displays.len());
                println!(
                    "  Codecs:       {}",
                    codecs
                        .iter()
                        .map(|c| c.display_name())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                for c in &report.checks {
                    println!(
                        "  [{}] {}: {}",
                        if c.ok { "PASS" } else { "WARN" },
                        c.name,
                        c.summary
                    );
                }
            }
        }
        Commands::Mcp => {
            rt.block_on(tarodesk_mcp::run_mcp_stdio(store))?;
        }
        Commands::Info => {
            let perms = check_permissions(false);
            let displays = list_displays();
            println!("TaroDesk v{}", env!("CARGO_PKG_VERSION"));
            println!("  Device Name:  {}", store.config.device_name);
            println!("  Device ID:    {}", store.identity.formatted_id());
            println!("  Fingerprint:  {}", store.identity.fingerprint);
            println!("  Config Path:  {}", store.path().display());
            println!("  Platform:     {}", perms.platform.display_name());
            println!("  Displays:     {}", displays.len());
            for d in displays {
                println!(
                    "    - {} [{}] {}x{} @{}x",
                    d.name, d.id, d.width, d.height, d.scale
                );
            }
        }
        Commands::Shot {
            target,
            code,
            output,
        } => {
            rt.block_on(async {
                let sess = tarodesk_core::RemoteSession::connect(
                    store.identity.clone(),
                    store.pkcs8.clone(),
                    ConnectOptions {
                        target,
                        access_code: code,
                        mode: SessionMode::ViewOnly,
                        auth_mode: AuthMode::AccessCode,
                        quality: store.config.display.default_quality,
                        preferred_codec: store.config.display.preferred_codec.to_wire(),
                        max_fps: 30,
                        adaptive_resolution: false,
                        request_trust: false,
                        transport_mode: store.config.network.transport_mode,
                        relay_server: (!store.config.network.relay_server.trim().is_empty())
                            .then(|| store.config.network.relay_server.clone()),
                        expected_fingerprint: None,
                    },
                );
                for _ in 0..100 {
                    let snap = sess.snapshot();
                    if let Some(frame) = snap.latest_frame {
                        let img = image::ImageBuffer::<image::Rgba<u8>, _>::from_raw(
                            frame.width,
                            frame.height,
                            frame.data.clone(),
                        )
                        .ok_or_else(|| anyhow::anyhow!("invalid_frame_buffer"))?;
                        img.save(&output)?;
                        println!(
                            "Saved {}x{} screenshot to {}",
                            frame.width,
                            frame.height,
                            output.display()
                        );
                        sess.disconnect();
                        return Ok::<(), anyhow::Error>(());
                    }
                    if let SessionStateKind::Error(e) = snap.status {
                        anyhow::bail!("shot failed: {e}");
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                sess.disconnect();
                anyhow::bail!("timed out waiting for first frame");
            })?;
        }
    }

    Ok(())
}
