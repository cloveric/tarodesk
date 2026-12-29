//! Built-in Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.
//!
//! Inspired by QuickDesk, CrossDesk, and TailRemote's agent-first automation:
//! allows AI agents (Claude Code, Codex, Antigravity) to inspect authorized
//! remote screens, send mouse/keyboard/shortcut inputs, browse files, and run
//! network diagnostics safely over TaroDesk's encrypted QUIC sessions.

use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use image::{ImageBuffer, Rgba};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Cursor;
use std::sync::Arc;
use tarodesk_core::{ConfigStore, ConnectOptions, RemoteSession, SessionStateKind};
use tarodesk_protocol::{AuthMode, InputEvent, KeyCode, SessionMode, session::MouseButton};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub async fn run_mcp_stdio(store: ConfigStore) -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();
    let mut sessions: HashMap<String, Arc<RemoteSession>> = HashMap::new();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(json!({}));

        if id.is_none() {
            // Notification (e.g., notifications/initialized)
            continue;
        }

        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {
                        "name": "tarodesk-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "capabilities": {
                        "tools": {}
                    }
                }
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": tool_schemas()
                }
            }),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                let result = handle_tool_call(&store, &mut sessions, name, args).await;
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result
                })
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {method}")
                }
            }),
        };

        let mut out = serde_json::to_vec(&response)?;
        out.push(b'\n');
        stdout.write_all(&out).await?;
        stdout.flush().await?;
    }

    for (_, sess) in sessions {
        sess.disconnect();
    }
    Ok(())
}

fn tool_schemas() -> Value {
    json!([
        {
            "name": "tarodesk_list_saved_devices",
            "description": "List saved TaroDesk devices and local identity info.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "tarodesk_connect",
            "description": "Connect to a remote TaroDesk host via tarobird://relay:443, ip:port, or 9-digit Device ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "tarobird://host:443, ip:port, or 9-digit device ID" },
                    "access_code": { "type": "string", "description": "6-digit access code or password" },
                    "view_only": { "type": "boolean" }
                },
                "required": ["target"]
            }
        },
        {
            "name": "tarodesk_screenshot",
            "description": "Capture the latest decoded remote desktop frame as a PNG image.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" }
                },
                "required": ["session_id"]
            }
        },
        {
            "name": "tarodesk_click",
            "description": "Click at normalized coordinates (0.0..1.0) on the remote display.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "nx": { "type": "number" },
                    "ny": { "type": "number" },
                    "button": { "type": "string", "enum": ["left", "right", "middle"] }
                },
                "required": ["session_id", "nx", "ny"]
            }
        },
        {
            "name": "tarodesk_type_text",
            "description": "Type Unicode text into the focused remote application.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "text": { "type": "string" }
                },
                "required": ["session_id", "text"]
            }
        },
        {
            "name": "tarodesk_key",
            "description": "Press and release a key code (e.g., Enter, Escape, Tab).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "code": { "type": "string" }
                },
                "required": ["session_id", "code"]
            }
        },
        {
            "name": "tarodesk_disconnect",
            "description": "Close an active TaroDesk remote session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" }
                },
                "required": ["session_id"]
            }
        }
    ])
}

async fn handle_tool_call(
    store: &ConfigStore,
    sessions: &mut HashMap<String, Arc<RemoteSession>>,
    name: &str,
    args: Value,
) -> Value {
    if !matches!(name, "tarodesk_list_saved_devices" | "tarodesk_disconnect")
        && !store.config.security.mcp_enabled
    {
        return json!({
            "isError": true,
            "content": [{
                "type": "text",
                "text": "MCP remote control is disabled. Enable Settings -> AI / MCP (security.mcp_enabled = true) to authorize AI agent control."
            }]
        });
    }

    match name {
        "tarodesk_list_saved_devices" => {
            let redacted_devices: Vec<Value> = store
                .config
                .saved_devices
                .iter()
                .map(|d| {
                    json!({
                        "id": d.id,
                        "name": d.name,
                        "target": d.target,
                        "device_id": d.device_id,
                        "platform": d.platform,
                        "favorite": d.favorite,
                        "tags": d.tags,
                        "last_connected_ms": d.last_connected_ms,
                        "preferred_quality": d.preferred_quality,
                        "has_saved_access_code": d.access_code.is_some(),
                        "notes": d.notes,
                    })
                })
                .collect();
            let text = serde_json::to_string_pretty(&json!({
                "local_device_id": store.identity.formatted_id(),
                "local_name": store.config.device_name,
                "mcp_enabled": store.config.security.mcp_enabled,
                "saved_devices": redacted_devices,
                "active_sessions": sessions.keys().collect::<Vec<_>>(),
            }))
            .unwrap_or_default();
            json!({ "content": [{ "type": "text", "text": text }] })
        }
        "tarodesk_connect" => {
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let access_code = args
                .get("access_code")
                .and_then(Value::as_str)
                .map(String::from);
            let view_only = args
                .get("view_only")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let sess = RemoteSession::connect(
                store.identity.clone(),
                store.pkcs8.clone(),
                ConnectOptions {
                    target,
                    access_code,
                    mode: if view_only {
                        SessionMode::ViewOnly
                    } else {
                        SessionMode::Control
                    },
                    auth_mode: AuthMode::AccessCode,
                    quality: store.config.display.default_quality,
                    preferred_codec: store.config.display.preferred_codec.to_wire(),
                    max_fps: 30,
                    adaptive_resolution: true,
                    request_trust: false,
                    transport_mode: store.config.network.transport_mode,
                    relay_server: (!store.config.network.relay_server.is_empty())
                        .then(|| store.config.network.relay_server.clone()),
                    expected_fingerprint: None,
                },
            );
            for _ in 0..80 {
                let snap = sess.snapshot();
                if matches!(
                    snap.status,
                    SessionStateKind::Connected | SessionStateKind::Error(_)
                ) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            let snap = sess.snapshot();
            let sid = sess.id.to_string();
            if snap.status == SessionStateKind::Connected {
                sessions.insert(sid.clone(), sess);
                json!({
                    "content": [{
                        "type": "text",
                        "text": json!({
                            "session_id": sid,
                            "host_name": snap.host_name,
                            "controlling": snap.controlling,
                            "displays": snap.displays,
                        }).to_string()
                    }]
                })
            } else {
                json!({
                    "isError": true,
                    "content": [{ "type": "text", "text": format!("Connect failed: {:?}", snap.status) }]
                })
            }
        }
        "tarodesk_screenshot" => {
            let sid = args.get("session_id").and_then(Value::as_str).unwrap_or("");
            let Some(sess) = sessions.get(sid) else {
                return json!({ "isError": true, "content": [{ "type": "text", "text": "unknown session_id" }] });
            };
            let snap = sess.snapshot();
            let Some(frame) = snap.latest_frame else {
                return json!({ "isError": true, "content": [{ "type": "text", "text": "no frame received yet" }] });
            };
            if let Some(img) =
                ImageBuffer::<Rgba<u8>, _>::from_raw(frame.width, frame.height, frame.data.clone())
            {
                let mut png_bytes = Cursor::new(Vec::new());
                if img
                    .write_to(&mut png_bytes, image::ImageFormat::Png)
                    .is_ok()
                {
                    return json!({
                        "content": [{
                            "type": "image",
                            "data": STANDARD.encode(png_bytes.into_inner()),
                            "mimeType": "image/png"
                        }]
                    });
                }
            }
            json!({ "isError": true, "content": [{ "type": "text", "text": "png_encode_failed" }] })
        }
        "tarodesk_click" => {
            let sid = args.get("session_id").and_then(Value::as_str).unwrap_or("");
            let nx = args
                .get("nx")
                .and_then(Value::as_f64)
                .unwrap_or(0.5)
                .clamp(0.0, 1.0);
            let ny = args
                .get("ny")
                .and_then(Value::as_f64)
                .unwrap_or(0.5)
                .clamp(0.0, 1.0);
            let btn = match args.get("button").and_then(Value::as_str).unwrap_or("left") {
                "right" => MouseButton::Right,
                "middle" => MouseButton::Middle,
                _ => MouseButton::Left,
            };
            let Some(sess) = sessions.get(sid) else {
                return json!({ "isError": true, "content": [{ "type": "text", "text": "unknown session_id" }] });
            };
            sess.send_input(InputEvent::MouseButton {
                nx,
                ny,
                button: btn,
                down: true,
                clicks: 1,
            });
            sess.send_input(InputEvent::MouseButton {
                nx,
                ny,
                button: btn,
                down: false,
                clicks: 1,
            });
            json!({ "content": [{ "type": "text", "text": "ok" }] })
        }
        "tarodesk_type_text" => {
            let sid = args.get("session_id").and_then(Value::as_str).unwrap_or("");
            let text = args
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let Some(sess) = sessions.get(sid) else {
                return json!({ "isError": true, "content": [{ "type": "text", "text": "unknown session_id" }] });
            };
            sess.send_input(InputEvent::Text { text });
            json!({ "content": [{ "type": "text", "text": "ok" }] })
        }
        "tarodesk_key" => {
            let sid = args.get("session_id").and_then(Value::as_str).unwrap_or("");
            let code_str = args.get("code").and_then(Value::as_str).unwrap_or("");
            let Some(sess) = sessions.get(sid) else {
                return json!({ "isError": true, "content": [{ "type": "text", "text": "unknown session_id" }] });
            };
            let Ok(code) = serde_json::from_value::<KeyCode>(Value::String(code_str.to_string()))
            else {
                return json!({ "isError": true, "content": [{ "type": "text", "text": "unknown key code" }] });
            };
            sess.send_input(InputEvent::Key {
                code,
                down: true,
                repeat: false,
            });
            sess.send_input(InputEvent::Key {
                code,
                down: false,
                repeat: false,
            });
            json!({ "content": [{ "type": "text", "text": "ok" }] })
        }
        "tarodesk_disconnect" => {
            let sid = args.get("session_id").and_then(Value::as_str).unwrap_or("");
            if let Some(sess) = sessions.remove(sid) {
                sess.disconnect();
            }
            json!({ "content": [{ "type": "text", "text": "disconnected" }] })
        }
        _ => json!({ "isError": true, "content": [{ "type": "text", "text": "unknown tool" }] }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mcp_tool_schemas_and_list_saved_devices_work() {
        let schemas = tool_schemas();
        let arr = schemas.as_array().unwrap();
        assert!(arr.len() >= 7);
        assert!(arr.iter().any(|t| t["name"] == "tarodesk_screenshot"));

        let tmp =
            std::env::temp_dir().join(format!("tarodesk-mcp-test-{}.toml", std::process::id()));
        let mut store = ConfigStore::load_from(&tmp).unwrap();
        store.config.saved_devices.push(tarodesk_core::SavedDevice {
            id: "dev-1".into(),
            name: "Studio Mac".into(),
            target: "10.0.0.5:47820".into(),
            device_id: Some("123456789".into()),
            platform: tarodesk_protocol::TargetPlatform::Macos,
            favorite: true,
            tags: vec![],
            last_connected_ms: 0,
            preferred_quality: tarodesk_protocol::QualityPreset::Balanced,
            access_code: Some("999888".into()),
            notes: String::new(),
        });
        let mut sessions = HashMap::new();
        let out = handle_tool_call(
            &store,
            &mut sessions,
            "tarodesk_list_saved_devices",
            json!({}),
        )
        .await;
        let text = out["content"][0]["text"].as_str().unwrap();
        assert!(
            !text.contains("999888"),
            "saved access codes must NEVER leak through MCP device listing"
        );
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["local_device_id"], store.identity.formatted_id());
        assert_eq!(parsed["saved_devices"][0]["has_saved_access_code"], true);

        // Mutating/connect tools must be rejected while security.mcp_enabled == false
        let denied = handle_tool_call(
            &store,
            &mut sessions,
            "tarodesk_connect",
            json!({ "target": "127.0.0.1:47820" }),
        )
        .await;
        assert_eq!(denied["isError"], true);
        let _ = std::fs::remove_file(&tmp);
    }
}
