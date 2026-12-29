<p align="center">
  <img src="assets/hero.svg" width="900" alt="TaroDesk — 源自 TaroBird 的纯 Rust 远程桌面" />
</p>

<h1 align="center">TaroDesk</h1>

<p align="center">
  <strong>从 <a href="https://github.com/cloveric/tarobird">TaroBird</a> 独立出来的 100% 纯 Rust 开源远程桌面。</strong><br/>
  QUIC + BBR 传输 · 4:4:4 无损文字与硬件 H.264 · 多机屏幕墙 · 双向文件传输 · 远程终端 PTY · 内置 MCP
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong> &nbsp;|&nbsp;
  <a href="#快速开始">快速开始</a> ·
  <a href="#核心特性">核心特性</a> ·
  <a href="docs/ARCHITECTURE.md">架构文档</a> ·
  <a href="docs/SELF_HOSTING.md">自建中转指南</a> ·
  <a href="SECURITY.md">安全说明</a>
</p>

---

**TaroDesk** 将 **[TaroBird](https://github.com/cloveric/tarobird)** 与 **[TaroBird Relay](https://github.com/cloveric/tarobird-relay)** 中历经实战打磨的远程屏幕控制、跨平台键鼠注入、本机防抢占监控、自适应画质与流控、性能遥测和自建中转引擎完全独立出来，打造为 **100% 纯 Rust** 的独立开源远程桌面产品 —— **无 Electron、无 Flutter、无 WebView、免注册账号、单文件双端合一**。

<a id="核心特性"></a>

## 核心特性

- **100% 纯 Rust 原生技术栈**：原生 GPU 硬件渲染界面（`egui` + `wgpu` Metal / DX12 / Vulkan），纯 Rust 调用 macOS ScreenCaptureKit 与 VideoToolbox、Windows Win32/SendInput、Linux X11 动态 `dlopen`（零 `-dev` 编译依赖）。
- **完整继承 TaroBird 远控核心能力**：
  - **本机防抢占保护（Local-Takeover Guard）**：通过系统级事件监听与专属事件源标签，一旦被控电脑本机有人移动鼠标或敲击键盘，立即释放所有按下按键并自动交还控制权。
  - **防卡键崩溃恢复日志（Held-Key Journal）**：追加式按键状态日志，异常断线或进程崩溃后绝不残留卡死的 `Ctrl`/`Cmd`/`Shift` 或鼠标按键。
  - **跨平台智能键位与快捷键面板**：支持 macOS ↔ Windows/Linux 智能 `⌘ ↔ Ctrl` 映射或物理键位模式，内置按目标系统自动适配的快捷键菜单（`⌘Tab`、`⌘Space`、`Alt+Tab`、`Win`、`Super` 等）以及小数累加平滑滚轮。
  - **自适应画质档位与流控**：内置 `流畅 720p` / `均衡 1080p` / `超清 QHD` / `锐利 3K` / `极清 4K` 5 档画质、动态在途帧窗口（`3..16`，拥塞自动降档 `3→2→1`、按流代际校验 ACK、尾帧保底不卡旧图、超时指数自恢复）、`LanGuard` 动态码率与分辨率阶梯降档，以及实时性能 HUD（FPS、端到端延迟与 p95、RTT、码率、丢帧/跳帧、链路类型）。
- **双引擎视频编码**：
  - **异步 VideoToolbox 硬件 H.264**：macOS 纯 Rust FFI 异步零 B 帧低延迟硬件编解码（macOS↔macOS 默认自动协商启用，支持实时动态调码率，拖动与滚动丝滑流畅）。
  - **TaroTile 4:4:4 无损文字编码**：64×64 脏块哈希 + LZ4 高速压缩，代码/终端/中文文字无色度抽样模糊，静止画面接近零带宽占用。
- **原生支持 TaroBird Relay（mTLS 反向隧道 + TURN UDP）+ QUIC 直连**：
  - **直接接入你已部署在 VPS 上的 [`cloveric/tarobird-relay`](https://github.com/cloveric/tarobird-relay)**！原生实现 `tarocub-relay-control-v4`、预热连接池 `pool-v1`、按需数据隧道 `data-v1`、TLS ClientHello SNI 零解密透传（`tarobird://relay.example.com:443`）以及 `screenUdp` TURN `ChannelData` 上的 QUIC-over-UDP 通道，中转全程不解密。
  - 局域网免配置**自动发现** + **Tailscale (`100.64.0.0/10`)** 自动识别 + 一键生成**连接二维码与 `tarobird://` / `tarodesk://` 链接**。
  - 直连使用并行 QUIC 单向流（单帧丢包不阻塞下一帧）；TCP 中转采用 16 KiB 帧内切片复用，键鼠控制消息可在视频大帧中途立即插队。
  - **零信任双向认证与安全加固**：TLS 1.3 密钥绑定（`export_keying_material`）+ 双向 Ed25519 挑战签名（防重放与模式篡改）、按 IP 暴破限流与访问码自动轮换、全局互斥控制权租约、`0600` 原子配置落盘，以及默认关闭的 PTY 终端与 MCP 授权开关。
  - 自带 `tarodesk-relay` 服务端同时支持 `--tarobird-config relay.json`（与 `tarobird-relay` 完全兼容的 mTLS 模式）以及零配置 9 位设备 ID NAT-to-NAT 加密桥接与 STUN/UDP。
- **超越传统桌面远控的现代效率工具**：
  - **多机屏幕墙（Screen Wall）**：`1×1` / `2×2` / `3×3` 实时预览多台远程电脑画面，一键点击放大接管。
  - **4 种会话模式**：远程控制 / 仅查看 / 仅传文件（双栏文件管理器）/ 远程交互式终端（POSIX PTY）。
  - **一键网络诊断（`tarodesk doctor`）**：自动检测局域网、Tailscale、UDP、STUN 公网 NAT、自建中转 RTT、系统权限与可用编码器。
  - **AI 原生 MCP Server（`tarodesk mcp`）**：内置标准 JSON-RPC 2.0 MCP 服务，支持 Claude Code / Codex / Antigravity 在授权后安全查看屏幕与自动化操控远程电脑。

<a id="快速开始"></a>

## 快速开始

### 从源码编译（纯 Rust，无需 Node / Flutter / CMake / vcpkg）

```bash
git clone https://github.com/cloveric/tarodesk.git
cd tarodesk
cargo build --release
```

编译产物位于 `target/release/`：
- `tarodesk`：原生桌面 GUI + 无头被控服务 + CLI + 网络诊断 + MCP Server
- `tarodesk-relay`：自建零知识中转与 STUN/UDP 服务端

### 启动使用

```bash
# 启动桌面端（同时支持被控与主控）
./target/release/tarodesk

# 以无头守护进程运行被控端并接入 TaroBird Relay
./target/release/tarodesk host --port 47820 \
  --tarobird-relay-host relay.example.com \
  --tarobird-ca /etc/tarocub-relay/ca.pem \
  --tarobird-cert /etc/tarocub-relay/client.pem \
  --tarobird-key /etc/tarocub-relay/client.key

# 通过 TaroBird Relay 或局域网一键连接 / 远程截图 / 诊断 / MCP
./target/release/tarodesk connect tarobird://relay.example.com:443 --code 123456
./target/release/tarodesk connect 192.168.1.20:47820 --code 123456
./target/release/tarodesk shot 192.168.1.20:47820 --code 123456 -o shot.png
./target/release/tarodesk doctor
./target/release/tarodesk mcp
```

## 开源许可

Copyright © 2026 Cloveric，基于 **AGPL-3.0-only** 协议开源，详见 [LICENSE](LICENSE)。
