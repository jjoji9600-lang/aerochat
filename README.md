# AeroChat

> 抗量子传输 · 端到端加密 · 零知识中继的跨平台即时图文语音聊天套件

AeroChat 是一套用 Rust 打造的自托管加密聊天工具，包含 **Windows 桌面端、Android 原生端、零安装 Web 端与独立服务端** 四个部分。文字和图片在离开设备前完成端到端加密，中继服务器只看到匿名房间哈希和随机密文——不需要账号、不需要数据库、消息不落盘。

- 当前版本：**v0.1.0**
- 协议版本：`1`
- 许可：MIT
- Windows 交付物：`AeroChat.exe`、`aerochat-server.exe`
- Android 交付物：`AeroChat-arm64.apk`

---

## 核心特性

### 端到端加密（内容层）

- 房间内所有文字、图片、语音、文件名与配文均使用 **HKDF-SHA256 + XChaCha20-Poly1305** 加密后再发送。
- 服务端只能看到一个匿名 `room_hash`、随机 `msg_id` 和 Base64 密文信封，**无法解密，也无法得知明文房间名与房间密钥**。
- Web 端内嵌纯 JS 实现的 SHA-256 / HMAC / HKDF / XChaCha20-Poly1305，**不依赖 `crypto.subtle`**，在普通 HTTP 源（无 HTTPS 证书的 IP 地址）下也能完成加密；与 Rust 端通过 `aerochat-web` 中的 Node.js 跨语言测试保持比特级一致。
- 图片与语音原始大小上限均为 6 MiB；单帧协议上限 16 MiB。语音协议时长上限 5 分钟，三端录音界面 60 秒自动停止并发送。
- 语音协议支持 WebM / Ogg / MP4 / MP3 / WAV / AAC；**三端录音发送时统一转码为 16 kHz 单声道 16-bit PCM WAV**（60 秒约 1.9 MB，仍低于 6 MiB 上限），接收端用 Blob URL 在消息气泡内直接播放或保存，兼容 iPhone Safari（旧版 WebM/Opus 录音在 Safari 上可能无法播放）。
- 支持 **1:1 实时语音通话**：通话信令与 16 kHz PCM 音频帧同样用房间密钥做 **XChaCha20-Poly1305** 端到端加密，经 `ControlMessage::CallOp` 盲转发，服务端不缓存、不入 backlog、无法解密。

### 抗量子传输（原生端）

- 桌面端与 Android 端优先使用 **QUIC（UDP 7553）**；2 秒内连不上会自动无缝回退到同端口的 **ML-KEM-768 加密 TCP-Mux**。
- TCP-Mux 在连接建立时执行一次 **ML-KEM-768** 临时密钥封装握手：预共享令牌派生的密钥材料 + KEM 共享密钥 + 双向 15 字节随机盐，经 HKDF-SHA256 派生 `XChaCha20-Poly1305` 会话密钥，整条连接加密后再承载多路复用子流。
- 注意：抗量子传输层只存在于原生端。Web 端为纯 JS 内容层加密，外层是 HTTP + WebSocket，公网部署建议前置 HTTPS 反向代理。

### 零知识中继服务端

- 仅监听两个端口：`7553`（QUIC/UDP + 加密 TCP-Mux/TCP）与 `7554`（Web 页面 + WebSocket）。生产部署还可通过 nginx 在 `7555` 提供 HTTPS/WSS 安全入口（见下文）。
- 纯内存密文回溯缓存：**最多 40 条 / 24 MiB**，超出自动淘汰，服务重启即清空，**永不落盘**。
- 防重放 **HMAC-SHA256** 挑战-响应认证，主令牌永远不在网络上明文传输。
- 权限分级：匹配永久主令牌为 `Owner`（可签发短票据）；匹配短票据为 `GuestTicket`（可正常收发，但**不能再次签发**新票据）。
- 房主可签发 **5 分钟（300 秒）短票据** `tk_xxxxxxxx`，用于生成不含永久主令牌的 Web 邀请链接。

### 三端体验

| 平台 | 亮点 |
| --- | --- |
| **Windows 桌面端**（Tauri 2） | 多房间与在线成员、`Ctrl+V` 粘贴截图、拖拽多图直发、Canvas 压缩预览、灯箱看图、保存图片到 `下载\AeroChat`、🎤 语音录制与播放、📞 实时语音通话、托盘保活、便携模式（配置随 exe 走）、内置本地测试服务端、一键复制 5 分钟 Web 邀请链接 |
| **Android**（JNI + 原生 WebView） | **不申请任何 VPN 权限**、纯 `dataSync` 前台服务保活，与 Clash 共存；系统相册多选发图、`MediaStore` 保存到相册、原生剪贴板、通知保活、🎤 语音录制与播放（首次录音才按需申请 `RECORD_AUDIO`）、📞 实时语音通话；仅 `arm64-v8a`，minSdk 28 / targetSdk 35 |
| **Web 端** | 单页自包含 HTML；打开 `http://<服务器>:7554/` 会自动升级到 `https://<服务器>:7555/` 安全版（保留房间配置/邀请参数），在页面点击 🎤 录音、再点一次即加密发送，并支持 📞 实时语音通话；房间配置存 `localStorage`、首次进房起名弹窗、进房后立即用 `history.replaceState` 擦除地址栏、一键焚毁本地缓存 |

---

## 仓库结构

```text
aerochat/
├── Cargo.toml                      # 6-Crate Workspace（Release: opt-level="z" + LTO + strip）
├── crates/
│   ├── aerochat-proto/             # 共享协议、帧编解码、加密、TLS 指纹与双栈传输
│   │   └── src/  types.rs · frame.rs · crypto.rs · tls.rs · mux.rs
│   ├── aerochat-core/              # 跨端聊天引擎：多房间、重连、加解密、配置持久化
│   │   └── src/  engine.rs · config.rs · tests/e2e_chat.rs
│   ├── aerochat-server/            # 零知识中继服务端（CLI + 库）
│   │   └── src/  main.rs · lib.rs
│   ├── aerochat-desktop/           # Tauri 2 桌面端
│   │   ├── src/main.rs             # Tauri 命令、托盘、存图、本地测试服
│   │   ├── web/                    # index.html · styles.css · app.js（零构建）
│   │   └── tauri.conf.json
│   ├── aerochat-android/           # Android Rust 动态库（JNI + 127.0.0.1 本地令牌 API）
│   │   └── src/  lib.rs · mobile_ui.html
│   └── aerochat-web/               # 纯 Rust HTTP + RFC 6455 WebSocket 网关
│       └── src/  ws.rs · lib.rs · web_chat.html
├── android/                        # 无 Gradle 的 Android 原生壳
│   ├── AndroidManifest.xml
│   └── src/dev/aerochat/android/   # MainActivity.java · AeroChatService.java
├── scripts/
│   ├── build-release.ps1           # Windows 测试 + Release 编译 + 交付物复制
│   └── build-android-apk.ps1       # 纯 SDK 打包、对齐、签名 APK
├── release/                        # 构建产物输出目录（不入库）
├── LICENSE                         # MIT 许可
├── TODO.md                         # 路线图与待办
└── README.md
```

---

## 快速开始

### 1. 启动服务端

使用已编译产物（或自行构建后）：

```powershell
# 简短方式：命令行参数
.\release\aerochat-server.exe `
  --bind 0.0.0.0:7553 `
  --web-bind 0.0.0.0:7554 `
  --token "<请替换为高强度共享令牌>"
```

更推荐 TOML 配置文件方式（`--config` 加载后，文件内容优先于命令行的 `--bind` / `--token`）：

```toml
# server.toml
bind_addr = "0.0.0.0:7553"
web_bind_addr = "0.0.0.0:7554"
token = "<请替换为高强度共享令牌>"
```

```powershell
.\release\aerochat-server.exe --config .\server.toml
```

- `--token` 也可用环境变量 `AEROCHAT_TOKEN` 提供（仅在未使用 `--config` 时生效）。
- 不传任何令牌时会使用内置占位值——**只能用于本机临时测试，切勿用于公网**。
- 配置文件包含主令牌，请妥善保管权限（Linux 建议 `chmod 600`）。
- 启动后控制台会打印监听地址与 TLS 证书指纹。

Linux 上可作为 systemd 服务常驻（示意）：

```ini
[Unit]
Description=AeroChat zero-knowledge relay
After=network-online.target

[Service]
ExecStart=/usr/local/bin/aerochat-server --config /etc/aerochat/server.toml
Restart=on-failure
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

防火墙需放行：TCP/UDP `7553`（原生端），TCP `7554`（Web 端）；如需浏览器直接录音与语音通话，还需放行 TCP `7555`（HTTPS/WSS 安全版）；如仅使用 Web 端，`7553` 可不对公网开放。

### 2. 配置客户端

三端需要填入**一致**的服务端地址、服务端令牌、房间暗号与房间密钥：

| 设置项 | 说明 |
| --- | --- |
| 服务器地址 | 原生端填 `服务器IP或域名:7553`；Web 端可访问 `http://<服务器>:7554/`，要直接录音/通话则用 `https://<服务器>:7555/` |
| 服务器令牌 | 与服务端 `token` 完全一致 |
| 房间暗号 `room_code` | 多台设备约定相同的暗号即进入同一加密房间 |
| 房间密钥 `secret` | 端到端加密密钥，只保存在客户端本地，绝不上传服务端 |

- **Windows**：双击 `release\AeroChat.exe`，在设置面板填入上述配置并连接。配置默认保存在 `%APPDATA%\AeroChat\aerochat.json`；若在 exe 同级目录放置 `aerochat.json`（或在设置里切换）则启用便携模式。
- **Android**：安装 `release\AeroChat-arm64.apk`（需要允许安装未知来源应用）。配置保存在应用私有目录；首次启动不会预填服务端令牌。
- **Web**：浏览器打开 `http://<服务器>:7554/` 或房主分享的邀请链接，会自动跳转到 `https://<服务器>:7555/` 安全版并保留当前配置；在安全版里填写/沿用配置并连接后，点击 🎤 即可直接录音发送、点击 📞 进行实时语音通话。

> 客户端首次启动会预填演示用的默认房间与默认服务器地址，请务必替换为自己的房间暗号、房间密钥与服务端令牌后再用于真实通信。

### 3. 生成邀请链接（可选）

在桌面端或 Web 端的房间内点击「复制 Web 邀请链接」，客户端会向服务端申请一个 5 分钟有效的短票据，并生成形如下列的链接：

```text
http://<服务器>:7554/#r=<房间暗号>&k=<房间密钥>&t=tk_xxxxxxxx[&n=<房间名>]
```

- 参数位于 URL 的 `#fragment`，不会随 HTTP 请求发送到服务器或进入网关日志。
- 页面加载后会立即用 `history.replaceState` 擦除地址栏中的片段。
- 票据过期后无法再用它认证新的连接（已建立的连接不受影响）；访客身份不能再次签发票据。
- **当前 Android 端还没有邀请链接按钮**（见 [TODO.md](TODO.md) P0）。

### 4. 发送语音消息

三端操作方式一致：点击输入栏的 **🎤 语音** 按钮开始录音，按钮会变为「■ 发送 m:ss」，再次点击结束并立即端到端加密发送；录音期间可点击「取消」丢弃本次录音。单条录音最长 **60 秒**，到时自动停止并发送。

- 语音与文字、图片共用同一套房间密钥（`ChatPayload::Audio`），服务端同样只能看到匿名 `room_hash` 与密文信封；气泡内的 `<audio>` 控件在本地解密后直接播放。发送前 Web/桌面/Android 都用 WebAudio 把录音解码并转码为 WAV；播放时把 data URL 转成 Blob URL，避免 iPhone Safari 对 `data:` 音频支持不稳定或 WebM/Opus 无法解码而无声。
- **Web 端（HTTPS 安全版）**：浏览器只在 **HTTPS 或 `localhost`** 安全上下文下开放麦克风。`https://<服务器>:7555/` 使用 Let's Encrypt 为公网 IP 签发的 160 小时短周期证书（nginx 反向代理到 `127.0.0.1:7554`，含 WebSocket 升级），浏览器直接信任该证书；`acme.sh` cron 会在到期前自动续期并 reload nginx。
- **Web 端（HTTP 自动升级）**：浏览器禁止非安全 HTTP 页面调用麦克风，这是浏览器强制策略，页面 JS 无法绕过。因此通过 `http://<服务器>:7554/` 访问时，页面会自动跳转到 `https://<服务器>:7555/` 安全版：已有的房间配置（含邀请链接的 `#` 锚点参数与昵称）会被带过去、加载后立即擦除，随后点击 🎤 录音、再点一次即可发送。旧版文件选择回退代码仍保留，作为无法升级到安全版时的备用路径。
- **Android 端**不申请 VPN 权限；首次点击语音按钮时才会弹出系统麦克风授权（`RECORD_AUDIO`），由 `WebChromeClient.onPermissionRequest` 桥接给 WebView。录音后统一转码为 WAV，不再依赖 WebView 的 Opus/WebM 编码。
- **桌面端**使用 WebView2 的 `MediaRecorder`，首次录音时由系统/WebView 弹出麦克风权限请求。录音文件不会落盘，仅以内存形式参与加密与发送。

### 5. 语音通话（实时）

- 在桌面端/Android 端的在线设备列表或顶部「📞 通话」按钮发起呼叫；Web 端在侧栏在线设备旁点击 📞（顶栏「通话」在只有一台其他在线设备时可直接呼叫）。
- 对端出现「来电」面板，可接听/拒绝；接通后显示通话计时，点挂断结束；30 秒无人接听自动取消。当前为**同一房间内 1:1 通话**，不支持多人通话。
- 采集流程：`getUserMedia` → WebAudio `ScriptProcessor` → 降采样为 16 kHz 单声道 16-bit PCM → 约每 42ms 一帧 → 用房间密钥做 XChaCha20-Poly1305 → `ControlMessage::CallOp { room_hash, payload_b64 }` 盲转发 → 接收端解密后按序排入 `AudioBufferSourceNode` 播放。服务端**不保存通话数据、不写入消息回溯缓存**，也看不到信令或音频内容。
- 通话信令（`call_invite` / `call_accept` / `call_reject` / `call_end`）与 `call_audio` 帧都封装在同一个端到端加密 JSON 中；依据房间密钥认证，错误密钥的客户端无法解出有效信令/音频。
- **前提**：Web 端实时通话与直接录音必须使用 HTTPS 安全版（`https://<服务器>:7555/`）；桌面端与 Android 端不受此限制。HTTP 页面打开时就会自动升级到 HTTPS 安全版（携带当前房间配置到 URL `#` 锚点，加载后立即擦除）；调用页面内麦克风无需任何额外点击。

---

## 配置说明

### 服务端 TOML

| 字段 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `bind_addr` | SocketAddr | `0.0.0.0:7553` | QUIC(UDP) 与加密 TCP-Mux(TCP) 共用监听地址 |
| `web_bind_addr` | SocketAddr \| 省略 | `0.0.0.0:7554` | Web 页面与 WebSocket 监听地址 |
| `token` | string | 占位值 | 共享主令牌，用于 HMAC 鉴权与 TCP-Mux 会话密钥派生 |

### 客户端 `aerochat.json`

桌面端与 Android 共用同一配置模型（`crates/aerochat-core/src/config.rs`）：

| 字段 | 说明 |
| --- | --- |
| `client_id` | 本机唯一标识（UUID v4） |
| `device_name` | 在线成员列表显示名 |
| `server_addr` | 中继服务器地址 `host:port` |
| `server_token` | 服务端共享令牌 |
| `active_room_id` | 当前选中的房间 ID |
| `rooms[]` | 房间列表：`id`、`name`、`room_code`、`secret` |
| `auto_connect` | 启动后是否自动连接 |
| `minimize_to_tray` | 关闭窗口时是否最小化到托盘（桌面端） |

> 配置文件包含服务端令牌与房间密钥，**请勿提交到 Git、发给他人或截图外传**。
>
> 源码中的默认 `server_addr` 是占位地址 `chat.example.com:7553`，并非真实可用的中继；请在客户端设置里改成你自己部署的服务器地址。

---

## 构建

### 前置环境

| 依赖 | 用途 |
| --- | --- |
| Rust 1.80+（stable） | 全部 crate 的编译 |
| Node.js | `aerochat-web` 的跨语言加密互通测试（运行时调用 `node`） |
| VS 2022 Build Tools（MSVC + Windows SDK） | Windows 原生编译 |
| Android SDK（build-tools、platform）、NDK 27、JDK 11+（推荐 17/21）、`cargo-ndk` | Android 交叉编译与 APK 打包 |

### Windows 桌面端 + 服务端

```powershell
.\scripts\build-release.ps1
```

脚本会自动探测并加载 MSVC 环境，执行 `cargo test --workspace` 与 `cargo build --release --workspace`，然后将 `AeroChat.exe` 与 `aerochat-server.exe` 复制到 `release\`，并恢复 Medium 完整性级别（避免 Windows 拦截或 WebView2 异常）。

也可以直接使用 Cargo：

```powershell
cargo test --workspace
cargo build --release -p aerochat-desktop -p aerochat-server
```

### Android APK（arm64-v8a，零 Gradle）

```powershell
cargo ndk -t arm64-v8a build --release -p aerochat-android
.\scripts\build-android-apk.ps1
```

- 打包脚本使用 `aapt2 + javac + d8 + zipalign + apksigner`，不依赖 Gradle。
- `libaerochat_android.so` 以 `ZIP_STORED` 写入并做 `zipalign -p 4` 页对齐；输出 `release\AeroChat-arm64.apk`。
- 首次运行会在 `target\` 下自动生成一个**本地开发用签名密钥**；如需分发请改用你自己的签名密钥重新签名。
- 也可手动使用 `cargo build --release --target aarch64-linux-android -p aerochat-android`（需自行配置 NDK 链接器环境）。

### Web 端

Web 端页面内嵌在 `aerochat-server` 二进制中（`crates/aerochat-web/src/web_chat.html`）。修改页面后只需重新构建并重启服务端：

```powershell
cargo build --release -p aerochat-server
```

无需额外的前端打包步骤。

### 测试

```powershell
cargo test --workspace
# 依赖已缓存时可离线执行：
cargo test --workspace --offline
```

覆盖内容：协议加解密与防重放、语音载荷往返与错密钥拒绝、实时通话 `CallOp` 盲转发且不进 backlog/不回显发送方、TCP-Mux 并发子流、服务端多客户端端到端图文语音互通 / 错密钥拒绝 / 后上线补收、5 分钟短票据隔离、HTTP 与 RFC 6455 WebSocket 握手、Android 本地 API 令牌校验，以及 Rust ↔ Web 端 Node.js 跨语言加密互操作（含语音载荷与通话信令/音频帧）。

---

## 协议与加密速览

### 房间与内容加密

```text
room_hash   = hex(SHA256("aerochat-room-v1:" + trim(room_code)))
room_key    = HKDF-SHA256(salt = "room:" + trim(room_code),
                          ikm  = trim(secret),
                          info = "aerochat-e2ee-xchacha20poly1305-v1", len = 32)
密文        = Base64(nonce[24] || XChaCha20-Poly1305(room_key, nonce, UTF8(JSON(ChatPayload))))
```

`ChatPayload` 支持三种类型，统一加密为 `EncryptedEnvelope`：

- `Text { text }`
- `Image { caption, file_name, mime_type, image_b64, size_bytes }`
- `Audio { file_name, mime_type, audio_b64, size_bytes, duration_ms }`

**实时通话**不新增 `ChatPayload`：通话 JSON（信令或 `{kind:"call_audio", call_id, from, to, seq, rate, pcm_b64}`）先序列化，再用同一把 `room_key` 通过 `seal_bytes`（nonce24 || XChaCha20-Poly1305 密文）加密，Base64 后放入 `ControlMessage::CallOp { room_hash, payload_b64 }`。服务端只转发给除发送方外的在线客户端，不写入聊天信封/backlog；接收端按 `call_id`、`from`/`to` 与 `seq` 校验并播放。Web 端与 Rust 端的 Node 跨语言测试已覆盖通话信令与音频帧的互通。

### 传输与认证

- **帧格式**：4 字节长度前缀 + JSON 帧。
- **控制消息**：`Hello → AuthChallenge → AuthResponse → AuthResult`，随后进行 `SubscribeRooms`、`Envelope` 广播、`PresenceList`、心跳、短票据签发与 `CallOp` 实时盲转发。
- **HMAC 认证**：`HMAC-SHA256(key = token_or_ticket, msg = "aerochat-auth-v1:" + nonce + ":" + client_id + ":" + bigEndianI64(timestamp))`，服务端校验时间窗与一次性随机挑战。
- **TCP-Mux 抗量子握手**：连接级一次 ML-KEM-768 密钥封装 + 预共享令牌 + 双向 15 字节随机盐，HKDF 信息为 `aerochat-pqc-mlkem768-xchacha20poly1305-v2`，整条连接由 `XChaCha20-Poly1305` 加密。
- **QUIC**：使用服务端启动时生成的临时自签名证书，支持 IP 字面量 SNI 回退；代码提供可选的 SHA-256 证书指纹固定能力，但当前客户端默认未启用（见 `TODO.md` P1）。

---

## 当前状态与已知限制

- v0.1.0 的 Windows、Android 与 Linux 服务端产物已在 `release\` 中。
- 仅支持文字、图片、语音消息与 1:1 实时语音通话，暂不支持通用文件（PDF/ZIP/DOCX 等）或多人群聊通话。
- 浏览器禁止非安全 HTTP 页面调用麦克风（平台限制）：打开 HTTP 的 `7554` 地址会自动升级到 `https://<IP>:7555/` 安全版，之后可在页面内直接点击 🎤 录音发送与发起实时语音通话（桌面端/Android 原生端无此限制）。
- 桌面端与 Android 端的聊天记录驻留内存，重启后依赖服务端最近 40 条密文回溯；Web 端记录保存在浏览器 `localStorage`（可一键焚毁）。
- 邀请短票据目前只能过期失效，尚不支持限次使用、手动吊销或踢出访客。
- 服务端 TLS 证书目前为内存生成，重启后指纹会变化；客户端尚未支持证书指纹固定。
- Web 端 HTTP 入口为 `7554`；HTTPS/WSS 安全入口由 nginx 在 `7555` 提供（Let's Encrypt 公网 IP 短周期证书，acme.sh cron 自动续期）；本仓库脚本未自动安装该 nginx 配置，需按部署记录配置。

后续计划见 [TODO.md](TODO.md)。

---

## 许可

MIT（见 `Cargo.toml` 中的 workspace `license` 字段）。
