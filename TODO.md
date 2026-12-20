# AeroChat 后续开发路线图（TODO.md）

> 当前版本：**v0.1.0**（已交付并实测验收 Windows `AeroChat.exe`、Android `AeroChat-arm64.apk`、零安装 Web 网页端、Linux VPS 常驻服务端 `aerochat-server`）

---

## 已完成里程碑（v0.1.0）
- [x] 双栈自适应传输（QUIC UDP 优先 + 2 秒自动无缝切换 **NIST FIPS 203 `ML-KEM-768` 抗量子** 加密 TCP-Mux）
- [x] 房间级端到端加密（`HKDF-SHA256` + `XChaCha20-Poly1305`），服务端完全零知识、24 MiB / 40 条有界内存缓存
- [x] Windows 桌面端（多房间、在线成员、`Ctrl+V` 贴截图、拖拽多图、Canvas 压缩、滚轮灯箱、一键保存到下载目录、便携模式、托盘保活、内置测试服）
- [x] 安卓原生端（无 VPN 冲突兼容 Clash、原生相册多选发图、`MediaStore` 保存到系统相册、原生剪贴板复制、前台通知保活）
- [x] 零安装 Web 端（纯 JS 比特级互通加密、不依赖 HTTPS WebCrypto、浏览器 `localStorage` 缓存与一键焚毁、首次点开链接起名弹窗、进房瞬间自动擦除地址栏）
- [x] 5 分钟限时短邀请票据（`tk_xxxxxxxx`、仅房主可签发、防访客二次转发扩散）

---

## P0 — 近期高优先级（建议优先推进）

- [ ] **安卓端同步支持「🔗 一键复制 5 分钟 Web 邀请链接」**
  - 在 `crates/aerochat-android/src/lib.rs` 补充 `POST /api/invite/create` 路由调用 `engine.create_invite_ticket(300)`；
  - 在 `mobile_ui.html` 房间页和聊天顶部加按钮，调用原生 `AndroidBridge.copyText` 直接复制 5 分钟限时短链接给手机微信好友。
- [ ] **限时短票据精细化控制（限次 + 手动吊销 + 踢出访客）**
  - 为 `CreateInviteTicket` 增加 `max_uses: Option<u32>`（例如「仅限 1 人进入」「5 分钟内有效」）；
  - 房主界面展示当前有效短票据列表，支持一键作废、或从在线成员列表踢出指定访客。
- [ ] **端到端加密通用小文件传输（PDF / ZIP / DOCX / TXT）**
  - 在 `ChatPayload` 新增 `File { file_name, mime_type, data_b64, size_bytes }`（限制 ≤ 6 MiB，或升级分片流式传输支持 50 MiB+）；
  - Windows / Android / Web 三端支持拖拽/选择任意文件加密传输与一键下载。
- [ ] **新消息桌面提醒与未读小红点**
  - Windows 桌面端最小化到托盘时，收到非本人新消息弹出系统通知或托盘提示音，并按房间显示未读消息数角标；
  - 安卓端后台收到新加密消息时更新通知栏摘要（注意隐私：通知栏默认仅提示「收到一条新加密消息」，不泄露明文内容）。

---

## P1 — 安全加固与日常体验升级

- [ ] **HTTPS / WSS 域名反代配置模板（Nginx / Caddy）**
  - 提供一键反向代理模板，将 `7554` 升级为 `https://chat.yourdomain.com` + `wss://`，进一步消除运营商对明文 HTTP 外层与 WebSocket 握手的干扰。
- [ ] **服务端 TLS 证书持久化与指纹固定（Pinning）**
  - 将 `rcgen` 首次生成的自签名证书与私钥持久化到 `/etc/aerochat/cert.der` 和 `key.der`，使 VPS 重启后证书指纹不变，客户端可开启严格 SHA-256 指纹固定防中间人。
- [ ] **阅后即焚消息与消息撤回**
  - 支持发送「阅读后 30 秒自动销毁」的定时焚毁文字/图片；
  - 支持发送方广播 `ControlMessage::Recall { msg_id }`，让各端同步从内存与 `localStorage` 中抹除指定消息。
- [ ] **Web 端离线重连与短票据续期优化**
  - 访客在 5 分钟内凭短票据成功认证进房后，由服务端签发一个仅绑定该 `client_id` 的临时内存重连会话凭证，避免访客切后台锁屏 6 分钟后无法恢复已加入的同一会话（而新设备仍无法使用已过期的邀请链接）。
- [ ] **多图九宫格排版与聊天记录本地搜索**
  - 桌面端与 Web 端支持按关键词搜索当前房间已解密文字与图片文件名；
  - 多图连发时支持按批次折叠展示，点击灯箱左右键切换上一张/下一张图片。

---

## P2 — 长期演进与工程打磨

- [ ] **安卓端兼容性扩展**
  - 评估增加 `zipalign -P 16` 16KB 页对齐（面向 Android 15+ 新机型）及可选 `x86_64` 模拟器 ABI；
  - 支持拍照直发（`MediaStore.ACTION_IMAGE_CAPTURE`）与分享菜单接入（在系统相册点「分享 → AeroChat」直接加密发图）。
- [ ] **本地持久化加密数据库（桌面端 & 安卓端）**
  - 当前桌面端与安卓端聊天记录驻留内存（重启后仅靠服务端最近 40 条密文补发）；可按用户开关提供本地经主密码加密的 SQLite/JSONL 归档，并保留一键焚毁能力。
- [x] **端到端加密语音消息**（桌面端 / Android / Web 三端已支持）
  - 新增 `ChatPayload::Audio`（≤6 MiB、≤5 分钟；录音界面 60 秒自动停止）。三端点击 **🎤 语音** 开始录音、再次点击结束并加密发送，支持取消与消息气泡内直接播放/保存；
  - Web 端使用 MediaRecorder 纯 JS 加密（需 HTTPS 或 localhost 安全上下文）；Android 端新增 `RECORD_AUDIO` 运行时授权与 WebView 权限桥接，仍不申请任何 VPN 权限。
- [x] **端到端加密 1:1 实时语音通话**
  - 新增 `ControlMessage::CallOp`（`room_hash` + `payload_b64`，服务端盲转发，不落盘、不入 backlog、不回显发送方）；通话信令与 16 kHz PCM 音频帧用房间密钥做 XChaCha20-Poly1305 端到端加密。三端支持来电面板、接听/拒绝/挂断、30 秒无应答自动取消与 WebAudio 实时播放。
- [x] **HTTP 页面发语音回退与 Web 安全入口**
  - 通过 HTTP `7554` 打开页面时自动升级到 `https://<服务器>:7555/` 安全版（保留房间配置与邀请锚点参数），随后页面点击 🎤 录音、再点一次即加密发送；旧文件选择回退逻辑保留。
  - VPS 已用 Let's Encrypt 公网 IP 短周期证书 + nginx 在 `7555` 提供 HTTPS/WSS（代理到 `127.0.0.1:7554`，含 WebSocket 升级），`acme.sh` cron 自动续期；HTTP 页面右上角「🔒 安全版」携带当前房间配置到 `#` 锚点跳转，加载后立刻擦除。
- [x] **iPhone Safari 语音消息无声修复**
  - 三端录音发送前统一用 WebAudio 解码并转码为 16 kHz 单声道 16-bit PCM WAV（Safari 对 WebM/Opus 支持差；60 秒 WAV 约 1.9 MB，仍低于 6 MiB 上限）；旧版 WebM 消息在 Safari 上仍可能无法播放。
  - 语音气泡播放时把本地 data URL 转成 Blob URL（不再直接把 `data:` 交给 `<audio>`）；Web/桌面/Android 均已更新，旧录音仍可回退原格式发送。
- [ ] **自动化发布脚本**
  - 编写 `scripts/deploy-vps.ps1` 一键增量打包上传并重启 `<服务器>` 服务端，并自动跑完 `7553`/`7554` 连通性探针。
