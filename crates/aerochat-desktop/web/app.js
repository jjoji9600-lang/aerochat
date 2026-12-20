// ============================================================================
// AeroChat 桌面端前端交互引擎（100% 离线原生 ES6，零外部依赖）
// 功能涵盖：实时快照差量渲染、多房间管理、本机测试服、文字复制、
// 图片智能 Canvas 压缩、多选批量发图、Ctrl+V 粘贴截图预览、拖拽直发、全屏灯箱与一键保存、
// 端到端加密语音录制发送与播放
// ============================================================================

(() => {
  "use strict";

  // 协议规定的原始图片单帧最大上限（6 MiB）
  const MAX_IMAGE_RAW_BYTES = 6 * 1024 * 1024;
  // 单条语音录音上限 60 秒（到时自动停止并加密发送），原始字节上限与协议保持一致
  const MAX_VOICE_DURATION_MS = 60 * 1000;
  const MAX_VOICE_RAW_BYTES = 6 * 1024 * 1024;
  // 客户端自动 Canvas 智能压缩触发阈值（1.2 MB 或宽度超 1920px）
  const COMPRESS_SIZE_THRESHOLD = Math.round(1.2 * 1024 * 1024);
  const COMPRESS_MAX_WIDTH = 1920;
  const POLL_INTERVAL_MS = 850;

  // =========================== Tauri IPC 桥接 ===========================

  function getTauriInvoke() {
    if (window.__TAURI__ && window.__TAURI__.core && typeof window.__TAURI__.core.invoke === "function") {
      return window.__TAURI__.core.invoke;
    }
    if (window.__TAURI_INTERNALS__ && typeof window.__TAURI_INTERNALS__.invoke === "function") {
      return window.__TAURI_INTERNALS__.invoke;
    }
    return null;
  }

  async function invokeCmd(cmd, args = {}) {
    const invoke = getTauriInvoke();
    if (!invoke) {
      throw new Error("未检测到 Tauri 运行时环境，请通过 AeroChat 桌面客户端启动");
    }
    return await invoke(cmd, args);
  }

  // =========================== 应用状态 ===========================

  const state = {
    snapshot: null,
    activeRoomId: "",
    // 已渲染到当前消息流的 msg_id 集合，用于差量追加避免图片闪烁
    renderedRoomId: "",
    renderedMsgIds: new Set(),
    // 防止按钮连点重复发送
    isSending: false,
    isTogglingConn: false,
    isTogglingLocalSrv: false,
    // Ctrl+V 粘贴的待发送图片队列
    pendingImages: [],
    // 当前语音录音会话（含 MediaRecorder、麦克风流、音频分片与计时器）
    voice: null,
    // 正在申请麦克风权限，防止重复点击并发打开录音器
    voiceBusy: false,
    // 日志筛选条件
    logLevel: "ALL",
    logKeyword: "",
    // 灯箱当前图片与缩放倍率
    lightboxItem: null,
    lightboxZoom: 1,
    // 拖拽计数器防止子元素抖动
    dragDepth: 0,
    // 通用确认弹窗回调
    confirmResolver: null,
    // 轮询控制
    pollTimer: null,
    pollInFlight: false,
  };

  // =========================== DOM 快捷引用 ===========================

  const $ = (id) => document.getElementById(id);

  const dom = {
    connDot: $("connDot"),
    connStateText: $("connStateText"),
    connStatusMsg: $("connStatusMsg"),
    btnToggleConn: $("btnToggleConn"),
    metricTransport: $("metricTransport"),
    metricRtt: $("metricRtt"),
    btnLocalServer: $("btnLocalServer"),
    localSrvLabel: $("localSrvLabel"),
    localSrvHint: $("localSrvHint"),

    btnAddRoom: $("btnAddRoom"),
    roomList: $("roomList"),
    btnOpenSettings: $("btnOpenSettings"),
    btnOpenLogs: $("btnOpenLogs"),
    logCountBadge: $("logCountBadge"),

    chatDropZone: $("chatDropZone"),
    dropOverlay: $("dropOverlay"),
    activeRoomName: $("activeRoomName"),
    activeRoomCode: $("activeRoomCode"),
    onlinePeersBar: $("onlinePeersBar"),
    btnClearRoom: $("btnClearRoom"),

    messagesViewport: $("messagesViewport"),
    messageList: $("messageList"),
    emptyChatState: $("emptyChatState"),
    btnScrollBottom: $("btnScrollBottom"),

    pendingImagesBar: $("pendingImagesBar"),
    pendingTitle: $("pendingTitle"),
    pendingImagesList: $("pendingImagesList"),
    btnClearPending: $("btnClearPending"),

    imageFileInput: $("imageFileInput"),
    btnPickImage: $("btnPickImage"),
    btnRecordVoice: $("btnRecordVoice"),
    btnCancelVoice: $("btnCancelVoice"),
    voiceHint: $("voiceHint"),
    voiceHintText: $("voiceHintText"),
    msgInput: $("msgInput"),
    btnSend: $("btnSend"),

    // 房间弹窗
    modalRoom: $("modalRoom"),
    modalRoomTitle: $("modalRoomTitle"),
    formRoom: $("formRoom"),
    roomFormId: $("roomFormId"),
    roomFormName: $("roomFormName"),
    roomFormCode: $("roomFormCode"),
    roomFormSecret: $("roomFormSecret"),
    roomFormSetActive: $("roomFormSetActive"),
    btnToggleRoomSecret: $("btnToggleRoomSecret"),
    btnGenRoomSecret: $("btnGenRoomSecret"),

    // 设置弹窗
    modalSettings: $("modalSettings"),
    formSettings: $("formSettings"),
    setDeviceName: $("setDeviceName"),
    setServerAddr: $("setServerAddr"),
    setServerToken: $("setServerToken"),
    btnToggleServerToken: $("btnToggleServerToken"),
    setAutoConnect: $("setAutoConnect"),
    setMinimizeToTray: $("setMinimizeToTray"),
    portableBadge: $("portableBadge"),
    configPathText: $("configPathText"),
    btnTogglePortable: $("btnTogglePortable"),

    // 日志弹窗
    modalLogs: $("modalLogs"),
    logSearchInput: $("logSearchInput"),
    btnCopyLogs: $("btnCopyLogs"),
    logsContainer: $("logsContainer"),

    // 确认弹窗
    modalConfirm: $("modalConfirm"),
    confirmTitle: $("confirmTitle"),
    confirmMessage: $("confirmMessage"),
    btnConfirmOk: $("btnConfirmOk"),
    btnConfirmCancel: $("btnConfirmCancel"),
    btnConfirmCancelX: $("btnConfirmCancelX"),

    // 全屏图片灯箱
    lightbox: $("lightbox"),
    lightboxFileName: $("lightboxFileName"),
    lightboxFileInfo: $("lightboxFileInfo"),
    lightboxZoomLabel: $("lightboxZoomLabel"),
    lightboxStage: $("lightboxStage"),
    lightboxImg: $("lightboxImg"),
    lightboxCaption: $("lightboxCaption"),
    btnZoomOut: $("btnZoomOut"),
    btnZoomIn: $("btnZoomIn"),
    btnZoomReset: $("btnZoomReset"),
    btnLightboxSave: $("btnLightboxSave"),
    btnLightboxClose: $("btnLightboxClose"),

    toastStack: $("toastStack"),
  };

  // =========================== 工具函数 ===========================

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function formatTime(tsMs) {
    if (!tsMs) return "";
    const d = new Date(Number(tsMs));
    const pad = (v) => String(v).padStart(2, "0");
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function generateRandomSecret(len = 24) {
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_";
    const arr = new Uint8Array(len);
    crypto.getRandomValues(arr);
    let out = "";
    for (let i = 0; i < len; i++) {
      out += chars[arr[i] % chars.length];
    }
    return out;
  }

  function showToast(message, type = "info", durationMs = 3200) {
    const el = document.createElement("div");
    el.className = `toast ${type === "success" ? "toast-success" : type === "error" ? "toast-error" : ""}`;
    el.textContent = message;
    dom.toastStack.appendChild(el);
    window.setTimeout(() => {
      el.style.opacity = "0";
      el.style.transform = "translateY(8px)";
      el.style.transition = "all 0.2s ease";
      window.setTimeout(() => el.remove(), 220);
    }, durationMs);
  }

  function openConfirm(title, message) {
    return new Promise((resolve) => {
      dom.confirmTitle.textContent = title;
      dom.confirmMessage.textContent = message;
      dom.modalConfirm.classList.remove("hidden");
      state.confirmResolver = resolve;
    });
  }

  function finishConfirm(result) {
    dom.modalConfirm.classList.add("hidden");
    if (state.confirmResolver) {
      const fn = state.confirmResolver;
      state.confirmResolver = null;
      fn(result);
    }
  }

  function openModal(modalEl) {
    modalEl.classList.remove("hidden");
  }

  function closeModal(modalEl) {
    modalEl.classList.add("hidden");
  }

  /**
   * 兼容解析连接状态（兼容字符串或 Rust enum 序列化形态）
   */
  function parseConnectionState(raw) {
    let key = "";
    if (typeof raw === "string") {
      key = raw.toLowerCase();
    } else if (raw && typeof raw === "object") {
      const firstKey = Object.keys(raw)[0] || "";
      key = firstKey.toLowerCase();
    }
    if (key.includes("connected") && !key.includes("dis")) {
      return { kind: "online", label: "已加密连接", dotClass: "dot-online", connected: true };
    }
    if (key.includes("reconnect")) {
      return { kind: "connecting", label: "正在重连…", dotClass: "dot-connecting", connected: false };
    }
    if (key.includes("connect") || key.includes("handshake")) {
      return { kind: "connecting", label: "正在连接…", dotClass: "dot-connecting", connected: false };
    }
    if (key.includes("err") || key.includes("fail")) {
      return { kind: "error", label: "连接异常", dotClass: "dot-error", connected: false };
    }
    return { kind: "offline", label: "未连接", dotClass: "dot-offline", connected: false };
  }

  /**
   * 兼容提取某房间的消息列表（同时兼容 Vec<ChatMessageView> 与 Map<room_id, Vec<ChatMessageView>>）
   */
  function getRoomMessages(snapshot, roomId) {
    if (!snapshot || !snapshot.messages || !roomId) return [];
    if (Array.isArray(snapshot.messages)) {
      return snapshot.messages.filter((m) => m.room_id === roomId);
    }
    if (typeof snapshot.messages === "object") {
      const list = snapshot.messages[roomId];
      return Array.isArray(list) ? list : [];
    }
    return [];
  }

  function getRoomMessageCount(snapshot, roomId) {
    return getRoomMessages(snapshot, roomId).length;
  }

  function isViewportNearBottom() {
    const vp = dom.messagesViewport;
    return vp.scrollHeight - vp.scrollTop - vp.clientHeight < 110;
  }

  function scrollMessagesToBottom(smooth = false) {
    dom.messagesViewport.scrollTo({
      top: dom.messagesViewport.scrollHeight,
      behavior: smooth ? "smooth" : "auto",
    });
    dom.btnScrollBottom.classList.add("hidden");
  }

  async function copyTextToClipboard(text) {
    try {
      await navigator.clipboard.writeText(text);
      showToast("已复制到剪贴板", "success", 1800);
    } catch (_) {
      // 兼容回退方案
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      showToast("已复制到剪贴板", "success", 1800);
    }
  }

  // =========================== 客户端图片智能 Canvas 压缩 ===========================

  function readBlobAsDataUrl(blob) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ""));
      reader.onerror = () => reject(new Error("读取图片字节失败"));
      reader.readAsDataURL(blob);
    });
  }

  function loadImageFromFile(file) {
    return new Promise((resolve, reject) => {
      const url = URL.createObjectURL(file);
      const img = new Image();
      img.onload = () => {
        URL.revokeObjectURL(url);
        resolve(img);
      };
      img.onerror = () => {
        URL.revokeObjectURL(url);
        reject(new Error("无法解码该图片格式"));
      };
      img.src = url;
    });
  }

  function canvasToBlob(canvas, mimeType, quality) {
    return new Promise((resolve, reject) => {
      canvas.toBlob(
        (blob) => {
          if (blob) resolve(blob);
          else reject(new Error("Canvas 图片压缩编码失败"));
        },
        mimeType,
        quality
      );
    });
  }

  function replaceExtToJpg(fileName) {
    const clean = (fileName || "image").trim();
    if (/\.[a-z0-9]{2,5}$/i.test(clean)) {
      return clean.replace(/\.[a-z0-9]{2,5}$/i, ".jpg");
    }
    return `${clean}.jpg`;
  }

  /**
   * 客户端智能图片预处理：
   * - GIF 动图保持原样不破坏帧动画
   * - 非 GIF 且体积 > 1.2 MB 或宽度 > 1920px 时自动等比缩放并高质量压缩为 JPEG（约 200~500 KB）
   * - 小体积原图保持原格式原画质直发
   */
  async function prepareImagePayload(file) {
    const rawName = file.name && file.name.trim() ? file.name.trim() : `screenshot-${Date.now()}.png`;
    const isGif = file.type === "image/gif" || /\.gif$/i.test(rawName);

    if (isGif) {
      if (file.size > MAX_IMAGE_RAW_BYTES) {
        throw new Error(`GIF 动图「${rawName}」超过 6 MB 上限（当前 ${formatBytes(file.size)}）`);
      }
      const dataUrl = await readBlobAsDataUrl(file);
      const b64 = dataUrl.split(",")[1] || "";
      return {
        fileName: rawName,
        mimeType: "image/gif",
        imageB64: b64,
        previewUrl: dataUrl,
        originalSize: file.size,
        finalSize: file.size,
        compressed: false,
      };
    }

    const img = await loadImageFromFile(file);
    const needCompress = file.size > COMPRESS_SIZE_THRESHOLD || img.naturalWidth > COMPRESS_MAX_WIDTH;

    if (!needCompress) {
      if (file.size > MAX_IMAGE_RAW_BYTES) {
        throw new Error(`图片「${rawName}」超过 6 MB 上限`);
      }
      const dataUrl = await readBlobAsDataUrl(file);
      const b64 = dataUrl.split(",")[1] || "";
      const mime = file.type && file.type.startsWith("image/") ? file.type : "image/png";
      return {
        fileName: rawName,
        mimeType: mime,
        imageB64: b64,
        previewUrl: dataUrl,
        originalSize: file.size,
        finalSize: file.size,
        compressed: false,
      };
    }

    // 计算等比目标尺寸（限制最大宽 1920px，避免超大图占用过高内存）
    let targetW = img.naturalWidth;
    let targetH = img.naturalHeight;
    if (targetW > COMPRESS_MAX_WIDTH) {
      const ratio = COMPRESS_MAX_WIDTH / targetW;
      targetW = COMPRESS_MAX_WIDTH;
      targetH = Math.max(1, Math.round(targetH * ratio));
    }
    const MAX_HEIGHT = 4096;
    if (targetH > MAX_HEIGHT) {
      const ratio = MAX_HEIGHT / targetH;
      targetH = MAX_HEIGHT;
      targetW = Math.max(1, Math.round(targetW * ratio));
    }

    const canvas = document.createElement("canvas");
    canvas.width = targetW;
    canvas.height = targetH;
    const ctx = canvas.getContext("2d");
    // 为含透明通道的 PNG 填充白色底色，避免转为 JPEG 出现黑边
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, targetW, targetH);
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(img, 0, 0, targetW, targetH);

    // 阶梯质量自适应，让大图稳定落在约 200~500 KB 的高清极速传输区间
    let blob = await canvasToBlob(canvas, "image/jpeg", 0.85);
    if (blob.size > 520 * 1024) {
      blob = await canvasToBlob(canvas, "image/jpeg", 0.76);
    }
    if (blob.size > 680 * 1024) {
      blob = await canvasToBlob(canvas, "image/jpeg", 0.66);
    }
    if (blob.size > MAX_IMAGE_RAW_BYTES) {
      throw new Error(`图片「${rawName}」压缩后仍超过 6 MB 上限`);
    }

    const dataUrl = await readBlobAsDataUrl(blob);
    const b64 = dataUrl.split(",")[1] || "";
    return {
      fileName: replaceExtToJpg(rawName),
      mimeType: "image/jpeg",
      imageB64: b64,
      previewUrl: dataUrl,
      originalSize: file.size,
      finalSize: blob.size,
      compressed: true,
    };
  }

  // =========================== 渲染层 ===========================

  function renderSnapshot(snap) {
    if (!snap) return;
    state.snapshot = snap;

    const cfg = snap.config || {};
    const rooms = Array.isArray(cfg.rooms) ? cfg.rooms : [];
    const preferredActive = cfg.active_room_id || (rooms[0] ? rooms[0].id : "");
    state.activeRoomId = preferredActive;

    renderConnectionPanel(snap);
    renderRoomList(snap, rooms);
    renderActiveHeader(snap, rooms);
    renderMessagesDiff(snap);

    // 日志数量徽章与已打开的日志弹窗刷新
    const logs = Array.isArray(snap.logs) ? snap.logs : [];
    if (logs.length > 0) {
      dom.logCountBadge.textContent = logs.length > 99 ? "99+" : String(logs.length);
      dom.logCountBadge.classList.remove("hidden");
    } else {
      dom.logCountBadge.classList.add("hidden");
    }
    if (!dom.modalLogs.classList.contains("hidden")) {
      renderLogs(logs);
    }
  }

  function renderConnectionPanel(snap) {
    const conn = parseConnectionState(snap.connection_state);
    dom.connDot.className = `status-dot ${conn.dotClass}`;
    dom.connStateText.textContent = conn.label;
    dom.connStatusMsg.textContent = snap.status_message || (conn.connected ? "端到端加密通道运行正常" : "尚未连接到中继服务器");

    dom.metricTransport.textContent = snap.transport_label || "--";
    dom.metricRtt.textContent =
      snap.rtt_ms !== null && snap.rtt_ms !== undefined ? `${snap.rtt_ms} ms` : "-- ms";

    if (conn.connected || conn.kind === "connecting") {
      dom.btnToggleConn.textContent = "断开";
      dom.btnToggleConn.className = "btn-chip btn-chip-danger";
    } else {
      dom.btnToggleConn.textContent = "连接";
      dom.btnToggleConn.className = "btn-chip btn-chip-primary";
    }
    dom.btnToggleConn.disabled = state.isTogglingConn;

    // 本机测试服状态
    const ls = snap.local_server || {};
    const lsRunning = Boolean(ls.running);
    const lsAddr = ls.listen_addr || ls.addr || ls.address || "";
    dom.btnLocalServer.classList.toggle("running", lsRunning);
    dom.localSrvLabel.textContent = lsRunning ? "停止本机测试服" : "一键本机测试服";
    dom.btnLocalServer.disabled = state.isTogglingLocalSrv;

    if (lsRunning && lsAddr) {
      dom.localSrvHint.textContent = `测试服运行中：${lsAddr}`;
      dom.localSrvHint.classList.remove("hidden");
    } else {
      dom.localSrvHint.classList.add("hidden");
    }
  }

  function renderRoomList(snap, rooms) {
    const frag = document.createDocumentFragment();
    for (const room of rooms) {
      const isActive = room.id === state.activeRoomId;
      const count = getRoomMessageCount(snap, room.id);

      const item = document.createElement("div");
      item.className = `room-item${isActive ? " active" : ""}`;
      item.setAttribute("role", "option");
      item.setAttribute("aria-selected", String(isActive));

      item.innerHTML = `
        <div class="room-item-main">
          <div class="room-item-name">${escapeHtml(room.name || "未命名房间")}</div>
          <div class="room-item-code"># ${escapeHtml(room.room_code || "")}</div>
        </div>
        <div class="room-item-right">
          <span class="room-count-badge" title="当前房间消息数">${count}</span>
          <div class="room-item-actions">
            <button class="room-mini-btn" data-action="edit" title="编辑房间">✎</button>
            <button class="room-mini-btn danger" data-action="delete" title="删除房间">✕</button>
          </div>
        </div>
      `;

      item.addEventListener("click", (e) => {
        const actionBtn = e.target.closest("[data-action]");
        if (actionBtn) {
          e.stopPropagation();
          const act = actionBtn.getAttribute("data-action");
          if (act === "edit") openRoomModal(room);
          else if (act === "delete") handleRemoveRoom(room);
          return;
        }
        if (room.id !== state.activeRoomId) {
          handleSelectRoom(room.id);
        }
      });

      frag.appendChild(item);
    }

    dom.roomList.innerHTML = "";
    dom.roomList.appendChild(frag);
  }

  function renderActiveHeader(snap, rooms) {
    const active = rooms.find((r) => r.id === state.activeRoomId) || rooms[0] || null;
    dom.activeRoomName.textContent = active ? active.name : "未选择房间";
    dom.activeRoomCode.textContent = active ? `#${active.room_code}` : "";

    // 在线设备绿点胶囊列表
    const peers = Array.isArray(snap.online_peers) ? snap.online_peers : [];
    if (peers.length === 0) {
      dom.onlinePeersBar.innerHTML = `<span class="peers-empty">当前暂无其他在线设备</span>`;
      return;
    }

    const frag = document.createDocumentFragment();
    for (const p of peers) {
      const pill = document.createElement("span");
      pill.className = "peer-pill";
      pill.title = `设备：${p.device_name || "未知设备"}\n传输：${p.transport || "加密通道"}\nID：${p.client_id || ""}`;
      pill.innerHTML = `
        <span class="peer-pill-dot"></span>
        <span>${escapeHtml(p.device_name || "匿名设备")}</span>
        ${p.transport ? `<span class="peer-pill-proto">${escapeHtml(p.transport)}</span>` : ""}
      `;
      // 在线设备旁的呼叫按钮：仅对非本机设备显示，点击后发起端到端加密实时语音通话
      if (p.client_id && p.client_id !== (snap.config && snap.config.client_id)) {
        const callBtn = document.createElement("button");
        callBtn.type = "button";
        callBtn.className = "peer-call-btn";
        callBtn.textContent = "📞";
        callBtn.title = `呼叫 ${p.device_name || "该设备"}（端到端加密实时语音通话）`;
        callBtn.addEventListener("click", (e) => {
          e.stopPropagation();
          startOutgoingCall(p.client_id, p.device_name || "对方设备");
        });
        pill.appendChild(callBtn);
      }
      frag.appendChild(pill);
    }
    dom.onlinePeersBar.innerHTML = "";
    dom.onlinePeersBar.appendChild(frag);
  }

  /**
   * 消息流差量渲染：仅追加新到达的消息节点，彻底杜绝轮询导致的图片闪烁与滚动跳动
   */
  function renderMessagesDiff(snap) {
    const roomId = state.activeRoomId;
    const msgs = getRoomMessages(snap, roomId);
    const shouldStickBottom = isViewportNearBottom();

    // 切换了房间、或当前房间被清空/消息数减少时全量重建
    const needFullReset =
      state.renderedRoomId !== roomId ||
      msgs.length < state.renderedMsgIds.size ||
      (msgs.length > 0 && state.renderedMsgIds.size > 0 && !msgs.some((m) => state.renderedMsgIds.has(m.msg_id)));

    if (needFullReset) {
      dom.messageList.innerHTML = "";
      state.renderedMsgIds.clear();
      state.renderedRoomId = roomId;
    }

    dom.emptyChatState.classList.toggle("hidden", msgs.length > 0);

    let addedAny = false;
    let addedMine = false;
    const frag = document.createDocumentFragment();

    for (const msg of msgs) {
      const id = msg.msg_id || `${msg.timestamp_ms}-${msg.sender_id}`;
      if (state.renderedMsgIds.has(id)) continue;
      state.renderedMsgIds.add(id);
      frag.appendChild(buildMessageNode(msg));
      addedAny = true;
      if (msg.is_mine) addedMine = true;
    }

    if (addedAny) {
      dom.messageList.appendChild(frag);
      if (needFullReset || shouldStickBottom || addedMine) {
        requestAnimationFrame(() => scrollMessagesToBottom(!needFullReset));
      } else {
        dom.btnScrollBottom.classList.remove("hidden");
      }
    }
  }

  function buildMessageNode(msg) {
    const row = document.createElement("article");
    row.className = `msg-row ${msg.is_mine ? "mine" : "peer"}`;
    row.dataset.msgId = msg.msg_id || "";

    const meta = document.createElement("div");
    meta.className = "msg-meta";
    meta.innerHTML = `
      <span class="msg-sender">${escapeHtml(msg.sender_name || (msg.is_mine ? "我" : "对方"))}</span>
      <span class="msg-time">${formatTime(msg.timestamp_ms)}</span>
    `;
    row.appendChild(meta);

    const isImage = msg.msg_kind === "image" && Boolean(msg.image_data_url);
    const isAudio = msg.msg_kind === "audio" && Boolean(msg.audio_data_url);
    const bubble = document.createElement("div");
    bubble.className = `msg-bubble${isImage ? " image-bubble" : isAudio ? " audio-bubble" : ""}`;

    if (isImage) {
      const fileName = msg.image_name || `aerochat-${msg.timestamp_ms || Date.now()}.png`;
      const sizeText = msg.image_size ? formatBytes(msg.image_size) : "高清图片";

      const frame = document.createElement("div");
      frame.className = "msg-image-frame";
      frame.title = "点击全屏放大预览";

      const img = document.createElement("img");
      img.className = "msg-image-thumb";
      img.src = msg.image_data_url;
      img.alt = fileName;
      img.loading = "lazy";

      const hint = document.createElement("span");
      hint.className = "msg-image-zoom-hint";
      hint.textContent = "🔍 点击全屏预览";

      frame.appendChild(img);
      frame.appendChild(hint);
      frame.addEventListener("click", () => {
        openLightbox({
          dataUrl: msg.image_data_url,
          fileName,
          sizeText,
          caption: msg.text || "",
        });
      });
      bubble.appendChild(frame);

      if (msg.text && msg.text.trim()) {
        const cap = document.createElement("p");
        cap.className = "msg-image-caption";
        cap.textContent = msg.text;
        bubble.appendChild(cap);
      }

      const footer = document.createElement("div");
      footer.className = "msg-image-footer";
      footer.innerHTML = `
        <div class="msg-image-file">
          <span class="msg-image-name" title="${escapeHtml(fileName)}">${escapeHtml(fileName)}</span>
          <span class="msg-image-size">${escapeHtml(sizeText)}</span>
        </div>
      `;

      const saveBtn = document.createElement("button");
      saveBtn.type = "button";
      saveBtn.className = "msg-action-btn";
      saveBtn.textContent = "↓ 保存到下载目录";
      saveBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        handleSaveImage(fileName, msg.image_data_url);
      });
      footer.appendChild(saveBtn);
      bubble.appendChild(footer);
    } else if (isAudio) {
      // 语音气泡：原生 audio 控件直接播放已解密的 data URL（数据仅在本地内存中）
      const wrap = document.createElement("div");
      wrap.className = "msg-audio-wrap";

      const player = document.createElement("audio");
      player.className = "msg-audio-player";
      player.controls = true;
      player.preload = "metadata";
      player.src = audioBlobUrlForMessage(msg);
      wrap.appendChild(player);

      const info = document.createElement("div");
      info.className = "msg-audio-meta";
      info.textContent = `🎤 加密语音 · ${formatVoiceDuration(msg.audio_duration_ms || 0)} · ${formatBytes(msg.audio_size || 0)}`;
      wrap.appendChild(info);
      bubble.appendChild(wrap);
    } else {
      const p = document.createElement("p");
      p.className = "msg-text";
      p.textContent = msg.text || "";
      bubble.appendChild(p);

      const actions = document.createElement("div");
      actions.className = "msg-bubble-actions";
      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "msg-action-btn";
      copyBtn.textContent = "复制";
      copyBtn.addEventListener("click", () => {
        copyTextToClipboard(msg.text || "");
      });
      actions.appendChild(copyBtn);
      bubble.appendChild(actions);
    }

    row.appendChild(bubble);
    return row;
  }

  function renderPendingImages() {
    if (state.pendingImages.length === 0) {
      dom.pendingImagesBar.classList.add("hidden");
      dom.pendingImagesList.innerHTML = "";
      return;
    }

    dom.pendingImagesBar.classList.remove("hidden");
    dom.pendingTitle.textContent = `待发送图片 (${state.pendingImages.length} 张) — 输入配文后按 Enter 直发`;

    const frag = document.createDocumentFragment();
    state.pendingImages.forEach((item, index) => {
      const card = document.createElement("div");
      card.className = "pending-card";
      const sizeInfo = item.compressed
        ? `${formatBytes(item.originalSize)} → ${formatBytes(item.finalSize)}`
        : formatBytes(item.finalSize);

      card.innerHTML = `
        <img class="pending-thumb" src="${item.previewUrl}" alt="${escapeHtml(item.fileName)}" />
        <div class="pending-meta">
          <span class="pending-name" title="${escapeHtml(item.fileName)}">${escapeHtml(item.fileName)}</span>
          <span class="pending-size">${escapeHtml(sizeInfo)}</span>
        </div>
        <button class="pending-remove" type="button" title="移除此图">&times;</button>
      `;

      card.querySelector(".pending-remove").addEventListener("click", () => {
        state.pendingImages.splice(index, 1);
        renderPendingImages();
      });
      frag.appendChild(card);
    });

    dom.pendingImagesList.innerHTML = "";
    dom.pendingImagesList.appendChild(frag);
  }

  function renderLogs(logs) {
    const level = state.logLevel;
    const kw = state.logKeyword.trim().toLowerCase();
    const filtered = logs.filter((entry) => {
      const lvl = String(entry.level || "INFO").toUpperCase();
      if (level !== "ALL" && lvl !== level) return false;
      if (kw) {
        const hay = `${lvl} ${entry.target || ""} ${entry.message || ""}`.toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      dom.logsContainer.innerHTML = `<div style="color:#64748b;padding:12px;">暂无匹配的运行日志</div>`;
      return;
    }

    const frag = document.createDocumentFragment();
    for (const item of filtered) {
      const lvl = String(item.level || "INFO").toUpperCase();
      const row = document.createElement("div");
      row.className = "log-line";
      row.innerHTML = `
        <span class="log-time">${formatTime(item.timestamp_ms)}</span>
        <span class="log-lvl log-lvl-${escapeHtml(lvl)}">[${escapeHtml(lvl)}]</span>
        <span class="log-target">${escapeHtml(item.target || "aerochat")}</span>
        <span class="log-msg">${escapeHtml(item.message || "")}</span>
      `;
      frag.appendChild(row);
    }

    const wasNearBottom =
      dom.logsContainer.scrollHeight - dom.logsContainer.scrollTop - dom.logsContainer.clientHeight < 60;
    dom.logsContainer.innerHTML = "";
    dom.logsContainer.appendChild(frag);
    if (wasNearBottom) {
      dom.logsContainer.scrollTop = dom.logsContainer.scrollHeight;
    }
  }

  // =========================== 业务交互动作 ===========================

  async function refreshSnapshot() {
    if (state.pollInFlight) return;
    state.pollInFlight = true;
    try {
      const snap = await invokeCmd("get_snapshot");
      renderSnapshot(snap);
    } catch (err) {
      // 仅首次无快照时提示错误，避免轮询刷屏
      if (!state.snapshot) {
        showToast(`获取状态失败：${err}`, "error");
      }
    } finally {
      state.pollInFlight = false;
    }
  }

  async function handleToggleConnection() {
    if (state.isTogglingConn || !state.snapshot) return;
    state.isTogglingConn = true;
    dom.btnToggleConn.disabled = true;
    try {
      const conn = parseConnectionState(state.snapshot.connection_state);
      const snap =
        conn.connected || conn.kind === "connecting"
          ? await invokeCmd("disconnect_server")
          : await invokeCmd("connect_server");
      renderSnapshot(snap);
    } catch (err) {
      showToast(`连接切换失败：${err}`, "error");
    } finally {
      state.isTogglingConn = false;
      dom.btnToggleConn.disabled = false;
    }
  }

  async function handleToggleLocalServer() {
    if (state.isTogglingLocalSrv || !state.snapshot) return;
    state.isTogglingLocalSrv = true;
    dom.btnLocalServer.disabled = true;
    try {
      const running = Boolean(state.snapshot.local_server && state.snapshot.local_server.running);
      const snap = running
        ? await invokeCmd("stop_local_test_server")
        : await invokeCmd("start_local_test_server");
      renderSnapshot(snap);
      showToast(running ? "本机测试服已停止" : "本机测试服已启动并自动指向本机", "success");
    } catch (err) {
      showToast(`本机测试服操作失败：${err}`, "error");
    } finally {
      state.isTogglingLocalSrv = false;
      dom.btnLocalServer.disabled = false;
    }
  }

  async function handleSelectRoom(roomId) {
    try {
      const snap = await invokeCmd("select_room", { roomId });
      renderSnapshot(snap);
    } catch (err) {
      showToast(`切换房间失败：${err}`, "error");
    }
  }

  function openRoomModal(room = null) {
    dom.roomFormId.value = room ? room.id : "";
    dom.roomFormName.value = room ? room.name : "";
    dom.roomFormCode.value = room ? room.room_code : "";
    dom.roomFormSecret.value = room ? room.secret : generateRandomSecret(20);
    dom.roomFormSecret.type = "password";
    dom.btnToggleRoomSecret.textContent = "显示";
    dom.roomFormSetActive.checked = true;
    dom.modalRoomTitle.textContent = room ? "编辑加密房间" : "新建加密房间";
    openModal(dom.modalRoom);
    dom.roomFormName.focus();
  }

  async function handleSaveRoom(e) {
    e.preventDefault();
    const id = dom.roomFormId.value.trim() || `room-${Date.now()}`;
    const name = dom.roomFormName.value.trim();
    const roomCode = dom.roomFormCode.value.trim();
    const secret = dom.roomFormSecret.value.trim();
    const setActive = dom.roomFormSetActive.checked;

    if (!name || !roomCode || !secret) {
      showToast("请完整填写房间名、房间暗号和共享密钥", "error");
      return;
    }

    try {
      const snap = await invokeCmd("upsert_room", {
        room: {
          id,
          name,
          room_code: roomCode,
          secret,
        },
        setActive,
      });
      renderSnapshot(snap);
      closeModal(dom.modalRoom);
      showToast("加密房间已保存", "success");
    } catch (err) {
      showToast(`保存房间失败：${err}`, "error");
    }
  }

  async function handleRemoveRoom(room) {
    const rooms = (state.snapshot && state.snapshot.config && state.snapshot.config.rooms) || [];
    if (rooms.length <= 1) {
      showToast("至少需要保留 1 个聊天房间", "error");
      return;
    }
    const ok = await openConfirm("删除加密房间", `确定删除房间「${room.name}」吗？该房间的本地聊天记录也将一并移除。`);
    if (!ok) return;

    try {
      const snap = await invokeCmd("remove_room", { roomId: room.id });
      renderSnapshot(snap);
      showToast(`已删除房间「${room.name}」`, "success");
    } catch (err) {
      showToast(`删除房间失败：${err}`, "error");
    }
  }

  async function handleClearActiveRoom() {
    if (!state.activeRoomId) return;
    const ok = await openConfirm("清空当前房间记录", "确定清空当前房间已缓存的所有本地文字与图片消息吗？");
    if (!ok) return;
    try {
      const snap = await invokeCmd("clear_room_messages", { roomId: state.activeRoomId });
      renderSnapshot(snap);
      showToast("当前房间记录已清空", "success");
    } catch (err) {
      showToast(`清空消息失败：${err}`, "error");
    }
  }

  function openSettingsModal() {
    const snap = state.snapshot;
    const cfg = (snap && snap.config) || {};
    dom.setDeviceName.value = cfg.device_name || "";
    dom.setServerAddr.value = cfg.server_addr || "";
    dom.setServerToken.value = cfg.server_token || "";
    dom.setServerToken.type = "password";
    dom.btnToggleServerToken.textContent = "显示";
    dom.setAutoConnect.checked = Boolean(cfg.auto_connect);
    dom.setMinimizeToTray.checked = Boolean(cfg.minimize_to_tray);

    updatePortablePanelUI(snap);
    openModal(dom.modalSettings);
  }

  function updatePortablePanelUI(snap) {
    const portable = Boolean(snap && snap.portable_mode);
    dom.portableBadge.textContent = portable ? "便携模式已开启" : "标准系统目录";
    dom.portableBadge.className = portable ? "badge-muted badge-portable" : "badge-muted";
    dom.btnTogglePortable.textContent = portable ? "切回标准模式" : "开启便携模式";
    dom.configPathText.textContent = `当前配置路径：${(snap && snap.config_path) || "--"}`;
  }

  async function handleSaveSettings(e) {
    e.preventDefault();
    const deviceName = dom.setDeviceName.value.trim();
    const serverAddr = dom.setServerAddr.value.trim();
    const serverToken = dom.setServerToken.value.trim();
    const autoConnect = dom.setAutoConnect.checked;
    const minimizeToTray = dom.setMinimizeToTray.checked;

    if (!deviceName || !serverAddr) {
      showToast("设备名与服务器地址不能为空", "error");
      return;
    }

    try {
      const snap = await invokeCmd("update_server", {
        deviceName,
        serverAddr,
        serverToken,
        autoConnect,
        minimizeToTray,
      });
      renderSnapshot(snap);
      closeModal(dom.modalSettings);
      showToast("服务器设置已保存", "success");
    } catch (err) {
      showToast(`保存设置失败：${err}`, "error");
    }
  }

  async function handleTogglePortableMode() {
    if (!state.snapshot) return;
    const enable = !state.snapshot.portable_mode;
    try {
      const snap = await invokeCmd("toggle_portable_mode", { enable });
      renderSnapshot(snap);
      updatePortablePanelUI(snap);
      showToast(enable ? "已切换至绿色便携模式（配置保存在程序同级目录）" : "已切回标准配置目录", "success");
    } catch (err) {
      showToast(`切换便携模式失败：${err}`, "error");
    }
  }

  // =========================== 发送文字与图片（带防连点锁） ===========================

  function setSendingState(sending, label = "发送") {
    state.isSending = sending;
    dom.btnSend.disabled = sending;
    dom.btnPickImage.disabled = sending;
    const span = dom.btnSend.querySelector(".send-label");
    if (span) span.textContent = sending ? label : "发送";
  }

  function autoResizeTextarea() {
    const el = dom.msgInput;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 140)}px`;
  }

  // =========================== 端到端加密语音消息 ===========================

  /**
   * 将毫秒时长格式化为 m:ss，用于录音计时与语音气泡时长展示
   */
  function formatVoiceDuration(durationMs) {
    const total = Math.max(0, Math.round((Number(durationMs) || 0) / 1000));
    const minutes = Math.floor(total / 60);
    const seconds = total % 60;
    return `${minutes}:${String(seconds).padStart(2, "0")}`;
  }

  /**
   * 按浏览器支持度挑选录音 MIME：优先 Opus/WebM，其次 Ogg、MP4
   */
  function pickVoiceMimeType() {
    if (typeof MediaRecorder === "undefined") return "";
    const candidates = [
      "audio/webm;codecs=opus",
      "audio/webm",
      "audio/ogg;codecs=opus",
      "audio/ogg",
      "audio/mp4",
    ];
    for (const mime of candidates) {
      try {
        if (typeof MediaRecorder.isTypeSupported !== "function" || MediaRecorder.isTypeSupported(mime)) {
          return mime;
        }
      } catch (_) {}
    }
    return "";
  }

  /**
   * 生成带时间戳的语音文件名（扩展名由实际录音 MIME 决定）
   */
  function voiceFileName(mimeType) {
    const base = String(mimeType || "").split(";")[0].trim().toLowerCase();
    const ext =
      base === "audio/ogg" ? "ogg" :
      base === "audio/mp4" ? "m4a" :
      base === "audio/mpeg" ? "mp3" :
      base === "audio/wav" ? "wav" :
      base === "audio/aac" ? "aac" : "webm";
    const d = new Date();
    const p = (v) => String(v).padStart(2, "0");
    return `voice-${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}.${ext}`;
  }

  /**
   * 将录音 Blob 转为纯 Base64（去掉 data URL 前缀）
   */
  function blobToBase64(blob) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onerror = () => reject(new Error("读取录音数据失败"));
      reader.onload = () => {
        const raw = String(reader.result || "");
        const comma = raw.indexOf(",");
        resolve(comma >= 0 ? raw.slice(comma + 1) : raw);
      };
      reader.readAsDataURL(blob);
    });
  }

  /** 音频 Blob URL 缓存（按消息 ID 复用，避免重复创建） */
  const audioBlobUrlCache = new Map();

  /**
   * 将录音 Blob 转码为 16 kHz 单声道 16-bit PCM WAV。
   * Safari 对 WebM/Opus 支持差，统一转 WAV 后三端都能直接播放。
   */
  async function voiceBlobToWav(blob) {
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) throw new Error("当前环境不支持 WebAudio，无法转码语音");
    const ab = await blob.arrayBuffer();
    const decoded = await new Promise((resolve, reject) => {
      let ctx;
      try { ctx = new AC(); } catch (e) { reject(e); return; }
      let settled = false;
      const ok = (buf) => { if (settled) return; settled = true; try { ctx.close(); } catch (_) {} resolve(buf); };
      const fail = (e) => { if (settled) return; settled = true; try { ctx.close(); } catch (_) {} reject(e || new Error("音频解码失败")); };
      try {
        const p = ctx.decodeAudioData(ab, ok, fail);
        if (p && typeof p.then === "function") p.then(ok, fail);
      } catch (e) { fail(e); }
    });
    const targetRate = 16000;
    const channels = Math.max(1, decoded.numberOfChannels || 1);
    const srcLen = decoded.length;
    const srcRate = decoded.sampleRate || 48000;
    const outLen = Math.max(1, Math.round((srcLen * targetRate) / srcRate));
    const out = new Int16Array(outLen);
    const data = [];
    for (let c = 0; c < channels; c++) data.push(decoded.getChannelData(c));
    const ratio = srcRate / targetRate;
    for (let i = 0; i < outLen; i++) {
      const start = Math.floor(i * ratio);
      const end = Math.min(srcLen, Math.max(start + 1, Math.floor((i + 1) * ratio)));
      let sum = 0;
      let count = 0;
      for (let c = 0; c < channels; c++) {
        const d = data[c];
        for (let j = start; j < end; j++) { sum += d[j]; count++; }
      }
      let s = count ? sum / count : 0;
      s = Math.max(-1, Math.min(1, s));
      out[i] = s < 0 ? s * 0x8000 : s * 0x7fff;
    }
    const dataSize = out.length * 2;
    const buf = new ArrayBuffer(44 + dataSize);
    const dv = new DataView(buf);
    const tag = (off, text) => { for (let i = 0; i < 4; i++) dv.setUint8(off + i, text.charCodeAt(i)); };
    tag(0, "RIFF"); dv.setUint32(4, 36 + dataSize, true); tag(8, "WAVE"); tag(12, "fmt ");
    dv.setUint32(16, 16, true); dv.setUint16(20, 1, true); dv.setUint16(22, 1, true);
    dv.setUint32(24, targetRate, true); dv.setUint32(28, targetRate * 2, true);
    dv.setUint16(32, 2, true); dv.setUint16(34, 16, true);
    tag(36, "data"); dv.setUint32(40, dataSize, true);
    new Int16Array(buf, 44, out.length).set(out);
    return { buffer: buf, bytes: new Uint8Array(buf), durationMs: Math.round((outLen * 1000) / targetRate) };
  }

  /** 播放语音消息时把 data URL 转成 Blob URL（Safari/WebView 更稳定，可拖动进度） */
  function audioBlobUrlForMessage(msg) {
    if (!msg || !msg.audio_data_url) return "";
    if (audioBlobUrlCache.has(msg.msg_id)) return audioBlobUrlCache.get(msg.msg_id);
    try {
      const raw = String(msg.audio_data_url);
      const comma = raw.indexOf(",");
      if (comma < 0) return raw;
      const mimeMatch = raw.slice(0, comma).match(/data:([^;]+)/);
      const mime = mimeMatch ? mimeMatch[1] : "audio/wav";
      const bytes = callBase64ToBytes(raw.slice(comma + 1));
      const url = URL.createObjectURL(new Blob([bytes], { type: mime }));
      audioBlobUrlCache.set(msg.msg_id, url);
      return url;
    } catch (_) {
      return msg.audio_data_url;
    }
  }

  /**
   * 刷新语音按钮、取消按钮与录音状态条
   */
  function updateVoiceUi() {
    const rec = state.voice;
    const recording = Boolean(rec && rec.recorder && rec.recorder.state !== "inactive");
    dom.btnRecordVoice.classList.toggle("recording", recording);
    dom.btnCancelVoice.classList.toggle("hidden", !recording);
    dom.voiceHint.classList.toggle("hidden", !recording);
    if (recording) {
      const elapsed = Math.max(0, Date.now() - rec.startedAt);
      const remain = Math.max(0, MAX_VOICE_DURATION_MS - elapsed);
      dom.btnRecordVoice.textContent = `■ 发送 ${formatVoiceDuration(elapsed)}`;
      dom.voiceHintText.textContent = `正在录音 ${formatVoiceDuration(elapsed)}（${formatVoiceDuration(remain)} 后自动发送）`;
    } else {
      dom.btnRecordVoice.textContent = "🎤 语音";
    }
  }

  /**
   * 点击语音按钮：未在录音则申请麦克风并开始，正在录音则停止并发送
   */
  async function handleVoiceButtonClick() {
    if (state.voice) {
      stopVoiceRecording(true);
      return;
    }
    if (state.voiceBusy) return;
    if (state.isSending) {
      showToast("正在发送消息，请稍候再录音", "info", 2000);
      return;
    }
    if (!state.activeRoomId) {
      showToast("请先选择或创建一个加密房间", "error");
      return;
    }
    if (
      !navigator.mediaDevices ||
      typeof navigator.mediaDevices.getUserMedia !== "function" ||
      typeof MediaRecorder === "undefined"
    ) {
      showToast("当前环境不支持录音：需要 WebView/浏览器提供麦克风与 MediaRecorder 支持", "error", 4200);
      return;
    }

    const roomId = state.activeRoomId;
    state.voiceBusy = true;
    let stream = null;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    } catch (err) {
      state.voiceBusy = false;
      if (err && err.name === "NotAllowedError") {
        showToast("麦克风权限被拒绝，请在系统或 WebView 权限设置中允许 AeroChat 使用麦克风", "error", 4500);
      } else {
        showToast(`无法打开麦克风：${(err && err.message) || err}`, "error", 4200);
      }
      return;
    }

    try {
      const preferred = pickVoiceMimeType();
      const recorder = preferred ? new MediaRecorder(stream, { mimeType: preferred }) : new MediaRecorder(stream);
      const rec = {
        recorder,
        stream,
        chunks: [],
        startedAt: Date.now(),
        roomId,
        cancel: false,
        tickTimer: null,
      };
      state.voice = rec;
      recorder.ondataavailable = (event) => {
        if (event.data && event.data.size > 0) rec.chunks.push(event.data);
      };
      recorder.onstop = () => finalizeVoiceRecording(rec);
      recorder.onerror = (event) => {
        rec.cancel = true;
        const msg = (event && event.error && event.error.message) || "未知错误";
        showToast(`录音失败：${msg}`, "error", 3600);
        try {
          if (recorder.state !== "inactive") recorder.stop();
          else finalizeVoiceRecording(rec);
        } catch (_) {
          finalizeVoiceRecording(rec);
        }
      };
      recorder.start(250);
      rec.tickTimer = window.setInterval(() => {
        updateVoiceUi();
        if (Date.now() - rec.startedAt >= MAX_VOICE_DURATION_MS) {
          stopVoiceRecording(true);
        }
      }, 200);
      updateVoiceUi();
    } catch (err) {
      try { stream.getTracks().forEach((t) => t.stop()); } catch (_) {}
      state.voice = null;
      showToast(`创建录音器失败：${(err && err.message) || err}`, "error", 3600);
    } finally {
      state.voiceBusy = false;
    }
  }

  /**
   * 停止录音：shouldSend=true 时发送，否则作为取消丢弃
   */
  function stopVoiceRecording(shouldSend) {
    const rec = state.voice;
    if (!rec) return;
    rec.cancel = !shouldSend;
    state.voice = null;
    try {
      if (rec.recorder && rec.recorder.state !== "inactive") {
        rec.recorder.stop();
      } else {
        finalizeVoiceRecording(rec);
        return;
      }
    } catch (_) {
      finalizeVoiceRecording(rec);
      return;
    }
    updateVoiceUi();
  }

  /**
   * 录音结束后的统一收尾：释放麦克风、Base64 编码并通过 Tauri IPC 加密发送
   */
  async function finalizeVoiceRecording(rec) {
    if (rec.tickTimer) {
      clearInterval(rec.tickTimer);
      rec.tickTimer = null;
    }
    try { rec.stream.getTracks().forEach((t) => t.stop()); } catch (_) {}
    if (state.voice === rec) state.voice = null;
    updateVoiceUi();
    if (rec.cancel) return;

    const durationMs = Math.max(1, Math.min(MAX_VOICE_DURATION_MS, Date.now() - rec.startedAt));
    if (!rec.chunks.length) {
      showToast("没有录到有效语音，请重试", "error", 2600);
      return;
    }
    const mimeRaw = rec.recorder.mimeType || rec.chunks[0].type || "audio/webm";
    const mimeType = mimeRaw.split(";")[0].trim().toLowerCase();
    const blob = new Blob(rec.chunks, { type: mimeRaw });
    if (blob.size <= 0) {
      showToast("没有录到有效语音，请重试", "error", 2600);
      return;
    }
    if (blob.size > MAX_VOICE_RAW_BYTES) {
      showToast(`录音文件过大（${formatBytes(blob.size)} > ${formatBytes(MAX_VOICE_RAW_BYTES)}），请缩短录音时长`, "error", 4200);
      return;
    }

    try {
      // 统一转成 16 kHz 单声道 WAV：Safari 对 WebM/Opus 播放支持差，WAV 三端通用
      let sendBytes = new Uint8Array(await blob.arrayBuffer());
      let sendMime = mimeType;
      let sendDurationMs = Math.round(durationMs);
      let sendSize = blob.size;
      try {
        const wav = await voiceBlobToWav(blob);
        if (wav && wav.bytes && wav.bytes.length > 44) {
          sendBytes = wav.bytes;
          sendMime = "audio/wav";
          sendDurationMs = wav.durationMs || sendDurationMs;
          sendSize = wav.bytes.length;
        }
      } catch (_) { /* 转码失败时退回原始录音格式 */ }
      if (sendSize > MAX_VOICE_RAW_BYTES) {
        showToast("语音转换后超过大小上限，请缩短录音时长", "error", 4200);
        return;
      }
      const audioB64 = callBytesToBase64(sendBytes);
      setSendingState(true, "加密语音…");
      const snap = await invokeCmd("send_audio", {
        roomId: rec.roomId,
        fileName: voiceFileName(sendMime),
        mimeType: sendMime,
        audioB64,
        durationMs: sendDurationMs,
      });
      renderSnapshot(snap);
      showToast(`🎤 已端到端加密发送语音（${formatVoiceDuration(sendDurationMs)}）`, "success", 2400);
    } catch (err) {
      showToast(`语音发送失败：${(err && err.message) || err}`, "error", 4200);
    } finally {
      setSendingState(false);
      dom.msgInput.focus();
    }
  }

  // =========================== 端到端加密实时语音通话 ===========================
  // 信令与 16 kHz PCM 音频帧均用房间密钥（HKDF-SHA256 派生）做 XChaCha20-Poly1305
  // 端到端加密后经 ControlMessage::CallOp 盲转发；服务端不缓存、不落盘、无法解密。
  const CALL_RING_TIMEOUT_MS = 30000;

  const call = {
    phase: "idle", // idle | outgoing | incoming | active
    callId: "",
    roomId: "",
    peerId: "",
    peerName: "",
    myId: "",
    myName: "",
    stream: null,
    starting: false,
    acceptPending: false,
    startedAt: 0,
    seq: 0,
    lastRemoteSeq: -1,
    captureCtx: null,
    captureSource: null,
    captureProc: null,
    captureMute: null,
    playbackCtx: null,
    nextPlayTime: 0,
    ringTimer: null,
    clockTimer: null,
  };
  let callPollInFlight = false;

  function callSelfId() {
    return (state.snapshot && state.snapshot.config && state.snapshot.config.client_id) || "";
  }

  function callMyName() {
    return (state.snapshot && state.snapshot.config && state.snapshot.config.device_name) || "AeroChat-PC";
  }

  function callActiveRoomId() {
    return state.activeRoomId || "";
  }

  function callIsConnected() {
    return Boolean(state.snapshot && state.snapshot.connection_state === "connected");
  }

  function genCallId() {
    if (window.crypto && typeof window.crypto.randomUUID === "function") {
      return "call-" + window.crypto.randomUUID();
    }
    return "call-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 10);
  }

  function formatCallClock(ms) {
    const total = Math.max(0, Math.floor((Number(ms) || 0) / 1000));
    const m = Math.floor(total / 60);
    const s = total % 60;
    return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  }

  /** 创建固定在视口顶部的通话面板（含接听/拒绝/挂断按钮），只创建一次 */
  function ensureCallUi() {
    if (document.getElementById("acCallPanel")) return;
    const panel = document.createElement("div");
    panel.id = "acCallPanel";
    panel.className = "ac-call-panel";
    panel.innerHTML = `
      <div class="ac-call-icon">📞</div>
      <div class="ac-call-info">
        <div id="acCallTitle" class="ac-call-title"></div>
        <div id="acCallSubtitle" class="ac-call-subtitle"></div>
      </div>
      <div class="ac-call-actions">
        <button id="acCallAccept" type="button" class="ac-call-btn ac-call-accept">接听</button>
        <button id="acCallReject" type="button" class="ac-call-btn ac-call-reject">拒绝</button>
        <button id="acCallHangup" type="button" class="ac-call-btn ac-call-reject">挂断</button>
      </div>
    `;
    document.body.appendChild(panel);
    document.getElementById("acCallAccept").addEventListener("click", acceptIncomingCall);
    document.getElementById("acCallReject").addEventListener("click", () => declineOrHangup());
    document.getElementById("acCallHangup").addEventListener("click", () => declineOrHangup());
  }

  /** 根据通话状态刷新顶部通话面板 */
  function renderCallUi() {
    const panel = document.getElementById("acCallPanel");
    if (!panel) return;
    const active = call.phase !== "idle";
    panel.classList.toggle("show", active);
    if (!active) return;
    const title = document.getElementById("acCallTitle");
    const subtitle = document.getElementById("acCallSubtitle");
    const acceptBtn = document.getElementById("acCallAccept");
    const rejectBtn = document.getElementById("acCallReject");
    const hangupBtn = document.getElementById("acCallHangup");
    acceptBtn.style.display = call.phase === "incoming" ? "" : "none";
    rejectBtn.style.display = call.phase === "incoming" ? "" : "none";
    hangupBtn.style.display = call.phase === "incoming" ? "none" : "";
    if (call.phase === "incoming") {
      title.textContent = "来电：" + (call.peerName || "对方设备");
      subtitle.textContent = call.acceptPending ? "正在接通麦克风…" : "端到端加密语音通话 · 接听或拒绝";
    } else if (call.phase === "outgoing") {
      title.textContent = "正在呼叫 " + (call.peerName || "对方设备") + "…";
      subtitle.textContent = "等待对方接听 · 端到端加密";
    } else if (call.phase === "active") {
      title.textContent = "通话中 · " + (call.peerName || "对方设备");
      subtitle.textContent = "端到端加密 · " + formatCallClock(Date.now() - call.startedAt);
    }
  }

  function callBytesToBase64(bytes) {
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  function callBase64ToBytes(b64) {
    const binary = atob(String(b64 || ""));
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  }

  /** 16-bit PCM 抽取降采样：48 kHz/44.1 kHz → 16 kHz，保持单声道语音可用 */
  function downsamplePcm16(input, inRate, outRate) {
    const ratio = inRate / outRate;
    const outLen = Math.max(1, Math.floor(input.length / ratio));
    const out = new Int16Array(outLen);
    for (let i = 0; i < outLen; i++) {
      const start = Math.floor(i * ratio);
      const end = Math.max(start + 1, Math.min(input.length, Math.floor((i + 1) * ratio)));
      let sum = 0;
      for (let j = start; j < end; j++) sum += input[j];
      let sample = Math.max(-1, Math.min(1, sum / (end - start)));
      out[i] = sample < 0 ? sample * 0x8000 : sample * 0x7fff;
    }
    return out;
  }

  /** 确保播放用 AudioContext 已创建并在用户手势中恢复（防止自动播放策略挂起） */
  function ensureCallPlaybackCtx() {
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) throw new Error("当前环境不支持 WebAudio，无法语音通话");
    if (!call.playbackCtx) call.playbackCtx = new AC();
    if (call.playbackCtx.state === "suspended") call.playbackCtx.resume().catch(() => {});
    return call.playbackCtx;
  }

  async function requestCallMic() {
    if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== "function") {
      throw new Error("当前环境不支持麦克风采集，请检查系统权限或改用 HTTPS 页面");
    }
    return navigator.mediaDevices.getUserMedia({
      audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
    });
  }

  /** 发送一条已加密的实时通话数据包（由核心引擎用房间密钥加密后交给服务端盲转发） */
  async function sendCallSignal(roomId, payload) {
    await invokeCmd("send_call_payload", { roomId, payload });
  }

  /** 停止采集/播放并释放麦克风与 AudioContext */
  function stopCallMedia() {
    if (call.clockTimer) {
      clearInterval(call.clockTimer);
      call.clockTimer = null;
    }
    try {
      if (call.captureProc) {
        call.captureProc.onaudioprocess = null;
        call.captureProc.disconnect();
      }
    } catch (_) {}
    try { if (call.captureSource) call.captureSource.disconnect(); } catch (_) {}
    try { if (call.captureMute) call.captureMute.disconnect(); } catch (_) {}
    try { if (call.captureCtx) call.captureCtx.close(); } catch (_) {}
    try { if (call.stream) call.stream.getTracks().forEach((t) => t.stop()); } catch (_) {}
    try { if (call.playbackCtx) call.playbackCtx.close(); } catch (_) {}
    call.captureProc = null;
    call.captureSource = null;
    call.captureMute = null;
    call.captureCtx = null;
    call.playbackCtx = null;
    call.stream = null;
    call.nextPlayTime = 0;
  }

  /** 回到空闲态并清理所有媒体与计时器 */
  function resetCallState() {
    if (call.ringTimer) {
      clearTimeout(call.ringTimer);
      call.ringTimer = null;
    }
    stopCallMedia();
    call.phase = "idle";
    call.callId = "";
    call.roomId = "";
    call.peerId = "";
    call.peerName = "";
    call.myId = "";
    call.myName = "";
    call.startedAt = 0;
    call.seq = 0;
    call.lastRemoteSeq = -1;
    call.nextPlayTime = 0;
    call.starting = false;
    call.acceptPending = false;
    renderCallUi();
  }

  /** 将采集到的 Float32 PCM 以 16k Int16 分片加密发送（约每 42ms 一帧） */
  function startCallCapture() {
    if (!call.stream) return;
    const AC = window.AudioContext || window.webkitAudioContext;
    const ctx = new AC();
    call.captureCtx = ctx;
    ctx.resume().catch(() => {});
    const source = ctx.createMediaStreamSource(call.stream);
    const proc = ctx.createScriptProcessor(2048, 1, 1);
    const mute = ctx.createGain();
    mute.gain.value = 0;
    source.connect(proc);
    proc.connect(mute);
    mute.connect(ctx.destination);

    const inRate = ctx.sampleRate;
    const outRate = inRate > 16000 ? 16000 : inRate;
    const myCallId = call.callId;
    proc.onaudioprocess = (event) => {
      if (call.phase !== "active" || call.callId !== myCallId) return;
      const input = event.inputBuffer.getChannelData(0);
      const pcm = downsamplePcm16(input, inRate, outRate);
      const bytes = new Uint8Array(pcm.buffer, pcm.byteOffset, pcm.byteLength);
      call.seq += 1;
      const payload = {
        kind: "call_audio",
        call_id: myCallId,
        from: call.myId,
        to: call.peerId,
        seq: call.seq,
        rate: outRate,
        pcm_b64: callBytesToBase64(bytes),
      };
      sendCallSignal(call.roomId, payload).catch(() => {});
    };
    call.captureSource = source;
    call.captureProc = proc;
    call.captureMute = mute;
  }

  /** 把远端 PCM 帧排入 AudioBufferSourceNode 抖动缓冲队列，平滑播放 */
  function playRemotePcm(pcmB64, rate) {
    if (!pcmB64 || !rate || rate < 4000 || rate > 96000) return;
    const bytes = callBase64ToBytes(pcmB64);
    const samples = Math.floor(bytes.length / 2);
    if (samples <= 0) return;
    const ctx = ensureCallPlaybackCtx();
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const float32 = new Float32Array(samples);
    for (let i = 0; i < samples; i++) float32[i] = view.getInt16(i * 2, true) / 32768;
    const buffer = ctx.createBuffer(1, samples, rate);
    buffer.getChannelData(0).set(float32);
    const node = ctx.createBufferSource();
    node.buffer = buffer;
    node.connect(ctx.destination);
    const now = ctx.currentTime;
    if (!call.nextPlayTime || call.nextPlayTime < now + 0.02) call.nextPlayTime = now + 0.07;
    node.start(call.nextPlayTime);
    call.nextPlayTime += buffer.duration;
  }

  /** 进入 active 状态：开始采集并启动通话计时显示 */
  function enterActiveCall() {
    if (call.ringTimer) {
      clearTimeout(call.ringTimer);
      call.ringTimer = null;
    }
    call.phase = "active";
    call.startedAt = Date.now();
    call.lastRemoteSeq = -1;
    call.nextPlayTime = 0;
    try {
      ensureCallPlaybackCtx();
      startCallCapture();
    } catch (err) {
      const cid = call.callId;
      const rid = call.roomId;
      const from = call.myId;
      const to = call.peerId;
      resetCallState();
      sendCallSignal(rid, { kind: "call_end", call_id: cid, from, to, reason: "audio_error" }).catch(() => {});
      showToast("无法启动语音通话媒体：" + ((err && err.message) || err), "error", 3600);
      return;
    }
    if (call.clockTimer) clearInterval(call.clockTimer);
    call.clockTimer = window.setInterval(renderCallUi, 500);
    renderCallUi();
  }

  /** 点击在线设备旁的通话按钮：先拿到麦克风权限，再发送加密来电邀请 */
  async function startOutgoingCall(peerId, peerName) {
    if (!peerId) return;
    if (call.phase !== "idle" || call.starting) {
      if (call.phase !== "idle") showToast("当前已有通话", "info", 2000);
      return;
    }
    if (!callIsConnected()) {
      showToast("尚未连接服务器，无法发起语音通话", "error");
      return;
    }
    if (!callActiveRoomId()) {
      showToast("请先选择聊天房间", "error");
      return;
    }
    call.starting = true;
    try {
      ensureCallPlaybackCtx();
      const stream = await requestCallMic();
      if (call.phase !== "idle") {
        try { stream.getTracks().forEach((t) => t.stop()); } catch (_) {}
        return;
      }
      call.phase = "outgoing";
      call.callId = genCallId();
      call.roomId = callActiveRoomId();
      call.peerId = peerId;
      call.peerName = peerName || "对方设备";
      call.myId = callSelfId();
      call.myName = callMyName();
      call.stream = stream;
      call.seq = 0;
      call.lastRemoteSeq = -1;
      call.startedAt = 0;
      renderCallUi();
      const cid = call.callId;
      const rid = call.roomId;
      const from = call.myId;
      call.ringTimer = window.setTimeout(() => {
        if (call.phase === "outgoing" && call.callId === cid) {
          resetCallState();
          sendCallSignal(rid, { kind: "call_end", call_id: cid, from, to: peerId, reason: "no_answer" }).catch(() => {});
          showToast("对方无应答", "info", 2600);
        }
      }, CALL_RING_TIMEOUT_MS);
      await sendCallSignal(rid, {
        kind: "call_invite",
        call_id: cid,
        from,
        from_name: call.myName,
        to: peerId,
        ts: Date.now(),
      });
    } catch (err) {
      const hadCall = call.phase === "outgoing";
      const cid = call.callId;
      const rid = call.roomId;
      const from = call.myId;
      const to = call.peerId;
      if (hadCall) resetCallState();
      if (hadCall) {
        sendCallSignal(rid, { kind: "call_end", call_id: cid, from, to }).catch(() => {});
      }
      showToast("发起语音通话失败：" + ((err && err.message) || err), "error", 4200);
    } finally {
      call.starting = false;
      renderCallUi();
    }
  }

  /** 接听来电：获得麦克风后回送 call_accept 并进入 active */
  async function acceptIncomingCall() {
    if (call.phase !== "incoming" || call.acceptPending) return;
    const cid = call.callId;
    const rid = call.roomId;
    const from = call.myId;
    const to = call.peerId;
    call.acceptPending = true;
    renderCallUi();
    try {
      ensureCallPlaybackCtx();
      const stream = await requestCallMic();
      if (call.phase !== "incoming" || call.callId !== cid) {
        try { stream.getTracks().forEach((t) => t.stop()); } catch (_) {}
        return;
      }
      call.stream = stream;
      await sendCallSignal(rid, { kind: "call_accept", call_id: cid, from, to });
      if (call.phase !== "incoming" || call.callId !== cid) return;
      call.acceptPending = false;
      enterActiveCall();
    } catch (err) {
      const stillThisCall = call.callId === cid;
      if (stillThisCall) {
        resetCallState();
        sendCallSignal(rid, { kind: "call_reject", call_id: cid, from, to, reason: "mic" }).catch(() => {});
      }
      showToast("接听失败：" + ((err && err.message) || err), "error", 4200);
    } finally {
      call.acceptPending = false;
      renderCallUi();
    }
  }

  /** 来电面板的拒绝，或通话中的挂断 */
  function declineOrHangup() {
    const phase = call.phase;
    if (phase === "idle") return;
    const cid = call.callId;
    const rid = call.roomId;
    const from = call.myId;
    const to = call.peerId;
    resetCallState();
    const kind = phase === "incoming" ? "call_reject" : "call_end";
    sendCallSignal(rid, { kind, call_id: cid, from, to }).catch(() => {});
    if (phase === "incoming") showToast("已拒绝来电", "info", 1800);
    else if (phase === "active") showToast("通话已结束", "info", 1800);
  }

  /** 处理核心引擎解密后的通话数据包（信令或音频帧） */
  function handleCallPayload(payload, roomId) {
    if (!payload || typeof payload !== "object") return;
    const selfId = callSelfId();
    if (!selfId || !payload.kind) return;
    if (payload.from === selfId) return;

    if (payload.kind === "call_audio") {
      if (call.phase !== "active" || payload.call_id !== call.callId) return;
      if (payload.to !== selfId || payload.from !== call.peerId) return;
      if (typeof payload.seq === "number") {
        if (payload.seq <= call.lastRemoteSeq) return;
        call.lastRemoteSeq = payload.seq;
      }
      playRemotePcm(payload.pcm_b64, Number(payload.rate) || 16000);
      return;
    }

    if (payload.kind === "call_invite") {
      if (payload.to !== selfId) return;
      if (call.phase !== "idle" || call.starting) {
        // 正在通话/呼叫中：礼貌拒绝新的来电（仅当当前不处于同一通话）
        sendCallSignal(roomId, {
          kind: "call_reject",
          call_id: payload.call_id,
          from: selfId,
          to: payload.from,
          reason: "busy",
        }).catch(() => {});
        return;
      }
      call.phase = "incoming";
      call.callId = payload.call_id || "";
      call.roomId = roomId;
      call.peerId = payload.from || "";
      call.peerName = payload.from_name || "对方设备";
      call.myId = selfId;
      call.myName = callMyName();
      call.stream = null;
      call.acceptPending = false;
      call.ringTimer = window.setTimeout(() => {
        if (call.phase === "incoming" && call.callId === payload.call_id) {
          const cid = call.callId;
          const rid = call.roomId;
          resetCallState();
          sendCallSignal(rid, {
            kind: "call_reject",
            call_id: cid,
            from: selfId,
            to: payload.from,
            reason: "timeout",
          }).catch(() => {});
        }
      }, CALL_RING_TIMEOUT_MS);
      renderCallUi();
      showToast("📞 来电：" + (call.peerName || "对方设备"), "info", 3200);
      return;
    }

    if (payload.to !== selfId) return;

    if (payload.kind === "call_accept") {
      if (call.phase !== "outgoing" || payload.call_id !== call.callId || payload.from !== call.peerId) return;
      enterActiveCall();
      showToast("语音通话已接通", "success", 1800);
      return;
    }

    if (payload.kind === "call_reject") {
      if (call.phase === "outgoing" && payload.call_id === call.callId && payload.from === call.peerId) {
        resetCallState();
        showToast(payload.reason === "busy" ? "对方正在通话中" : "对方已拒绝通话", "info", 2600);
      }
      return;
    }

    if (payload.kind === "call_end") {
      if (call.callId && payload.call_id === call.callId) {
        const wasActive = call.phase === "active";
        resetCallState();
        showToast(wasActive ? "通话已结束" : "对方已取消呼叫", "info", 2000);
      }
    }
  }

  /** 轮询核心引擎的通话收件队列：空闲时低频，呼叫/通话中约 45ms 一次以保证语音流畅 */
  async function pollCallInboxOnce() {
    if (callPollInFlight) return;
    callPollInFlight = true;
    try {
      const items = await invokeCmd("poll_call_payloads");
      if (Array.isArray(items)) {
        for (const item of items) {
          if (!item || !item.payload) continue;
          // 通话中只处理当前通话房间；空闲时只接受当前房间来电，避免跨房间误响
          const targetRoom = call.phase !== "idle" ? call.roomId : callActiveRoomId();
          if (item.room_id !== targetRoom) continue;
          handleCallPayload(item.payload, item.room_id);
        }
      }
      if (call.phase !== "idle" && state.snapshot && state.snapshot.connection_state !== "connected") {
        resetCallState();
        showToast("连接已断开，通话结束", "error", 2600);
      }
    } catch (_) {
      // 运行时尚未就绪或页面关闭时静默忽略
    } finally {
      callPollInFlight = false;
    }
  }

  function startCallInboxPolling() {
    const tick = async () => {
      await pollCallInboxOnce();
      window.setTimeout(tick, call.phase === "idle" ? 160 : 45);
    };
    tick();
  }

  async function handleSendComposer() {
    if (state.isSending) return;
    if (!state.activeRoomId) {
      showToast("请先选择或创建一个加密房间", "error");
      return;
    }
    if (state.voice) {
      showToast("正在录音，请先结束发送或取消语音消息", "info", 2200);
      return;
    }

    const text = dom.msgInput.value.trim();
    const hasPendingImages = state.pendingImages.length > 0;
    if (!text && !hasPendingImages) return;

    setSendingState(true, hasPendingImages ? "加密传图…" : "发送中…");
    try {
      if (hasPendingImages) {
        // 将待发预览队列中的所有图片依次端到端加密发送，第一张携带配文
        const queue = state.pendingImages.slice();
        state.pendingImages = [];
        renderPendingImages();
        dom.msgInput.value = "";
        autoResizeTextarea();

        let lastSnap = null;
        for (let i = 0; i < queue.length; i++) {
          const item = queue[i];
          const caption = i === 0 ? text : "";
          lastSnap = await invokeCmd("send_image", {
            roomId: state.activeRoomId,
            caption,
            fileName: item.fileName,
            mimeType: item.mimeType,
            imageB64: item.imageB64,
          });
        }
        if (lastSnap) renderSnapshot(lastSnap);
        showToast(queue.length > 1 ? `已加密发送 ${queue.length} 张图片` : "图片已端到端加密发送", "success", 2200);
      } else {
        dom.msgInput.value = "";
        autoResizeTextarea();
        const snap = await invokeCmd("send_text", {
          roomId: state.activeRoomId,
          text,
        });
        renderSnapshot(snap);
      }
    } catch (err) {
      showToast(`发送失败：${err}`, "error");
    } finally {
      setSendingState(false);
      dom.msgInput.focus();
    }
  }

  /**
   * 批量直接发送一组图片文件（用于「发图」多选与拖拽直发）
   */
  async function sendImageFilesBatch(fileList) {
    if (state.isSending) {
      showToast("正在发送上一批消息，请稍候…", "info", 1800);
      return;
    }
    if (state.voice) {
      showToast("正在录音，请先结束发送或取消语音消息", "info", 2200);
      return;
    }
    if (!state.activeRoomId) {
      showToast("请先选择或创建一个加密房间", "error");
      return;
    }

    const files = Array.from(fileList || []).filter(
      (f) => (f.type && f.type.startsWith("image/")) || /\.(png|jpe?g|webp|gif|bmp|avif)$/i.test(f.name || "")
    );
    if (files.length === 0) {
      showToast("未检测到可发送的图片文件", "error");
      return;
    }

    setSendingState(true, `处理中 0/${files.length}`);
    const captionForFirst = dom.msgInput.value.trim();
    let sentCount = 0;
    let compressedCount = 0;
    let lastSnap = null;

    try {
      for (let i = 0; i < files.length; i++) {
        setSendingState(true, `加密 ${i + 1}/${files.length}`);
        try {
          const prepared = await prepareImagePayload(files[i]);
          if (prepared.compressed) compressedCount++;
          const caption = sentCount === 0 ? captionForFirst : "";
          lastSnap = await invokeCmd("send_image", {
            roomId: state.activeRoomId,
            caption,
            fileName: prepared.fileName,
            mimeType: prepared.mimeType,
            imageB64: prepared.imageB64,
          });
          if (sentCount === 0 && captionForFirst) {
            dom.msgInput.value = "";
            autoResizeTextarea();
          }
          sentCount++;
        } catch (singleErr) {
          showToast(String(singleErr.message || singleErr), "error", 4000);
        }
      }

      if (lastSnap) renderSnapshot(lastSnap);
      if (sentCount > 0) {
        const extra = compressedCount > 0 ? `（其中 ${compressedCount} 张已智能压缩提速）` : "";
        showToast(`已加密发送 ${sentCount} 张图片${extra}`, "success");
      }
    } finally {
      setSendingState(false);
    }
  }

  /**
   * 处理 Ctrl+V 粘贴剪贴板截图：压缩预处理后展示在待发预览条，允许补写配文回车直发
   */
  async function handlePasteEvent(e) {
    const cd = e.clipboardData;
    if (!cd || !cd.items) return;

    const imageFiles = [];
    for (let i = 0; i < cd.items.length; i++) {
      const item = cd.items[i];
      if (item.kind === "file" && item.type && item.type.startsWith("image/")) {
        const f = item.getAsFile();
        if (f) imageFiles.push(f);
      }
    }
    if (imageFiles.length === 0) return;

    e.preventDefault();
    for (const rawFile of imageFiles) {
      try {
        const ts = new Date();
        const pad = (v) => String(v).padStart(2, "0");
        const stamp = `${ts.getFullYear()}${pad(ts.getMonth() + 1)}${pad(ts.getDate())}-${pad(ts.getHours())}${pad(ts.getMinutes())}${pad(ts.getSeconds())}`;
        const ext = rawFile.type === "image/jpeg" ? "jpg" : rawFile.type === "image/webp" ? "webp" : "png";
        const namedFile =
          !rawFile.name || rawFile.name === "image.png"
            ? new File([rawFile], `screenshot-${stamp}.${ext}`, { type: rawFile.type })
            : rawFile;

        const prepared = await prepareImagePayload(namedFile);
        state.pendingImages.push(prepared);
        renderPendingImages();
        if (prepared.compressed) {
          showToast(
            `已粘贴截图并智能压缩：${formatBytes(prepared.originalSize)} → ${formatBytes(prepared.finalSize)}`,
            "info",
            2600
          );
        }
      } catch (err) {
        showToast(`处理粘贴截图失败：${err.message || err}`, "error");
      }
    }
    dom.msgInput.focus();
  }

  async function handleSaveImage(fileName, dataUrl) {
    try {
      const savedPath = await invokeCmd("save_chat_image", { fileName, dataUrl });
      showToast(`已保存至：${savedPath}`, "success", 4200);
    } catch (err) {
      showToast(`保存图片失败：${err}`, "error");
    }
  }

  // =========================== 全屏图片灯箱 ===========================

  function openLightbox(item) {
    state.lightboxItem = item;
    state.lightboxZoom = 1;
    dom.lightboxFileName.textContent = item.fileName || "image";
    dom.lightboxFileInfo.textContent = item.sizeText || "";
    dom.lightboxImg.src = item.dataUrl;
    applyLightboxZoom();

    if (item.caption && item.caption.trim()) {
      dom.lightboxCaption.textContent = item.caption;
      dom.lightboxCaption.classList.remove("hidden");
    } else {
      dom.lightboxCaption.classList.add("hidden");
    }
    dom.lightbox.classList.remove("hidden");
  }

  function closeLightbox() {
    dom.lightbox.classList.add("hidden");
    dom.lightboxImg.src = "";
    state.lightboxItem = null;
  }

  function applyLightboxZoom() {
    const z = state.lightboxZoom;
    dom.lightboxImg.style.transform = `scale(${z})`;
    dom.lightboxZoomLabel.textContent = `${Math.round(z * 100)}%`;
  }

  // =========================== 事件绑定与初始化 ===========================

  function bindEvents() {
    // 侧边栏控制
    dom.btnToggleConn.addEventListener("click", handleToggleConnection);
    dom.btnLocalServer.addEventListener("click", handleToggleLocalServer);
    dom.btnAddRoom.addEventListener("click", () => openRoomModal(null));
    dom.btnOpenSettings.addEventListener("click", openSettingsModal);
    dom.btnOpenLogs.addEventListener("click", () => {
      openModal(dom.modalLogs);
      if (state.snapshot && Array.isArray(state.snapshot.logs)) {
        renderLogs(state.snapshot.logs);
      }
    });

    // 房间头与消息流
    dom.btnClearRoom.addEventListener("click", handleClearActiveRoom);
    dom.btnScrollBottom.addEventListener("click", () => scrollMessagesToBottom(true));
    dom.messagesViewport.addEventListener("scroll", () => {
      if (isViewportNearBottom()) {
        dom.btnScrollBottom.classList.add("hidden");
      }
    });

    // 发图与输入工坊
    dom.btnPickImage.addEventListener("click", () => dom.imageFileInput.click());
    dom.btnRecordVoice.addEventListener("click", handleVoiceButtonClick);
    dom.btnCancelVoice.addEventListener("click", () => stopVoiceRecording(false));
    dom.imageFileInput.addEventListener("change", (e) => {
      const files = e.target.files;
      if (files && files.length > 0) {
        sendImageFilesBatch(files);
      }
      e.target.value = "";
    });

    dom.btnClearPending.addEventListener("click", () => {
      state.pendingImages = [];
      renderPendingImages();
    });

    dom.msgInput.addEventListener("input", autoResizeTextarea);
    dom.msgInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
        e.preventDefault();
        handleSendComposer();
      }
    });
    dom.btnSend.addEventListener("click", handleSendComposer);

    // 全局 Ctrl+V 粘贴截图支持（只要未打开设置/房间弹窗即可粘贴）
    document.addEventListener("paste", (e) => {
      if (!dom.modalRoom.classList.contains("hidden") || !dom.modalSettings.classList.contains("hidden")) {
        return;
      }
      handlePasteEvent(e);
    });

    // 阻止 WebView 默认拖拽跳转，并实现聊天窗口拖拽发图
    window.addEventListener("dragover", (e) => e.preventDefault());
    window.addEventListener("drop", (e) => e.preventDefault());

    dom.chatDropZone.addEventListener("dragenter", (e) => {
      if (!e.dataTransfer || !Array.from(e.dataTransfer.types || []).includes("Files")) return;
      e.preventDefault();
      state.dragDepth++;
      dom.dropOverlay.classList.remove("hidden");
    });

    dom.chatDropZone.addEventListener("dragover", (e) => {
      if (!e.dataTransfer || !Array.from(e.dataTransfer.types || []).includes("Files")) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = "copy";
    });

    dom.chatDropZone.addEventListener("dragleave", (e) => {
      e.preventDefault();
      state.dragDepth = Math.max(0, state.dragDepth - 1);
      if (state.dragDepth === 0) {
        dom.dropOverlay.classList.add("hidden");
      }
    });

    dom.chatDropZone.addEventListener("drop", (e) => {
      e.preventDefault();
      state.dragDepth = 0;
      dom.dropOverlay.classList.add("hidden");
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        sendImageFilesBatch(e.dataTransfer.files);
      }
    });

    // 房间弹窗表单
    dom.formRoom.addEventListener("submit", handleSaveRoom);
    dom.btnToggleRoomSecret.addEventListener("click", () => {
      const hidden = dom.roomFormSecret.type === "password";
      dom.roomFormSecret.type = hidden ? "text" : "password";
      dom.btnToggleRoomSecret.textContent = hidden ? "隐藏" : "显示";
    });
    dom.btnGenRoomSecret.addEventListener("click", () => {
      dom.roomFormSecret.value = generateRandomSecret(24);
      dom.roomFormSecret.type = "text";
      dom.btnToggleRoomSecret.textContent = "隐藏";
    });

    // 设置弹窗表单
    dom.formSettings.addEventListener("submit", handleSaveSettings);
    dom.btnToggleServerToken.addEventListener("click", () => {
      const hidden = dom.setServerToken.type === "password";
      dom.setServerToken.type = hidden ? "text" : "password";
      dom.btnToggleServerToken.textContent = hidden ? "隐藏" : "显示";
    });
    dom.btnTogglePortable.addEventListener("click", handleTogglePortableMode);

    // 日志弹窗过滤与复制
    document.querySelectorAll("[data-log-level]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-log-level]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.logLevel = btn.getAttribute("data-log-level") || "ALL";
        if (state.snapshot && Array.isArray(state.snapshot.logs)) {
          renderLogs(state.snapshot.logs);
        }
      });
    });

    dom.logSearchInput.addEventListener("input", () => {
      state.logKeyword = dom.logSearchInput.value;
      if (state.snapshot && Array.isArray(state.snapshot.logs)) {
        renderLogs(state.snapshot.logs);
      }
    });

    dom.btnCopyLogs.addEventListener("click", () => {
      const logs = (state.snapshot && state.snapshot.logs) || [];
      const text = logs
        .map((l) => `${formatTime(l.timestamp_ms)} [${l.level}] ${l.target}: ${l.message}`)
        .join("\n");
      copyTextToClipboard(text || "暂无日志");
    });

    // 通用弹窗关闭按钮与遮罩点击关闭
    document.querySelectorAll("[data-close]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.getAttribute("data-close");
        const target = id ? $(id) : null;
        if (target) closeModal(target);
      });
    });

    [dom.modalRoom, dom.modalSettings, dom.modalLogs].forEach((backdrop) => {
      backdrop.addEventListener("click", (e) => {
        if (e.target === backdrop) closeModal(backdrop);
      });
    });

    // 确认弹窗
    dom.btnConfirmOk.addEventListener("click", () => finishConfirm(true));
    dom.btnConfirmCancel.addEventListener("click", () => finishConfirm(false));
    dom.btnConfirmCancelX.addEventListener("click", () => finishConfirm(false));
    dom.modalConfirm.addEventListener("click", (e) => {
      if (e.target === dom.modalConfirm) finishConfirm(false);
    });

    // 全屏图片灯箱控制
    dom.btnLightboxClose.addEventListener("click", closeLightbox);
    dom.lightboxStage.addEventListener("click", (e) => {
      if (e.target === dom.lightboxStage) closeLightbox();
    });
    dom.btnZoomIn.addEventListener("click", () => {
      state.lightboxZoom = Math.min(4, +(state.lightboxZoom + 0.25).toFixed(2));
      applyLightboxZoom();
    });
    dom.btnZoomOut.addEventListener("click", () => {
      state.lightboxZoom = Math.max(0.25, +(state.lightboxZoom - 0.25).toFixed(2));
      applyLightboxZoom();
    });
    dom.btnZoomReset.addEventListener("click", () => {
      state.lightboxZoom = 1;
      applyLightboxZoom();
    });
    dom.lightboxStage.addEventListener(
      "wheel",
      (e) => {
        if (dom.lightbox.classList.contains("hidden")) return;
        e.preventDefault();
        const delta = e.deltaY < 0 ? 0.15 : -0.15;
        state.lightboxZoom = Math.min(4, Math.max(0.25, +(state.lightboxZoom + delta).toFixed(2)));
        applyLightboxZoom();
      },
      { passive: false }
    );
    dom.btnLightboxSave.addEventListener("click", () => {
      if (state.lightboxItem) {
        handleSaveImage(state.lightboxItem.fileName, state.lightboxItem.dataUrl);
      }
    });

    // 一键复制 5 分钟限时零知识 Web 邀请链接（短票据 5 分钟自动失效，绝不包含永久主令牌，点开瞬间还会自动擦除地址栏）
    const btnCopyWebInvite = document.getElementById("btnCopyWebInvite");
    if (btnCopyWebInvite) {
      btnCopyWebInvite.addEventListener("click", async () => {
        if (btnCopyWebInvite.disabled) return;
        const snap = state.snapshot;
        if (!snap || !snap.config) return showToast("尚未加载配置", "error");
        const room =
          (snap.config.rooms || []).find((r) => r.id === state.activeRoomId) ||
          (snap.config.rooms || [])[0];
        if (!room) return showToast("请先选择一个聊天房间", "error");
        btnCopyWebInvite.disabled = true;
        try {
          const resp = await invokeCmd("create_invite_ticket", { ttlSecs: 300 });
          let baseUrl = "";
          if (snap.local_server && snap.local_server.running && snap.local_server.web_url) {
            baseUrl = snap.local_server.web_url.replace(/\/$/, "");
          } else {
            const addr = (snap.config.server_addr || "chat.example.com:7553").trim();
            const idx = addr.lastIndexOf(":");
            const host = idx > 0 ? addr.slice(0, idx) : addr;
            const port = idx > 0 ? Number(addr.slice(idx + 1)) || 7553 : 7553;
            baseUrl = `http://${host}:${port + 1}`;
          }
          const hash =
            `#r=${encodeURIComponent(room.room_code)}` +
            `&k=${encodeURIComponent(room.secret)}` +
            `&t=${encodeURIComponent(resp.ticket)}` +
            `&n=${encodeURIComponent(room.name || room.room_code)}`;
          const url = `${baseUrl}/${hash}`;
          await navigator.clipboard.writeText(url);
          showToast(`🔗 已复制 5 分钟限时短链接（票据 ${resp.ticket}，到期自动失效，不含主令牌）！`, "success");
        } catch (err) {
          showToast(`生成 5 分钟限时链接失败：${err}`, "error");
        } finally {
          btnCopyWebInvite.disabled = false;
        }
      });
    }

    // ESC 快捷键关闭灯箱或弹窗
    document.addEventListener("keydown", (e) => {
      if (e.key !== "Escape") return;
      if (!dom.lightbox.classList.contains("hidden")) {
        closeLightbox();
      } else if (!dom.modalConfirm.classList.contains("hidden")) {
        finishConfirm(false);
      } else {
        [dom.modalRoom, dom.modalSettings, dom.modalLogs].forEach(closeModal);
      }
    });
  }

  function startPolling() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = window.setInterval(refreshSnapshot, POLL_INTERVAL_MS);
  }

  function init() {
    bindEvents();
    ensureCallUi();
    startCallInboxPolling();
    refreshSnapshot();
    startPolling();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
