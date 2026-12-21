// Sharkode Web Viewer (MVP).
//
// Reuses the existing protocol unchanged:
// - Cloud gateway: email-code login (POST /v1/email/code -> /v1/email/finish,
//   purpose=login; OTP-only accounts have no password) or POST /v1/login,
//   then AES-256-GCM sealed envelopes to
//   POST /v1/devices/{device}/call (see Shared/Account.swift CloudPacket).
// - Signalling: {"peerOffer":{"_0":linkId,"_1":sdp}} -> Snapshot.peerAnswer,
//   lease renewed with {"peerLease":{"_0":linkId}} (see Android DirectPreview).
// - Trickle ICE (Peer/trickle.go): the offer must carry the session-level
//   hint a=x-sharkode-trickle:1 or the host never enables candidate exchange
//   and its answer is an early snapshot; both sides then swap candidate
//   snapshots {"Generation","Lines","Complete"} via peerCandidates ->
//   Snapshot.peerUpdates. There is no TURN; the only relay is the encrypted
//   Cloud preview WebSocket (Cloud/preview.go), not implemented here.
// - Media: host sends H.264 over SRTP when the offer carries an m=video
//   recvonly section (Peer/video.go enableSender); the browser renders it
//   with a plain <video> element.
// - Data channels: "sharkode-preview-1" carries 4-byte big-endian
//   length-prefixed JSON (Peer/peer.go Send/attach); "sharkode-input-1"
//   carries DesktopAction JSON and returns {"ID","Reason"} receipts
//   (Peer/input_lane.go). Text goes through the sealed cloud control call,
//   matching the native fallback path.
// Voice, file transfer and native notifications are intentionally out of scope.
"use strict";

const PREVIEW_LABEL = "sharkode-preview-1";
const INPUT_LABEL = "sharkode-input-1";
const MAX_MESSAGE = 6 << 20;

// ---------- pure helpers (also exercised by viewer.test.mjs) ----------

function parsePairingLink(link) {
  const url = new URL(String(link).trim());
  if (!["sharkode:", "pulselink:"].includes(url.protocol)) throw new Error("请粘贴电脑端的配对链接");
  const device = url.searchParams.get("device");
  if (!device || !/^[a-fA-F0-9-]{36}$/.test(device)) throw new Error("配对链接缺少设备标识，请在电脑端刷新绑定码");
  const secret = base64ToBytes(decodeURIComponent(url.hash.slice(1)));
  if (secret.length !== 32) throw new Error("配对链接不完整");
  return {
    host: url.hostname,
    port: Number(url.port || 443),
    device: device.toLowerCase(),
    claim: url.searchParams.get("claim") || "",
    secret,
  };
}

function resolveGateway(value, pairing, origin) {
  const explicit = String(value || "").trim().replace(/\/$/, "");
  if (explicit) return explicit;
  // Default: same-origin proxy in the Worker (src/worker.js), because the
  // Cloud gateway sends no CORS headers and direct cross-origin calls fail.
  return `${origin}/gw/${pairing.host}:${pairing.port}`;
}

// Email-code login (Cloud/email_accounts.go): purpose=login both signs in
// existing verified-email accounts and creates an OTP-only account for a new
// email. register is a separate flow that also sets a password; not used here.
function normalizeEmailInput(value) {
  const email = String(value || "").trim().toLowerCase();
  return /^[a-z0-9._@+-]+@[a-z0-9.-]+\.[a-z]{2,}$/.test(email) ? email : "";
}

function emailCodePayload(email) {
  return { email, purpose: "login", language: "zh-CN" };
}
function emailFinishPayload(email, code) {
  return { email, purpose: "login", language: "zh-CN", code: String(code || "").trim() };
}

// Map gateway status codes to readable messages. step: "code" | "finish" | "login".
function loginErrorMessage(step, status, bodyText) {
  const body = String(bodyText || "").trim();
  if (status === 429) return step === "code"
    ? "发送太频繁，请等 1 分钟再试" : "尝试太频繁，请稍后再试";
  if (status === 503) return body === "email_login_disabled"
    ? "网关已关闭邮箱登录，请改用账号密码或联系管理员" : "邮件服务暂不可用，请稍后再试";
  if (step === "finish" && status === 422) return "验证码不正确或已过期，请重新发送";
  if (step === "finish" && status === 403) return "该邮箱已被封禁，无法登录";
  if (step === "code" && status === 400) return "邮箱格式不正确";
  if (step === "login" && status === 401) return "账号或密码不正确（邮箱验证码创建的账号没有密码，请切换登录方式）";
  if (step === "login" && status === 400) return "账号格式不正确";
  return `登录失败（${status}）`;
}

function base64ToBytes(text) {
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

function bytesToBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

async function importSecret(secret) {
  return crypto.subtle.importKey("raw", secret, "AES-GCM", false, ["encrypt", "decrypt"]);
}

// CloudPacket seal/open: AES-256-GCM, AAD "<device>/<id>/<direction>",
// wire data is base64(iv || ciphertext||tag), id uppercased on the wire.
async function sealPacket(key, device, id, direction, value) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = new TextEncoder().encode(`${device}/${id.toLowerCase()}/${direction}`);
  const plain = new TextEncoder().encode(JSON.stringify(value));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, plain));
  const joined = new Uint8Array(iv.length + sealed.length);
  joined.set(iv); joined.set(sealed, iv.length);
  return { id: id.toUpperCase(), data: bytesToBase64(joined) };
}

async function openPacket(key, device, packet, direction) {
  const raw = base64ToBytes(packet.data);
  const aad = new TextEncoder().encode(`${device}/${packet.id.toLowerCase()}/${direction}`);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: raw.slice(0, 12), additionalData: aad }, key, raw.slice(12));
  return JSON.parse(new TextDecoder().decode(plain));
}

// Preview-channel framing: 4-byte big-endian length prefix, chunked at 16380.
function encodeFramed(bytes) {
  const chunks = [];
  let first = true;
  for (let offset = 0; offset < bytes.length;) {
    const part = bytes.slice(offset, offset + 16380);
    offset += part.length;
    if (first) {
      const framed = new Uint8Array(4 + part.length);
      new DataView(framed.buffer).setUint32(0, bytes.length);
      framed.set(part, 4);
      chunks.push(framed);
      first = false;
    } else chunks.push(part);
  }
  return chunks;
}

class FrameReassembler {
  constructor() { this.want = 0; this.buf = null; this.have = 0; }
  // Returns an array of complete message payloads (Uint8Array).
  push(data) {
    const out = [];
    let bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    while (bytes.length) {
      if (!this.want) {
        if (bytes.length < 4) throw new Error("preview channel framing error");
        this.want = new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0);
        if (!this.want || this.want > MAX_MESSAGE) throw new Error("preview channel message too large");
        this.buf = new Uint8Array(this.want);
        this.have = 0;
        bytes = bytes.slice(4);
        continue;
      }
      const take = Math.min(bytes.length, this.want - this.have);
      this.buf.set(bytes.slice(0, take), this.have);
      this.have += take;
      bytes = bytes.slice(take);
      if (this.have === this.want) { out.push(this.buf); this.want = 0; this.buf = null; }
    }
    return out;
  }
}

function gestureAction(instance, frame, gesture) {
  return { id: crypto.randomUUID(), instance, frame, gesture };
}
const clickGesture = (x, y) => ({ click: { _0: x, _1: y } });
const scrollGesture = (x, y, delta) => ({ scroll: { _0: x, _1: y, _2: delta } });
const typeGesture = (text) => ({ type: { _0: text, _1: true } });

// ---------- trickle ICE helpers (Peer/trickle.go) ----------

const TRICKLE_HINT = "a=x-sharkode-trickle:1\r\n";

// Insert session-level hints before the first m= line, like Peer.finishLocal.
function insertSdpHints(sdp, hints) {
  return sdp.replace("\r\nm=", `\r\n${hints}m=`);
}

function iceUfrag(sdp) {
  const match = /(?:^|\r\n)a=ice-ufrag:([^\r\n]+)/.exec(sdp || "");
  return match ? match[1].trim() : "";
}

// Candidate line without the "candidate:" prefix, or "" if the host would
// drop/reject it: ApplyBatch only accepts component-1 UDP (or passive TCP
// host) candidates with a global-unicast address, so mDNS (.local) and
// private host candidates from the browser are filtered out here.
function usableCandidateLine(line) {
  const fields = String(line || "").trim().split(/\s+/);
  if (fields.length < 8 || fields[1] !== "1") return "";
  const protocol = fields[2].toLowerCase();
  const address = fields[4];
  const type = fields[7];
  if (protocol !== "udp" && !(protocol === "tcp" && type === "host" && /tcptype passive/.test(line))) return "";
  if (/\.local$/i.test(address)) return "";
  if (address.includes(":")) {
    // IPv6: keep global unicast (2000::/3), drop loopback/link-local/ULA.
    const head = parseInt(address.split(":")[0] || "0", 16);
    if (!(head >= 0x2000 && head < 0x4000)) return "";
  } else {
    const parts = address.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => !(n >= 0 && n <= 255))) return "";
    const [a, b] = parts;
    const privateOrReserved = a === 0 || a === 10 || a === 127 || a >= 224
      || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
      || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
    if (privateOrReserved) return "";
  }
  return fields.join(" ");
}

function candidateType(line) {
  const fields = String(line || "").trim().split(/\s+/);
  return fields.length >= 8 ? fields[7] : "?";
}

function candidateSummary(lines) {
  const counts = {};
  for (const line of lines) counts[candidateType(line)] = (counts[candidateType(line)] || 0) + 1;
  return Object.entries(counts).map(([type, n]) => `${type}×${n}`).join(" ") || "无";
}

// Snapshot batch in the host's candidateUpdate JSON shape.
function buildCandidateBatch(generation, lines, complete) {
  const seen = new Set();
  const usable = [];
  for (const line of lines) {
    const clean = usableCandidateLine(line);
    if (clean && !seen.has(clean)) { seen.add(clean); usable.push(clean); }
  }
  return JSON.stringify({ Generation: generation, Lines: usable.slice(0, 48), Complete: !!complete });
}

function parseCandidateBatch(raw) {
  try {
    const batch = JSON.parse(raw || "");
    if (!batch || !Array.isArray(batch.Lines)) return null;
    return { generation: batch.Generation || "", lines: batch.Lines.filter((l) => typeof l === "string"),
      complete: !!batch.Complete };
  } catch { return null; }
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { parsePairingLink, resolveGateway, normalizeEmailInput, emailCodePayload,
    emailFinishPayload, loginErrorMessage, sealPacket, openPacket, encodeFramed, FrameReassembler,
    gestureAction, clickGesture, scrollGesture, typeGesture, importSecret,
    insertSdpHints, iceUfrag, usableCandidateLine, candidateType, candidateSummary,
    buildCandidateBatch, parseCandidateBatch };
}

// ---------- browser viewer ----------

if (typeof document !== "undefined") {
  const $ = (id) => document.getElementById(id);
  const logEl = $("log"), statusEl = $("status");
  const log = (text) => {
    const li = document.createElement("li");
    li.textContent = `${new Date().toLocaleTimeString()} ${text}`;
    logEl.append(li);
  };
  const setStatus = (text) => { statusEl.textContent = text; log(text); };

  let session = null;

  class Viewer {
    constructor(gateway, token, pairing) {
      this.gateway = gateway.replace(/\/$/, "");
      this.token = token;
      this.pairing = pairing;
      this.key = null;
      this.pc = null;
      this.preview = null;
      this.input = null;
      this.linkId = crypto.randomUUID();
      this.instance = "";
      this.frame = "";
      this.target = "desktop";
      this.leaseTimer = null;
      this.leaseDead = false;
      this.trickle = false;
      this.localCandidates = [];
      this.remoteSeen = new Set();
      this.closed = false;
    }

    async post(path, body) {
      const response = await fetch(`${this.gateway}/v1/${path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${this.token}` },
        body: JSON.stringify(body),
      });
      if (!response.ok) throw new Error(`网关请求失败（${response.status}）`);
      const text = await response.text();
      return text ? JSON.parse(text) : {};
    }

    // One sealed request/response exchange with the host via the gateway.
    async call(request) {
      const id = crypto.randomUUID();
      const packet = await sealPacket(this.key, this.pairing.device, id, "call",
        { request, expires: Date.now() / 1000 + 15 });
      const reply = await this.post(`devices/${this.pairing.device}/call`, packet);
      if (!reply.id || reply.id.toLowerCase() !== id) throw new Error("回执与请求不匹配");
      const result = await openPacket(this.key, this.pairing.device, reply, "reply");
      if (result.rejected) throw new Error(result.rejected._0 || "电脑拒绝了请求");
      return result.state._0;
    }

    async connect() {
      this.key = await importSecret(this.pairing.secret);
      if (this.pairing.claim) {
        await this.post("enroll/claim", { device: this.pairing.device, secret: this.pairing.claim });
        log("配对已认领");
      }
      setStatus("正在读取电脑状态…");
      const state = await this.call({ windows: {} });
      this.applyState(state);
      this.trickle = !!state.trickleV1;
      log(`已连接电脑 ${state.computer || ""}，窗口 ${this.windows.length} 个，trickle=${this.trickle}`);

      const stunHost = this.pairing.host;
      this.pc = new RTCPeerConnection({ iceServers: [
        { urls: `stun:${stunHost}:443` },
        { urls: "stun:stun.cloudflare.com:3478" },
      ] });
      this.pc.onicecandidate = (event) => {
        if (!event.candidate) { log(`本地候选收集完成：${candidateSummary(this.localCandidates)}`); return; }
        const line = event.candidate.candidate.replace(/^candidate:/, "");
        this.localCandidates.push(line);
        log(`本地候选 ${candidateType(line)} ${line.split(/\s+/)[4] || ""}`);
      };
      this.pc.oniceconnectionstatechange = () => log(`ICE: ${this.pc.iceConnectionState}`);
      this.pc.onicecandidateerror = (event) =>
        log(`STUN 候选错误 ${event.url || ""} ${event.errorCode || ""} ${event.errorText || ""}`.trim());
      const video = this.pc.addTransceiver("video", { direction: "recvonly" });
      const codecs = RTCRtpReceiver.getCapabilities?.("video")?.codecs || [];
      const h264 = codecs.filter((c) => /h264/i.test(c.mimeType) && /packetization-mode=1/.test(c.sdpFmtpLine || ""));
      if (h264.length && video.setCodecPreferences) video.setCodecPreferences(h264);
      this.pc.ontrack = (event) => {
        this.gotTrack = true;
        $("screen").srcObject = event.streams[0] || new MediaStream([event.track]);
        $("stage-hint").hidden = true;
        setStatus("画面已连接");
      };
      this.pc.onconnectionstatechange = () => {
        log(`PeerConnection: ${this.pc.connectionState}`);
        if (this.pc.connectionState === "connected" || this.pc.connectionState === "failed") {
          this.logSelectedPair();
        }
        if (this.pc.connectionState === "failed") {
          setStatus("直连失败：ICE 未能打通（无 TURN 中继），请看连接日志里的候选类型");
        }
      };
      this.preview = this.pc.createDataChannel(PREVIEW_LABEL);
      this.input = this.pc.createDataChannel(INPUT_LABEL);
      this.wirePreview();
      this.wireInput();

      const offer = await this.pc.createOffer();
      await this.pc.setLocalDescription(offer);
      // With trickle the offer goes out immediately (host gathers in
      // parallel and both sides swap candidate snapshots); without it we
      // must wait for gathering so the SDP itself carries the candidates.
      if (!this.trickle) await this.waitIceGathering();
      const offerSdp = this.trickle
        ? insertSdpHints(this.pc.localDescription.sdp, TRICKLE_HINT)
        : this.pc.localDescription.sdp;
      setStatus("正在与电脑交换信令…");
      const answerState = await this.call({ peerOffer: { _0: this.linkId, _1: offerSdp } });
      this.applyState(answerState);
      if (!answerState.peerAnswer) throw new Error("电脑未返回 WebRTC answer，可能不支持直连");
      const answerLines = (answerState.peerAnswer.match(/^a=candidate:.+$/gm) || [])
        .map((line) => line.slice("a=candidate:".length));
      log(`电脑 answer 候选：${candidateSummary(answerLines)}`);
      answerLines.forEach((line) => this.remoteSeen.add(line));
      await this.pc.setRemoteDescription({ type: "answer", sdp: answerState.peerAnswer });
      log(`信令完成（hostPlatform=${answerState.hostPlatform || "?"} mediaPush=${!!answerState.mediaPush}）`);
      // Lease from the moment the offer is out: the host keeps the pending
      // session for 15s and only extends it on peerLease, so renewing late
      // (or never, while ICE is still checking) gets the session closed.
      this.leaseTimer = setInterval(() => this.renewLease(), 5000);
      if (this.trickle) this.exchangeCandidates();
      $("connect-panel").hidden = true;
      $("stage-panel").hidden = false;
      if (!this.gotTrack) setStatus("已连接，等待画面…");
    }

    waitIceGathering() {
      if (this.pc.iceGatheringState === "complete") return Promise.resolve();
      return new Promise((resolve) => {
        const done = () => { this.pc.removeEventListener("icegatheringstatechange", check); resolve(); };
        const check = () => { if (this.pc.iceGatheringState === "complete") done(); };
        this.pc.addEventListener("icegatheringstatechange", check);
        setTimeout(done, 4000); // host accepts host/srflx candidates gathered so far
      });
    }

    // Trickle exchange, mirroring Android DirectPreview: send bounded
    // candidate snapshots on a fixed schedule, apply the host's snapshot
    // from each reply, stop once both sides report Complete.
    async exchangeCandidates() {
      const generation = iceUfrag(this.pc.localDescription?.sdp);
      const mid = this.pc.getTransceivers()[0]?.mid ?? "0";
      const started = Date.now();
      for (const at of [0, 80, 230, 480, 850, 1250, 1700, 2250, 2900, 3550, 4200]) {
        const wait = started + at - Date.now();
        if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait));
        if (this.closed || this.pc.connectionState === "failed") return;
        const complete = this.pc.iceGatheringState === "complete";
        const sent = buildCandidateBatch(generation, this.localCandidates, complete);
        try {
          const state = await this.call({ peerCandidates: { _0: this.linkId, _1: sent } });
          const batch = parseCandidateBatch(state.peerUpdates);
          if (!batch) continue;
          const fresh = batch.lines.filter((line) => !this.remoteSeen.has(line));
          if (fresh.length) log(`电脑新候选：${candidateSummary(fresh)}`);
          for (const line of fresh) {
            this.remoteSeen.add(line);
            try { await this.pc.addIceCandidate({ candidate: `candidate:${line}`, sdpMid: mid, sdpMLineIndex: 0 }); }
            catch (error) { log(`添加电脑候选失败（${candidateType(line)}）：${error.message}`); }
          }
          if (complete && batch.complete) { log("候选交换完成"); return; }
        } catch (error) {
          log(`候选交换失败：${error.message}`);
          return;
        }
      }
      log(`候选交换结束（本地 ${candidateSummary(this.localCandidates)}，电脑 ${candidateSummary([...this.remoteSeen])}）`);
    }

    async logSelectedPair() {
      try {
        const stats = await this.pc.getStats();
        let pair = null;
        stats.forEach((report) => {
          if (report.type === "candidate-pair" && (report.selected || report.nominated)
            && report.state === "succeeded") pair = report;
        });
        if (!pair) { log("选中候选对：无（ICE 未打通）"); return; }
        const local = stats.get(pair.localCandidateId);
        const remote = stats.get(pair.remoteCandidateId);
        log(`选中候选对：本地 ${local?.candidateType || "?"} ${local?.address || ""} ↔ 电脑 ${remote?.candidateType || "?"} ${remote?.address || ""}`);
      } catch { /* stats are diagnostic only */ }
    }

    async renewLease() {
      if (this.closed || this.leaseDead) return;
      try { await this.call({ peerLease: { _0: this.linkId } }); }
      catch (error) {
        // "直连已结束" means the host already closed the session (its
        // 11.5s Ready window expired); retrying only spams the log.
        this.leaseDead = true;
        clearInterval(this.leaseTimer);
        log(`直连续期失败：${error.message}（电脑已结束本次直连，不再续期）`);
      }
    }

    applyState(state) {
      if (!state) return;
      if (state.instance) this.instance = state.instance;
      if (state.frame?.id) this.frame = state.frame.id;
      if (Array.isArray(state.windows)) {
        this.windows = state.windows;
        const picker = $("window-picker");
        picker.replaceChildren(...state.windows.map((w) => {
          const option = document.createElement("option");
          option.value = w.id;
          option.textContent = w.isDisplay || w.id === "desktop" ? "整个桌面" : `${w.app} — ${w.title}`;
          return option;
        }));
        if (state.windows.some((w) => w.id === this.target)) picker.value = this.target;
      }
    }

    wirePreview() {
      const reassembler = new FrameReassembler();
      this.preview.binaryType = "arraybuffer";
      this.preview.onopen = () => { log("preview 通道已打开"); this.pickWindow(this.target); };
      this.preview.onmessage = (event) => {
        try {
          for (const payload of reassembler.push(event.data)) {
            const message = JSON.parse(new TextDecoder().decode(payload));
            if (message.rejected) log(`电脑拒绝：${message.rejected._0}`);
            else if (message.state) this.applyState(message.state._0);
            else this.applyState(message);
          }
        } catch (error) { log(`preview 消息处理失败：${error.message}`); }
      };
    }

    pickWindow(target) {
      this.target = target;
      if (this.preview?.readyState !== "open") return;
      const pick = { mediaWindow: target, compactVideo: false, quality: "auto", selection: crypto.randomUUID() };
      for (const chunk of encodeFramed(new TextEncoder().encode(JSON.stringify(pick)))) this.preview.send(chunk);
      log(`已请求窗口 ${target}`);
    }

    wireInput() {
      this.input.onopen = () => log("input 通道已打开");
      this.input.onmessage = (event) => {
        try {
          const ack = JSON.parse(typeof event.data === "string" ? event.data : new TextDecoder().decode(event.data));
          if (ack.Reason) log(`操作被拒绝：${ack.Reason}`);
        } catch { /* receipts are advisory in the MVP */ }
      };
    }

    async sendGesture(gesture) {
      if (!this.instance || !this.frame) { log("画面未就绪，操作未发送"); return; }
      const action = gestureAction(this.instance, this.frame, gesture);
      if (this.input?.readyState === "open" && !gesture.type) {
        this.input.send(JSON.stringify(action));
        return;
      }
      await this.call({ control: { _0: action } });
    }

    close() {
      this.closed = true;
      clearInterval(this.leaseTimer);
      this.pc?.close();
    }
  }

  let loginMode = "email";
  const setLoginMode = (mode) => {
    loginMode = mode;
    $("tab-email").setAttribute("aria-selected", String(mode === "email"));
    $("tab-password").setAttribute("aria-selected", String(mode === "password"));
    $("login-email").hidden = mode !== "email";
    $("login-password").hidden = mode !== "password";
  };
  $("tab-email").addEventListener("click", () => setLoginMode("email"));
  $("tab-password").addEventListener("click", () => setLoginMode("password"));

  const gatewayForPairing = () => {
    const pairing = parsePairingLink($("pairing").value);
    return { pairing, gateway: resolveGateway($("gateway").value, pairing, location.origin) };
  };
  const postJson = async (gateway, path, payload) => fetch(`${gateway.replace(/\/$/, "")}/v1/${path}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
  });

  let codeCooldown = null;
  $("send-code").addEventListener("click", async () => {
    const button = $("send-code");
    try {
      const email = normalizeEmailInput($("email").value);
      if (!email) throw new Error("请填写正确的邮箱");
      const { gateway } = gatewayForPairing();
      button.disabled = true;
      setStatus("正在发送验证码…");
      const response = await postJson(gateway, "email/code", emailCodePayload(email));
      if (!response.ok) throw new Error(loginErrorMessage("code", response.status, await response.text()));
      setStatus("验证码已发送，请查收邮箱（10 分钟内有效）");
      $("email-code").focus();
      let left = 60;
      button.textContent = `${left} 秒后可重发`;
      codeCooldown = setInterval(() => {
        left -= 1;
        if (left <= 0) {
          clearInterval(codeCooldown); codeCooldown = null;
          button.disabled = false; button.textContent = "发送验证码";
        } else button.textContent = `${left} 秒后可重发`;
      }, 1000);
    } catch (error) {
      if (!codeCooldown) button.disabled = false;
      setStatus(`发送失败：${error.message}`);
    }
  });

  $("connect").addEventListener("click", async () => {
    const button = $("connect");
    button.disabled = true;
    try {
      const { pairing, gateway } = gatewayForPairing();
      setStatus("正在登录…");
      let token;
      if (loginMode === "email") {
        const email = normalizeEmailInput($("email").value);
        if (!email) throw new Error("请填写正确的邮箱");
        const code = $("email-code").value.trim();
        if (!/^\d{6}$/.test(code)) throw new Error("请填写 6 位验证码（没收到先点发送验证码）");
        const response = await postJson(gateway, "email/finish", emailFinishPayload(email, code));
        if (!response.ok) throw new Error(loginErrorMessage("finish", response.status, await response.text()));
        ({ token } = await response.json());
      } else {
        const response = await postJson(gateway, "login",
          { username: $("username").value.trim(), password: $("password").value });
        if (!response.ok) throw new Error(loginErrorMessage("login", response.status, await response.text()));
        ({ token } = await response.json());
      }
      if (!token) throw new Error("登录响应缺少 token");
      log("登录成功");
      session?.close();
      session = new Viewer(gateway, token, pairing);
      await session.connect();
    } catch (error) {
      setStatus(`连接失败：${error.message}`);
    } finally { button.disabled = false; }
  });

  $("disconnect").addEventListener("click", () => {
    session?.close(); session = null;
    $("stage-panel").hidden = true;
    $("connect-panel").hidden = false;
    $("screen").srcObject = null;
    setStatus("已断开");
  });

  $("window-picker").addEventListener("change", (event) => session?.pickWindow(event.target.value));

  const stagePoint = (event) => {
    const rect = $("screen").getBoundingClientRect();
    const x = (event.clientX - rect.left) / rect.width;
    const y = (event.clientY - rect.top) / rect.height;
    return x >= 0 && x <= 1 && y >= 0 && y <= 1 ? [x, y] : null;
  };
  $("screen").addEventListener("click", (event) => {
    const point = stagePoint(event);
    if (point) session?.sendGesture(clickGesture(point[0], point[1])).catch((e) => log(e.message));
  });
  $("screen").addEventListener("wheel", (event) => {
    event.preventDefault();
    const point = stagePoint(event);
    if (point) session?.sendGesture(scrollGesture(point[0], point[1], Math.sign(event.deltaY) * 3)).catch((e) => log(e.message));
  }, { passive: false });

  $("text-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const text = $("text-input").value;
    if (!text) return;
    try {
      await session?.sendGesture(typeGesture(text));
      $("text-input").value = "";
      log("文字已发送");
    } catch (error) { log(`文字发送失败：${error.message}`); }
  });
}
