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
//   Snapshot.peerUpdates. The host configures no TURN of its own, but its
//   ApplyBatch accepts any candidate whose address is global unicast —
//   including typ relay candidates pointing at a viewer-side TURN server —
//   so the viewer can bring its own TURN for cross-network use (below).
// - Relay fallback (Cloud/preview.go, Shared/LivePreview.swift,
//   Windows/video_relay.go): when ICE fails (symmetric NAT / blocked UDP),
//   the viewer opens wss /v1/preview/{device}/{session}/viewer, then sends
//   the sealed call {"openPreview":{"_0":target,"_1":session}} so the host
//   joins the same room as /host. Both directions carry binary-plist
//   PreviewMessage values sealed with AES-256-GCM (AAD
//   "<device>/<id>/preview/<SESSION>/<role>"): host -> viewer
//   {"frames":{"_0":Snapshot}} with frame.avcPayload (AVCC length-prefixed
//   H.264) + avcParameterSets on keyframes; viewer -> host
//   {"seen":{"_0":sampledAt}} acknowledgements (the host stops sending
//   after 16 unacked batches / 5s) and {"input":{"_0":DesktopAction}} for
//   click/scroll, answered by {"receipt":{"_0":id,"_1":reason?}}. The
//   gateway authorizes the socket from the Authorization header, which a
//   browser WebSocket cannot set, so the socket goes through the Worker
//   proxy (src/worker.js) which injects it. Relay is a paid/Pro feature:
//   a free account gets 402 on the openPreview call (verified on device),
//   which is final — the page says so and does not retry.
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

function classifyScannedText(text) {
  const link = String(text || "").trim();
  if (!link) return { ok: false, reason: "empty" };
  try {
    parsePairingLink(link);
    return { ok: true, link };
  } catch {
    return { ok: false, reason: /^(sharkode|pulselink):/i.test(link) ? "incomplete" : "not-pairing" };
  }
}

function resolveGateway(value, pairing, origin) {
  const explicit = String(value || "").trim().replace(/\/$/, "");
  if (explicit) return explicit;
  // Default: same-origin proxy in the Worker (src/worker.js), because the
  // Cloud gateway sends no CORS headers and direct cross-origin calls fail.
  return `${origin}/gw/${pairing.host}:${pairing.port}`;
}

// ---------- TURN (viewer-side relay for cross-network use) ----------
//
// Cross-network (phone on carrier NAT <-> home PC) direct ICE usually
// fails, and the Cloud preview relay is paid (402 for free accounts).
// WebRTC only needs ONE side to offer a relay candidate: the host sends
// media to the viewer's TURN allocation address, and ApplyBatch
// (Peer/trickle.go) accepts typ relay lines — it only checks the address
// is global unicast (the TURN server's public IP) and component 1; there
// is no candidate-type filter. Host/Cloud stay unchanged.
//
// Fill TURN_CONFIG after deploying coturn (see turn/README.md), or pass
// ?turn=host:3478&turnUser=...&turnPass=... in the page URL, or type it
// into the page's TURN fields. WARNING: anything in TURN_CONFIG or the
// URL is visible to anyone who can open the page — treat the credential
// as public, rate-limit the TURN server, and prefer short-lived
// credentials from a TURN REST endpoint (credentialUrl below returns
// {username, credential} JSON, optionally {urls, ttl}) over a static
// long-term password.
const TURN_CONFIG = {
  urls: [], // e.g. ["turn:203.0.113.7:3478"]
  username: "",
  credential: "",
  credentialUrl: "", // optional TURN REST endpoint for temporary credentials
};

// Normalize user input ("host:3478", "turn:host:3478", "turns:host:5349",
// comma/space separated) into TURN urls. A bare entry without ?transport=
// expands to UDP + TCP variants: UDP is the media path, TCP is the
// fallback when the carrier blocks UDP to the TURN server.
function normalizeTurnUrls(value) {
  const entries = (Array.isArray(value) ? value : String(value || "").split(/[\s,]+/))
    .map((entry) => String(entry).trim()).filter(Boolean);
  const urls = [];
  for (const entry of entries) {
    const withScheme = /^turns?:/i.test(entry) ? entry : `turn:${entry}`;
    if (/[?&]transport=/i.test(withScheme) || /^turns:/i.test(withScheme)) {
      urls.push(withScheme);
    } else {
      urls.push(`${withScheme}?transport=udp`, `${withScheme}?transport=tcp`);
    }
  }
  return [...new Set(urls)];
}

// Merge TURN sources by precedence: page fields / URL params (explicit)
// over TURN_CONFIG. Returns null when no TURN is configured.
function resolveTurnConfig(explicit, fallback = TURN_CONFIG) {
  const pick = (key) => {
    const value = explicit?.[key];
    return value != null && String(value).trim() !== "" ? value : fallback?.[key];
  };
  let urls = normalizeTurnUrls(explicit?.urls ?? explicit?.url);
  if (!urls.length) urls = normalizeTurnUrls(fallback?.urls ?? fallback?.url);
  if (!urls.length) return null;
  return {
    urls,
    username: String(pick("username") || "").trim(),
    credential: String(pick("credential") || ""),
    credentialUrl: String(pick("credentialUrl") || "").trim(),
  };
}

function buildIceServers(stunHost, turn) {
  const servers = [
    { urls: `stun:${stunHost}:443` },
    { urls: "stun:stun.cloudflare.com:3478" },
  ];
  if (turn?.urls?.length) {
    servers.push({ urls: turn.urls, username: turn.username, credential: turn.credential });
  }
  return servers;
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
// drop/reject it. ApplyBatch (Peer/trickle.go) skips lines whose address
// fails netip IsGlobalUnicast, which in Go INCLUDES RFC1918 private, ULA
// and CGNAT addresses (peer.go adds !IsPrivate explicitly where it wants
// public-only) — and the native viewers' snapshotLines does no private
// filtering either. So private host candidates must be exchanged: on the
// same hotspot/LAN they are the only pair that can connect, and filtering
// them out (as an earlier version did) leaves only srflx candidates
// bouncing off the carrier NAT. Only mDNS (.local, unresolvable by the
// host), loopback, link-local, multicast and unspecified are dropped.
function usableCandidateLine(line) {
  const fields = String(line || "").trim().split(/\s+/);
  if (fields.length < 8 || fields[1] !== "1") return "";
  const protocol = fields[2].toLowerCase();
  const address = fields[4];
  const type = fields[7];
  if (protocol !== "udp" && !(protocol === "tcp" && type === "host" && /tcptype passive/.test(line))) return "";
  if (/\.local$/i.test(address)) return "";
  if (address.includes(":")) {
    // IPv6: keep global unicast (2000::/3) and ULA (fc00::/7, same-LAN);
    // drop loopback, link-local (fe80::/10) and multicast (ff00::/8).
    const head = parseInt(address.split(":")[0] || "0", 16);
    const keep = (head >= 0x2000 && head < 0x4000) || (head & 0xfe00) === 0xfc00;
    if (!keep) return "";
  } else {
    const parts = address.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => !(n >= 0 && n <= 255))) return "";
    const [a, b] = parts;
    // Private (10/8, 172.16/12, 192.168/16) and CGNAT (100.64/10) stay:
    // the host accepts them and they are the LAN path. Drop only
    // unspecified, loopback, link-local and multicast/reserved.
    const unusable = a === 0 || a === 127 || a >= 224 || (a === 169 && b === 254);
    if (unusable) return "";
  }
  return fields.join(" ");
}

// "host 10.138.86.9, srflx 203.0.113.7" — addresses, not just counts, so a
// failed LAN attempt shows whether the computer advertised a LAN address.
function candidateAddresses(lines) {
  return lines.map((line) => {
    const fields = String(line).trim().split(/\s+/);
    return `${fields[7] || "?"} ${fields[4] || "?"}`;
  }).join("，") || "无";
}

// Relay is a paid/Pro feature: the gateway answers 402 (or 403) on the
// openPreview call / preview socket upgrade for free accounts. That is
// final for the account — no retry — and the user needs the direct-path
// checklist instead of a generic failure.
function relayDeniedAdvice(status) {
  if (status !== 402 && status !== 403) return null;
  return `服务器中继为付费功能，当前账号无中继权限（HTTP ${status}），不再重试。`
    + "直连建议：手机与电脑连同一 WiFi/热点、关闭热点 AP 隔离、"
    + "Windows 防火墙放行 Sharkode（允许入站 UDP），然后重新连接。";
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

// ---------- binary plist (relay PreviewMessage wire format) ----------
//
// Swift PropertyListEncoder (binary) / Go howett.net/plist encode the relay
// messages; the browser needs its own codec. Only the types those messages
// use are supported: dict, array, string, data, bool, int, real, null.
// Data decodes to Uint8Array; encode takes Uint8Array for data, and a
// non-integer number (or {real: n} to force) for real.

function parseBplist(bytes) {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (buf.length < 40 || new TextDecoder().decode(buf.slice(0, 6)) !== "bplist") {
    throw new Error("不是 binary plist");
  }
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const trailer = buf.length - 32;
  const offsetSize = buf[trailer + 6];
  const refSize = buf[trailer + 7];
  const count = Number(view.getBigUint64(trailer + 8));
  const top = Number(view.getBigUint64(trailer + 16));
  const tableAt = Number(view.getBigUint64(trailer + 24));
  const offsets = [];
  for (let i = 0; i < count; i++) {
    let at = tableAt + i * offsetSize, value = 0;
    for (let j = 0; j < offsetSize; j++) value = value * 256 + buf[at + j];
    offsets.push(value);
  }
  const readInt = (at, size) => {
    let value = 0;
    for (let j = 0; j < size; j++) value = value * 256 + buf[at + j];
    return value;
  };
  const readRef = (at) => readInt(at, refSize);
  function readObject(index, depth) {
    if (depth > 64 || index >= count) throw new Error("plist 结构无效");
    const at = offsets[index];
    const marker = buf[at];
    const type = marker >> 4;
    let info = marker & 0x0f;
    let pos = at + 1;
    if (info === 0x0f && type !== 0) { // extended length: int object follows
      const size = 1 << (buf[pos] & 0x0f);
      info = readInt(pos + 1, size);
      pos += 1 + size;
    }
    switch (type) {
      case 0x0:
        if (info === 0) return null;
        if (info === 8) return false;
        if (info === 9) return true;
        return null; // fill / other simple values unused here
      case 0x1: { // int, 2^info bytes, signed
        const size = 1 << info;
        if (size <= 4) {
          let value = readInt(pos, size);
          if (buf[pos] & 0x80) value -= 2 ** (size * 8);
          return value;
        }
        return Number(view.getBigInt64(pos));
      }
      case 0x2: // real, 2^info bytes
        return info === 2 ? view.getFloat32(pos) : view.getFloat64(pos);
      case 0x3: // date: seconds since 2001-01-01
        return new Date((view.getFloat64(pos) + 978307200) * 1000);
      case 0x4: // data
        return buf.slice(pos, pos + info);
      case 0x5: // ASCII string
        return new TextDecoder().decode(buf.slice(pos, pos + info));
      case 0x6: { // UTF-16BE string, info = char count
        let text = "";
        for (let i = 0; i < info; i++) text += String.fromCharCode(view.getUint16(pos + i * 2));
        return text;
      }
      case 0x8: // UID
        return readInt(pos, info + 1);
      case 0xa: case 0xc: { // array / set
        const out = [];
        for (let i = 0; i < info; i++) out.push(readObject(readRef(pos + i * refSize), depth + 1));
        return out;
      }
      case 0xd: { // dict: key refs then value refs
        const out = {};
        for (let i = 0; i < info; i++) {
          const key = readObject(readRef(pos + i * refSize), depth + 1);
          out[key] = readObject(readRef(pos + (info + i) * refSize), depth + 1);
        }
        return out;
      }
      default:
        throw new Error(`不支持的 plist 类型 0x${type.toString(16)}`);
    }
  }
  return readObject(top, 0);
}

function encodeBplist(value) {
  const objects = []; // {bytes} per object, index = ref
  const add = (bytes) => { objects.push(bytes); return objects.length - 1; };
  const intBytes = (n) => {
    for (const size of [1, 2, 4, 8]) {
      if (n >= -(2 ** (size * 8 - 1)) && n < 2 ** (size * 8 - 1)) {
        const out = new Uint8Array(1 + size);
        out[0] = 0x10 | Math.log2(size);
        let v = BigInt(n) & ((1n << BigInt(size * 8)) - 1n);
        for (let i = size; i >= 1; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
        return out;
      }
    }
    throw new Error("plist 整数超出范围");
  };
  const lengthMarker = (type, length) => {
    if (length < 15) return new Uint8Array([(type << 4) | length]);
    const encoded = intBytes(length);
    const out = new Uint8Array(1 + encoded.length);
    out[0] = (type << 4) | 0x0f;
    out.set(encoded, 1);
    return out;
  };
  const join = (parts) => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const part of parts) { out.set(part, at); at += part.length; }
    return out;
  };
  // Refs are patched after all objects exist; reserve 1-byte refs and grow
  // only if the graph needs >255 objects (relay messages never do, but
  // stay correct anyway by re-encoding with the final ref size).
  function build(refSize) {
    objects.length = 0;
    const refBytes = (ref) => {
      const out = new Uint8Array(refSize);
      for (let i = refSize - 1; i >= 0; i--) { out[i] = ref & 0xff; ref >>= 8; }
      return out;
    };
    const encode = (v) => {
      if (v === null || v === undefined) return add(new Uint8Array([0x00]));
      if (v === true) return add(new Uint8Array([0x09]));
      if (v === false) return add(new Uint8Array([0x08]));
      if (typeof v === "number") {
        if (Number.isInteger(v)) return add(intBytes(v));
        const out = new Uint8Array(9);
        out[0] = 0x23;
        new DataView(out.buffer).setFloat64(1, v);
        return add(out);
      }
      if (v && typeof v === "object" && "real" in v) { // force real (e.g. seen 0)
        const out = new Uint8Array(9);
        out[0] = 0x23;
        new DataView(out.buffer).setFloat64(1, v.real);
        return add(out);
      }
      if (typeof v === "string") {
        if (/^[\x00-\x7f]*$/.test(v)) {
          return add(join([lengthMarker(0x5, v.length), new TextEncoder().encode(v)]));
        }
        const body = new Uint8Array(v.length * 2);
        const view = new DataView(body.buffer);
        for (let i = 0; i < v.length; i++) view.setUint16(i * 2, v.charCodeAt(i));
        return add(join([lengthMarker(0x6, v.length), body]));
      }
      if (v instanceof Uint8Array) return add(join([lengthMarker(0x4, v.length), v]));
      if (Array.isArray(v)) {
        const slot = add(null);
        const refs = v.map(encode);
        objects[slot] = join([lengthMarker(0xa, v.length), ...refs.map(refBytes)]);
        return slot;
      }
      if (typeof v === "object") {
        const slot = add(null);
        const entries = Object.entries(v).filter(([, val]) => val !== undefined);
        const keyRefs = entries.map(([key]) => encode(key));
        const valueRefs = entries.map(([, val]) => encode(val));
        objects[slot] = join([lengthMarker(0xd, entries.length),
          ...keyRefs.map(refBytes), ...valueRefs.map(refBytes)]);
        return slot;
      }
      throw new Error(`无法编码为 plist：${typeof v}`);
    };
    const top = encode(value);
    return top;
  }
  let refSize = 1;
  let top = build(refSize);
  while (objects.length > 256 ** refSize) { refSize += 1; top = build(refSize); }
  const header = new TextEncoder().encode("bplist00");
  const offsets = [];
  let at = header.length;
  for (const object of objects) { offsets.push(at); at += object.length; }
  const offsetSize = Math.max(1, Math.ceil(Math.log2(at + 1) / 8));
  const table = new Uint8Array(objects.length * offsetSize);
  offsets.forEach((offset, i) => {
    let v = offset;
    for (let j = offsetSize - 1; j >= 0; j--) { table[i * offsetSize + j] = v & 0xff; v >>= 8; }
  });
  const trailer = new Uint8Array(32);
  const tview = new DataView(trailer.buffer);
  trailer[6] = offsetSize;
  trailer[7] = refSize;
  tview.setBigUint64(8, BigInt(objects.length));
  tview.setBigUint64(16, BigInt(top));
  tview.setBigUint64(24, BigInt(at));
  return join([header, ...objects, table, trailer]);
}

// ---------- relay (Cloud preview) helpers ----------

// AAD "<device>/<id>/preview/<SESSION>/<role>" (Windows/video_relay.go aad,
// Shared/LivePreview.swift PreviewWire.direction). Wire packet is a binary
// plist {id, data: iv||ciphertext} like CloudPacket, but plist not JSON.
async function sealRelayMessage(key, device, session, role, message) {
  const id = crypto.randomUUID();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = new TextEncoder().encode(
    `${device.toLowerCase()}/${id}/preview/${session.toUpperCase()}/${role}`);
  const sealed = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad }, key, encodeBplist(message)));
  const joined = new Uint8Array(iv.length + sealed.length);
  joined.set(iv); joined.set(sealed, iv.length);
  return encodeBplist({ id: id.toUpperCase(), data: joined });
}

async function openRelayMessage(key, device, session, role, bytes) {
  const packet = parseBplist(bytes);
  if (!packet || typeof packet.id !== "string" || !(packet.data instanceof Uint8Array)) {
    throw new Error("中继帧格式无效");
  }
  const aad = new TextEncoder().encode(
    `${device.toLowerCase()}/${packet.id.toLowerCase()}/preview/${session.toUpperCase()}/${role}`);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: packet.data.slice(0, 12), additionalData: aad }, key, packet.data.slice(12));
  return parseBplist(new Uint8Array(plain));
}

// WebCodecs avc config from SPS/PPS parameter sets (DesktopFrame
// avcParameterSets): codec string from SPS profile/compat/level bytes and
// an avcC description with 4-byte NAL lengths (payload is AVCC already).
function avcCodecString(sps) {
  if (!sps || sps.length < 4) return "avc1.640028";
  const hex = (n) => n.toString(16).padStart(2, "0");
  return `avc1.${hex(sps[1])}${hex(sps[2])}${hex(sps[3])}`;
}

function buildAvcC(sets) {
  const [sps, pps] = sets || [];
  if (!sps?.length || !pps?.length) return null;
  const out = new Uint8Array(11 + sps.length + pps.length);
  const view = new DataView(out.buffer);
  out.set([1, sps[1], sps[2], sps[3], 0xff, 0xe1], 0);
  view.setUint16(6, sps.length);
  out.set(sps, 8);
  out[8 + sps.length] = 1;
  view.setUint16(9 + sps.length, pps.length);
  out.set(pps, 11 + sps.length);
  return out;
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { parsePairingLink, classifyScannedText, resolveGateway, normalizeTurnUrls,
    resolveTurnConfig, buildIceServers, normalizeEmailInput, emailCodePayload,
    emailFinishPayload, loginErrorMessage, sealPacket, openPacket, encodeFramed, FrameReassembler,
    gestureAction, clickGesture, scrollGesture, typeGesture, importSecret,
    insertSdpHints, iceUfrag, usableCandidateLine, candidateType, candidateSummary,
    candidateAddresses, relayDeniedAdvice,
    buildCandidateBatch, parseCandidateBatch,
    parseBplist, encodeBplist, sealRelayMessage, openRelayMessage,
    avcCodecString, buildAvcC };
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
    constructor(gateway, token, pairing, turn = null) {
      this.gateway = gateway.replace(/\/$/, "");
      this.token = token;
      this.pairing = pairing;
      this.turn = turn;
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
      this.directTimer = null;
      this.relay = null; // {session, socket, decoder, configured, gotFrame, lastSeen}
    }

    async post(path, body, extraHeaders) {
      const response = await fetch(`${this.gateway}/v1/${path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${this.token}`,
          "X-Sharkode-Client": "WebViewer/0.1", "X-Sharkode-Meter": "1", ...extraHeaders },
        body: JSON.stringify(body),
      });
      if (!response.ok) {
        const error = new Error(`网关请求失败（${response.status}）`);
        error.status = response.status;
        throw error;
      }
      const text = await response.text();
      return text ? JSON.parse(text) : {};
    }

    // One sealed request/response exchange with the host via the gateway.
    async call(request, extraHeaders) {
      const id = crypto.randomUUID();
      const packet = await sealPacket(this.key, this.pairing.device, id, "call",
        { request, expires: Date.now() / 1000 + 15 });
      const reply = await this.post(`devices/${this.pairing.device}/call`, packet, extraHeaders);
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

      if (this.turn) {
        // Host only, never the credential.
        log(`TURN 中继已配置：${this.turn.urls.join("，")}`);
      }
      this.pc = new RTCPeerConnection({ iceServers: buildIceServers(this.pairing.host, this.turn) });
      this.pc.onicecandidate = (event) => {
        if (!event.candidate) {
          const relayCount = this.localCandidates.filter((line) => candidateType(line) === "relay").length;
          log(`本地候选收集完成：${candidateSummary(this.localCandidates)}`);
          if (this.turn) log(relayCount
            ? `TURN relay 候选已收集：${relayCount} 个`
            : "TURN 已配置但未收集到 relay 候选（查 TURN 地址/凭据/UDP 3478 是否放行）");
          return;
        }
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
        if (this.pc.connectionState === "connected") {
          clearTimeout(this.directTimer);
          this.logSelectedPair();
          if (!this.relay) setStatus("直连已建立，等待画面…");
        }
        if (this.pc.connectionState === "failed") {
          this.logSelectedPair();
          this.startRelay("ICE 直连失败");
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
      log(`电脑 answer 候选：${candidateAddresses(answerLines)}`);
      answerLines.forEach((line) => this.remoteSeen.add(line));
      await this.pc.setRemoteDescription({ type: "answer", sdp: answerState.peerAnswer });
      log(`信令完成（hostPlatform=${answerState.hostPlatform || "?"} mediaPush=${!!answerState.mediaPush}）`);
      // Lease from the moment the offer is out: the host keeps the pending
      // session for 15s and only extends it on peerLease, so renewing late
      // (or never, while ICE is still checking) gets the session closed.
      this.leaseTimer = setInterval(() => this.renewLease(), 5000);
      // Direct usually connects within a few seconds of the answer; if it
      // has not in 8s the NAT almost certainly will not let it through
      // (host closes its pending session at 11.5s), so fall back to the
      // Cloud preview relay like the native viewers do.
      this.directTimer = setTimeout(() => {
        if (!this.closed && this.pc.connectionState !== "connected") {
          this.startRelay("直连 8 秒未连通");
        }
      }, 8000);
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
          if (fresh.length) log(`电脑新候选：${candidateAddresses(fresh)}`);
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
        const viaRelay = local?.candidateType === "relay" || remote?.candidateType === "relay";
        log(`选中候选对：本地 ${local?.candidateType || "?"} ${local?.address || ""} ↔ 电脑 ${remote?.candidateType || "?"} ${remote?.address || ""}${viaRelay ? "（经 TURN 中继）" : ""}`);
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

    // ---------- Cloud preview relay fallback ----------

    async startRelay(reason, attempt = 1) {
      if (this.closed || this.relay || this.relayDenied) return;
      clearTimeout(this.directTimer);
      clearInterval(this.leaseTimer);
      this.leaseDead = true;
      log(`${reason}，切换到服务器中继…`);
      setStatus("直连未通，正在切换服务器中继…");
      const session = crypto.randomUUID();
      const relay = { session, socket: null, decoder: null, configured: false,
        gotFrame: false, lastSeen: 0, target: this.target,
        opened: false, openPreviewOk: false, failed: null, settle: null,
        startedAt: Date.now() };
      this.relay = relay;
      try {
        await this.openRelay(relay);
      } catch (error) {
        if (this.relay === relay) this.relay = null;
        relay.socket?.close();
        relay.decoder?.close();
        // 402/403 = relay is paid and this account has no access. Final:
        // no retry, no re-trigger from the later ICE-failed event, and
        // tell the user the direct-path checklist instead of spamming.
        const denied = relayDeniedAdvice(error.status ?? relay.deniedStatus);
        if (denied) {
          this.relayDenied = true;
          log(denied);
          setStatus("直连未通，中继为付费功能（当前账号无权限）");
          return;
        }
        log(`中继连接失败：${error.message}`);
        if (!this.closed && attempt < 2) {
          log("中继重试一次（新会话）…");
          return this.startRelay(reason, attempt + 1);
        }
        setStatus(`中继连接失败：${error.message}`);
      }
    }

    async openRelay(relay) {
      // Browser WebSockets cannot set Authorization, and the gateway
      // authorizes the preview socket from that header, so the socket
      // always goes through the same-origin Worker proxy (which injects
      // the header from the token query parameter), even when an explicit
      // gateway address was entered for the HTTP calls.
      const wsBase = `${location.origin.replace(/^http/, "ws")}/gw/${this.pairing.host}:${this.pairing.port}`;
      const url = `${wsBase}/v1/preview/${this.pairing.device}/${relay.session}/viewer`
        + `?token=${encodeURIComponent(this.token)}`;
      const socket = new WebSocket(url);
      socket.binaryType = "arraybuffer";
      relay.socket = socket;
      const elapsed = () => ((Date.now() - relay.startedAt) / 1000).toFixed(1);
      // Resolves on first frame, rejects on socket close / timeout. The
      // close handler records the reason so a failure that lands while the
      // openPreview call is still in flight is not lost.
      const settled = new Promise((resolve, reject) => {
        relay.settle = { resolve, reject };
      });
      settled.catch(() => {}); // handled by the await below / startRelay
      socket.onopen = () => {
        relay.opened = true;
        log(`中继通道已打开（${elapsed()}s），等待电脑加入房间…`);
      };
      socket.onmessage = (event) => this.onRelayBytes(relay, new Uint8Array(event.data));
      socket.onclose = (event) => {
        if (this.closed || this.relay !== relay) return;
        log(`中继连接已关闭（code=${event.code}，${elapsed()}s，通道${relay.opened ? "曾打开" : "未打开"}）`);
        if (relay.gotFrame) { setStatus("中继连接已断开"); return; }
        // The Worker encodes a gateway HTTP refusal (402/403/401...) as
        // close code 4000+status, since a browser WebSocket cannot read
        // the upgrade response status itself.
        if (event.code >= 4000 && event.code < 5000) relay.deniedStatus = event.code - 4000;
        const reason = event.code >= 4000 && event.code < 5000
          ? relayDeniedAdvice(relay.deniedStatus)
            || `网关拒绝中继（HTTP ${relay.deniedStatus}）`
          : relay.openPreviewOk
            ? "电脑未在 6 秒内加入中继房间（网关已关闭房间）"
            : "中继连接被关闭（通道未打开且电脑未确认）";
        relay.failed = new Error(reason);
        relay.settle?.reject(relay.failed);
      };
      socket.onerror = () => log("中继 WebSocket 出错");
      // Do NOT wait for socket.onopen before openPreview: the gateway
      // holds the viewer upgrade until the host joins the room, and the
      // host only joins after openPreview, so gating on onopen deadlocks
      // until the gateway's 6s room timeout closes the socket (1006).
      // Native does the same: PreviewWire.resume() then immediately the
      // openPreview exchange (PeerPreview.liveRelay).
      log("正在请电脑加入中继（与通道建立并行）…");
      const state = await this.call(
        { openPreview: { _0: relay.target, _1: relay.session } },
        { "X-Sharkode-Video": "relay", "X-Sharkode-Picture": "open" });
      relay.openPreviewOk = true;
      this.applyState(state);
      log(`电脑已接受中继（instance=${state.instance || "?"}，窗口 ${this.windows?.length ?? "?"} 个，${elapsed()}s），等待中继画面…`);
      if (relay.failed) throw relay.failed;
      const timer = setTimeout(() => {
        relay.settle?.reject(new Error(
          `中继等待超时（通道${relay.opened ? "已打开" : "未打开"}，电脑${relay.openPreviewOk ? "已接受" : "未确认"}，无画面）`));
      }, 12000);
      try {
        await settled;
      } finally {
        clearTimeout(timer);
      }
    }

    async onRelayBytes(relay, bytes) {
      let message;
      try {
        message = await openRelayMessage(this.key, this.pairing.device, relay.session, "host", bytes);
      } catch (error) {
        log(`中继帧解密失败：${error.message}`);
        return;
      }
      if (message.frames) {
        const state = message.frames._0;
        this.applyState(state);
        const frames = [...(state.motionFrames || []), state.frame].filter(Boolean);
        for (const frame of frames) this.renderRelayFrame(relay, frame);
        const last = frames.at(-1);
        if (last?.sampledAt > relay.lastSeen) {
          relay.lastSeen = last.sampledAt;
          // The host paces itself on seen acks (16 unacked batches max,
          // 5s stall = teardown), so ack every batch like PreviewViewer.
          this.sendRelay(relay, { seen: { _0: { real: last.sampledAt } } });
        }
      } else if (message.receipt) {
        const reason = message.receipt._1;
        if (reason) log(`操作被拒绝：${reason}`);
      }
    }

    renderRelayFrame(relay, frame) {
      if (frame.id) this.frame = frame.id;
      if (!frame.avcPayload?.length) {
        if (frame.jpeg?.length) this.showRelayJpeg(frame.jpeg);
        return;
      }
      if (typeof VideoDecoder === "undefined") {
        if (!relay.decoderWarned) {
          relay.decoderWarned = true;
          setStatus("此浏览器不支持 WebCodecs，无法解码中继画面");
        }
        return;
      }
      if (frame.avcParameterSets?.length) {
        const description = buildAvcC(frame.avcParameterSets);
        const codec = avcCodecString(frame.avcParameterSets[0]);
        if (!relay.decoder || relay.codec !== codec) {
          relay.decoder?.close();
          relay.codec = codec;
          relay.decoder = new VideoDecoder({
            output: (picture) => {
              const canvas = $("relay-screen");
              if (canvas.width !== picture.displayWidth || canvas.height !== picture.displayHeight) {
                canvas.width = picture.displayWidth;
                canvas.height = picture.displayHeight;
              }
              canvas.getContext("2d").drawImage(picture, 0, 0);
              picture.close();
              if (!relay.gotFrame) {
                relay.gotFrame = true;
                $("screen").hidden = true;
                canvas.hidden = false;
                $("stage-hint").hidden = true;
                setStatus("画面已连接（服务器中继）");
                log("中继画面已出图");
                relay.settle?.resolve();
              }
            },
            error: (error) => log(`中继解码错误：${error.message}`),
          });
          relay.decoder.configure({ codec, description, optimizeForLatency: true });
          relay.configured = true;
          log(`中继解码器已配置（${codec}）`);
        }
      }
      if (!relay.configured) return; // wait for a keyframe with parameter sets
      try {
        relay.decoder.decode(new EncodedVideoChunk({
          type: frame.avcParameterSets?.length ? "key" : "delta",
          timestamp: Math.round((frame.sampledAt || 0) * 1e6),
          data: frame.avcPayload,
        }));
      } catch (error) {
        log(`中继帧解码失败：${error.message}`);
        relay.configured = false;
      }
    }

    showRelayJpeg(jpeg) {
      const canvas = $("relay-screen");
      createImageBitmap(new Blob([jpeg], { type: "image/jpeg" })).then((bitmap) => {
        canvas.width = bitmap.width;
        canvas.height = bitmap.height;
        canvas.getContext("2d").drawImage(bitmap, 0, 0);
        $("screen").hidden = true;
        canvas.hidden = false;
        $("stage-hint").hidden = true;
        if (this.relay && !this.relay.gotFrame) {
          this.relay.gotFrame = true;
          setStatus("画面已连接（服务器中继）");
          log("中继画面已出图");
          this.relay.settle?.resolve();
        }
      }).catch(() => {});
    }

    async sendRelay(relay, message) {
      if (relay.socket?.readyState !== WebSocket.OPEN) return;
      const wire = await sealRelayMessage(
        this.key, this.pairing.device, relay.session, "viewer", message);
      if (relay.socket.readyState === WebSocket.OPEN) relay.socket.send(wire);
    }

    stopRelay() {
      const relay = this.relay;
      this.relay = null;
      if (!relay) return;
      relay.settle?.reject(new Error("中继已停止"));
      relay.socket?.close();
      relay.decoder?.close();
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
      if (this.relay) {
        // The relay publisher is bound to one window per session; switching
        // means a fresh session + openPreview for the new target.
        log(`中继切换窗口 ${target}，重新建立中继会话…`);
        this.stopRelay();
        this.startRelay("切换窗口");
        return;
      }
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
      // Relay input lane only accepts click/scroll-class gestures with a
      // fresh frame token; text keeps using the sealed control call.
      if (this.relay && (gesture.click || gesture.scroll)) {
        const relayGesture = gesture.click ? gesture
          : { scrollPixels: { _0: gesture.scroll._0, _1: gesture.scroll._1,
              // scrollPixels is ten-thousandths of window height; ~500
              // per wheel line matches the host's delta*120 wheel units.
              _2: gesture.scroll._2 * 500 } };
        await this.sendRelay(this.relay,
          { input: { _0: { ...action, gesture: relayGesture } } });
        return;
      }
      if (this.input?.readyState === "open" && !gesture.type) {
        this.input.send(JSON.stringify(action));
        return;
      }
      await this.call({ control: { _0: action } });
    }

    close() {
      this.closed = true;
      clearInterval(this.leaseTimer);
      clearTimeout(this.directTimer);
      this.stopRelay();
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

  // QR scan for the pairing link: native BarcodeDetector first (Safari 17+),
  // bundled jsQR (vendor/jsQR.js, Apache-2.0) as fallback, lazy-loaded.
  let scanStream = null, scanTimer = null;
  const stopScan = () => {
    clearInterval(scanTimer); scanTimer = null;
    scanStream?.getTracks().forEach((track) => track.stop());
    scanStream = null;
    $("scan-overlay").hidden = true;
    $("scan-video").srcObject = null;
  };
  const onScanned = (text) => {
    const result = classifyScannedText(text);
    if (!result.ok) {
      $("scan-hint").textContent = result.reason === "incomplete"
        ? "这个绑定码不完整，请在电脑端刷新绑定码再扫"
        : "这不是 Sharkode 绑定码，请对准电脑端的二维码继续扫";
      return false;
    }
    stopScan();
    $("pairing").value = result.link;
    log("已扫码填入配对链接");
    const ready = loginMode === "email"
      ? normalizeEmailInput($("email").value) && /^\d{6}$/.test($("email-code").value.trim())
      : $("username").value.trim() && $("password").value;
    if (ready) {
      setStatus("已扫码，正在连接…");
      $("connect").click();
    } else {
      setStatus("已扫码填入配对链接，填好登录信息后点连接（绑定码 4 分半内有效）");
      (loginMode === "email" ? $("email") : $("username")).focus();
    }
    return true;
  };
  const loadJsQr = async () => {
    if (window.jsQR) return window.jsQR;
    // Bundled jsQR is minified + gzip + base64 (vendor/jsQR.gz.b64) to stay
    // small; inflate it here instead of loading a 250KB script up front.
    const text = await (await fetch("vendor/jsQR.gz.b64")).text();
    const bytes = Uint8Array.from(atob(text.replace(/^\/\/.*$/gm, "").trim()),
      (c) => c.charCodeAt(0));
    const stream = new Blob([bytes]).stream()
      .pipeThrough(new DecompressionStream("gzip"));
    const source = await new Response(stream).text();
    const script = document.createElement("script");
    script.textContent = source;
    document.head.append(script);
    if (!window.jsQR) throw new Error("jsQR 加载失败");
    return window.jsQR;
  };
  $("scan").addEventListener("click", async () => {
    if (!window.isSecureContext || !navigator.mediaDevices?.getUserMedia) {
      setStatus("扫码需要 HTTPS 和相机支持，当前浏览器不可用，请手动粘贴配对链接");
      return;
    }
    try {
      scanStream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: "environment" }, audio: false,
      });
    } catch (error) {
      setStatus(error.name === "NotAllowedError"
        ? "相机权限被拒绝，请在浏览器设置里允许相机，或手动粘贴配对链接"
        : "打不开相机（可能没有摄像头或被占用），请手动粘贴配对链接");
      return;
    }
    const video = $("scan-video");
    video.srcObject = scanStream;
    $("scan-hint").textContent = "对准电脑端的绑定码二维码";
    $("scan-overlay").hidden = false;
    try { await video.play(); } catch { /* muted preview; frames still arrive */ }
    let detector = null, jsQR = null;
    if ("BarcodeDetector" in window) {
      try { detector = new BarcodeDetector({ formats: ["qr_code"] }); } catch { detector = null; }
    }
    if (!detector) {
      try { jsQR = await loadJsQr(); } catch {
        stopScan();
        setStatus("当前浏览器不支持扫码解码，请手动粘贴配对链接");
        return;
      }
    }
    const canvas = document.createElement("canvas");
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    let busy = false;
    scanTimer = setInterval(async () => {
      if (busy || video.readyState < 2) return;
      busy = true;
      try {
        if (detector) {
          const codes = await detector.detect(video);
          for (const code of codes) if (onScanned(code.rawValue)) return;
        } else {
          const scale = Math.min(1, 720 / (video.videoWidth || 720));
          canvas.width = Math.round(video.videoWidth * scale);
          canvas.height = Math.round(video.videoHeight * scale);
          ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
          const image = ctx.getImageData(0, 0, canvas.width, canvas.height);
          const code = jsQR(image.data, image.width, image.height);
          if (code) onScanned(code.data);
        }
      } catch { /* transient decode errors; keep scanning */ }
      busy = false;
    }, 200);
  });
  $("scan-cancel").addEventListener("click", () => {
    stopScan();
    setStatus("已取消扫码");
  });

  const gatewayForPairing = () => {
    const pairing = parsePairingLink($("pairing").value);
    return { pairing, gateway: resolveGateway($("gateway").value, pairing, location.origin) };
  };
  const postJson = async (gateway, path, payload) => fetch(`${gateway.replace(/\/$/, "")}/v1/${path}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
  });

  // Prefill TURN fields from URL params, then remembered address/username,
  // then TURN_CONFIG. The credential is never persisted.
  (() => {
    const params = new URLSearchParams(location.search);
    let saved = {};
    try { saved = JSON.parse(localStorage.getItem("sharkode-turn") || "{}"); } catch { /* ignore */ }
    $("turn-url").value = params.get("turn") || saved.url || (TURN_CONFIG.urls || []).join(", ");
    $("turn-username").value = params.get("turnUser") || saved.username || TURN_CONFIG.username || "";
    if (params.get("turnPass")) $("turn-credential").value = params.get("turnPass");
  })();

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
      // TURN: page fields / URL params override TURN_CONFIG. A credentialUrl
      // (TURN REST) mints short-lived username/credential so no static
      // password has to live in the page.
      const params = new URLSearchParams(location.search);
      let turn = resolveTurnConfig({
        url: $("turn-url").value.trim() || params.get("turn") || "",
        username: $("turn-username").value.trim() || params.get("turnUser") || "",
        credential: $("turn-credential").value || params.get("turnPass") || "",
        credentialUrl: params.get("turnCredUrl") || "",
      });
      if (turn?.credentialUrl) {
        const response = await fetch(turn.credentialUrl);
        if (!response.ok) throw new Error(`获取 TURN 临时凭据失败（${response.status}）`);
        const minted = await response.json();
        turn = resolveTurnConfig({
          urls: minted.urls || turn.urls,
          username: minted.username || "",
          credential: minted.credential || "",
        }, null);
        if (!turn?.username) throw new Error("TURN 临时凭据响应缺少 username/credential");
      }
      try {
        // Remember address + username only; never persist the credential.
        localStorage.setItem("sharkode-turn", JSON.stringify(
          { url: $("turn-url").value.trim(), username: $("turn-username").value.trim() }));
      } catch { /* private mode */ }
      session?.close();
      session = new Viewer(gateway, token, pairing, turn);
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
    $("screen").hidden = false;
    $("relay-screen").hidden = true;
    $("stage-hint").hidden = false;
    setStatus("已断开");
  });

  $("window-picker").addEventListener("change", (event) => session?.pickWindow(event.target.value));

  const stagePoint = (event) => {
    const el = event.currentTarget;
    const rect = el.getBoundingClientRect();
    // object-fit: contain letterboxes; map through the content box so
    // clicks land on the window position actually shown.
    const naturalW = el.videoWidth || el.width || rect.width;
    const naturalH = el.videoHeight || el.height || rect.height;
    const scale = Math.min(rect.width / naturalW, rect.height / naturalH);
    const contentW = naturalW * scale, contentH = naturalH * scale;
    const x = (event.clientX - rect.left - (rect.width - contentW) / 2) / contentW;
    const y = (event.clientY - rect.top - (rect.height - contentH) / 2) / contentH;
    return x >= 0 && x <= 1 && y >= 0 && y <= 1 ? [x, y] : null;
  };
  for (const id of ["screen", "relay-screen"]) {
    $(id).addEventListener("click", (event) => {
      const point = stagePoint(event);
      if (point) session?.sendGesture(clickGesture(point[0], point[1])).catch((e) => log(e.message));
    });
    $(id).addEventListener("wheel", (event) => {
      event.preventDefault();
      const point = stagePoint(event);
      if (point) session?.sendGesture(scrollGesture(point[0], point[1], Math.sign(event.deltaY) * 3)).catch((e) => log(e.message));
    }, { passive: false });
  }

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
