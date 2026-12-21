// Run: node --test Web/viewer/viewer.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const viewer = createRequire(import.meta.url)("./public/viewer.js");
const DEVICE = "123e4567-e89b-12d3-a456-426614174000";

test("parsePairingLink extracts host, device, claim and 32-byte secret", () => {
  const secret = Buffer.alloc(32, 7).toString("base64");
  const pairing = viewer.parsePairingLink(
    `sharkode://gateway.example.com:443?device=${DEVICE}&claim=abc#${encodeURIComponent(secret)}`);
  assert.equal(pairing.host, "gateway.example.com");
  assert.equal(pairing.port, 443);
  assert.equal(pairing.device, DEVICE);
  assert.equal(pairing.claim, "abc");
  assert.equal(pairing.secret.length, 32);
  assert.throws(() => viewer.parsePairingLink("https://example.com"), /配对链接/);
});

test("sealPacket/openPacket round-trip with direction-bound AAD", async () => {
  const key = await viewer.importSecret(new Uint8Array(32).fill(9));
  const id = crypto.randomUUID();
  const packet = await viewer.sealPacket(key, DEVICE, id, "call",
    { request: { peerOffer: { _0: id, _1: "v=0" } }, expires: 1 });
  assert.equal(packet.id, id.toUpperCase());
  const opened = await viewer.openPacket(key, DEVICE, packet, "call");
  assert.equal(opened.request.peerOffer._1, "v=0");
  await assert.rejects(viewer.openPacket(key, DEVICE, packet, "reply"));
});

test("preview framing survives chunking and coalescing", () => {
  const payload = new TextEncoder().encode(JSON.stringify({ mediaWindow: "desktop", pad: "x".repeat(40000) }));
  const chunks = viewer.encodeFramed(payload);
  assert.ok(chunks.length > 2);
  const reassembler = new viewer.FrameReassembler();
  let out = [];
  for (const chunk of chunks) out = out.concat(reassembler.push(chunk));
  assert.equal(out.length, 1);
  assert.deepEqual(out[0], payload);
  // Two small messages delivered in one SCTP message.
  const a = viewer.encodeFramed(new TextEncoder().encode("{}"))[0];
  const joined = new Uint8Array(a.length * 2);
  joined.set(a); joined.set(a, a.length);
  assert.equal(new viewer.FrameReassembler().push(joined).length, 2);
});

test("gesture builders match the Swift Codable enum shape", () => {
  assert.deepEqual(viewer.clickGesture(0.5, 0.25), { click: { _0: 0.5, _1: 0.25 } });
  assert.deepEqual(viewer.typeGesture("hi"), { type: { _0: "hi", _1: true } });
  const action = viewer.gestureAction("inst", "frame", viewer.scrollGesture(0, 0, 3));
  assert.equal(action.instance, "inst");
  assert.deepEqual(action.gesture, { scroll: { _0: 0, _1: 0, _2: 3 } });
});

test("resolveGateway defaults to the same-origin /gw proxy", () => {
  const pairing = { host: "gateway.example.com", port: 8443 };
  assert.equal(viewer.resolveGateway("", pairing, "https://viewer.shanchuan.me"),
    "https://viewer.shanchuan.me/gw/gateway.example.com:8443");
  assert.equal(viewer.resolveGateway(" https://gw.example.com/ ", pairing, "https://viewer.shanchuan.me"),
    "https://gw.example.com");
});

test("email-code login payloads match Cloud emailForm (purpose=login)", () => {
  assert.equal(viewer.normalizeEmailInput("  User@Example.COM "), "user@example.com");
  assert.equal(viewer.normalizeEmailInput("not-an-email"), "");
  assert.equal(viewer.normalizeEmailInput("a@b"), "");
  assert.deepEqual(viewer.emailCodePayload("user@example.com"),
    { email: "user@example.com", purpose: "login", language: "zh-CN" });
  assert.deepEqual(viewer.emailFinishPayload("user@example.com", " 012345 "),
    { email: "user@example.com", purpose: "login", language: "zh-CN", code: "012345" });
});

test("loginErrorMessage maps gateway statuses to readable hints", () => {
  assert.match(viewer.loginErrorMessage("code", 429, ""), /太频繁/);
  assert.match(viewer.loginErrorMessage("code", 503, "mail_unavailable"), /邮件服务/);
  assert.match(viewer.loginErrorMessage("code", 503, "email_login_disabled"), /关闭邮箱登录/);
  assert.match(viewer.loginErrorMessage("finish", 422, "invalid_code"), /验证码不正确/);
  assert.match(viewer.loginErrorMessage("finish", 403, ""), /封禁/);
  assert.match(viewer.loginErrorMessage("login", 401, ""), /没有密码/);
});

test("trickle helpers match Peer/trickle.go candidateUpdate shape", () => {
  const sdp = "v=0\r\na=ice-ufrag:AbC123\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\n";
  assert.equal(viewer.iceUfrag(sdp), "AbC123");
  assert.match(viewer.insertSdpHints(sdp, "a=x-sharkode-trickle:1\r\n"),
    /\r\na=x-sharkode-trickle:1\r\nm=video/);
  const srflx = "1 1 udp 1686052607 203.0.113.7 51234 typ srflx raddr 192.168.1.2 rport 51234";
  const mdns = "2 1 udp 2113937151 abc123.local 51235 typ host";
  const lan = "3 1 udp 2113937151 192.168.1.2 51236 typ host";
  const hotspot = "5 1 udp 2113937151 10.138.86.9 51238 typ host";
  const ula = "6 1 udp 2113937151 fd00:1234:ffff::10 51239 typ host";
  const loopback = "7 1 udp 2113937151 127.0.0.1 51240 typ host";
  const linkLocal = "8 1 udp 2113937151 fe80::1 51241 typ host";
  const v6 = "4 1 udp 2113937151 2409:8a00::1 51237 typ host";
  assert.equal(viewer.usableCandidateLine(srflx), srflx);
  assert.equal(viewer.usableCandidateLine(mdns), "");
  // Private/ULA host candidates stay: Host ApplyBatch accepts them
  // (Go IsGlobalUnicast includes RFC1918/ULA) and they are the LAN path.
  assert.equal(viewer.usableCandidateLine(lan), lan);
  assert.equal(viewer.usableCandidateLine(hotspot), hotspot);
  assert.equal(viewer.usableCandidateLine(ula), ula);
  assert.equal(viewer.usableCandidateLine(loopback), "");
  assert.equal(viewer.usableCandidateLine(linkLocal), "");
  assert.equal(viewer.usableCandidateLine(v6), v6);
  const batch = JSON.parse(viewer.buildCandidateBatch("AbC123", [srflx, mdns, srflx, lan], true));
  assert.deepEqual(batch, { Generation: "AbC123", Lines: [srflx, lan], Complete: true });
  assert.deepEqual(viewer.parseCandidateBatch(JSON.stringify(batch)),
    { generation: "AbC123", lines: [srflx, lan], complete: true });
  assert.equal(viewer.parseCandidateBatch("not json"), null);
  assert.equal(viewer.candidateSummary([srflx, v6]), "srflx×1 host×1");
  assert.equal(viewer.candidateAddresses([lan, srflx]), "host 192.168.1.2，srflx 203.0.113.7");
  assert.match(viewer.relayDeniedAdvice(402), /付费功能.*无中继权限.*不再重试/);
  assert.match(viewer.relayDeniedAdvice(403), /AP 隔离/);
  assert.equal(viewer.relayDeniedAdvice(500), null);
});

test("worker proxy only forwards POST /v1/ to public gateway hosts", async () => {
  const { parseGatewayTarget } = await import("./src/worker.js");
  assert.deepEqual(parseGatewayTarget("/gw/gateway.example.com:443/v1/login"),
    { host: "gateway.example.com", port: 443, path: "/v1/login" });
  assert.equal(parseGatewayTarget("/gw/gateway.example.com:443/admin"), null);
  assert.equal(parseGatewayTarget("/gw/localhost:443/v1/login"), null);
  assert.equal(parseGatewayTarget("/gw/192.168.1.1:443/v1/login"), null);
  assert.equal(parseGatewayTarget("/gw/10.0.0.5:443/v1/login"), null);
  assert.equal(parseGatewayTarget("/gw/gateway.example.com:99999/v1/login"), null);
  assert.equal(parseGatewayTarget("/gw/gateway.example.com:443/v1/../secret"), null);
});

test("binary plist codec matches Swift/Go PreviewMessage encoding", () => {
  // Fixture produced by Python plistlib (same bplist00 format as Swift
  // PropertyListEncoder and howett.net/plist) for a relay frames message.
  const fixture = Buffer.from(
    "YnBsaXN0MDDRAQJWZnJhbWVz0QMEUl8w1gUGBwgJCgsMGxwdHFhjb21wdXRlclVmcmFtZVxob3N0UGxhdGZvcm1caW5wdXRFbmFibGVkWGluc3RhbmNlWW1lZGlhUHVzaGJccV3d1g0ODxAREhMWFxgZGl8QEGF2Y1BhcmFtZXRlclNldHNaYXZjUGF5bG9hZFJpZFRqcGVnWXNhbXBsZWRBdFZ0YXJnZXSiFBVEZ2QAKERo7jyASQAAAAVliIQA/18QJDEyM0U0NTY3LUU4OUItMTJEMy1BNDU2LTQyNjYxNDE3NDAwMUAjQF7gAAAAAABVQ29kZXhXd2luZG93cwlfECQxMjNFNDU2Ny1FODlCLTEyRDMtQTQ1Ni00MjY2MTQxNzQwMDAACAALABIAFQAYACUALgA0AEEATgBXAGEAZgBzAIYAkQCUAJkAowCqAK0AsgC3AMEA6ADpAPIA+AEAAQEAAAAAAAACAQAAAAAAAAAeAAAAAAAAAAAAAAAAAAABKA==",
    "base64");
  const snap = viewer.parseBplist(new Uint8Array(fixture)).frames._0;
  assert.equal(snap.computer, "山川");
  assert.equal(snap.hostPlatform, "windows");
  assert.equal(snap.mediaPush, true);
  assert.equal(snap.frame.sampledAt, 123.5);
  assert.deepEqual([...snap.frame.avcPayload], [0, 0, 0, 5, 0x65, 0x88, 0x84, 0, 0xff]);
  assert.deepEqual(snap.frame.avcParameterSets.map((s) => [...s]),
    [[0x67, 0x64, 0, 0x28], [0x68, 0xee, 0x3c, 0x80]]);
  // seen ack encodes byte-identically to plistlib, real forced for _0.
  const seen = viewer.encodeBplist({ seen: { _0: { real: 123.5 } } });
  assert.equal(Buffer.from(seen).toString("base64"),
    "YnBsaXN0MDDRAQJUc2VlbtEDBFJfMCNAXuAAAAAAAAgLEBMWAAAAAAAAAQEAAAAAAAAABQAAAAAAAAAAAAAAAAAAAB8=");
  // Round-trip the shapes viewer sends: input action + receipt parse.
  const action = { input: { _0: { id: "A", instance: "B", frame: "C",
    gesture: { click: { _0: 0.5, _1: 0.25 } } } } };
  assert.deepEqual(viewer.parseBplist(viewer.encodeBplist(action)), action);
  assert.throws(() => viewer.parseBplist(new Uint8Array([1, 2, 3])), /binary plist/);
});

test("relay seal/open round-trip with preview AAD binding", async () => {
  const key = await viewer.importSecret(new Uint8Array(32).fill(9));
  const session = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  const wire = await viewer.sealRelayMessage(key, DEVICE, session, "viewer",
    { seen: { _0: { real: 1.5 } } });
  assert.deepEqual(await viewer.openRelayMessage(key, DEVICE, session, "viewer", wire),
    { seen: { _0: 1.5 } });
  // Host-direction frames must not open as viewer messages and vice versa.
  await assert.rejects(viewer.openRelayMessage(key, DEVICE, session, "host", wire));
  await assert.rejects(viewer.openRelayMessage(key, DEVICE,
    "bbbbbbbb-cccc-dddd-eeee-ffffffffffff", "viewer", wire));
});

test("avcC description and codec string from parameter sets", () => {
  const sps = new Uint8Array([0x67, 0x64, 0x00, 0x28, 0xac]);
  const pps = new Uint8Array([0x68, 0xee, 0x3c, 0x80]);
  assert.equal(viewer.avcCodecString(sps), "avc1.640028");
  assert.deepEqual([...viewer.buildAvcC([sps, pps])],
    [1, 0x64, 0, 0x28, 0xff, 0xe1, 0, 5, ...sps, 1, 0, 4, ...pps]);
  assert.equal(viewer.buildAvcC([]), null);
});

test("worker only bridges viewer-role preview sockets", async () => {
  const { parseGatewayTarget, PREVIEW_PATH } = await import("./src/worker.js");
  const device = "123e4567-e89b-12d3-a456-426614174000";
  const session = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  const ok = parseGatewayTarget(`/gw/gateway.example.com:443/v1/preview/${device}/${session}/viewer`);
  assert.ok(PREVIEW_PATH.test(ok.path));
  assert.equal(PREVIEW_PATH.test(`/v1/preview/${device}/${session}/host`), false);
  assert.equal(PREVIEW_PATH.test(`/v1/preview/${device}/${session}/viewer/extra`), false);
  assert.equal(PREVIEW_PATH.test("/v1/preview/../viewer"), false);
});

test("classifyScannedText accepts pairing links and rejects other QR content", () => {
  const secret = Buffer.alloc(32, 7).toString("base64");
  const link = `sharkode://gateway.example.com:443?device=${DEVICE}&claim=abc#${encodeURIComponent(secret)}`;
  assert.deepEqual(viewer.classifyScannedText(`  ${link}  `), { ok: true, link });
  assert.deepEqual(viewer.classifyScannedText("https://example.com"),
    { ok: false, reason: "not-pairing" });
  assert.deepEqual(viewer.classifyScannedText("sharkode://gateway.example.com:443"),
    { ok: false, reason: "incomplete" });
  assert.deepEqual(viewer.classifyScannedText(""), { ok: false, reason: "empty" });
});

test("worker encodes gateway relay refusal as close code 4000+status", async () => {
  const worker = (await import("./src/worker.js")).default;
  const closes = [];
  globalThis.WebSocketPair = class {
    constructor() {
      const make = () => ({
        accept() {}, addEventListener() {},
        close(code) { closes.push(code); },
      });
      this[0] = make(); this[1] = make();
    }
  };
  const realFetch = globalThis.fetch;
  const RealResponse = globalThis.Response;
  // Node's Response rejects status 101; Workers allows it for upgrades.
  globalThis.Response = class extends RealResponse {
    constructor(body, init = {}) {
      super(body, { ...init, status: init.status === 101 ? 200 : init.status });
      this.upgradeStatus = init.status;
    }
  };
  globalThis.fetch = async () => ({ status: 402, webSocket: null });
  try {
    const device = "123e4567-e89b-12d3-a456-426614174000";
    const session = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const response = await worker.fetch(new Request(
      `https://viewer.example.com/gw/gateway.example.com:443/v1/preview/${device}/${session}/viewer?token=abc`,
      { headers: { Upgrade: "websocket" } }), { ASSETS: { fetch: async () => new Response("x") } });
    assert.equal(response.upgradeStatus, 101);
    assert.deepEqual(closes, [4402]);
  } finally {
    globalThis.fetch = realFetch;
    globalThis.Response = RealResponse;
    delete globalThis.WebSocketPair;
  }
});

test("normalizeTurnUrls expands bare entries to udp+tcp variants", () => {
  assert.deepEqual(viewer.normalizeTurnUrls("203.0.113.7:3478"),
    ["turn:203.0.113.7:3478?transport=udp", "turn:203.0.113.7:3478?transport=tcp"]);
  assert.deepEqual(viewer.normalizeTurnUrls("turn:turn.example.com:3478?transport=udp"),
    ["turn:turn.example.com:3478?transport=udp"]);
  assert.deepEqual(viewer.normalizeTurnUrls("turns:turn.example.com:5349"),
    ["turns:turn.example.com:5349"]);
  assert.deepEqual(viewer.normalizeTurnUrls(""), []);
  assert.deepEqual(viewer.normalizeTurnUrls(["turn:a.example.com:3478", "turn:a.example.com:3478"]).length, 2);
});

test("resolveTurnConfig prefers explicit values and returns null when unset", () => {
  assert.equal(viewer.resolveTurnConfig({}, { urls: [], username: "", credential: "" }), null);
  const fromConfig = viewer.resolveTurnConfig(
    {}, { urls: ["turn:203.0.113.7:3478"], username: "u1", credential: "p1" });
  assert.equal(fromConfig.username, "u1");
  assert.equal(fromConfig.urls.length, 2);
  const explicit = viewer.resolveTurnConfig(
    { url: "turn:198.51.100.9:3478", username: "u2", credential: "p2" },
    { urls: ["turn:203.0.113.7:3478"], username: "u1", credential: "p1" });
  assert.deepEqual(explicit.urls,
    ["turn:198.51.100.9:3478?transport=udp", "turn:198.51.100.9:3478?transport=tcp"]);
  assert.equal(explicit.credential, "p2");
});

test("buildIceServers appends TURN after the STUN entries", () => {
  const servers = viewer.buildIceServers("gateway.example.com",
    { urls: ["turn:203.0.113.7:3478?transport=udp"], username: "u", credential: "p" });
  assert.equal(servers.length, 3);
  assert.equal(servers[0].urls, "stun:gateway.example.com:443");
  assert.deepEqual(servers[2],
    { urls: ["turn:203.0.113.7:3478?transport=udp"], username: "u", credential: "p" });
  assert.equal(viewer.buildIceServers("gateway.example.com", null).length, 2);
});

test("usableCandidateLine keeps typ relay candidates for the host", () => {
  // ApplyBatch (Peer/trickle.go) has no candidate-type filter; it only
  // requires a global-unicast address, which a TURN allocation has.
  const relay = "1234567890 1 udp 41885439 203.0.113.7 49160 typ relay raddr 0.0.0.0 rport 0 generation 0 ufrag abcd";
  assert.equal(viewer.usableCandidateLine(relay), relay);
  assert.equal(viewer.candidateType(relay), "relay");
});
