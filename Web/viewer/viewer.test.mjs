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
  const v6 = "4 1 udp 2113937151 2409:8a00::1 51237 typ host";
  assert.equal(viewer.usableCandidateLine(srflx), srflx);
  assert.equal(viewer.usableCandidateLine(mdns), "");
  assert.equal(viewer.usableCandidateLine(lan), "");
  assert.equal(viewer.usableCandidateLine(v6), v6);
  const batch = JSON.parse(viewer.buildCandidateBatch("AbC123", [srflx, mdns, srflx], true));
  assert.deepEqual(batch, { Generation: "AbC123", Lines: [srflx], Complete: true });
  assert.deepEqual(viewer.parseCandidateBatch(JSON.stringify(batch)),
    { generation: "AbC123", lines: [srflx], complete: true });
  assert.equal(viewer.parseCandidateBatch("not json"), null);
  assert.equal(viewer.candidateSummary([srflx, v6]), "srflx×1 host×1");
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
