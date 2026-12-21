# Sharkode Web Viewer（H5 网页版，MVP）

免安装的网页版 Viewer：打开页面、登录、扫码或粘贴电脑端配对链接，即可查看并操作已配对电脑上的 Codex / Cursor 窗口。定位是原生 iOS / Android Viewer 的补充（临时设备、借用电脑、没装 App 的平板），不是替代。

## 范围

第一版只做：

- 登录 + 配对链接认领：默认邮箱验证码登录（Cloud `POST /v1/email/code` 发 6 位码 → `POST /v1/email/finish` 换 token，`purpose=login`；桌面端用邮箱验证码/Apple 创建的 OTP 账号没有密码，只能走这个），也可切换账号密码登录（`POST /v1/login`）；配对认领复用 `POST /v1/enroll/claim`。发验证码需要先粘贴配对链接（网关地址从链接推导）；配对链接可点「扫码」用相机扫电脑端绑定码二维码填入（原生 BarcodeDetector 优先，不支持时用随站部署的 jsQR 解码，`public/vendor/`，Apache-2.0；扫码需 HTTPS 与相机权限，拒绝或不支持时可手动粘贴）
- 窗口列表与切换、WebRTC 接收 H.264 视频流并用 `<video>` 渲染
- 点击、滚轮（`sharkode-input-1` DataChannel）、文字输入（密封的 cloud control 调用，与原生端回退路径一致）
- 直连租约续期（`peerLease`，每 5 秒）
- Trickle ICE：offer 带 `a=x-sharkode-trickle:1`，与电脑端按原生端节奏交换候选快照（`peerCandidates` → `peerUpdates`）；连接日志打印本地/电脑候选地址与选中候选对。私网/ULA host 候选照常交换（Host 的 ApplyBatch 接受，Go IsGlobalUnicast 包含 RFC1918/ULA；同热点/局域网时这是唯一能通的候选对，只过滤 mDNS .local、回环与链路本地）
- 自建 TURN 中继（跨网络）：手机与电脑不在同一局域网时直连常被运营商 NAT 挡住、官方中继又是付费功能（402），可给 Viewer 配自备 TURN——WebRTC 只需一侧有 relay 候选，Host 的 ApplyBatch 不按候选类型过滤（只要求地址为公网单播），电脑把画面发到 TURN 分配地址即可，Host/Cloud 零改动。配置三选一：页面「TURN 中继」区填写、URL 参数 `?turn=host:3478&turnUser=...&turnPass=...`（或 `?turnCredUrl=` 指向 TURN REST 临时凭据接口，返回 `{username, credential}` JSON）、或改 `public/viewer.js` 的 `TURN_CONFIG` 常量。裸地址自动展开 UDP+TCP 两种 transport。日志打印 relay 候选是否收集到与选中候选对类型（经 TURN 中继会标注）。coturn 一键部署（Lightsail/Debian）见 [`turn/`](turn/README.md)。注意前端凭据对能打开页面的人可见，TURN 必须限流、定期换密码，优先临时凭据

- 服务器中继兜底（Cloud preview WebSocket）：ICE 失败或 8 秒未连通时自动切换——页面开 `wss /v1/preview/{device}/{session}/viewer` 的同时并行发密封调用（不能等 socket open：网关等电脑入房才完成升级、电脑等 openPreview 才入房，串行会死锁到 6 秒房间超时；原生端同样并行） `{"openPreview":{"_0":target,"_1":session}}` 请电脑以 host 角色加入同一房间；帧为二进制 plist 的 `{"frames":{"_0":Snapshot}}`，AES-256-GCM 密封（AAD `<device>/<id>/preview/<SESSION>/<role>`），`frame.avcPayload` 为 AVCC 长度前缀 H.264、关键帧带 `avcParameterSets`，页面用 WebCodecs 解码到 canvas；每批回 `{"seen":{"_0":sampledAt}}` 确认（电脑靠它控速），点击/滚轮走 `{"input":{"_0":DesktopAction}}`、文字仍走密封 control 调用。日志会标注直连还是中继。中继为付费/Pro 功能（实机验证：免费账号 openPreview 回 402），402/403 时页面明确提示无中继权限、不重试不刷屏，并给直连建议（同 WiFi、关 AP 隔离、Windows 防火墙放行 Sharkode 入站 UDP）；其他中继失败自动重试一次。Worker 把网关拒绝状态编码为 WS 关闭码 4000+状态

明确不做：语音、文件传输、灵动岛 / 锁屏通知、后台保活、画质自适应。

## 协议复用（Host 与 Cloud 均未改动）

| 环节 | 复用的现有协议 |
| --- | --- |
| 信令通道 | `POST /v1/devices/{device}/call`，AES-256-GCM 密封信封，AAD 为 `<device>/<id>/<direction>`（`Shared/Account.swift` 的 `CloudPacket`） |
| Offer / Answer | `{"peerOffer":{"_0":linkId,"_1":sdp}}` → `Snapshot.peerAnswer`（与 Android `DirectPreview` 相同） |
| 视频 | offer 带 `m=video` recvonly 且优先 H.264 `packetization-mode=1`，Host 以 SRTP 推流（`Peer/video.go` 的 `enableSender`） |
| Preview 通道 | `sharkode-preview-1`，4 字节大端长度前缀 JSON；发送 `{"mediaWindow":target,"compactVideo":false,"quality":"auto","selection":uuid}` 选窗口（`Peer/peer.go` 的 `Send`/`attach`） |
| 输入通道 | `sharkode-input-1`，`DesktopAction` JSON，回执 `{"ID","Reason"}`（`Peer/input_lane.go`） |
| 中继兜底 | `GET /v1/preview/{device}/{session}/viewer` WebSocket + 密封调用 `openPreview`（`Cloud/preview.go`、`Shared/LivePreview.swift`、`Windows/video_relay.go`）；二进制 plist PreviewMessage，页面自带 plist 编解码 |

## 部署（Cloudflare Workers）

页面与网关代理打包成一个 Worker（`wrangler.toml` + `src/worker.js` + `public/` 静态资源）：

- 静态页面走 Workers Static Assets；
- Cloud 网关不返回 CORS 头，浏览器跨源调用会被拦截，所以页面「网关地址」留空时默认走同源代理：`POST /gw/<host>:<port>/v1/...` 由 Worker 转发到配对链接里的 `https://<host>:<port>/v1/...`。手动填写网关地址则直连（需网关自己支持 CORS 或同源）。
- 中继 WebSocket 也走同源代理：`WS /gw/<host>:<port>/v1/preview/<device>/<session>/viewer?token=...` 由 Worker 桥接到网关 `wss`，并把 token 从 query 移到 `Authorization` 头（浏览器 WebSocket 不能自定义头，网关靠这个头鉴权）；只代理 viewer 角色，host 角色拒绝。
- 代理防滥用：HTTP 只转发 POST、只允许 `/v1/` 路径、只允许公网域名/公网 IPv4（拒绝 localhost、私网 IP、`.local` 等）、剥离 Cookie 与 Host 头。注意它仍会中继到配对链接指定的任意公网网关，请部署在自己的域名下，不要当作公开服务开放给陌生人。

Workers Builds 连接配置：仓库 `shanchuan1/Sharkode`、生产分支 `feat/web-viewer`、根目录 `Web/viewer`、构建命令留空、部署命令 `npx wrangler deploy`。自定义域名（如 `viewer.shanchuan.me`）在控制台 Workers & Pages → sharkode-viewer → Settings → Domains & Routes 绑定。

配对链接包含 32 字节配对密钥（fragment 部分），只在页面内存中使用，不落盘、不进日志；不要把含配对链接的截图或日志外发。

## 本地验证

```sh
node --test Web/viewer/viewer.test.mjs   # 配对解析、密封信封、通道分帧、手势格式、代理规则
cd Web/viewer && npx wrangler dev        # 本地起 Worker：静态页面 + /gw/ 网关代理
```

真实 Host 联调：在电脑端 Sharkode 打开「绑定设备」拿到配对链接，页面同源部署后登录并粘贴链接连接；确认画面出现、点击与文字输入生效、断开后 Host 侧会话释放。

## 许可

遵循仓库根目录 `LICENSE.md`（个人非商业使用）。本目录为个人 fork 上的实验实现，未经上游合并前不代表官方功能。
