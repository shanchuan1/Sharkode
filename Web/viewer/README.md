# Sharkode Web Viewer（H5 网页版，MVP）

免安装的网页版 Viewer：打开页面、登录、粘贴电脑端配对链接，即可查看并操作已配对电脑上的 Codex / Cursor 窗口。定位是原生 iOS / Android Viewer 的补充（临时设备、借用电脑、没装 App 的平板），不是替代。

## 范围

第一版只做：

- 登录 + 配对链接认领：默认邮箱验证码登录（Cloud `POST /v1/email/code` 发 6 位码 → `POST /v1/email/finish` 换 token，`purpose=login`；桌面端用邮箱验证码/Apple 创建的 OTP 账号没有密码，只能走这个），也可切换账号密码登录（`POST /v1/login`）；配对认领复用 `POST /v1/enroll/claim`。发验证码需要先粘贴配对链接（网关地址从链接推导）
- 窗口列表与切换、WebRTC 接收 H.264 视频流并用 `<video>` 渲染
- 点击、滚轮（`sharkode-input-1` DataChannel）、文字输入（密封的 cloud control 调用，与原生端回退路径一致）
- 直连租约续期（`peerLease`，每 5 秒）
- Trickle ICE：offer 带 `a=x-sharkode-trickle:1`，与电脑端按原生端节奏交换候选快照（`peerCandidates` → `peerUpdates`）；连接日志打印本地/电脑候选类型与选中候选对。无 TURN，中继画面（Cloud preview WebSocket）未实现，直连打不通时无兜底

明确不做：语音、文件传输、灵动岛 / 锁屏通知、后台保活、画质自适应与中继画面兜底。

## 协议复用（Host 与 Cloud 均未改动）

| 环节 | 复用的现有协议 |
| --- | --- |
| 信令通道 | `POST /v1/devices/{device}/call`，AES-256-GCM 密封信封，AAD 为 `<device>/<id>/<direction>`（`Shared/Account.swift` 的 `CloudPacket`） |
| Offer / Answer | `{"peerOffer":{"_0":linkId,"_1":sdp}}` → `Snapshot.peerAnswer`（与 Android `DirectPreview` 相同） |
| 视频 | offer 带 `m=video` recvonly 且优先 H.264 `packetization-mode=1`，Host 以 SRTP 推流（`Peer/video.go` 的 `enableSender`） |
| Preview 通道 | `sharkode-preview-1`，4 字节大端长度前缀 JSON；发送 `{"mediaWindow":target,"compactVideo":false,"quality":"auto","selection":uuid}` 选窗口（`Peer/peer.go` 的 `Send`/`attach`） |
| 输入通道 | `sharkode-input-1`，`DesktopAction` JSON，回执 `{"ID","Reason"}`（`Peer/input_lane.go`） |

## 部署（Cloudflare Workers）

页面与网关代理打包成一个 Worker（`wrangler.toml` + `src/worker.js` + `public/` 静态资源）：

- 静态页面走 Workers Static Assets；
- Cloud 网关不返回 CORS 头，浏览器跨源调用会被拦截，所以页面「网关地址」留空时默认走同源代理：`POST /gw/<host>:<port>/v1/...` 由 Worker 转发到配对链接里的 `https://<host>:<port>/v1/...`。手动填写网关地址则直连（需网关自己支持 CORS 或同源）。
- 代理防滥用：只转发 POST、只允许 `/v1/` 路径、只允许公网域名/公网 IPv4（拒绝 localhost、私网 IP、`.local` 等）、剥离 Cookie 与 Host 头。注意它仍会中继到配对链接指定的任意公网网关，请部署在自己的域名下，不要当作公开服务开放给陌生人。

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
