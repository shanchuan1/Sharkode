# Sharkode Web Viewer（H5 网页版，MVP）

免安装的网页版 Viewer：打开页面、登录、粘贴电脑端配对链接，即可查看并操作已配对电脑上的 Codex / Cursor 窗口。定位是原生 iOS / Android Viewer 的补充（临时设备、借用电脑、没装 App 的平板），不是替代。

## 范围

第一版只做：

- 登录 + 配对链接认领（复用 Cloud `POST /v1/login`、`POST /v1/enroll/claim`）
- 窗口列表与切换、WebRTC 接收 H.264 视频流并用 `<video>` 渲染
- 点击、滚轮（`sharkode-input-1` DataChannel）、文字输入（密封的 cloud control 调用，与原生端回退路径一致）
- 直连租约续期（`peerLease`，每 5 秒）

明确不做：语音、文件传输、灵动岛 / 锁屏通知、后台保活、画质自适应与 trickle ICE（MVP 等 ICE 收集完成后再发 offer）。

## 协议复用（Host 与 Cloud 均未改动）

| 环节 | 复用的现有协议 |
| --- | --- |
| 信令通道 | `POST /v1/devices/{device}/call`，AES-256-GCM 密封信封，AAD 为 `<device>/<id>/<direction>`（`Shared/Account.swift` 的 `CloudPacket`） |
| Offer / Answer | `{"peerOffer":{"_0":linkId,"_1":sdp}}` → `Snapshot.peerAnswer`（与 Android `DirectPreview` 相同） |
| 视频 | offer 带 `m=video` recvonly 且优先 H.264 `packetization-mode=1`，Host 以 SRTP 推流（`Peer/video.go` 的 `enableSender`） |
| Preview 通道 | `sharkode-preview-1`，4 字节大端长度前缀 JSON；发送 `{"mediaWindow":target,"compactVideo":false,"quality":"auto","selection":uuid}` 选窗口（`Peer/peer.go` 的 `Send`/`attach`） |
| 输入通道 | `sharkode-input-1`，`DesktopAction` JSON，回执 `{"ID","Reason"}`（`Peer/input_lane.go`） |

## 部署注意

Cloud 网关目前不返回 CORS 头，浏览器跨源调用会被拦截。因此页面需要与网关同源部署（例如由网关或其前置反向代理托管 `Web/viewer/`），或先给网关加仅限本站来源的 CORS。页面里的「网关地址」留空时按配对链接里的 host:port 推导。

配对链接包含 32 字节配对密钥（fragment 部分），只在页面内存中使用，不落盘、不进日志；不要把含配对链接的截图或日志外发。

## 本地验证

```sh
node --test Web/viewer/viewer.test.mjs   # 配对解析、密封信封、通道分帧、手势格式
python3 -m http.server -d Web 8080       # 静态预览页面（连接真实网关需同源或 CORS）
```

真实 Host 联调：在电脑端 Sharkode 打开「绑定设备」拿到配对链接，页面同源部署后登录并粘贴链接连接；确认画面出现、点击与文字输入生效、断开后 Host 侧会话释放。

## 许可

遵循仓库根目录 `LICENSE.md`（个人非商业使用）。本目录为个人 fork 上的实验实现，未经上游合并前不代表官方功能。
