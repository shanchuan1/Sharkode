# 自建 TURN 中继（跨网络连接）

手机在外面（4G/运营商 NAT）、电脑在家时，WebRTC 纯 STUN 直连通常打不通，
Sharkode 官方 Cloud 中继又是付费功能（免费账号回 402）。解法是 Viewer 侧
自备一个 TURN 服务器：WebRTC 只需一侧有 relay 候选即可通，电脑把画面发到
TURN 的中继地址，Host/Cloud 零改动（Host 的候选校验不按类型过滤，只要求
地址是公网单播，TURN 分配地址正好满足）。

## 部署（AWS Lightsail 悉尼，Debian 12）

1. **先在 Lightsail 控制台开防火墙**（实例 → Networking → IPv4 Firewall，
   这是云端防火墙，机器上改 iptables 没用）：
   - UDP `3478`（TURN/STUN）
   - TCP `3478`（UDP 被运营商挡时的兜底）
   - UDP `49152-49252`（中继媒体端口段，与脚本默认一致）
2. SSH 上去跑一键脚本（密码换成你自己的强密码，不要提交进仓库）：

   ```sh
   TURN_USER=sharkode TURN_PASS='你的强密码' bash install-coturn.sh
   ```

   脚本会装 coturn、写 `/etc/turnserver.conf`（长期凭据、realm、
   external-ip 自动探测为静态公网 IP、中继端口段收窄到 100 个、
   每用户/总配额与带宽上限、禁止中继到私网段防滥用）、启用 systemd 服务。
3. Viewer 页面展开「TURN 中继」填：地址 `turn:<Lightsail 静态 IP>:3478`、
   用户名、密码。也可以把地址写进 `public/viewer.js` 的 `TURN_CONFIG`
   常量后重新部署，页面自动预填；或用 URL 参数
   `?turn=<IP>:3478&turnUser=...&turnPass=...`。

## 验证

手机关 WiFi 用 4G 打开 viewer 连接，连接日志应出现：

- `TURN 中继已配置：turn:<IP>:3478?transport=udp，...`
- `本地候选 relay <IP>` / `TURN relay 候选已收集：N 个`
- `选中候选对：本地 relay <IP> ↔ 电脑 srflx ...（经 TURN 中继）`

若报「未收集到 relay 候选」，依次查：Lightsail 防火墙三条规则、
`systemctl status coturn`、用户名密码、脚本探测的 external-ip 是否为静态 IP。

## 风险与成本

- **凭据会暴露**：TURN 用户名密码在前端页面里，任何能打开页面的人都能看到
  并拿去用你的中继。脚本已加配额（每用户 4 个 allocation、总 12 个）和
  带宽上限（默认 10 Mbps/allocation），但仍建议：页面不要公开传播、
  定期换 `TURN_PASS` 重跑脚本。更稳妥的是 TURN REST 临时凭据：自建一个
  小接口按 coturn `use-auth-secret` 规则签发短期 username/credential，
  页面用 `?turnCredUrl=<接口地址>` 获取（返回 JSON
  `{"username": "...", "credential": "..."}`，可选 `urls`），静态密码
  就不必进前端。
- **流量与延迟**：中继在悉尼，画面绕一圈，延迟约多 90–150ms，能看能点，
  不如直连跟手；流量计入 Lightsail 套餐传输额度（双向都算），
  长时间挂着看画面注意用量。
- 同局域网/同热点时不需要 TURN，私网候选直连更快；配了 TURN 也没关系，
  ICE 会优先选直连候选对，中继只是兜底。
