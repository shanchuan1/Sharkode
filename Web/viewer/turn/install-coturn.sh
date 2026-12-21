#!/usr/bin/env bash
# One-shot coturn install for the Sharkode Web Viewer (Debian 12, e.g. AWS
# Lightsail Sydney). Run as root or with sudo:
#
#   TURN_USER=sharkode TURN_PASS='换成你自己的强密码' bash install-coturn.sh
#
# Optional env: REALM (default sharkode), EXTERNAL_IP (auto-detected),
# MIN_PORT / MAX_PORT relay range (default 49152-49252, 100 ports is plenty
# for one viewer), MAX_BPS per-allocation bandwidth cap in bytes/s
# (default 1250000 = 10 Mbps).
#
# Before running, open these in the Lightsail console firewall
# (Networking -> IPv4 Firewall), the instance firewall is separate from
# anything on the box itself:
#   UDP 3478            TURN/STUN
#   TCP 3478            TURN over TCP (fallback when UDP is blocked)
#   UDP 49152-49252     relay media ports (match MIN_PORT-MAX_PORT)
set -euo pipefail

TURN_USER="${TURN_USER:-sharkode}"
TURN_PASS="${TURN_PASS:-}"
REALM="${REALM:-sharkode}"
MIN_PORT="${MIN_PORT:-49152}"
MAX_PORT="${MAX_PORT:-49252}"
MAX_BPS="${MAX_BPS:-1250000}"

if [ -z "$TURN_PASS" ] || [ "$TURN_PASS" = "换成你自己的强密码" ]; then
  echo "请先设置 TURN_PASS（强密码，不要用占位符）：" >&2
  echo "  TURN_USER=$TURN_USER TURN_PASS='你的强密码' bash install-coturn.sh" >&2
  exit 1
fi

# Lightsail instances sit behind NAT: coturn must advertise the static
# public IP as the relay address, not the private interface address.
EXTERNAL_IP="${EXTERNAL_IP:-$(curl -fsS -m 10 https://checkip.amazonaws.com || curl -fsS -m 10 https://ifconfig.me)}"
if [ -z "$EXTERNAL_IP" ]; then
  echo "无法自动探测公网 IP，请手动指定 EXTERNAL_IP=<Lightsail 静态 IP>" >&2
  exit 1
fi
echo "external-ip: $EXTERNAL_IP"

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y coturn

# Long-term credential mechanism with a single user. The credential will
# be visible to anyone who can open the viewer page, so the limits below
# matter: per-user/total allocation quotas, a bandwidth cap, and
# denied-peer-ip ranges so the relay cannot be used to reach private
# networks (SSRF-style abuse). Rotate TURN_PASS if it leaks.
cat > /etc/turnserver.conf <<EOF
listening-port=3478
fingerprint
lt-cred-mech
realm=$REALM
user=$TURN_USER:$TURN_PASS
external-ip=$EXTERNAL_IP
min-port=$MIN_PORT
max-port=$MAX_PORT
user-quota=4
total-quota=12
max-bps=$MAX_BPS
stale-nonce=600
no-multicast-peers
denied-peer-ip=0.0.0.0-0.255.255.255
denied-peer-ip=10.0.0.0-10.255.255.255
denied-peer-ip=100.64.0.0-100.127.255.255
denied-peer-ip=127.0.0.0-127.255.255.255
denied-peer-ip=169.254.0.0-169.254.255.255
denied-peer-ip=172.16.0.0-172.31.255.255
denied-peer-ip=192.168.0.0-192.168.255.255
denied-peer-ip=::1
denied-peer-ip=fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
denied-peer-ip=fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff
no-cli
log-file=/var/log/turnserver.log
simple-log
EOF
chmod 640 /etc/turnserver.conf
chown root:turnserver /etc/turnserver.conf 2>/dev/null || true

# Debian ships coturn disabled by default.
sed -i 's/^#\?TURNSERVER_ENABLED=.*/TURNSERVER_ENABLED=1/' /etc/default/coturn
grep -q '^TURNSERVER_ENABLED=1' /etc/default/coturn || echo 'TURNSERVER_ENABLED=1' >> /etc/default/coturn

systemctl enable coturn
systemctl restart coturn
sleep 2
systemctl --no-pager --full status coturn | head -20

cat <<EOF

coturn 已启动。Viewer 页面 TURN 区这样填（或写进 viewer.js 的 TURN_CONFIG）：
  TURN 地址：  turn:$EXTERNAL_IP:3478
  TURN 用户名：$TURN_USER
  TURN 密码：  你刚设置的 TURN_PASS

别忘了 Lightsail 控制台防火墙放行：UDP 3478、TCP 3478、UDP $MIN_PORT-$MAX_PORT。
验证：手机切 4G 打开 viewer 连接，日志应出现「TURN relay 候选已收集」，
选中候选对带「（经 TURN 中继）」即跨网络出画面。
EOF
