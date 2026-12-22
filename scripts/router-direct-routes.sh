#!/usr/bin/env bash
# Anti-Raindrop Gateway — 策略路由、CAKE SQM、网卡卸载禁用与内核 sysctl 初始化脚本
set -euo pipefail

ENV_FILE="${GATEWAY_ENV_FILE:-/etc/anti-raindrop-gateway/gateway.env}"
if [[ -f "$ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  . "$ENV_FILE"
elif [[ -f "$(dirname "${BASH_SOURCE[0]}")/../configs/gateway.env" ]]; then
  # shellcheck disable=SC1091
  . "$(dirname "${BASH_SOURCE[0]}")/../configs/gateway.env"
elif [[ -f "$(dirname "${BASH_SOURCE[0]}")/../configs/gateway.env.example" ]]; then
  # shellcheck disable=SC1091
  . "$(dirname "${BASH_SOURCE[0]}")/../configs/gateway.env.example"
fi

WAN="${WAN_IF:-eth0}"
LAN="${LAN_IF:-br-lan}"
LAN_ADDR="${LAN_ADDR:-192.168.100.1}"
LAN4_CIDR="${LAN4_CIDR:-192.168.100.0/24}"
TPROXY_MARK="${TPROXY_MARK:-0x00000440}"
OUT_MARK_HEX="${OUT_MARK_HEX:-0x00001ed8}"
CAKE_EGRESS_BW="${CAKE_EGRESS_BW:-85Mbit}"
CAKE_RTT="${CAKE_RTT:-50ms}"
NFT_RULESET="${NFT_RULESET:-/etc/anti-raindrop-gateway/gateway.nft}"

log() { logger -t gateway-direct-routes -- "$*"; echo "[gateway-direct-routes] $*"; }

# 1. 内核抗 DPI 与 TPROXY 基础 sysctl 参数
sysctl -wq net.ipv4.ip_forward=1
sysctl -wq net.ipv4.conf.all.rp_filter=0
sysctl -wq net.ipv4.conf.default.rp_filter=0
sysctl -wq "net.ipv4.conf.${LAN}.rp_filter=0" 2>/dev/null || true
sysctl -wq "net.ipv4.conf.${WAN}.rp_filter=0" 2>/dev/null || true
sysctl -wq net.ipv4.conf.all.src_valid_mark=1
sysctl -wq "net.ipv4.conf.${LAN}.route_localnet=1" 2>/dev/null || true

# 禁止内核递增全局 IPID（配合 UA3F eBPF + nftables ip id set 0 实现零 IPID 特征）
sysctl -wq net.ipv4.ip_no_pmtu_disc=1
# 全局禁用 TCP Timestamp（消除跨设备系统运行时间时钟偏移指纹）
sysctl -wq net.ipv4.tcp_timestamps=0
# 禁用 WAN 侧 IPv6（防止雨滴 DPI 通过 SLAAC/NDP/Hop-Limit 感知路由器后方设备）
sysctl -wq "net.ipv6.conf.${WAN}.disable_ipv6=1" 2>/dev/null || true
sysctl -wq "net.ipv6.conf.${WAN}.accept_ra=0" 2>/dev/null || true
sysctl -wq "net.ipv6.conf.${WAN}.autoconf=0" 2>/dev/null || true

# 2. 关闭 WAN 网卡硬件分段卸载（避免与 TCX eBPF 修改 TTL/IPID/TCP 选项产生校验和冲突）
if command -v ethtool >/dev/null 2>&1; then
  ethtool -K "$WAN" tso off gso off gro off 2>/dev/null || true
fi

# 3. 策略路由表 142：将携带 TPROXY_MARK 的 LAN 报文送达本机 TPROXY socket
ip rule del pref 91 2>/dev/null || true
ip rule add pref 91 fwmark "$TPROXY_MARK" lookup 142
ip route flush table 142 2>/dev/null || true
ip route replace local 0.0.0.0/0 dev lo table 142
ip route replace "$LAN4_CIDR" dev "$LAN" proto static src "$LAN_ADDR" table 142

# 4. 策略路由 pref 92：dpi-shaper 携带 OUT_MARK_HEX 的出站流量直出 main 路由表
ip rule del pref 92 2>/dev/null || true
ip rule add pref 92 fwmark "$OUT_MARK_HEX" lookup main

# 5. WAN 出向 CAKE SQM 队列（diffserv3 + flows + wash + ack-filter）
if command -v tc >/dev/null 2>&1; then
  tc qdisc replace dev "$WAN" root cake \
    bandwidth "$CAKE_EGRESS_BW" diffserv3 flows nonat wash ack-filter rtt "$CAKE_RTT" 2>/dev/null || true
fi

# 6. 加载 nftables 策略并动态同步当前 WAN 直连子网到 @wan_subnet
if command -v nft >/dev/null 2>&1; then
  if [[ -f "$NFT_RULESET" ]] && ! nft list table inet router >/dev/null 2>&1; then
    nft -f "$NFT_RULESET"
  fi
  if nft list set inet router wan_subnet >/dev/null 2>&1; then
    nft flush set inet router wan_subnet 2>/dev/null || true
    while read -r cidr; do
      [[ -n "$cidr" ]] && nft add element inet router wan_subnet "{ $cidr }" 2>/dev/null || true
    done < <(ip -4 route show dev "$WAN" proto kernel scope link | awk '{print $1}')
  fi
fi

log "policy routing (table 142 / mark ${TPROXY_MARK} -> ${OUT_MARK_HEX}), CAKE (${CAKE_EGRESS_BW}), and sysctl ready on WAN=${WAN} LAN=${LAN}"
