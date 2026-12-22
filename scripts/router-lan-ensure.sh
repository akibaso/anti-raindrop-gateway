#!/usr/bin/env bash
# Anti-Raindrop Gateway — 网关自愈巡检脚本（由 systemd timer / cron 每分钟调用）
# 职责：
#   1) 保证 LAN 接口在线且已绑定 LAN_ADDR/PREFIX；
#   2) 保证 WAN 侧关闭 IPv6 且无硬件 TSO 卸载；
#   3) 保证 nftables `table inet router` 与策略路由 table 142 就绪；
#   4) 保证 WAN CAKE SQM 与核心服务 (dpi-shaper, ua3f, ingress-cake) 存活。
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
LAN_PREFIX="${LAN4_CIDR#*/}"
TPROXY_MARK="${TPROXY_MARK:-0x00000440}"
OUT_MARK_HEX="${OUT_MARK_HEX:-0x00001ed8}"
CAKE_EGRESS_BW="${CAKE_EGRESS_BW:-85Mbit}"
CAKE_RTT="${CAKE_RTT:-50ms}"
NFT_RULESET="${NFT_RULESET:-/etc/anti-raindrop-gateway/gateway.nft}"
ROUTES_SCRIPT="${ROUTES_SCRIPT:-$(dirname "${BASH_SOURCE[0]}")/router-direct-routes.sh}"

TPROXY_MARK_SHORT=$(printf '0x%x' "$((TPROXY_MARK))")
OUT_MARK_SHORT=$(printf '0x%x' "$((OUT_MARK_HEX))")

log() { logger -t gateway-lan-ensure -- "$*"; echo "[gateway-lan-ensure] $*"; }

# 1. 确保 LAN 接口 UP 且持有网关地址
if ip link show "$LAN" >/dev/null 2>&1; then
  ip link set dev "$LAN" up 2>/dev/null || true
  if ! ip -4 addr show dev "$LAN" | grep -q "${LAN_ADDR}/${LAN_PREFIX}"; then
    log "restoring ${LAN_ADDR}/${LAN_PREFIX} on ${LAN}"
    ip addr replace "${LAN_ADDR}/${LAN_PREFIX}" dev "$LAN"
  fi
fi

# 2. 确保 WAN 侧零 IPv6 且关闭 TSO
if ip link show "$WAN" >/dev/null 2>&1; then
  if ip -6 addr show dev "$WAN" | grep -q 'inet6'; then
    log "flushing unexpected IPv6 addresses on ${WAN}"
    sysctl -wq "net.ipv6.conf.${WAN}.disable_ipv6=1" 2>/dev/null || true
    ip -6 addr flush dev "$WAN" 2>/dev/null || true
  fi
  if command -v ethtool >/dev/null 2>&1; then
    if ! ethtool -k "$WAN" 2>/dev/null | grep -q 'tcp-segmentation-offload: off'; then
      log "disabling TSO/GSO/GRO on ${WAN}"
      ethtool -K "$WAN" tso off gso off gro off 2>/dev/null || true
    fi
  fi
fi

# 3. 检查 nftables 策略表与策略路由规则，缺失则调用 router-direct-routes.sh 自愈
need_routes=0
if ! ip rule show | grep -qE "^91:.*fwmark ${TPROXY_MARK_SHORT} lookup 142"; then
  need_routes=1
fi
if ! ip rule show | grep -qE "^92:.*fwmark ${OUT_MARK_SHORT} lookup main"; then
  need_routes=1
fi
if ! ip route show table 142 2>/dev/null | grep -q "${LAN4_CIDR} dev ${LAN}"; then
  need_routes=1
fi
if command -v nft >/dev/null 2>&1 && ! nft list table inet router >/dev/null 2>&1; then
  need_routes=1
fi

if [[ "$need_routes" -eq 1 ]]; then
  log "detected missing routing/nftables state, re-applying ${ROUTES_SCRIPT}"
  if [[ -x "$ROUTES_SCRIPT" ]]; then
    "$ROUTES_SCRIPT"
  elif [[ -f "$NFT_RULESET" ]] && command -v nft >/dev/null 2>&1; then
    nft -f "$NFT_RULESET"
  fi
fi

# 4. 检查 WAN 出向 CAKE 队列
if command -v tc >/dev/null 2>&1 && ip link show "$WAN" >/dev/null 2>&1; then
  if ! tc qdisc show dev "$WAN" 2>/dev/null | grep -q 'qdisc cake '; then
    log "restoring CAKE qdisc (${CAKE_EGRESS_BW}) on ${WAN}"
    tc qdisc replace dev "$WAN" root cake \
      bandwidth "$CAKE_EGRESS_BW" diffserv3 flows nonat wash ack-filter rtt "$CAKE_RTT" 2>/dev/null || true
  fi
fi

# 5. 检查关键 systemd 服务状态并按需拉起
if command -v systemctl >/dev/null 2>&1; then
  for svc in dpi-shaper ua3f ingress-cake; do
    if systemctl list-unit-files "${svc}.service" 2>/dev/null | grep -q "${svc}.service"; then
      if ! systemctl is-active --quiet "$svc"; then
        log "service ${svc} inactive, restarting"
        systemctl restart "$svc" || true
      fi
    fi
  done
fi

# 6. 验证 UA3F 四个 TCX eBPF 程序全部挂载在 WAN 上
if command -v bpftool >/dev/null 2>&1 && ip link show "$WAN" >/dev/null 2>&1; then
  bpf_out=$(bpftool net show dev "$WAN" 2>/dev/null || true)
  missing_bpf=0
  for prog in set_ip_ttl set_ip_id_zero set_tcp_syn_window clear_tcp_syn_ts; do
    if ! echo "$bpf_out" | grep -q "$prog"; then
      missing_bpf=1
      break
    fi
  done
  if [[ "$missing_bpf" -eq 1 ]] && command -v systemctl >/dev/null 2>&1; then
    log "TCX eBPF program missing on ${WAN}, restarting ua3f"
    systemctl restart ua3f || true
  fi
fi
