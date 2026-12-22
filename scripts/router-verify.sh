#!/usr/bin/env bash
# Anti-Raindrop Gateway 校园网本地抗 DPI 直出网关全面自检（只读）
set -u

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
UPSTREAM_DNS="${UPSTREAM_DNS:-192.0.2.53}"
SHAPER_LISTEN="${SHAPER_LISTEN:-127.0.0.1:1082}"
TPROXY_PORT="${TPROXY_PORT:-1083}"
QUIC_REJECT_PORT="${QUIC_REJECT_PORT:-1084}"
METRICS_LISTEN="${METRICS_LISTEN:-127.0.0.1:9092}"
TPROXY_MARK="${TPROXY_MARK:-0x00000440}"
OUT_MARK="${OUT_MARK:-7896}"
OUT_MARK_HEX="${OUT_MARK_HEX:-0x00001ed8}"
VERIFY_HTTPS_URL="${VERIFY_HTTPS_URL:-https://www.bilibili.com/}"
PORTAL_HOST="${PORTAL_HOST:-}"
PORTAL_URL="${PORTAL_URL:-}"
TUN_IF="${TUN_IF:-}"

# Normalize hex marks to kernel `ip rule show` canonical short form (e.g. 0x440 / 0x1ed8)
TPROXY_MARK_SHORT=$(printf '0x%x' "$((TPROXY_MARK))")
OUT_MARK_SHORT=$(printf '0x%x' "$((OUT_MARK_HEX))")

ok=0
bad=0
pass() { printf '  \033[32m✔\033[0m %s\n' "$1"; ok=$((ok + 1)); }
fail() { printf '  \033[31m✘\033[0m %s\n' "$1"; bad=$((bad + 1)); }
head2() { printf '\n\033[1m== %s ==\033[0m\n' "$1"; }

head2 "接口与路由隔离"
ip -br addr 2>/dev/null | sed 's/^/  /' || true
ip -br addr show "$LAN" 2>/dev/null | grep -q "${LAN_ADDR}/${LAN_PREFIX}" \
  && pass "$LAN 已配置 ${LAN_ADDR}/${LAN_PREFIX}" \
  || fail "$LAN 缺少 ${LAN_ADDR}/${LAN_PREFIX}"
ip route show default 2>/dev/null | grep -q "dev $WAN" \
  && pass "网关默认路由经由校园网 WAN ($WAN)" \
  || fail "网关默认路由不在 $WAN"
ip -6 addr show "$WAN" 2>/dev/null | grep -q 'inet6' \
  && fail "$WAN 存在 IPv6 地址（会触发雨滴 SLAAC/NDP 感知）" \
  || pass "$WAN 无任何 IPv6 地址"
ip rule show 2>/dev/null | grep -qE "^91:.*fwmark ${TPROXY_MARK_SHORT} lookup 142" \
  && pass "TPROXY 策略路由 fwmark ${TPROXY_MARK_SHORT} -> table 142 已就绪" \
  || fail "缺少 TPROXY 策略路由 table 142 (fwmark ${TPROXY_MARK_SHORT})"
ip route show table 142 2>/dev/null | grep -q "${LAN4_CIDR} dev ${LAN}" \
  && pass "table 142 含 LAN 单播路由（兼容 src_valid_mark=1）" \
  || fail "table 142 缺少 ${LAN4_CIDR} dev ${LAN}"
ip rule show 2>/dev/null | grep -qE "^92:.*fwmark ${OUT_MARK_SHORT} lookup main" \
  && pass "出站直连标记 fwmark ${OUT_MARK_SHORT} (${OUT_MARK}) -> main ($WAN)" \
  || fail "缺少 fwmark ${OUT_MARK_SHORT} 直出策略路由"
if [[ -n "$TUN_IF" ]]; then
  ip link show "$TUN_IF" >/dev/null 2>&1 \
    && pass "可选 L3 兜底 TUN ($TUN_IF) 在线" \
    || fail "已配置 TUN_IF=$TUN_IF 但接口不存在"
fi

head2 "内核态 TCX eBPF L3/L4 协议栈特征统一 ($WAN)"
bpf_out=$(bpftool net show dev "$WAN" 2>/dev/null || true)
for prog in set_ip_ttl set_ip_id_zero set_tcp_syn_window clear_tcp_syn_ts; do
  echo "$bpf_out" | grep -q "$prog" \
    && pass "TCX eBPF $prog 已挂载于 $WAN" \
    || fail "TCX eBPF 缺少 $prog"
done
tc qdisc show dev "$WAN" 2>/dev/null | grep -q 'qdisc cake ' \
  && pass "$WAN 已启用出向 CAKE SQM 队列" \
  || fail "$WAN 未启用出向 CAKE 队列"
tc qdisc show dev ifb0 2>/dev/null | grep -q 'qdisc cake ' \
  && pass "ifb0 已启用入向 CAKE SQM 队列" \
  || fail "ifb0 未启用入向 CAKE 队列"
ethtool -k "$WAN" 2>/dev/null | grep -q 'tcp-segmentation-offload: off' \
  && pass "$WAN 已关闭硬件 TSO（避免与 TCX eBPF 校验和冲突）" \
  || fail "$WAN TSO 仍开启"

head2 "抗雨滴 DPI 用户态服务与全流量截获"
systemctl is-active --quiet dpi-shaper \
  && pass "dpi-shaper 运行中" \
  || fail "dpi-shaper 未运行"
systemctl is-active --quiet ua3f \
  && pass "ua3f (TCX eBPF 守护) 运行中" \
  || fail "ua3f 未运行"
systemctl is-active --quiet ingress-cake \
  && pass "ingress-cake (ifb0 SQM) 运行中" \
  || fail "ingress-cake 未运行"
ss -tlnp 2>/dev/null | grep -q "${SHAPER_LISTEN} " \
  && pass "dpi-shaper SOCKS5 监听于 ${SHAPER_LISTEN}" \
  || fail "SOCKS5 ${SHAPER_LISTEN} 未监听"
ss -tlnp 2>/dev/null | grep -q ":${TPROXY_PORT} " \
  && pass "dpi-shaper 单跳 TCP TPROXY 监听于 *:${TPROXY_PORT}" \
  || fail "TCP TPROXY :${TPROXY_PORT} 未监听"
ss -ulnp 2>/dev/null | grep -q ":${QUIC_REJECT_PORT} " \
  && pass "dpi-shaper QUIC Version-Negotiation 监听于 *:${QUIC_REJECT_PORT}" \
  || fail "UDP QUIC VN :${QUIC_REJECT_PORT} 未监听"
nft list chain inet router mark_lan 2>/dev/null | grep -q 'LAN-TPROXY-TCP' \
  && pass "nftables LAN TCP TPROXY 规则已激活" \
  || fail "nftables 缺少 LAN-TPROXY-TCP"
nft list chain inet router mark_lan 2>/dev/null | grep -q 'LAN-QUIC-FAST-REJECT' \
  && pass "nftables QUIC 快速回退规则已激活" \
  || fail "nftables 缺少 LAN-QUIC-FAST-REJECT"
nft list chain inet router forward 2>/dev/null | grep -q 'LAN-WAN-TCP-LEAK' \
  && pass "forward 链 LAN->WAN 原始 TCP 防泄漏规则存在" \
  || fail "nftables 缺少 LAN-WAN-TCP-LEAK"
nft list chain inet router ttl_post 2>/dev/null | grep -q 'ip ttl set 64' \
  && pass "ttl_post 链 TTL=64 内核兜底规则已激活" \
  || fail "nftables 缺少 ttl_post TTL=64 规则"

head2 "DNS 解析与隐私自检"
ss -tulnp 2>/dev/null | grep -q "${LAN_ADDR}:53 " \
  && pass "本地 DNS 监听器已绑定 ${LAN_ADDR}:53" \
  || fail "本地 DNS ${LAN_ADDR}:53 未监听"
dig +short +time=2 +tries=1 "@${LAN_ADDR}" www.baidu.com 2>/dev/null | grep -qE '^[0-9.]+' \
  && pass "内网 DNS (${LAN_ADDR}) 解析国内域名正常" \
  || fail "内网 DNS (${LAN_ADDR}) 解析国内域名失败"
dig +short +time=2 +tries=1 "@${UPSTREAM_DNS}" www.baidu.com 2>/dev/null | grep -qE '^[0-9.]+' \
  && pass "上游 DNS (${UPSTREAM_DNS}) 可达" \
  || fail "上游 DNS (${UPSTREAM_DNS}) 不可达（请确认 gateway.env 中 UPSTREAM_DNS 已设为真实上游）"
if [[ -n "$PORTAL_HOST" ]]; then
  dig +short +time=2 +tries=1 "@${LAN_ADDR}" "$PORTAL_HOST" 2>/dev/null | grep -qE '^[0-9.]+' \
    && pass "内网 DNS 解析校园门户 ${PORTAL_HOST} 正常" \
    || fail "内网 DNS 解析校园门户 ${PORTAL_HOST} 失败"
fi

head2 "端到端出网连通性与指标接口"
curl -fsS -m 3 "http://${METRICS_LISTEN}/stats" 2>/dev/null | grep -q '"tcp_conns"' \
  && pass "dpi-shaper 指标接口 http://${METRICS_LISTEN}/stats 响应正常" \
  || fail "dpi-shaper 指标接口 http://${METRICS_LISTEN}/stats 无响应"
curl -s -4 -m 8 -x "socks5h://${SHAPER_LISTEN}" -o /dev/null -w '%{http_code}' "$VERIFY_HTTPS_URL" \
  | grep -qE '^(200|301|302)$' \
  && pass "经 dpi-shaper 访问 ${VERIFY_HTTPS_URL} 正常" \
  || fail "经 dpi-shaper 访问 ${VERIFY_HTTPS_URL} 失败"
if [[ -n "$PORTAL_URL" ]]; then
  curl -s -4 -k -m 8 -x "socks5h://${SHAPER_LISTEN}" -o /dev/null -w '%{http_code}' "$PORTAL_URL" \
    | grep -qE '^(200|301|302)$' \
    && pass "经 dpi-shaper 访问校园门户 ${PORTAL_URL} 正常" \
    || fail "经 dpi-shaper 访问校园门户 ${PORTAL_URL} 失败"
fi

printf '\n\033[1m结果：%d 项通过，%d 项失败\033[0m\n' "$ok" "$bad"
[[ "$bad" -eq 0 ]] || exit 1
