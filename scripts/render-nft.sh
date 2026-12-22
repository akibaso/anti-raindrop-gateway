#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ENV_FILE=${1:-"${GATEWAY_ENV_FILE:-$ROOT/configs/gateway.env}"}
TEMPLATE="$ROOT/nftables/gateway.nft.tmpl"
OUTPUT="$ROOT/nftables/gateway.nft"

if [[ ! -f "$ENV_FILE" ]]; then
  ENV_FILE="$ROOT/configs/gateway.env.example"
fi

# shellcheck disable=SC1090
source "$ENV_FILE"

: "${WAN_IF:?WAN_IF required}"
: "${LAN_IF:?LAN_IF required}"
: "${LAN_ADDR:=192.168.100.1}"
: "${LAN4_CIDR:?LAN4_CIDR required}"
: "${LAN6_CIDR:?LAN6_CIDR required}"
: "${UPSTREAM_DNS:=192.0.2.53}"
: "${TPROXY_PORT:=1083}"
: "${QUIC_REJECT_PORT:=1084}"
: "${TPROXY_MARK:=0x00000440}"
: "${OUT_MARK_HEX:=0x00001ed8}"
: "${VOICE_MARK:=0x00001ed9}"
: "${BYPASS_MARK:=0x00000400}"
: "${WAN_MSS:=1400}"

python3 - "$TEMPLATE" "$OUTPUT" \
  "$WAN_IF" "$LAN_IF" "$LAN_ADDR" "$LAN4_CIDR" "$LAN6_CIDR" "$UPSTREAM_DNS" \
  "$TPROXY_PORT" "$QUIC_REJECT_PORT" "$TPROXY_MARK" "$OUT_MARK_HEX" "$VOICE_MARK" "$BYPASS_MARK" "$WAN_MSS" <<'PY'
import ipaddress
import pathlib
import re
import sys

(
    template_path,
    output_path,
    wan_if,
    lan_if,
    lan_addr,
    lan4_cidr,
    lan6_cidr,
    upstream_dns,
    tproxy_port,
    quic_port,
    tproxy_mark,
    out_mark_hex,
    voice_mark,
    bypass_mark,
    wan_mss,
) = sys.argv[1:]

# Strict input validation
lan_ip = ipaddress.IPv4Address(lan_addr)
lan4_net = ipaddress.IPv4Network(lan4_cidr, strict=False)
if lan_ip not in lan4_net:
    raise SystemExit(f"ERROR: LAN_ADDR {lan_addr} is outside LAN4_CIDR {lan4_cidr}")
ipaddress.IPv6Network(lan6_cidr, strict=False)
ipaddress.ip_address(upstream_dns)
for name, p in [("TPROXY_PORT", tproxy_port), ("QUIC_REJECT_PORT", quic_port)]:
    port_i = int(p)
    if not (1 <= port_i <= 65535):
        raise SystemExit(f"ERROR: invalid {name}={p}")
mss_i = int(wan_mss)
if not (536 <= mss_i <= 1460):
    raise SystemExit(f"ERROR: invalid WAN_MSS={wan_mss}")
for name, mk in [
    ("TPROXY_MARK", tproxy_mark),
    ("OUT_MARK_HEX", out_mark_hex),
    ("VOICE_MARK", voice_mark),
    ("BYPASS_MARK", bypass_mark),
]:
    if not re.fullmatch(r"0x[0-9a-fA-F]{1,8}", mk):
        raise SystemExit(f"ERROR: invalid hex mark {name}={mk}")

values = {
    "WAN_IF": wan_if,
    "LAN_IF": lan_if,
    "LAN_ADDR": lan_addr,
    "LAN4_CIDR": lan4_cidr,
    "LAN6_CIDR": lan6_cidr,
    "UPSTREAM_DNS": upstream_dns,
    "TPROXY_PORT": tproxy_port,
    "QUIC_REJECT_PORT": quic_port,
    "TPROXY_MARK": tproxy_mark,
    "OUT_MARK_HEX": out_mark_hex,
    "VOICE_MARK": voice_mark,
    "BYPASS_MARK": bypass_mark,
    "WAN_MSS": wan_mss,
}

rendered = pathlib.Path(template_path).read_text(encoding="utf-8")
for key, val in values.items():
    rendered = rendered.replace(f"@{key}@", val)

leftover = re.findall(r"@[A-Z0-9_]+@", rendered)
if leftover:
    raise SystemExit(f"ERROR: unreplaced template placeholders: {sorted(set(leftover))}")

pathlib.Path(output_path).write_text(rendered, encoding="utf-8")
PY

# Structural & IP/CIDR validation on rendered ruleset
python3 - "$OUTPUT" <<'PY'
import ipaddress
import pathlib
import re
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")

# Strip comments before structural checks
code_lines = []
for raw_line in text.splitlines():
    stripped = raw_line.split("#", 1)[0]
    code_lines.append(stripped)
code = "\n".join(code_lines)

# 1. Verify brace balance
depth = 0
for idx, line in enumerate(code_lines, 1):
    for ch in line:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                raise SystemExit(f"ERROR: unmatched '}}' at line {idx}")
if depth != 0:
    raise SystemExit(f"ERROR: unbalanced braces (remaining depth={depth})")

# 2. Verify required table & chains exist
for required in [
    "table inet router",
    "chain ttl_post",
    "chain lan_conn_limit",
    "chain lan_private",
    "chain mark_lan",
    "chain nat_pre",
    "chain nat_post",
    "chain input",
    "chain wan_out",
    "chain udp_guard",
    "chain forward",
]:
    if required not in code:
        raise SystemExit(f"ERROR: missing required nftables block: {required}")

# 3. Validate every IPv4 and IPv6 literal / CIDR in non-comment rules
ipv4_tokens = re.findall(r"(?<![A-Za-z0-9_:])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?", code)
for tok in ipv4_tokens:
    ipaddress.IPv4Network(tok, strict=False) if "/" in tok else ipaddress.IPv4Address(tok)

ipv6_tokens = re.findall(r"(?<![A-Za-z0-9_:])(?:[0-9A-Fa-f]{0,4}:){2,}[0-9A-Fa-f:]+(?:/\d{1,3})?", code)
for tok in ipv6_tokens:
    ipaddress.IPv6Network(tok, strict=False) if "/" in tok else ipaddress.IPv6Address(tok)

print(f"render-nft: validated {len(text.splitlines())} lines, {len(ipv4_tokens)} IPv4 & {len(ipv6_tokens)} IPv6 literals")
PY

if command -v nft >/dev/null 2>&1; then
  nft -c -f "$OUTPUT"
  echo "render-nft: nft -c -f passed"
else
  echo "render-nft: nft binary not installed on this host; run 'nft -c -f $OUTPUT' on target Linux router"
fi
