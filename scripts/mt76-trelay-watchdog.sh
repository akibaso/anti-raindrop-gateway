#!/usr/bin/env bash
# OpenWrt / ImmortalWrt MT76x2E trelay 5GHz STA Bridge Watchdog (v3)
#
# Protects a 5GHz campus Wi-Fi STA + trelay L2 transparent bridge against:
#   1) mt76x2e TX ring stall / firmware hang (tx_hang_reset);
#   2) STA deauth/disassoc without automatic re-association;
#   3) trelay daemon crash or stale MAC relay binding;
#   4) Silent radio freeze where STA looks associated but RX/TX counters stay frozen.
#
# Configuration is loaded from GATEWAY_ENV_FILE (optional) or environment variables.
set -u

ENV_FILE="${GATEWAY_ENV_FILE:-/etc/anti-raindrop-gateway/gateway.env}"
if [[ -f "$ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  . "$ENV_FILE"
fi

STA_DEV="${WIFI_RADIO_DEV:-phy1-sta0}"
LAN_DEV="${WIFI_BRIDGE_LAN_DEV:-lan2}"
WIFI_SSID="${WIFI_SSID:-CAMPUS-WIFI-EXAMPLE}"
UCI_RADIO="${UCI_RADIO:-radio1}"
UCI_IFACE="${UCI_IFACE:-wifinet1}"
CHECK_INTERVAL="${CHECK_INTERVAL:-5}"
STALL_TICKS_MAX="${STALL_TICKS_MAX:-4}"
HARD_RELOAD_FAILS="${HARD_RELOAD_FAILS:-3}"
LOG_TAG="mt76-trelay-watchdog"

log() {
  logger -t "$LOG_TAG" "$*" 2>/dev/null || true
  printf '%s [%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$LOG_TAG" "$*"
}

read_counter() {
  local path="$1"
  if [[ -r "$path" ]]; then
    cat "$path" 2>/dev/null || echo 0
  else
    echo 0
  fi
}

sta_is_connected() {
  local info
  info=$(iw dev "$STA_DEV" link 2>/dev/null || true)
  echo "$info" | grep -q '^Connected to '
}

sta_matches_ssid() {
  local info
  info=$(iw dev "$STA_DEV" link 2>/dev/null || true)
  echo "$info" | grep -q "SSID: ${WIFI_SSID}"
}

sta_signal_dbm() {
  iw dev "$STA_DEV" link 2>/dev/null | awk '/signal:/ {print $2; exit}'
}

trelay_is_running() {
  if [[ -d "/sys/kernel/debug/trelay" ]] && ls /sys/kernel/debug/trelay/* >/dev/null 2>&1; then
    return 0
  fi
  pgrep -f "trelay" >/dev/null 2>&1
}

ensure_trelay() {
  if trelay_is_running; then
    return 0
  fi
  log "trelay not active for ${STA_DEV}<->${LAN_DEV}; restarting /etc/init.d/trelay"
  if [[ -x /etc/init.d/trelay ]]; then
    /etc/init.d/trelay restart >/dev/null 2>&1 || true
  fi
}

apply_sta_tuning() {
  # Disable Wi-Fi power save to prevent AP beacon-skip latency spikes & silent stalls
  iw dev "$STA_DEV" set power_save off 2>/dev/null || true
  ip link set dev "$STA_DEV" up 2>/dev/null || true
  ip link set dev "$LAN_DEV" up 2>/dev/null || true
}

soft_recover_wifi() {
  log "soft recovery: cycling ${UCI_RADIO} (${STA_DEV}, SSID=${WIFI_SSID})"
  if command -v wifi >/dev/null 2>&1; then
    wifi down "$UCI_RADIO" 2>/dev/null || true
    sleep 2
    wifi up "$UCI_RADIO" 2>/dev/null || true
  else
    ip link set dev "$STA_DEV" down 2>/dev/null || true
    sleep 1
    ip link set dev "$STA_DEV" up 2>/dev/null || true
  fi
  sleep 4
  apply_sta_tuning
  ensure_trelay
}

hard_recover_driver() {
  log "hard recovery: reloading mt76x2e kernel module after repeated failures"
  if command -v wifi >/dev/null 2>&1; then
    wifi down "$UCI_RADIO" 2>/dev/null || true
  fi
  sleep 1
  if command -v rmmod >/dev/null 2>&1 && command -v modprobe >/dev/null 2>&1; then
    rmmod mt76x2e 2>/dev/null || true
    sleep 2
    modprobe mt76x2e 2>/dev/null || true
    sleep 2
  fi
  if command -v wifi >/dev/null 2>&1; then
    wifi up "$UCI_RADIO" 2>/dev/null || true
  fi
  sleep 5
  apply_sta_tuning
  ensure_trelay
}

check_dmesg_tx_hang() {
  local last_hang
  last_hang=$(dmesg 2>/dev/null | grep -E 'mt76.*(tx_hang|MCU message.*timed out|DMA.*reset)' | tail -n 1 || true)
  if [[ -n "$last_hang" && "$last_hang" != "${PREV_HANG_LINE:-}" ]]; then
    PREV_HANG_LINE="$last_hang"
    log "detected mt76 driver anomaly in dmesg: ${last_hang}"
    return 0
  fi
  return 1
}

main_loop() {
  log "starting watchdog: STA_DEV=${STA_DEV} LAN_DEV=${LAN_DEV} WIFI_SSID=${WIFI_SSID} INTERVAL=${CHECK_INTERVAL}s"
  apply_sta_tuning
  ensure_trelay

  local prev_rx=0
  local prev_tx=0
  local stall_ticks=0
  local consec_fails=0
  PREV_HANG_LINE=""

  while true; do
    if [[ ! -d "/sys/class/net/${STA_DEV}" ]]; then
      consec_fails=$((consec_fails + 1))
      log "STA interface ${STA_DEV} missing (fail #${consec_fails})"
      if [[ "$consec_fails" -ge "$HARD_RELOAD_FAILS" ]]; then
        hard_recover_driver
        consec_fails=0
      else
        soft_recover_wifi
      fi
      sleep "$CHECK_INTERVAL"
      continue
    fi

    if ! sta_is_connected; then
      consec_fails=$((consec_fails + 1))
      log "${STA_DEV} disconnected from AP (target SSID=${WIFI_SSID}, fail #${consec_fails})"
      if [[ "$consec_fails" -ge "$HARD_RELOAD_FAILS" ]]; then
        hard_recover_driver
        consec_fails=0
      else
        soft_recover_wifi
      fi
      stall_ticks=0
      sleep "$CHECK_INTERVAL"
      continue
    fi

    if ! sta_matches_ssid; then
      log "WARNING: ${STA_DEV} associated to unexpected SSID (expected ${WIFI_SSID}); forcing re-association"
      soft_recover_wifi
      sleep "$CHECK_INTERVAL"
      continue
    fi

    ensure_trelay

    if check_dmesg_tx_hang; then
      log "triggering immediate soft recovery after mt76 tx_hang"
      soft_recover_wifi
      stall_ticks=0
      sleep "$CHECK_INTERVAL"
      continue
    fi

    local rx_now tx_now
    rx_now=$(read_counter "/sys/class/net/${STA_DEV}/statistics/rx_packets")
    tx_now=$(read_counter "/sys/class/net/${STA_DEV}/statistics/tx_packets")

    if [[ "$tx_now" -gt "$prev_tx" && "$rx_now" -eq "$prev_rx" ]]; then
      stall_ticks=$((stall_ticks + 1))
      log "RX stall tick ${stall_ticks}/${STALL_TICKS_MAX} (tx=${tx_now}, rx=${rx_now}, signal=$(sta_signal_dbm)dBm)"
      if [[ "$stall_ticks" -ge "$STALL_TICKS_MAX" ]]; then
        consec_fails=$((consec_fails + 1))
        if [[ "$consec_fails" -ge "$HARD_RELOAD_FAILS" ]]; then
          hard_recover_driver
          consec_fails=0
        else
          soft_recover_wifi
        fi
        stall_ticks=0
      fi
    else
      stall_ticks=0
      consec_fails=0
    fi

    prev_rx="$rx_now"
    prev_tx="$tx_now"
    sleep "$CHECK_INTERVAL"
  done
}

if [[ "${1:-}" == "--once" ]]; then
  if sta_is_connected && sta_matches_ssid; then
    log "OK: ${STA_DEV} connected to ${WIFI_SSID} (signal=$(sta_signal_dbm)dBm)"
    exit 0
  fi
  log "NOT READY: ${STA_DEV} not connected to ${WIFI_SSID}"
  exit 1
fi

main_loop
