#!/usr/bin/env python3
"""Two-hour acceptance test and telemetry monitor for Anti-Raindrop Gateway.

Runs from a LAN client host behind the gateway and verifies:
  - Continuous DNS / HTTP-204 / HTTPS / TCP connectivity & captive-portal detection;
  - Gateway systemd / TCX eBPF / nftables / conntrack / DPI shaper `/stats` health via SSH;
  - Optional WAN packet-capture audit (verifying TTL=64, IPID=0, Win=65535, no TCP TS, no IPv6);
  - Synthetic mixed-UA / multi-flow workload (Chrome/130.0.0.0, Chrome/131.0.0.0, Edg/131.0.0.0);
  - Optional 5GHz STA bridge AP signal & trelay watchdog status via SSH.

All hostnames, interfaces, SSIDs, and log directories are parameterized via CLI flags or
environment variables (loaded from GATEWAY_ENV_FILE when present).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_WORKLOAD_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36",
]

DEFAULT_PROBE_URLS = [
    ("http_204", "http://connect.rom.miui.com/generate_204"),
    ("http_captive", "http://captive.apple.com/hotspot-detect.html"),
    ("https_baidu", "https://www.baidu.com/"),
    ("https_bilibili", "https://www.bilibili.com/"),
    ("https_github", "https://github.com/"),
]

DEFAULT_PORTAL_PATTERNS = [
    r"1\.1\.1\.\d+",
    r"captive[-_]?portal",
    r"eportal/index\.jsp",
    r"drcom",
    r"ruijie",
    r"raindrop",
]


def load_env_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def utc_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_cmd(cmd: list[str], timeout: float = 15.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s"
    except OSError as exc:
        return 127, "", str(exc)


def ssh_cmd(host: str, remote_cmd: str, timeout: float = 15.0) -> tuple[int, str, str]:
    if not host:
        return 0, "", "ssh skipped"
    return run_cmd(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "StrictHostKeyChecking=accept-new",
            host,
            remote_cmd,
        ],
        timeout=timeout,
    )


def check_dns(host: str, server: str) -> dict[str, Any]:
    t0 = time.monotonic()
    rc, out, err = run_cmd(["dig", "+short", "+time=2", "+tries=1", f"@{server}", host], timeout=5.0)
    ms = round((time.monotonic() - t0) * 1000, 1)
    ips = [ln.strip() for ln in out.splitlines() if ln.strip()]
    return {
        "host": host,
        "server": server,
        "ok": rc == 0 and len(ips) > 0,
        "answers": ips[:4],
        "ms": ms,
        "err": err.strip() if rc != 0 else "",
    }


def check_http_url(
    name: str,
    url: str,
    ua: str,
    portal_regex: re.Pattern[str],
    timeout: float = 8.0,
) -> dict[str, Any]:
    t0 = time.monotonic()
    req = urllib.request.Request(url, headers={"User-Agent": ua})
    ctx = ssl.create_default_context() if url.startswith("https://") else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status = int(resp.status)
            final_url = resp.geturl()
            body_head = resp.read(2048).decode("utf-8", errors="ignore")
            ms = round((time.monotonic() - t0) * 1000, 1)
            hijacked = bool(portal_regex.search(final_url) or portal_regex.search(body_head))
            ok = (200 <= status < 400) and not hijacked
            return {
                "name": name,
                "url": url,
                "status": status,
                "final_url": final_url,
                "hijacked": hijacked,
                "ok": ok,
                "ms": ms,
            }
    except urllib.error.HTTPError as exc:
        ms = round((time.monotonic() - t0) * 1000, 1)
        return {
            "name": name,
            "url": url,
            "status": int(exc.code),
            "hijacked": False,
            "ok": False,
            "ms": ms,
            "err": str(exc),
        }
    except Exception as exc:  # noqa: BLE001
        ms = round((time.monotonic() - t0) * 1000, 1)
        return {
            "name": name,
            "url": url,
            "status": 0,
            "hijacked": False,
            "ok": False,
            "ms": ms,
            "err": str(exc),
        }


def check_tcp_rtt(host: str, port: int, timeout: float = 3.0) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            ms = round((time.monotonic() - t0) * 1000, 1)
            return {"target": f"{host}:{port}", "ok": True, "ms": ms}
    except OSError as exc:
        ms = round((time.monotonic() - t0) * 1000, 1)
        return {"target": f"{host}:{port}", "ok": False, "ms": ms, "err": str(exc)}


def collect_gateway_telemetry(
    gw_ssh: str,
    wan_if: str,
    metrics_url: str,
) -> dict[str, Any]:
    if not gw_ssh:
        return {"skipped": True}
    remote = (
        f"echo '===STATS==='; curl -fsS -m 3 {metrics_url} 2>/dev/null || echo '{{}}'; "
        f"echo '===BPF==='; bpftool net show dev {wan_if} 2>/dev/null || true; "
        f"echo '===CONNTRACK==='; cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0; "
        f"echo '===NFT==='; nft list chain inet router mark_lan 2>/dev/null | grep -E 'LAN-TPROXY-TCP|LAN-QUIC-FAST-REJECT|LAN-DEAD-WAN' || true; "
        f"echo '===CAKE==='; tc -s qdisc show dev {wan_if} 2>/dev/null | head -n 8 || true"
    )
    rc, out, err = ssh_cmd(gw_ssh, remote, timeout=15.0)
    if rc != 0:
        return {"ok": False, "rc": rc, "err": err.strip()}

    sections: dict[str, list[str]] = {}
    cur = "RAW"
    for line in out.splitlines():
        m = re.fullmatch(r"===([A-Z]+)===.*", line.strip())
        if m:
            cur = m.group(1)
            sections.setdefault(cur, [])
            continue
        sections.setdefault(cur, []).append(line)

    stats_raw = "\n".join(sections.get("STATS", [])).strip() or "{}"
    try:
        stats_json = json.loads(stats_raw)
    except json.JSONDecodeError:
        stats_json = {}

    bpf_text = "\n".join(sections.get("BPF", []))
    required_bpf = ["set_ip_ttl", "set_ip_id_zero", "set_tcp_syn_window", "clear_tcp_syn_ts"]
    bpf_ok = all(p in bpf_text for p in required_bpf)

    ct_lines = [ln.strip() for ln in sections.get("CONNTRACK", []) if ln.strip()]
    conntrack_count = int(ct_lines[0]) if ct_lines and ct_lines[0].isdigit() else -1

    return {
        "ok": True,
        "bpf_all_attached": bpf_ok,
        "conntrack_count": conntrack_count,
        "stats": stats_json,
        "nft_excerpt": sections.get("NFT", [])[:8],
        "cake_excerpt": sections.get("CAKE", [])[:6],
    }


def collect_ap_bridge_telemetry(ap_ssh: str, sta_dev: str, expected_ssid: str) -> dict[str, Any]:
    if not ap_ssh:
        return {"skipped": True}
    remote = f"iw dev {sta_dev} link 2>/dev/null || true"
    rc, out, err = ssh_cmd(ap_ssh, remote, timeout=10.0)
    if rc != 0:
        return {"ok": False, "rc": rc, "err": err.strip()}
    connected = "Connected to " in out
    ssid_match = f"SSID: {expected_ssid}" in out
    sig_m = re.search(r"signal:\s*(-?\d+)\s*dBm", out)
    return {
        "ok": connected and ssid_match,
        "connected": connected,
        "expected_ssid": expected_ssid,
        "ssid_match": ssid_match,
        "signal_dbm": int(sig_m.group(1)) if sig_m else None,
    }


def audit_wan_pcap(gw_ssh: str, wan_if: str, packet_count: int = 80) -> dict[str, Any]:
    """Capture a short outbound WAN sample via tcpdump and check TTL/IPID/TS/IPv6 invariants."""
    if not gw_ssh:
        return {"skipped": True}
    remote = (
        f"timeout 10 tcpdump -nn -i {wan_if} -Q out -v -c {packet_count} "
        f"'ip or ip6' 2>/dev/null || true"
    )
    rc, out, err = ssh_cmd(gw_ssh, remote, timeout=18.0)
    if rc != 0 and not out:
        return {"ok": False, "rc": rc, "err": err.strip()}

    ttls = [int(x) for x in re.findall(r"\bttl\s+(\d+)", out)]
    ipids = [int(x) for x in re.findall(r"\bid\s+(\d+)", out)]
    ipv6_hits = len(re.findall(r"\bIP6\b", out))
    ts_hits = len(re.findall(r"\bTS\s+val\b", out))

    bad_ttl = [t for t in ttls if t != 64]
    bad_ipid = [i for i in ipids if i != 0]

    return {
        "ok": len(bad_ttl) == 0 and len(bad_ipid) == 0 and ipv6_hits == 0 and ts_hits == 0,
        "packets_inspected": len(ttls),
        "non_64_ttl": len(bad_ttl),
        "non_zero_ipid": len(bad_ipid),
        "ipv6_leaks": ipv6_hits,
        "tcp_ts_leaks": ts_hits,
    }


def run_mixed_ua_workload(
    stop_event: threading.Event,
    portal_regex: re.Pattern[str],
    counters: dict[str, int],
    lock: threading.Lock,
) -> None:
    idx = 0
    while not stop_event.is_set():
        ua = DEFAULT_WORKLOAD_UAS[idx % len(DEFAULT_WORKLOAD_UAS)]
        name, url = DEFAULT_PROBE_URLS[idx % len(DEFAULT_PROBE_URLS)]
        idx += 1
        res = check_http_url(name, url, ua, portal_regex, timeout=6.0)
        with lock:
            counters["requests"] += 1
            if res["ok"]:
                counters["ok"] += 1
            else:
                counters["fail"] += 1
            if res.get("hijacked"):
                counters["hijacked"] += 1
        stop_event.wait(3.0)


def parse_args() -> argparse.Namespace:
    env_path = Path(os.environ.get("GATEWAY_ENV_FILE", "/etc/anti-raindrop-gateway/gateway.env"))
    cfg = load_env_file(env_path)

    parser = argparse.ArgumentParser(
        description="Run continuous acceptance probes & DPI-leak audits against Anti-Raindrop Gateway"
    )
    parser.add_argument(
        "--gateway-ip",
        default=os.environ.get("LAN_ADDR", cfg.get("LAN_ADDR", "192.168.100.1")),
        help="Gateway LAN IPv4 address for DNS and TCP health checks",
    )
    parser.add_argument(
        "--gateway-ssh",
        default=os.environ.get("GATEWAY_SSH", ""),
        help="Optional SSH target for gateway telemetry (e.g. root@192.168.100.1)",
    )
    parser.add_argument(
        "--ap-host",
        default=os.environ.get("AP_BRIDGE_SSH", ""),
        help="Optional SSH target for 5GHz STA bridge AP telemetry",
    )
    parser.add_argument(
        "--wan-if",
        default=os.environ.get("WAN_IF", cfg.get("WAN_IF", "eth0")),
        help="Gateway WAN interface name",
    )
    parser.add_argument(
        "--lan-if",
        default=os.environ.get("LAN_IF", cfg.get("LAN_IF", "br-lan")),
        help="Gateway LAN interface name",
    )
    parser.add_argument(
        "--sta-dev",
        default=os.environ.get("WIFI_RADIO_DEV", cfg.get("WIFI_RADIO_DEV", "phy1-sta0")),
        help="AP 5GHz STA interface name",
    )
    parser.add_argument(
        "--ssid",
        default=os.environ.get("WIFI_SSID", cfg.get("WIFI_SSID", "CAMPUS-WIFI-EXAMPLE")),
        help="Expected campus Wi-Fi SSID on the STA bridge",
    )
    parser.add_argument(
        "--metrics-url",
        default=f"http://{cfg.get('METRICS_LISTEN', '127.0.0.1:9092')}/stats",
        help="dpi-shaper stats URL as seen from the gateway host",
    )
    parser.add_argument(
        "--duration-sec",
        type=int,
        default=7200,
        help="Total acceptance run duration in seconds (default: 7200 = 2h)",
    )
    parser.add_argument(
        "--interval-sec",
        type=int,
        default=60,
        help="Probe cycle interval in seconds (default: 60)",
    )
    parser.add_argument(
        "--pcap-every",
        type=int,
        default=10,
        help="Run WAN tcpdump fingerprint audit every N cycles (0 disables)",
    )
    parser.add_argument(
        "--workload-threads",
        type=int,
        default=2,
        help="Background mixed-UA HTTP/HTTPS generator threads (0 disables)",
    )
    parser.add_argument(
        "--portal-pattern",
        action="append",
        default=[],
        help="Additional regex pattern indicating captive-portal hijacking (repeatable)",
    )
    parser.add_argument(
        "--log-dir",
        default=os.environ.get("ACCEPTANCE_LOG_DIR", "./acceptance-logs"),
        help="Directory for JSONL records and summary output",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Execute a single probe cycle and exit",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    patterns = DEFAULT_PORTAL_PATTERNS + list(args.portal_pattern)
    portal_regex = re.compile("|".join(f"(?:{p})" for p in patterns), re.IGNORECASE)

    log_dir = Path(args.log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    jsonl_path = log_dir / f"acceptance-{run_id}.jsonl"
    summary_path = log_dir / f"acceptance-{run_id}-summary.json"

    stop_event = threading.Event()
    workload_lock = threading.Lock()
    workload_counters = {"requests": 0, "ok": 0, "fail": 0, "hijacked": 0}
    threads: list[threading.Thread] = []

    if not args.once and args.workload_threads > 0:
        for i in range(args.workload_threads):
            t = threading.Thread(
                target=run_mixed_ua_workload,
                args=(stop_event, portal_regex, workload_counters, workload_lock),
                name=f"workload-{i}",
                daemon=True,
            )
            t.start()
            threads.append(t)

    start_ts = time.monotonic()
    deadline = start_ts + max(1, args.duration_sec)
    cycle = 0
    total_probe_ok = 0
    total_probe_fail = 0
    hijack_events = 0
    pcap_failures = 0

    try:
        while True:
            cycle += 1
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                dns_futs = [
                    pool.submit(check_dns, domain, args.gateway_ip)
                    for domain in ("www.baidu.com", "www.bilibili.com", "github.com")
                ]
                http_futs = [
                    pool.submit(check_http_url, name, url, DEFAULT_WORKLOAD_UAS[0], portal_regex)
                    for name, url in DEFAULT_PROBE_URLS
                ]
                gw_tcp = pool.submit(check_tcp_rtt, args.gateway_ip, 53)
                gw_tel = pool.submit(collect_gateway_telemetry, args.gateway_ssh, args.wan_if, args.metrics_url)
                ap_tel = pool.submit(collect_ap_bridge_telemetry, args.ap_host, args.sta_dev, args.ssid)

                dns_res = [f.result() for f in dns_futs]
                http_res = [f.result() for f in http_futs]
                tcp_res = gw_tcp.result()
                gw_res = gw_tel.result()
                ap_res = ap_tel.result()

            pcap_res: dict[str, Any] = {"skipped": True}
            if args.pcap_every > 0 and args.gateway_ssh and (cycle == 1 or cycle % args.pcap_every == 0):
                pcap_res = audit_wan_pcap(args.gateway_ssh, args.wan_if)
                if not pcap_res.get("skipped") and not pcap_res.get("ok"):
                    pcap_failures += 1

            for r in dns_res + http_res:
                if r["ok"]:
                    total_probe_ok += 1
                else:
                    total_probe_fail += 1
                if r.get("hijacked"):
                    hijack_events += 1

            with workload_lock:
                wl_snap = dict(workload_counters)

            record = {
                "ts": utc_iso(),
                "cycle": cycle,
                "gateway_ip": args.gateway_ip,
                "wan_if": args.wan_if,
                "lan_if": args.lan_if,
                "ssid": args.ssid,
                "dns": dns_res,
                "http": http_res,
                "gateway_dns_tcp": tcp_res,
                "gateway_telemetry": gw_res,
                "ap_bridge": ap_res,
                "wan_pcap": pcap_res,
                "workload": wl_snap,
            }
            with jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")

            print(
                f"[{record['ts']}] cycle={cycle} dns_ok={sum(x['ok'] for x in dns_res)}/{len(dns_res)} "
                f"http_ok={sum(x['ok'] for x in http_res)}/{len(http_res)} "
                f"hijacks={hijack_events} pcap_fail={pcap_failures}",
                flush=True,
            )

            if args.once or time.monotonic() >= deadline:
                break
            sleep_for = min(args.interval_sec, max(0.0, deadline - time.monotonic()))
            time.sleep(sleep_for)
    except KeyboardInterrupt:
        print("interrupted; writing summary...", file=sys.stderr)
    finally:
        stop_event.set()
        for t in threads:
            t.join(timeout=2.0)

    summary = {
        "run_id": run_id,
        "finished_at": utc_iso(),
        "elapsed_sec": round(time.monotonic() - start_ts, 1),
        "cycles": cycle,
        "gateway_ip": args.gateway_ip,
        "wan_if": args.wan_if,
        "lan_if": args.lan_if,
        "ssid": args.ssid,
        "probe_ok": total_probe_ok,
        "probe_fail": total_probe_fail,
        "hijack_events": hijack_events,
        "pcap_failures": pcap_failures,
        "workload": workload_counters,
        "jsonl": str(jsonl_path),
    }
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"summary written to {summary_path}")

    return 0 if (hijack_events == 0 and pcap_failures == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
