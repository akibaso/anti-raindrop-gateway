#!/usr/bin/env python3
"""Emergency rollback helper for Anti-Raindrop Gateway.

Flushes custom TPROXY policy rules (pref 91/92, table 142), removes the `inet router`
nftables table, clears WAN/ifb0 CAKE qdiscs, and stops gateway systemd units so the
host can be cleanly restored to default networking.
"""
from __future__ import annotations

import argparse
import os
import shlex
import subprocess
from pathlib import Path


def load_env_file(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if not path.is_file():
        return env
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def run(cmd: list[str], dry_run: bool) -> None:
    printable = " ".join(shlex.quote(c) for c in cmd)
    if dry_run:
        print(f"[dry-run] {printable}")
        return
    print(f"[exec] {printable}")
    subprocess.run(cmd, check=False)


def main() -> int:
    parser = argparse.ArgumentParser(description="Rollback Anti-Raindrop Gateway runtime state")
    parser.add_argument(
        "--env-file",
        default=os.environ.get("GATEWAY_ENV_FILE", "/etc/anti-raindrop-gateway/gateway.env"),
        help="Path to gateway.env (default: /etc/anti-raindrop-gateway/gateway.env)",
    )
    parser.add_argument("--wan-if", default="", help="Override WAN interface name")
    parser.add_argument("--nft-table", default="router", help="nftables inet table name to remove")
    parser.add_argument("--dry-run", action="store_true", help="Print rollback commands without executing")
    args = parser.parse_args()

    cfg = load_env_file(Path(args.env_file))
    wan_if = args.wan_if or cfg.get("WAN_IF", "eth0")

    steps: list[list[str]] = [
        ["systemctl", "stop", "dpi-shaper", "ua3f", "ingress-cake"],
        ["nft", "delete", "table", "inet", args.nft_table],
        ["ip", "rule", "del", "pref", "91"],
        ["ip", "rule", "del", "pref", "92"],
        ["ip", "route", "flush", "table", "142"],
        ["tc", "qdisc", "del", "dev", wan_if, "root"],
        ["tc", "qdisc", "del", "dev", wan_if, "ingress"],
        ["tc", "qdisc", "del", "dev", "ifb0", "root"],
        ["ip", "link", "set", "dev", "ifb0", "down"],
        ["ethtool", "-K", wan_if, "tso", "on", "gso", "on", "gro", "on"],
        ["sysctl", "-wq", "net.ipv4.tcp_timestamps=1"],
        ["sysctl", "-wq", "net.ipv4.ip_no_pmtu_disc=0"],
    ]

    for cmd in steps:
        run(cmd, args.dry_run)

    print("rollback complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
