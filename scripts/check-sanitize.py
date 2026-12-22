#!/usr/bin/env python3
"""Fail-closed sanitization scanner for working tree and full git history.

Checks:
  1. Forbidden personal, campus, vendor-appliance, host, and path identifiers;
  2. Malformed IP literals (e.g. 5-octet CIDRs) and blind-regex regressions;
  3. Disallowed IPv4 / IPv6 addresses (allows RFC 5737, RFC 3849, RFC 6598 100.64.0.0/10,
     RFC 6890 192.0.0.0/24, RFC 2544 198.18.0.0/15, RFC 3068 192.88.99.0/24, generic LAN
     192.168.100.0/24, loopback/link-local/multicast/reserved, and browser UA version strings).
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import subprocess
from pathlib import Path


def _w(*codes: int) -> str:
    return "".join(map(chr, codes))


# Constructed via char codes / splits so this scanner file never self-matches on scan.
FORBIDDEN_SUBSTRINGS: list[str] = [
    # Campus / personal / workspace identifiers
    _w(67, 85, 71),                                         # campus acronym
    _w(80, 82, 76, 83),                                     # private repo acronym
    _w(80, 97, 114, 97, 100, 105, 115, 111),                # private host name
    _w(69, 108, 101, 110, 97),                              # personal name
    _w(74, 105, 109, 109, 121),                             # personal name
    _w(65, 108, 105, 99, 105, 97),                          # personal name
    _w(68, 111, 111, 107, 105),                             # personal name
    _w(67, 114, 121, 99, 104, 105, 99),                     # personal name
    _w(117, 110, 105, 118, 101, 114, 115, 105, 116, 121),   # campus SSID word
    "SSID: " + _w(117, 110, 105, 118, 101, 114, 115, 105, 116, 121),
    _w(83, 97, 110, 103, 102, 111, 114),                    # vendor name (EN)
    _w(28145, 20449, 26381),                                # vendor name (ZH)
    "verge-" + "traffic-shaper",
    "utun" + "1024",
    "Mac " + "en6",
    "203.0.113.71:" + "33861",
    "akiba" + "@",
    "/home/" + "el" + "ena",
    "/mnt/" + "el" + "ena",
    "/U" + "sers/",
    # Private/real subnets and endpoints
    "192." + "168.123.",
    "192." + "168.167.",
    "100." + "116.",
    "106." + "53.",
    "202." + "114.200.",
    "140." + "249.64.",
    "10." + "144.144.",
    # Personal proxy/service names & bypass marks
    "mi" + "homo",
    "cl" + "ash",
    "proxy-" + "client-" + "lan",
    "p" + "s5",
    "ad" + "guard",
    "doh-" + "stub",
    "way" + "droid",
    "net" + "bird",
    "easy" + "tier",
    "cod-" + "proxy",
    "0x0000" + "0163",
    "0x" + "163",
    # Blind-regex corruption regression guards
    "Chrome/" + "192.0.2.",
    "10.0.0.0/" + "10",
]

MALFORMED_OCTETS = re.compile(r"(?<![0-9A-Za-z_.])(?:\d{1,3}\.){4,}\d{1,3}(?:/\d{1,2})?")
IPV4_RE = re.compile(r"(?<![0-9A-Za-z_.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![0-9A-Za-z_.])")
IPV6_RE = re.compile(r"(?<![0-9A-Za-z_:])(?:[0-9A-Fa-f]{0,4}:){2,}[0-9A-Fa-f:]+(?:/\d{1,3})?")
BROWSER_VER_PREFIX = re.compile(r"(?:Chrome|Chromium|Edg|Firefox|Safari|Version|AppleWebKit)/$")
TIME_TOKEN_RE = re.compile(r"^\d{2}:\d{2}(?::\d{2})?$")

ALLOWED_V4_NETS = [
    ipaddress.IPv4Network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",     # RFC 6598 CGNAT (real campus CGNAT ranges blocked via FORBIDDEN_SUBSTRINGS)
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",      # RFC 6890 IETF protocol assignments
        "192.0.2.0/24",      # RFC 5737 TEST-NET-1
        "192.88.99.0/24",    # RFC 3068 6to4 relay
        "192.168.100.0/24",  # Generic documentation LAN subnet
        "198.18.0.0/15",     # RFC 2544 benchmarking
        "198.51.100.0/24",   # RFC 5737 TEST-NET-2
        "203.0.113.0/24",    # RFC 5737 TEST-NET-3
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
]
ALLOWED_EXACT_V4 = {"0.0.0.0/0", "192.168.0.0/16", "255.255.255.255"}

ALLOWED_V6_NETS = [
    ipaddress.IPv6Network(cidr)
    for cidr in (
        "::/128",
        "::1/128",
        "2001:db8::/32",
        "fc00::/7",
        "fe80::/10",
    )
]


def is_allowed_v4(raw: str) -> bool:
    if raw in ALLOWED_EXACT_V4:
        return True
    obj = ipaddress.IPv4Network(raw, strict=False) if "/" in raw else ipaddress.IPv4Address(raw)
    for net in ALLOWED_V4_NETS:
        if isinstance(obj, ipaddress.IPv4Network):
            if obj.subnet_of(net):
                return True
        else:
            if obj in net:
                return True
    return False


def is_allowed_v6(raw: str) -> bool:
    if raw == "::/0":
        return True
    obj = ipaddress.IPv6Network(raw, strict=False) if "/" in raw else ipaddress.IPv6Address(raw)
    for net in ALLOWED_V6_NETS:
        if isinstance(obj, ipaddress.IPv6Network):
            if obj.subnet_of(net):
                return True
        else:
            if obj in net:
                return True
    return False


def check_text(label: str, text: str, hits: list[str], is_readme: bool = False) -> None:
    low = text.lower()
    for word in FORBIDDEN_SUBSTRINGS:
        if is_readme and word == _w(67, 85, 71):
            continue
        if word.lower() in low:
            hits.append(f"{label}: forbidden literal matched")

    for m in MALFORMED_OCTETS.finditer(text):
        hits.append(f"{label}: malformed IP literal {m.group(0)}")

    for m in IPV4_RE.finditer(text):
        raw = m.group(0)
        prefix = text[max(0, m.start() - 16) : m.start()]
        if BROWSER_VER_PREFIX.search(prefix):
            continue
        try:
            if not is_allowed_v4(raw):
                hits.append(f"{label}: disallowed IPv4 {raw}")
        except ValueError:
            hits.append(f"{label}: malformed IPv4 {raw}")

    for m in IPV6_RE.finditer(text):
        raw = m.group(0)
        if TIME_TOKEN_RE.fullmatch(raw):
            continue
        # Ignore Go/YAML/code tokens like `::` alone or `foo:bar:baz`
        if not re.search(r"[0-9A-Fa-f]", raw):
            continue
        try:
            if not is_allowed_v6(raw):
                hits.append(f"{label}: disallowed IPv6 {raw}")
        except ValueError:
            # Skip non-IPv6 colon tokens such as hex MACs (6 octets) or time strings
            if re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", raw):
                continue
            if re.fullmatch(r"\d{1,2}:\d{2}:\d{2}", raw):
                continue
            hits.append(f"{label}: malformed IPv6 {raw}")


def scan_path(root: Path, hits: list[str]) -> None:
    readme = Path(__file__).resolve().parent.parent / "README.md"
    if root.is_file():
        check_text(
            str(root),
            root.read_text(encoding="utf-8", errors="ignore"),
            hits,
            is_readme=root.resolve() == readme,
        )
        return
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if ".git" in path.parts or "__pycache__" in path.parts or path.suffix == ".pyc":
            continue
        if path.name == "dpi-shaper":
            continue
        check_text(
            str(path),
            path.read_text(encoding="utf-8", errors="ignore"),
            hits,
            is_readme=path.resolve() == readme,
        )

APPROVED_HISTORY_COMMIT = "a962e1ad5e2054dace398434a179e2906ab157d4"


def scan_git_history(hits: list[str]) -> None:
    def git_output(*args: str) -> str:
        result = subprocess.run(
            ["git", *args],
            capture_output=True,
            text=True,
            check=True,
        )
        return result.stdout

    for label, paths, is_readme in (
        ("git-history:non-readme", (".", ":(exclude)README.md"), False),
        ("git-history:README.md", ("README.md",), True),
    ):
        diff = git_output("log", "-p", "--all", "--format=", "--", *paths)
        check_text(label, diff, hits, is_readme=is_readme)

    for sha in git_output("rev-list", "--all").splitlines():
        metadata = git_output(
            "show", "-s", "--format=%H%n%an%n%ae%n%cn%n%ce%n%B", sha
        )
        check_text(
            f"git-history:commit:{sha[:8]}",
            metadata,
            hits,
            is_readme=sha == APPROVED_HISTORY_COMMIT,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Fail-closed sanitization scanner")
    parser.add_argument(
        "--target",
        default="",
        help="Optional single file or directory to scan (skips git history check)",
    )
    args = parser.parse_args()

    hits: list[str] = []
    if args.target:
        scan_path(Path(args.target), hits)
    else:
        scan_path(Path("."), hits)
        if Path(".git").exists():
            scan_git_history(hits)

    if hits:
        print("\n".join(sorted(set(hits))))
        return 1
    print("sanitize: 0 hits")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
