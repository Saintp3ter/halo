"""Pull IP addresses out of log files and count them."""
from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# Candidate IPv6 tokens: hex groups with at least two colons; validated afterwards.
IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f.]{0,15}(?![\w:])")

# Lines that mean a failed login or an attack attempt (SSH, PAM, web auth, etc.).
FAIL_RE = re.compile(
    r"failed password|invalid user|authentication failure|failed publickey"
    r"|did not receive identification|connection closed by authenticating user"
    r"|maximum authentication attempts|\" (?:401|403) ",
    re.IGNORECASE,
)


@dataclass
class LogStats:
    hits: Counter = field(default_factory=Counter)
    failures: Counter = field(default_factory=Counter)
    lines: int = 0
    skipped_private: int = 0


def _normalize(token: str) -> str | None:
    try:
        addr = ipaddress.ip_address(token)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return str(addr)


def extract_ips(line: str) -> list[str]:
    found = []
    for m in IPV4_RE.findall(line):
        ip = _normalize(m)
        if ip:
            found.append(ip)
    for m in IPV6_RE.findall(line):
        ip = _normalize(m)
        if ip and ip not in found:
            found.append(ip)
    return found


def is_public(ip: str) -> bool:
    return ipaddress.ip_address(ip).is_global


def parse_log(path: Path, include_private: bool = False) -> LogStats:
    stats = LogStats()
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            stats.lines += 1
            ips = extract_ips(line)
            if not ips:
                continue
            failed = bool(FAIL_RE.search(line))
            for ip in set(ips):
                if not include_private and not is_public(ip):
                    stats.skipped_private += 1
                    continue
                stats.hits[ip] += 1
                if failed:
                    stats.failures[ip] += 1
    return stats
