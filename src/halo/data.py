"""Local data files: download, locate and load. Nothing here is queried per IP."""
from __future__ import annotations

import datetime as dt
import gzip
import ipaddress
import os
import shutil
from bisect import bisect_right
from pathlib import Path

import httpx

DATA_DIR = Path(os.environ.get("HALO_DATA", Path.home() / ".halo"))

# DB-IP Lite: free, no account, CC BY 4.0 (attribution required). Updated monthly.
DBIP_URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz"
# Plain lists of addresses / networks.
LISTS = {
    "tor": "https://check.torproject.org/torbulkexitlist",
    "firehol_level1": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    "spamhaus_drop": "https://www.spamhaus.org/drop/drop.txt",
}
LIST_LABELS = {"tor": "Tor exit", "firehol_level1": "FireHOL L1", "spamhaus_drop": "Spamhaus DROP"}


def _months_back(n: int = 3):
    d = dt.date.today().replace(day=1)
    for _ in range(n):
        yield d.strftime("%Y-%m")
        d = (d - dt.timedelta(days=1)).replace(day=1)


def city_db() -> Path | None:
    """Prefer a user-supplied GeoLite2 file, fall back to DB-IP Lite."""
    for name in ("GeoLite2-City.mmdb", "dbip-city-lite.mmdb"):
        if (DATA_DIR / name).is_file():
            return DATA_DIR / name
    return None


def asn_db() -> Path | None:
    for name in ("GeoLite2-ASN.mmdb", "dbip-asn-lite.mmdb"):
        if (DATA_DIR / name).is_file():
            return DATA_DIR / name
    return None


def update(log=print, timeout: float = 120.0, force: bool = False) -> bool:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    ok = True
    with httpx.Client(timeout=timeout, follow_redirects=True, headers={"User-Agent": "halo-ip-tool"}) as client:
        for kind in ("city", "asn"):
            target = DATA_DIR / f"dbip-{kind}-lite.mmdb"
            if not force and target.is_file() and dt.date.fromtimestamp(target.stat().st_mtime).strftime("%Y-%m") == dt.date.today().strftime("%Y-%m"):
                log(f"[dim]skip[/] DB-IP {kind} lite (already this month's; use --force)")
                continue
            for month in _months_back():
                url = DBIP_URL.format(kind=kind, month=month)
                try:
                    with client.stream("GET", url) as resp:
                        if resp.status_code != 200:
                            continue
                        gz = target.with_suffix(".mmdb.gz.part")
                        with gz.open("wb") as fh:
                            for chunk in resp.iter_bytes():
                                fh.write(chunk)
                    with gzip.open(gz, "rb") as src, target.with_suffix(".part").open("wb") as dst:
                        shutil.copyfileobj(src, dst)
                    target.with_suffix(".part").replace(target)
                    gz.unlink()
                    log(f"[green]ok[/] DB-IP {kind} lite ({month})")
                    break
                except (httpx.HTTPError, OSError, EOFError) as exc:
                    log(f"[yellow]retry[/] DB-IP {kind} {month}: {exc}")
            else:
                log(f"[red]failed[/] DB-IP {kind} lite")
                ok = False
        for name, url in LISTS.items():
            try:
                resp = client.get(url)
                resp.raise_for_status()
                (DATA_DIR / f"{name}.txt").write_text(resp.text, encoding="utf-8")
                log(f"[green]ok[/] {LIST_LABELS[name]} list")
            except httpx.HTTPError as exc:
                log(f"[red]failed[/] {LIST_LABELS[name]}: {exc}")
                ok = False
    return ok


class NetSet:
    """Fast membership test for a list of IPs/CIDRs (merged ranges + bisect)."""

    def __init__(self, entries: list[str]):
        ranges: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
        for e in entries:
            try:
                net = ipaddress.ip_network(e, strict=False)
            except ValueError:
                continue
            ranges[net.version].append((int(net.network_address), int(net.broadcast_address)))
        self._starts, self._ends = {}, {}
        for v, rs in ranges.items():
            rs.sort()
            merged: list[list[int]] = []
            for s, e in rs:
                if merged and s <= merged[-1][1] + 1:
                    merged[-1][1] = max(merged[-1][1], e)
                else:
                    merged.append([s, e])
            self._starts[v] = [m[0] for m in merged]
            self._ends[v] = [m[1] for m in merged]
        self.size = sum(len(r) for r in ranges.values())

    def __contains__(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        starts = self._starts[addr.version]
        i = bisect_right(starts, int(addr)) - 1
        return i >= 0 and int(addr) <= self._ends[addr.version][i]


def _read_list(path: Path) -> list[str]:
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.split(";")[0].split("#")[0].strip()
        if line:
            out.append(line.split()[0])
    return out


def load_lists() -> dict[str, NetSet]:
    sets = {}
    for name in LISTS:
        p = DATA_DIR / f"{name}.txt"
        if p.is_file():
            sets[name] = NetSet(_read_list(p))
    custom = DATA_DIR / "blocklists"
    if custom.is_dir():
        for p in sorted(custom.glob("*.txt")) + sorted(custom.glob("*.netset")):
            sets[f"custom:{p.stem}"] = NetSet(_read_list(p))
    return sets


def label(name: str) -> str:
    return LIST_LABELS.get(name, name.removeprefix("custom:"))
