"""Offline IP enrichment: geolocation, ASN, reverse DNS and local blocklists."""
from __future__ import annotations

import ipaddress
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field

import maxminddb

from . import data

# Words in an ASN organization name that suggest a hosting/cloud network.
HOSTING_RE = re.compile(
    r"hosting|host|cloud|data ?cent(er|re)|datacenter|server|vps|colo|amazon|aws|google|microsoft|azure"
    r"|digitalocean|linode|akamai|ovh|hetzner|vultr|contabo|leaseweb|choopa|m247|scaleway|alibaba|tencent"
    r"|oracle|cloudflare|fastly|ionos|gcore|selectel|timeweb|psychz|quadranet|frantech|buyvm",
    re.IGNORECASE,
)


@dataclass
class IPInfo:
    ip: str
    status: str = "ok"
    note: str = ""
    country: str = ""
    country_code: str = ""
    region: str = ""
    city: str = ""
    lat: float | None = None
    lon: float | None = None
    asn: str = ""
    org: str = ""
    rdns: str = ""
    hosting: bool = False
    tor: bool = False
    lists: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def classify(ip: str) -> str | None:
    """Return a reason the IP can't be looked up publicly, or None if it can."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid IP address"
    if addr.is_loopback:
        return "loopback address"
    if addr.is_private:
        return "private address"
    if not addr.is_global:
        return "reserved address"
    return None


def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


def _name(rec: dict | None, key: str) -> str:
    try:
        return rec[key]["names"]["en"]
    except (KeyError, TypeError):
        return ""


class Enricher:
    def __init__(self, rdns: bool = True):
        self.rdns = rdns
        city, asn = data.city_db(), data.asn_db()
        self.city = maxminddb.open_database(str(city)) if city else None
        self.asn = maxminddb.open_database(str(asn)) if asn else None
        self.lists = data.load_lists()

    @property
    def ready(self) -> bool:
        return self.city is not None

    def one(self, ip: str) -> IPInfo:
        reason = classify(ip)
        if reason:
            return IPInfo(ip=ip, status="skipped", note=reason)
        info = IPInfo(ip=ip)
        if self.city:
            rec = self.city.get(ip) or {}
            info.country = _name(rec, "country")
            info.country_code = (rec.get("country") or {}).get("iso_code", "")
            subs = rec.get("subdivisions") or []
            info.region = subs[0]["names"].get("en", "") if subs else ""
            info.city = _name(rec, "city")
            loc = rec.get("location") or {}
            info.lat, info.lon = loc.get("latitude"), loc.get("longitude")
        if self.asn:
            rec = self.asn.get(ip) or {}
            num = rec.get("autonomous_system_number")
            info.asn = f"AS{num}" if num else ""
            info.org = rec.get("autonomous_system_organization", "")
            info.hosting = bool(info.org and HOSTING_RE.search(info.org))
        for name, netset in self.lists.items():
            if ip in netset:
                info.lists.append(data.label(name))
        info.tor = "Tor exit" in info.lists
        return info

    def lookup(self, ips: list[str]) -> list[IPInfo]:
        unique = list(dict.fromkeys(i.strip() for i in ips if i.strip()))
        results = [self.one(ip) for ip in unique]
        if self.rdns:
            todo = [r for r in results if r.status == "ok"]
            with ThreadPoolExecutor(max_workers=32) as pool:
                for r, name in zip(todo, pool.map(reverse_dns, [r.ip for r in todo])):
                    r.rdns = name
        return results

    def close(self) -> None:
        for db in (self.city, self.asn):
            if db:
                db.close()
