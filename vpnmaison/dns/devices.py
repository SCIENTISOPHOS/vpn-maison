"""Tous les appareils qui utilisent Pi-hole : ceux de la maison et ceux du VPN, avec leur activité."""

from __future__ import annotations

import collections
import ipaddress
import threading
import time

from ..core import VpnError
from .checks import is_mac, is_vpn
from .pihole import Pihole, seg
from .store import Store

BLOCKED = {
    "GRAVITY", "REGEX", "DENYLIST", "EXTERNAL_BLOCKED_IP", "EXTERNAL_BLOCKED_NULL", "EXTERNAL_BLOCKED_NXRA",
    "EXTERNAL_BLOCKED_EDE15", "GRAVITY_CNAME", "REGEX_CNAME", "DENYLIST_CNAME", "SPECIAL_DOMAIN",
}
LOCAL = ("127.", "::1", "::", "0.0.0.0")
CACHED = {"CACHE", "CACHE_STALE"}
FORWARDED = {"FORWARDED", "RETRIED", "RETRIED_DNSSEC", "IN_PROGRESS"}


def category(status) -> str:
    status = str(status or "").upper()
    return ("blocked" if status in BLOCKED else "cached" if status in CACHED
            else "forwarded" if status in FORWARDED else "other")


def is_self(ip: str) -> bool:
    """Le Pi lui-même, pas un appareil."""
    return ip.startswith(LOCAL[0]) or ip in LOCAL[1:]


class Devices:
    def __init__(self, pihole: Pihole, store: Store):
        self.pihole, self.store = pihole, store
        self.vpn: list[dict] | None = None      # donnés par le service du VPN ; None : pas encore reçus
        self.networks: list = []                # réseaux du VPN
        self._cache: tuple[float, list[dict]] = (0.0, [])
        self._lock = threading.Lock()

    def set_vpn(self, devices: list[dict], networks: list[str]) -> bool:
        """Appareils du VPN tels que le service les connaît. Vrai si quelque chose a changé."""
        with self._lock:
            if devices == self.vpn:
                return False
            self.vpn, self.networks = devices, [ipaddress.ip_network(n) for n in networks]
            self._cache = (0.0, [])
            return True

    def _in_vpn(self, ip: str) -> bool:
        try:
            address = ipaddress.ip_address(ip.split("%")[0])
        except ValueError:
            return False
        return any(address in n for n in self.networks)

    def all(self, fresh: bool = False) -> list[dict]:
        with self._lock:
            if fresh or time.monotonic() - self._cache[0] > 20 or not self._cache[1]:
                self._cache = (time.monotonic(), self._load())
            names = self.store.read()["names"]
            return [{**d, "alias": names.get(d["id"], ""), "name": names.get(d["id"]) or d["auto_name"]}
                    for d in self._cache[1]]

    def _load(self) -> list[dict]:
        found: dict[str, dict] = {}
        by_ip: dict[str, dict] = {}
        for v in self.vpn or []:
            item = {"id": v["id"], "mac": "", "ips": list(v["ips"]), "auto_name": v["name"], "vendor": "",
                    "first_seen": 0, "last_query": 0, "total": 0, "blocked": 0, "vpn": True}
            found[item["id"]] = item
            by_ip.update({a: item for a in item["ips"]})
        for dev in self.pihole.get("/api/network/devices?max_devices=500&max_addresses=20").get("devices", []):
            # Les adresses du VPN sont écartées ici : le service les connaît mieux que Pi-hole.
            ips = [a for a in dev.get("ips") or [] if a.get("ip") and not self._in_vpn(a["ip"])]
            addresses = [a["ip"] for a in ips]
            hw = str(dev.get("hwaddr") or "").lower()
            if not addresses or any(is_self(a) for a in addresses):
                continue
            ident = hw if is_mac(hw) else addresses[0].lower()
            host = next((a["name"] for a in ips if a.get("name")), "")
            item = {"id": ident, "mac": hw if is_mac(hw) else "", "ips": addresses,
                    "auto_name": host or dev.get("macVendor") or addresses[0], "vendor": dev.get("macVendor") or "",
                    "first_seen": dev.get("firstSeen") or 0, "last_query": dev.get("lastQuery") or 0,
                    "total": 0, "blocked": 0, "vpn": False}
            found[ident] = item
            by_ip.update({a: item for a in addresses})
        # Appareils actifs que Pi-hole n'a pas encore inscrits dans sa table réseau.
        for blocked in (False, True):
            path = f"/api/stats/top_clients?blocked={str(blocked).lower()}&count=500"
            for client in self.pihole.get(path).get("clients", []):
                ip = str(client.get("ip") or "")
                item = by_ip.get(ip)
                if not ip or is_self(ip) or (not item and self._in_vpn(ip)):
                    continue        # le Pi lui-même, ou un appareil supprimé du VPN
                if not item:
                    item = {"id": ip.lower(), "mac": "", "ips": [ip], "auto_name": client.get("name") or ip,
                            "vendor": "", "first_seen": 0, "last_query": 0, "total": 0, "blocked": 0, "vpn": False}
                    found[item["id"]] = by_ip[ip] = item
                item["blocked" if blocked else "total"] += int(client.get("count") or 0)
        return sorted(found.values(), key=lambda d: -d["total"])

    def by_ip(self) -> dict[str, dict]:
        return {ip: d for d in self.all() for ip in d["ips"]}

    def label(self, ip: str, fallback: str | None = None) -> tuple[str, str]:
        dev = self.by_ip().get(ip)
        return (dev["name"], dev["id"]) if dev else (fallback or ip or "?", (ip or "").lower())

    def find(self, ident: str) -> dict | None:
        return next((d for d in self.all() if d["id"] == ident), None)

    def rename(self, ident: str, name: str) -> None:
        if is_vpn(ident):
            raise VpnError("Un appareil du VPN se renomme avec le bouton « Modifier ».")
        with self.store.edit() as d:
            if name and len(d["names"]) >= 1000 and ident not in d["names"]:
                raise VpnError("Trop d'appareils renommés.")
            if name:
                d["names"][ident] = name
            else:
                d["names"].pop(ident, None)

    def rows(self, queries: list[dict]) -> list[dict]:
        known = self.by_ip()
        out = []
        for q in queries:
            client, reply = q.get("client") or {}, q.get("reply") or {}
            ip = client.get("ip") or ""
            dev, took = known.get(ip), reply.get("time")
            out.append({
                "id": q.get("id"), "time": q.get("time"), "domain": q.get("domain"), "type": q.get("type"),
                "device": dev["name"] if dev else client.get("name") or ip or "?",
                "device_id": dev["id"] if dev else ip.lower(), "status": q.get("status"),
                "category": category(q.get("status")), "dnssec": q.get("dnssec"),
                "ms": round(took * 1000, 1) if isinstance(took, (int, float)) and took > 0 else None,
            })
        return sorted(out, key=lambda r: r["time"] or 0, reverse=True)

    def detail(self, dev: dict) -> dict:
        raw, since = [], time.time() - 86400
        for ip in dev["ips"][:8]:
            raw += self.pihole.get(f"/api/queries?client_ip={seg(ip)}&from={since:.0f}&length=2000").get("queries", [])
        rows = self.rows(raw)
        allowed, blocked = collections.Counter(), collections.Counter()
        start = int(time.time()) // 3600 * 3600 - 23 * 3600
        hours = [{"t": start + i * 3600, "allowed": 0, "blocked": 0} for i in range(24)]
        for r in rows:
            is_blocked = r["category"] == "blocked"
            (blocked if is_blocked else allowed)[r["domain"]] += 1
            slot = int((r["time"] or 0) - start) // 3600
            if 0 <= slot < 24:
                hours[slot]["blocked" if is_blocked else "allowed"] += 1

        def top(counter):
            return [{"domain": k, "count": v} for k, v in counter.most_common(10)]
        return {"device": dev, "sample": len(rows), "hours": hours, "allowed": top(allowed),
                "blocked": top(blocked), "queries": rows[:50]}
