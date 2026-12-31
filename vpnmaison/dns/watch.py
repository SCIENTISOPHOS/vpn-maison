"""
Surveillance des requêtes DNS : domaines surveillés, blocages en série, nouvel
appareil dans la maison, panne du DNS.

Ce module n'envoie rien : il range ses alertes dans « pending », et le service
vient les chercher. Il n'y a donc qu'un seul journal et un seul réglage d'envoi.
"""

from __future__ import annotations

import collections
import secrets
import socket
import struct
import threading
import time

from .checks import is_mac
from .devices import Devices, category, is_self
from .pihole import Pihole
from .store import Store

SETTLE = 180         # un appareil sans adresse MAC : on attend que Pi-hole la trouve
MAX_BLOCKED = 10000  # blocages gardés en mémoire par appareil
SAVE_EVERY = 600     # position dans le journal de Pi-hole : peu d'écritures sur la carte SD


def dns_probe(server: tuple[str, int], name: str = "example.org", timeout: float = 4) -> float:
    """Pose une vraie question DNS. Renvoie le délai en ms, ou lève une erreur."""
    ident = secrets.token_bytes(2)
    question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\x01\0\x01"
    family = socket.AF_INET6 if ":" in server[0] else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect(server)
        start = time.perf_counter()
        sock.send(ident + b"\x01\0\0\x01\0\0\0\0\0\0" + question)
        while True:
            answer = sock.recv(4096)
            if answer[:2] == ident and len(answer) >= 12:
                break
    if answer[3] & 15 or struct.unpack(">H", answer[6:8])[0] == 0:
        raise RuntimeError("réponse DNS en erreur")
    return round((time.perf_counter() - start) * 1000, 1)


class Watch:
    MAX_PAGES = 5

    def __init__(self, pihole: Pihole, store: Store, devices: Devices):
        self.pihole, self.store, self.devices = pihole, store, devices
        self.settings: dict | None = None       # reçus du service (threshold, window, cooldown, watch)
        self.pending: collections.deque = collections.deque(maxlen=100)
        self.blocked: dict[str, collections.deque] = collections.defaultdict(
            lambda: collections.deque(maxlen=MAX_BLOCKED))
        self.unsure: dict[str, float] = {}
        self.mark = dict(store.read()["watcher"])
        self.saved = 0.0
        self.lock = threading.RLock()
        self.error: str | None = None

    def report(self, key: str, kind: str, text: str, device: str = "", cooldown: float | None = None) -> bool:
        """Range une alerte, sauf si la même (même clé) est partie il y a peu."""
        now = time.time()
        wait = cooldown if cooldown is not None else (self.settings or {}).get("cooldown", 60) * 60
        with self.lock:
            if now - self.store.read()["last_sent"].get(key, 0) < wait:
                return False
            with self.store.edit() as d:
                d["last_sent"] = {k: v for k, v in d["last_sent"].items() if now - v < 2 * 86400}
                d["last_sent"][key] = now
                if kind != "report":
                    d["recent"] = [r for r in d["recent"] if now - r[0] < 8 * 86400][-499:] + [[now, kind]]
            self.pending.append({"t": int(now), "kind": kind, "text": text, "device": device})
        return True

    def drain(self) -> list[dict]:
        with self.lock:
            out = list(self.pending)
            self.pending.clear()
        return out

    # --- Requêtes ------------------------------------------------------------
    def poll(self) -> None:
        """Toutes les 20 s, dès que le service a envoyé ses réglages."""
        if self.settings is None or self.devices.vpn is None:
            return
        try:
            self._poll()
            self.error = None
        except Exception as err:  # noqa: BLE001 - la surveillance doit continuer
            self.error = str(err)

    def _save(self, now: float) -> None:
        with self.store.edit() as d:
            d["watcher"] = dict(self.mark)
        self.saved = now

    def _poll(self) -> None:
        now = time.time()
        if not self.mark["ready"]:      # premier démarrage : on apprend l'état actuel sans rien signaler
            known = [d["id"] for d in self.devices.all(fresh=True)]
            latest = self.pihole.get("/api/queries?length=1").get("queries", [])
            self.mark = {"ready": True, "last_id": max([q.get("id") or 0 for q in latest], default=0),
                         "last_time": now, "known": known}
            return self._save(now)
        since = max(self.mark["last_time"] - 5, now - 900)
        rows, start = [], 0
        for _ in range(self.MAX_PAGES):
            page = self.pihole.get(f"/api/queries?from={since:.3f}&length=1000&start={start}").get("queries", [])
            rows += page
            if len(page) < 1000:
                break
            start += 1000
        last_id = self.mark["last_id"]
        top = max([q.get("id") or 0 for q in rows], default=last_id)
        if rows and top < last_id:      # Pi-hole réinitialisé : ses numéros repartent plus bas
            last_id = 0
        fresh = sorted((q for q in rows if (q.get("id") or 0) > last_id), key=lambda q: q.get("id") or 0)
        self.newcomers(self.devices.all(), now)
        self.process(self.devices.rows(fresh)[::-1], now)
        self.mark["last_id"] = top if fresh else last_id
        self.mark["last_time"] = max([q.get("time") or 0 for q in fresh], default=self.mark["last_time"])
        if now - self.saved > SAVE_EVERY:
            self._save(now)

    def newcomers(self, devices: list[dict], now: float) -> None:
        known, added = set(self.mark["known"]), False
        for d in devices:
            if d["id"] in known or d["vpn"]:       # un ajout au VPN est déjà dans le journal
                continue
            if not is_mac(d["id"]) and now - self.unsure.setdefault(d["id"], now) < SETTLE:
                continue
            self.unsure.pop(d["id"], None)
            self.mark["known"] = (self.mark["known"] + [d["id"]])[-2000:]
            added = True
            self.report(f"new|{d['id']}", "home", f"Nouvel appareil dans la maison : {d['name']}", d["id"], 0)
        if len(self.unsure) > 500:
            self.unsure.clear()
        if added:
            self._save(now)

    def process(self, rows: list[dict], now: float) -> None:
        s = self.settings
        watched = set(s["watch"])
        for r in rows:
            ident, name, domain = r["device_id"], r["device"], (r["domain"] or "").lower().rstrip(".")
            if not ident or is_self(ident):
                continue
            parts = domain.split(".")
            hit = next((".".join(parts[i:]) for i in range(len(parts)) if ".".join(parts[i:]) in watched), None)
            if hit:
                state = "bloqué" if category(r["status"]) == "blocked" else "autorisé"
                self.report(f"watch|{ident}|{hit}", "watch", f"{name} a demandé {domain} ({state})", ident)
            if r["category"] == "blocked":
                self.blocked[ident].append((r["time"] or now, domain, name))
        for ident, items in list(self.blocked.items()):
            while items and now - items[0][0] > s["window"] * 60:
                items.popleft()
            if not items:
                del self.blocked[ident]
            elif s["threshold"] and len(items) >= s["threshold"]:
                top = ", ".join(f"{d} ({n})" for d, n in collections.Counter(i[1] for i in items).most_common(3))
                self.report(f"blocks|{ident}", "blocks", f"{items[-1][2]} : {len(items)} requêtes bloquées en "
                            f"{s['window']} min, surtout {top}", ident)


class Health:
    """Vérifie chaque minute que les noms de domaine sont bien résolus."""

    def __init__(self, watch: Watch, unbound, dns: tuple[str, int], dot=None):
        self.watch, self.unbound, self.dns, self.dot = watch, unbound, dns, dot
        self.failures: collections.Counter = collections.Counter()
        self.last: dict = {}

    def check(self) -> dict:
        try:
            dns = {"ok": True, "ms": dns_probe(self.dns)}
        except Exception as err:  # noqa: BLE001 - affiché dans l'interface
            dns = {"ok": False, "error": str(err) or "aucune réponse"}
        self.last = {"dns": dns, "unbound": self.unbound.stats() if self.unbound else None,
                     "dot": self.dot.describe() if self.dot else None}
        return self.last

    def tick(self) -> None:
        state = self.check()
        names = {"dns": "La résolution DNS", "unbound": "Unbound", "dot": "Le DNS chiffré"}
        for key, name in names.items():
            if not state[key] or state[key]["ok"]:
                self.failures.pop(key, None)
                continue
            self.failures[key] += 1
            if self.failures[key] == 3:     # trois minutes de suite : pas une simple coupure
                self.watch.report(f"health|{key}", "service", f"{name} ne répond plus : {state[key].get('error')}")

    def describe(self) -> dict:
        return self.last or self.check()
