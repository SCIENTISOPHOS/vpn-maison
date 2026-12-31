"""
Mode démo : la vraie application, avec un faux Raspberry Pi. Rien n'est
modifié sur ta machine.   python -m vpnmaison.demo   puis http://localhost:8090
"""

import argparse
import base64
import math
import os
import random
import secrets
import tempfile
import threading
import time
from pathlib import Path

from . import auth
from .alerts import Alerts
from .core import Config
from .dns.engine import Engine
from .dns.fake import DEVICES, FakePihole, FakeUnbound
from .service import EVERY, HISTORY, Service
from .web import make_server

PASSWORD = "demo-maison-2026"
FAKE_CA = "-----BEGIN CERTIFICATE-----\nZGVtbw==\n-----END CERTIFICATE-----\n"


class FakeSystem:
    """Répond comme le Pi : mêmes méthodes que System."""

    def __init__(self, cfg):
        self.cfg, self.peers, self.boot, self.nft, self.fail = cfg, {}, time.time(), "", None

    def _key(self):
        return base64.b64encode(secrets.token_bytes(32)).decode()

    def genkey(self):
        k = self._key()
        return k, self.pubkey(k)

    def pubkey(self, priv):
        import hashlib
        return base64.b64encode(hashlib.sha256(priv.encode()).digest()).decode()

    genpsk = _key

    def interface_up(self):
        return True

    def apply_nft(self, text):
        if self.fail:
            raise self.fail
        self.nft = text

    def apply_wg(self, text):
        now = time.time()
        pubs = [line.split(" = ")[1] for line in text.splitlines() if line.startswith("PublicKey")]
        self.peers = {p: self.peers.get(p) or {"ep": "", "hs": 0, "rx": 0, "tx": 0, "base": 0} for p in pubs}
        self.t = now

    def connect(self, pub, ep, base, rx=0, tx=0):
        self.peers[pub] = {"ep": ep, "hs": int(time.time()) - 20, "rx": rx, "tx": tx, "base": base}

    def dump(self):
        now, out = time.time(), {}
        for pub, p in self.peers.items():
            if p["base"]:
                wave = 1 + 0.6 * math.sin(now / 40 + len(out))
                p["tx"] += int(p["base"] * wave * random.uniform(.6, 1.4) * EVERY)
                p["rx"] += int(p["base"] * .15 * random.uniform(.5, 1.5) * EVERY)
                if now - p["hs"] > 120:
                    p["hs"] = int(now)
            out[pub] = (p["ep"], p["hs"], p["rx"], p["tx"])
        return out

    def lan6_prefixes(self):
        return ["2001:db8:1::/64"]

    def reload_pihole(self):
        pass

    def service_states(self):
        return {"wireguard": True, "web": True, "https": True, "filter": True, "pihole": True, "unbound": True}

    def health(self):
        return {"host": "raspberrypi", "temp": round(52 + 4 * math.sin(time.time() / 90), 1), "load": 0.24, "cores": 4,
                "mem_used": 1_320_000_000, "mem_total": 8_200_000_000, "disk_used": 11_400_000_000,
                "disk_total": 62_000_000_000, "cert_days": 742, "uptime": 263_000 + int(time.time() - self.boot)}

    def now(self):
        return time.time()


class FakeDot:
    def start(self):
        pass

    def describe(self):
        return {"ok": True, "error": None, "port": 853, "clients": [DEVICES[1][1]], "answered": 1843}


def fake_filter(folder):
    """Le vrai moteur de filtrage, devant un faux Pi-hole."""
    pihole = FakePihole()
    engine = Engine(pihole_url=pihole.start(), password=pihole.password, dns=("127.0.0.1", pihole.start_dns()),
                    state=folder, unbound=FakeUnbound(), hostname="raspberrypi.local", address="192.168.1.20", ca_pem=FAKE_CA)
    engine.dot = engine.health.dot = FakeDot()
    return pihole, engine


def fill_filter(service, pihole, engine):
    now = time.time()
    vpn = [d for d in service.state["devices"] if service.live.get(d["id"], {}).get("online")]
    pihole.add_vpn([(service.cfg.ip4(d["host"]), d["name"]) for d in vpn], now)
    service.dns_poll()
    tablet, sam, tv = (DEVICES[i][0] for i in (5, 2, 3))
    engine.devices.rename(tablet, "Tablette de Lou")
    engine.devices.rename(sam, "Téléphone de Sam")
    engine.family.save({"name": "Coucher de Lou", "devices": [tablet], "categories": ["internet"],
                        "schedule": {"days": [0, 1, 2, 3, 6], "start": "21:00", "end": "07:00"}})
    engine.family.save({"name": "Contenu adulte", "devices": [tablet, sam, "vpn-" + vpn[-1]["id"]],
                        "categories": ["adult", "gambling"]})
    engine.call({"action": "domain", "args": {"type": "allow", "domain": "s.youtube.com"}})
    engine.call({"action": "domain", "args": {"type": "deny", "domain": "tracking.miui.com"}})
    engine.reports.build()
    for ago, kind, text, device in (
            (90000, "info", "Nouvel appareil dans la maison : Hewlett Packard", DEVICES[6][0]),
            (1500, "alert", "tv-samsung : 63 requêtes bloquées en 10 min, surtout samsungads.com (41)", tv)):
        service.events.append({"t": int(now - ago), "kind": kind, "text": text, "device": device})
    rows = sorted(service.events, key=lambda e: -e["t"])
    service.events.clear()
    service.events.extend(rows)


def build(folder, fill=True, dns=None):
    """dns : le moteur de filtrage (facultatif)"""
    folder = Path(folder)
    cfg = Config(subnet6="fd3a:4f12:9bc0::", endpoint="mamaison.duckdns.org", lan4="192.168.1.0/24",
                 lan_ip="192.168.1.20", home_ipv6=True, pihole=True, unbound=True)
    system = FakeSystem(cfg)
    (folder / "server.key").write_text(system._key())
    paths = {"state": folder / "state.json", "key": folder / "server.key", "conf": folder / "wg0.conf",
             "nft": folder / "vpn.nft", "hosts": folder / "hosts"}
    service = Service(cfg, system, paths, log=lambda m: None, dns=dns,
                      alerts=Alerts(lambda: service.state["alerts"], send=lambda *a: None, log=lambda m: None))
    service.state["auth"]["password"] = auth.hash_password(PASSWORD)
    if not fill:
        service.apply()
        return service

    def add(name, hours=None, **rights):
        base = {"internet": True, "lan": "all", "targets": [], "peers": False, "admin": False}
        res = service.call({"action": "device_add", "args": {"name": name, "hours": hours, "rights": {**base, **rights}}}, root=True)
        assert res["ok"], res
        return next(d for d in service.state["devices"] if d["id"] == res["device"])
    now = int(time.time())
    phone = add("Téléphone de Camille", admin=True)
    laptop = add("PC portable")
    tablet = add("Tablette du salon", lan="some", targets=["192.168.1.30", "192.168.1.40:8096"])
    guest = add("Invité : Karim".replace(" :", ""), hours=52, lan="none")
    old = add("Ancien téléphone")
    system.connect(phone["pub"], "203.0.113.200:41822", 240_000, 48_000_000, 913_000_000)
    system.connect(laptop["pub"], "[2001:db8:4b::17]:51413", 610_000, 210_000_000, 3_120_000_000)
    system.connect(guest["pub"], "198.51.100.23:38110", 35_000, 4_000_000, 61_000_000)
    tablet["last_seen"], old["last_seen"] = now - 5 * 3600, now - 41 * 86400
    old["paused"] = True
    service.save()
    service.apply()
    service.tick()
    service.prev.clear()      # pas de faux pic de débit à la mesure suivante
    service.history.clear()
    for i in range(HISTORY):
        wave = 1 + .5 * math.sin(i / 23) + .25 * math.sin(i / 7)
        burst = 4 if 140 < i < 172 else 1
        service.history.append([now - (HISTORY - i) * EVERY, int(random.gauss(1.2e5 * wave, 2e4)),
                                int(random.gauss(8.5e5 * wave * burst, 9e4))])
    for d, base in ((phone, 2.8e5), (laptop, 6.5e5), (guest, 4e4)):
        service.sparks[d["id"]] = [max(0, int(random.gauss(base * (1 + .6 * math.sin(i / 4 + base)), base / 6))) if d is not phone or i > 23 else 0
                                   for i in range(60)]
    service.events.clear()
    for i in range(288):
        service.day.append([now - (288 - i) * 300, round(51 + 5 * math.sin(i / 46 + 4) + random.uniform(-.7, .7), 1),
                            round(16 + 3 * math.sin(i / 30) + random.uniform(-.5, .5))])
    for ago, kind, text in ((5200, "info", "Service démarré"), (2900, "up", "« PC portable » s'est connecté"),
                            (1900, "alert", "Échec de connexion à l'interface depuis 192.168.1.52"),
                            (1100, "up", "« Téléphone de Camille » s'est connecté"),
                            (420, "info", "« Téléphone de Camille » a changé de réseau")):
        service.events.appendleft({"t": now - ago, "kind": kind, "text": text, "device": ""})
    return service


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8090)
    ap.add_argument("--vide", action="store_true", help="démarre sans aucun appareil")
    a = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="vpn-demo-") as folder:
        pihole, engine = fake_filter(folder)
        service = build(folder, not a.vide, engine)
        if not a.vide:
            fill_filter(service, pihole, engine)
        engine.start()
        for loop in (service.loop, service.dns_loop):
            threading.Thread(target=loop, daemon=True).start()
        server = make_server(service, Path(__file__).resolve().parent.parent, a.port, secure=False)
        print(f"Démo : http://localhost:{a.port}   mot de passe : {PASSWORD}   (Ctrl+C pour arrêter)", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            os._exit(0)


if __name__ == "__main__":
    main()
