"""
Le moteur du filtrage : le seul programme qui parle à Pi-hole et à Unbound.

Il tourne sous l'utilisateur « vpndns », sans aucun droit sur le VPN, et ne
répond qu'au service (vpn-service), par une socket locale. La connexion, les
mots de passe et le journal ne le concernent pas : le service s'en charge avant
de lui transmettre une demande.
"""

from __future__ import annotations

import base64
import ipaddress
import os
import plistlib
import re
import signal
import ssl
import sys
import threading
import time
import uuid
from pathlib import Path

from ..core import VpnError
from . import checks
from .devices import Devices
from .dot import DotServer
from .family import TAG, Family, domains_regex
from .pihole import Pihole, PiholeError, seg
from .points import Points
from .reports import Reports
from .store import Store
from .unbound import Unbound
from .watch import Health, Watch

STATE = {
    "names": {}, "rules": [], "recent": [], "last_sent": {}, "reports": [], "report_week": "",
    "watcher": {"ready": False, "last_id": 0, "last_time": 0, "known": []},
}
_SIMPLE = re.compile(r"\(\^\|\\\.\)\(([a-z0-9_.\\-]+)\)\$")


def log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


class Gravity:
    """Mise à jour des listes de blocage : une seule à la fois, en arrière-plan."""

    def __init__(self, pihole: Pihole):
        self.pihole, self.lock = pihole, threading.Lock()
        self.state = {"running": False, "finished": None, "error": None}

    def start(self) -> None:
        with self.lock:
            if self.state["running"]:
                return
            self.state = {"running": True, "finished": None, "error": None}
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        error = None
        try:
            self.pihole.raw("POST", "/api/action/gravity", timeout=900)
        except PiholeError as err:
            error = str(err)
        self.state = {"running": False, "finished": int(time.time()), "error": error}


def mobileconfig(hostname: str, address: str, ssid: str, ca_pem: str) -> bytes:
    """Profil iPhone / iPad / Mac : DNS chiffré, seulement sur le Wi-Fi de la maison."""
    def payload(kind: str, name: str, **extra) -> dict:
        ident = str(uuid.uuid4())
        return {"PayloadType": kind, "PayloadVersion": 1, "PayloadIdentifier": f"vpn-maison.{ident}",
                "PayloadUUID": ident, "PayloadDisplayName": name, **extra}

    rules = [{"Action": "Connect", "InterfaceTypeMatch": "WiFi", "SSIDMatch": [ssid]}, {"Action": "Disconnect"}]
    return plistlib.dumps(payload("Configuration", "VPN Maison : DNS chiffré", PayloadContent=[
        payload("com.apple.security.root", "Autorité VPN Maison", PayloadContent=ssl.PEM_cert_to_DER_cert(ca_pem)),
        payload("com.apple.dnsSettings.managed", "DNS chiffré de la maison", OnDemandRules=rules, DNSSettings={
            "DNSProtocol": "TLS", "ServerName": hostname, "ServerAddresses": [address]}),
    ]))


class Engine:
    """Une méthode do_… par action. Chacune revérifie ce qu'elle reçoit."""

    ACTIONS = {
        # lecture
        "overview", "queries", "devices", "device", "family", "filters", "settings", "profile",
        # changements ; « event », s'il est renvoyé, va dans le journal
        "blocking", "domain", "domain_delete", "list_add", "list_toggle", "list_delete", "lists_update",
        "device_name", "rule_save", "rule_delete", "rule_pause", "report_build",
        "point_create", "point_delete", "point_restore",
        # réservées au service, jamais accessibles depuis la page
        "poll", "export", "import",
    }

    def __init__(self, *, pihole_url: str, password: str, dns: tuple[str, int], state: Path, unbound=None,
                 context: ssl.SSLContext | None = None, dot_port: int = 853, bind: str = "0.0.0.0",
                 hostname: str = "", address: str = "", ca_pem: str = ""):
        state = Path(state)
        self.hostname, self.address, self.ca_pem = hostname, address, ca_pem
        self.store = Store(state / "filtrage.json", STATE)
        self.pihole = Pihole(pihole_url, password)
        self.devices = Devices(self.pihole, self.store)
        self.gravity = Gravity(self.pihole)
        self.family = Family(self.pihole, self.store, self.devices, self.gravity.start)
        self.watch = Watch(self.pihole, self.store, self.devices)
        self.dot = DotServer(bind, dot_port, context, dns) if context else None
        self.unbound = unbound
        self.health = Health(self.watch, unbound, dns, self.dot)
        self.reports = Reports(self.pihole, self.store, self.devices, self.watch)
        self.points = Points(self.pihole, self.store, self.family, state / "points")
        self._overview: tuple[float, dict] = (-100.0, {})
        self._lock = threading.Lock()

    # -- entrée unique --------------------------------------------------------
    def call(self, req: dict, root: bool = False) -> dict:
        """req : {action, args}. Renvoie toujours {ok, …}."""
        action, args = req.get("action"), req.get("args")
        try:
            if action not in self.ACTIONS or not isinstance(args, dict):
                raise VpnError("Demande inconnue.")
            return {"ok": True, **(getattr(self, "do_" + action)(args) or {})}
        except VpnError as err:
            return {"ok": False, "error": str(err)}
        except Exception as err:  # noqa: BLE001 - jamais de détail technique vers le navigateur
            log(f"Erreur interne ({action!r}) : {type(err).__name__}: {err}")
            return {"ok": False, "error": "Erreur interne. Détails : sudo journalctl -u vpn-dns"}

    # -- lecture --------------------------------------------------------------
    def do_overview(self, a):
        with self._lock:
            if time.monotonic() - self._overview[0] > 5:
                self._overview = (time.monotonic(), self._build_overview())
            return {**self._overview[1], **self._blocking()}

    def _blocking(self) -> dict:
        b = self.pihole.get("/api/dns/blocking")
        return {"blocking": b.get("blocking") == "enabled", "timer": b.get("timer")}

    def _build_overview(self) -> dict:
        get = self.pihole.get
        s = get("/api/stats/summary")
        q, g = s.get("queries", {}), s.get("gravity", {})
        hours: dict[int, dict] = {}
        for slot in get("/api/history").get("history", []):
            t = int(slot.get("timestamp", 0)) // 3600 * 3600
            h = hours.setdefault(t, {"t": t, "blocked": 0, "allowed": 0})
            h["blocked"] += int(slot.get("blocked", 0))
            h["allowed"] += max(int(slot.get("total", 0)) - int(slot.get("blocked", 0)), 0)
        return {
            "total": int(q.get("total", 0)), "blocked": int(q.get("blocked", 0)), "cached": int(q.get("cached", 0)),
            "percent": float(q.get("percent_blocked", 0)), "devices": int(s.get("clients", {}).get("active", 0)),
            "list_domains": int(g.get("domains_being_blocked", 0)), "list_updated": g.get("last_update"),
            "history": sorted(hours.values(), key=lambda h: h["t"])[-24:],
            "top_blocked": get("/api/stats/top_domains?blocked=true&count=6").get("domains", []),
            "top_devices": [{k: d[k] for k in ("id", "name", "total", "blocked")} for d in self.devices.all()[:6]],
            "health": self.health.describe(),
        }

    def do_queries(self, a):
        params = ["length=100"]
        if a.get("domain"):
            words = checks.text(a["domain"], "Recherche", 100).replace("*", "")
            params.append("domain=" + seg(f"*{words}*"))
        if not a.get("device"):
            rows = self.pihole.get("/api/queries?" + "&".join(params)).get("queries", [])
        else:
            ident, rows = checks.device_key(a["device"]), []
            dev = self.devices.find(ident)
            for ip in dev["ips"][:8] if dev else [ident] if checks.is_ip(ident) else []:
                rows += self.pihole.get("/api/queries?" + "&".join([*params, "client_ip=" + seg(ip)])).get("queries", [])
        return {"queries": self.devices.rows(rows)[:100]}

    def do_devices(self, a):
        return {"devices": self.devices.all()}

    def do_device(self, a):
        dev = self.devices.find(checks.device_key(a.get("id")))
        if not dev:
            raise VpnError("Cet appareil n'est plus connu de Pi-hole.")
        return {**self.devices.detail(dev),
                "rules": [r["name"] for r in self.store.read()["rules"] if dev["id"] in r["devices"]]}

    def do_family(self, a):
        return {**self.family.describe(),
                "devices": [{k: d[k] for k in ("id", "name", "ips", "vpn")} for d in self.devices.all()]}

    def do_filters(self, a):
        def managed(x) -> bool:
            return (x.get("comment") or "").startswith(TAG)
        found = []
        for d in self.pihole.get("/api/domains").get("domains", []):
            if managed(d):
                continue
            simple = _SIMPLE.fullmatch(d["domain"]) if d["kind"] == "regex" else None
            found.append({"value": d["domain"], "type": d["type"], "kind": d["kind"], "enabled": d["enabled"],
                          "label": simple.group(1).replace("\\", "") if simple else d["domain"],
                          "subdomains": bool(simple)})
        lists = [{**{k: x.get(k) for k in ("address", "enabled", "number", "date_updated", "comment", "status")},
                  "managed": managed(x)} for x in self.pihole.get("/api/lists?type=block").get("lists", [])]
        return {"domains": found, "lists": lists, "update": self.gravity.state}

    def do_settings(self, a):
        return {"hostname": self.hostname, "address": self.address, "profile": bool(self.ca_pem and self.address),
                "dot": self.dot.describe() if self.dot else None, "health": self.health.describe(),
                "points": self.points.list(), "reports": self.store.read()["reports"]}

    def do_profile(self, a):
        if not self.ca_pem or not self.address:
            raise VpnError("Le DNS chiffré n'est pas actif sur ce Pi.")
        data = mobileconfig(self.hostname, self.address, checks.text(a.get("ssid"), "Nom du Wi-Fi", 32), self.ca_pem)
        return {"data": base64.b64encode(data).decode()}

    # -- blocage, domaines et listes -------------------------------------------
    def do_blocking(self, a):
        on = checks.boolean(a.get("on"), "Blocage")
        minutes = 0 if on else checks.integer(a.get("minutes"), "Durée", 0, 1440)
        self.pihole.call("POST", "/api/dns/blocking", {"blocking": on, "timer": minutes * 60 or None})
        return {**self._blocking(), "event": "Blocage des publicités réactivé" if on else
                f"Blocage des publicités en pause ({minutes} min)" if minutes else "Blocage des publicités arrêté"}

    def do_domain(self, a):
        kind = a.get("type")
        if kind not in ("allow", "deny"):
            raise VpnError("Choisis « autoriser » ou « bloquer ».")
        name = checks.domain(a.get("domain"))
        regex = domains_regex([name])
        everywhere = checks.boolean(a.get("subdomains", True), "Sous-domaines")
        # Une seule décision par domaine : l'ancienne (inverse ou différente) est retirée.
        for d in self.pihole.get("/api/domains").get("domains", []):
            if d["domain"] in (name, regex) and not (d.get("comment") or "").startswith(TAG):
                self._delete_domain(d["type"], d["kind"], d["domain"])
        self.pihole.call("POST", f"/api/domains/{kind}/{'regex' if everywhere else 'exact'}", {
            "domain": regex if everywhere else name, "comment": "Ajouté depuis VPN Maison", "groups": [0], "enabled": True})
        return {"event": f"Domaine {'autorisé' if kind == 'allow' else 'bloqué'} : {name}"}

    def _delete_domain(self, kind: str, style: str, value: str) -> None:
        self.pihole.call("DELETE", f"/api/domains/{kind}/{style}/{seg(value)}")

    def do_domain_delete(self, a):
        kind, style, value = a.get("type"), a.get("kind"), checks.text(a.get("value"), "Domaine", 4000)
        if kind not in ("allow", "deny") or style not in ("exact", "regex"):
            raise VpnError("Domaine inconnu.")
        for d in self.pihole.get("/api/domains").get("domains", []):
            if (d["domain"], d["type"], d["kind"]) == (value, kind, style):
                if (d.get("comment") or "").startswith(TAG):
                    raise VpnError("Ce domaine appartient au contrôle parental : modifie la règle.")
                self._delete_domain(kind, style, value)
                return {"event": "Décision sur un domaine retirée"}
        raise VpnError("Ce domaine n'est plus dans la liste.")

    def _list(self, address) -> dict:
        address = checks.text(address, "Liste", 500)
        for item in self.pihole.get("/api/lists?type=block").get("lists", []):
            if item["address"] == address:
                if (item.get("comment") or "").startswith(TAG):
                    raise VpnError("Cette liste appartient au contrôle parental : modifie la règle.")
                return item
        raise VpnError("Cette liste n'existe plus.")

    def do_list_add(self, a):
        address = checks.https_url(a.get("address"), "Adresse de la liste")
        self.pihole.call("POST", "/api/lists?type=block", {
            "address": address, "groups": [0], "enabled": True,
            "comment": checks.text(a.get("name", ""), "Nom", 80, required=False) or None})
        self.gravity.start()
        return {"event": "Liste de blocage ajoutée"}

    def do_list_toggle(self, a):
        item, on = self._list(a.get("address")), checks.boolean(a.get("enabled"), "Active")
        self.pihole.call("PUT", f"/api/lists/{seg(item['address'])}?type=block", {
            "comment": item.get("comment"), "type": "block", "groups": item["groups"], "enabled": on})
        self.gravity.start()
        return {"event": f"Liste de blocage {'activée' if on else 'désactivée'}"}

    def do_list_delete(self, a):
        item = self._list(a.get("address"))
        self.pihole.call("DELETE", f"/api/lists/{seg(item['address'])}?type=block")
        self.gravity.start()
        return {"event": "Liste de blocage supprimée"}

    def do_lists_update(self, a):
        self.gravity.start()

    # -- appareils et famille ---------------------------------------------------
    def do_device_name(self, a):
        self.devices.rename(checks.device_key(a.get("id")), checks.text(a.get("name", ""), "Nom", 40, required=False))

    def do_rule_save(self, a):
        rule = self.family.save(a)
        return {"rule": rule, "event": f"Règle « {rule['name']} » enregistrée"}

    def do_rule_delete(self, a):
        self.family.delete(checks.text(a.get("id"), "Règle", 20))
        return {"event": "Règle du contrôle parental supprimée"}

    def do_rule_pause(self, a):
        minutes = checks.integer(a.get("minutes"), "Durée", 0, 1440)
        self.family.pause(checks.text(a.get("id"), "Règle", 20), minutes)
        return {"event": f"Contrôle parental : règle en pause ({minutes} min)" if minutes else
                "Contrôle parental : règle réactivée"}

    # -- rapport et points de retour ----------------------------------------------
    def do_report_build(self, a):
        return {"report": self.reports.build()}

    def do_point_create(self, a):
        return {"name": self.points.create()}

    def do_point_delete(self, a):
        self.points.delete(a.get("name"))

    def do_point_restore(self, a):
        self.points.restore(a.get("name"))
        self.gravity.start()
        return {"event": "Filtrage revenu à un état précédent"}

    # -- réservé au service -------------------------------------------------------
    def do_poll(self, a):
        """Le service donne les appareils du VPN et les réglages d'alerte, et reprend les alertes."""
        try:
            networks = [str(ipaddress.ip_network(n)) for n in a["networks"]]
            devices = [{"id": str(d["id"]), "name": str(d["name"]), "ips": [str(i) for i in d["ips"]]} for d in a["vpn"]]
            s = a["settings"]
            settings = {"threshold": int(s["threshold"]), "window": int(s["window"]), "cooldown": int(s["cooldown"]),
                        "watch": [str(w) for w in s["watch"]]}
        except (KeyError, TypeError, ValueError):
            raise VpnError("Message du service illisible.") from None
        self.watch.settings = settings
        if self.devices.set_vpn(devices, networks):
            threading.Thread(target=self._sync, daemon=True, name="synchro").start()
        try:
            home = sum(1 for d in self.devices.all() if d["total"] and not d["vpn"])
        except PiholeError:
            home = None
        return {"alerts": self.watch.drain(), "error": self.watch.error or self.family.error, "home": home}

    def _sync(self) -> None:
        if self.devices.vpn is None:
            return
        try:
            self.family.sync()
        except VpnError as err:
            log(f"Contrôle parental : {err}")

    def do_export(self, a):
        return self.points.content()

    def do_import(self, a):
        self.points.checked(a)
        self.points.create()
        self.points.apply(a)
        self.gravity.start()

    # -- tâches de fond -------------------------------------------------------------
    def start(self) -> None:
        if self.dot:
            self.dot.start()
        for seconds, action, name in (
                (20, self.watch.poll, "alertes"), (20, self.family.tick, "horaires"),
                (3600, self._sync, "contrôle parental"), (60, self.health.tick, "santé"),
                (600, self.reports.tick, "rapport"), (3600, self.points.tick, "point de retour")):
            threading.Thread(target=self._every, args=(seconds, action, name), daemon=True, name=name).start()

    @staticmethod
    def _every(seconds: float, action, name: str) -> None:
        while True:
            try:
                action()
            except Exception as err:  # noqa: BLE001 - une tâche en échec ne doit pas arrêter les autres
                log(f"{name} : {err}")
            time.sleep(seconds)


def main() -> None:
    """Lancé par systemd (vpn-dns.service), qui fournit les secrets par LoadCredential."""
    from .. import ipc
    env, creds = os.environ, Path(os.environ["CREDENTIALS_DIRECTORY"])
    context = None
    if env.get("DOT") == "yes":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
        context.load_cert_chain(creds / "server.crt", creds / "server.key")
    engine = Engine(
        pihole_url=env.get("PIHOLE_URL", "http://127.0.0.1:8081"),
        password=(creds / "pihole-password").read_text(encoding="utf-8").strip(),
        dns=("127.0.0.1", 53), state=Path(env["STATE_DIRECTORY"]),
        unbound=Unbound("/run/unbound.ctl") if env.get("UNBOUND") == "yes" else None,
        context=context, hostname=env.get("HOSTNAME_LOCAL", ""), address=env.get("LAN_IP", ""),
        ca_pem=(creds / "ca.crt").read_text(encoding="ascii") if context else "")
    engine.start()
    server = ipc.serve(engine, ipc.DNS_SOCKET, {0}, limit=ipc.BIG)

    def stop(*_):
        engine.pihole.logout()
        os._exit(0)
    signal.signal(signal.SIGTERM, stop)
    log("Filtrage démarré")
    server.serve_forever()
