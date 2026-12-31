"""
Tests du filtrage (Pi-hole, contrôle parental, DNS chiffré), sans Raspberry Pi :
le vrai moteur et le vrai service, devant un faux Pi-hole.

    python3 -m unittest discover -s tests
"""

import base64
import datetime as dt
import io
import json
import plistlib
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vpnmaison import alerts, backup, demo, qr  # noqa: E402
from vpnmaison.core import VpnError  # noqa: E402
from vpnmaison.dns import checks, dot, family, unbound, watch  # noqa: E402
from vpnmaison.dns.fake import DEVICES  # noqa: E402
from vpnmaison.web import make_server  # noqa: E402

TABLET, TV = DEVICES[5][0], DEVICES[3][0]
RIGHTS = {"internet": True, "lan": "all", "targets": [], "peers": False, "admin": False}


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        self.pihole, self.engine = demo.fake_filter(self.tmp)
        self.addCleanup(self.pihole.httpd.server_close)
        self.addCleanup(self.pihole.httpd.shutdown)
        self.pihole.live = False
        self.engine.gravity.start = lambda: None
        self.sent = []
        self.s = demo.build(self.tmp, False, self.engine)
        self.s.alerts.push = lambda kind, title, text: self.sent.append((kind, text))
        self.poll()

    def poll(self):
        """Un échange entre le service et le filtrage, puis la fin de la synchronisation qu'il a lancée."""
        self.s.dns_poll()
        for t in threading.enumerate():
            if t.name == "synchro":
                t.join(10)

    def root(self, action, **args):
        res = self.s.call({"action": action, "args": args}, root=True)
        self.assertTrue(res["ok"], res)
        return res

    def login(self):
        res = self.s.call({"action": "login", "args": {"password": demo.PASSWORD}, "ip": "192.168.1.31"})
        return {"token": res["token"], "csrf": res["csrf"], "ip": "192.168.1.31"}

    def device(self, name="Téléphone"):
        ident = self.root("device_add", name=name, rights=RIGHTS)["device"]
        dev = next(d for d in self.s.state["devices"] if d["id"] == ident)
        self.poll()
        self.engine._sync()
        return dev

    def rule(self, **kw):
        return {"name": "Règle", "devices": [TABLET], "categories": ["social"], **kw}


class Gateway(Base):
    """Le passage entre le service (root) et le filtrage (sans droits)."""

    def test_session_and_token_required(self):
        s = self.login()
        for action in sorted(self.s.DNS_READ | self.s.DNS_WRITE):
            self.assertTrue(self.s.call({"action": action, "args": {}})["login"], action)
            if action != "dns_profile":
                res = self.s.call({"action": action, "args": {}, **s, "csrf": "faux"})
                self.assertIn("Jeton", res["error"], action)

    def test_internal_actions_are_out_of_reach(self):
        for action in ("dns_poll", "dns_export", "dns_import", "dns_", "dns_call", "dns_start"):
            for root in (False, True):
                res = self.s.call({"action": action, "args": {}, **self.login()}, root=root)
                self.assertEqual(res["error"], "Demande inconnue.", action)

    def test_filter_cannot_open_a_session(self):
        self.s.dns = mock.Mock()
        self.s.dns.call.return_value = {"ok": True, "token": "x", "csrf": "x", "login": True, "devices": []}
        self.assertEqual(self.root("dns_devices"), {"ok": True, "devices": []})

    def test_interface_password_never_reaches_the_filter(self):
        seen = []
        real = self.engine.call
        self.engine.call = lambda req, **k: seen.append(json.dumps(req)) or real(req, **k)
        name = self.root("dns_point_create")["name"]
        s = self.login()
        ask = {"action": "dns_point_restore", **s}
        self.assertIn("incorrect", self.s.call({**ask, "args": {"name": name, "password": "faux"}})["error"])
        self.assertEqual(len(seen), 1)         # refusé avant d'arriver au filtrage
        self.assertTrue(self.s.call({**ask, "args": {"name": name, "password": demo.PASSWORD}})["ok"])
        self.assertNotIn(demo.PASSWORD, "".join(seen))

    def test_refresh_does_not_keep_the_session_alive(self):
        s = self.login()
        now = time.time()
        for minute in range(5, 35, 5):
            with mock.patch.object(self.s.sys, "now", return_value=now + minute * 60):
                res = self.s.call({"action": "dns_devices", "args": {"auto": True}, **s})
        self.assertTrue(res["login"])
        s = self.login()
        for minute in range(5, 65, 5):         # un vrai clic, lui, prolonge ; « auto » n'est cru que pour une lecture
            with mock.patch.object(self.s.sys, "now", return_value=now + minute * 60):
                res = self.s.call({"action": "dns_blocking", "args": {"on": True, "auto": True}, **s})
        self.assertTrue(res["ok"], res)

    def test_slow_filter_never_blocks_the_vpn(self):
        gate = threading.Event()
        self.s.dns = mock.Mock()
        self.s.dns.call.side_effect = lambda *a, **k: gate.wait(10) and {"ok": True}
        threads = [threading.Thread(target=f) for f in (self.s.dns_poll, lambda: self.root("dns_overview"))]
        [t.start() for t in threads]
        start = time.monotonic()
        self.s.tick()
        self.root("status")
        self.assertLess(time.monotonic() - start, 2)
        gate.set()
        [t.join() for t in threads]

    def test_strange_answers_are_contained(self):
        for answer in ({"ok": False}, {"ok": True, "alerts": [{"kind": "x", "text": "a" * 5000, "device": None}], "home": "9"}):
            self.s.dns = mock.Mock()
            self.s.dns.call.return_value = answer
            self.poll()
        self.assertEqual((len(self.s.events[0]["text"]), self.s.dns_state["home"]), (300, None))

    def test_without_pihole(self):
        self.s.dns = None
        self.assertIn("PIHOLE", self.s.call({"action": "dns_overview", "args": {}}, root=True)["error"])
        self.assertIsNone(self.root("status")["filter"])

    def test_every_action_answers(self):
        for action, args in (("overview", {}), ("queries", {"domain": "tiktok"}), ("queries", {"device": TABLET}), ("devices", {}),
                             ("device", {"id": TABLET}), ("family", {}), ("filters", {}), ("settings", {}),
                             ("lists_update", {}), ("report_build", {}), ("blocking", {"on": False, "minutes": 10}),
                             ("device_name", {"id": TABLET, "name": "Tablette de Lou"})):
            self.root("dns_" + action, **args)
        self.assertGreater(self.root("dns_overview")["timer"], 500)
        self.assertEqual(self.root("dns_device", id=TABLET)["device"]["name"], "Tablette de Lou")

    def test_bad_input(self):
        for action, args in (("blocking", {"on": "oui"}), ("blocking", {"on": False, "minutes": 10 ** 9}), ("domain", {"type": "deny", "domain": "a b"}),
                             ("domain", {"type": "x", "domain": "a.fr"}), ("list_add", {"address": "http://a.fr/x"}),
                             ("list_add", {"address": "file:///etc/passwd"}), ("list_delete", {"address": "https://inconnue.fr"}),
                             ("device", {"id": "../x"}), ("point_delete", {"name": "../filtrage.json"}), ("point_restore", {"name": 3}),
                             ("domain_delete", {"type": "deny", "kind": "exact", "value": "absent.fr"}), ("rule_delete", {"id": "x"})):
            res = self.s.call({"action": "dns_" + action, "args": args}, root=True)
            self.assertFalse(res["ok"], (action, args))
            self.assertNotIn("interne", res["error"], (action, args))

    def test_domains_and_lists(self):
        self.root("dns_domain", type="deny", domain="Pub.Exemple.FR")
        self.root("dns_domain", type="allow", domain="pub.exemple.fr", subdomains=False)      # remplace la précédente
        self.assertEqual([(d["label"], d["type"], d["subdomains"]) for d in self.root("dns_filters")["domains"]],
                         [("pub.exemple.fr", "allow", False)])
        self.root("dns_domain_delete", type="allow", kind="exact", value="pub.exemple.fr")
        self.root("dns_list_add", address="https://listes.exemple.fr/pub.txt", name="Ma liste")
        self.root("dns_list_toggle", address="https://listes.exemple.fr/pub.txt", enabled=False)
        self.assertFalse(self.root("dns_filters")["lists"][-1]["enabled"])
        self.root("dns_list_delete", address="https://listes.exemple.fr/pub.txt")
        self.assertEqual(len(self.root("dns_filters")["lists"]), 1)

    def test_pihole_session_reopened(self):
        self.root("dns_devices")
        self.pihole.sids.clear()
        self.root("dns_filters")


class VpnAndHome(Base):
    """Un appareil du VPN et un appareil de la maison suivent les mêmes règles."""

    def test_rule_follows_the_device_not_its_address(self):
        phone = self.device()
        ip4, ip6 = self.s.cfg.ip4(phone["host"]), self.s.cfg.ip6(phone["host"])
        self.root("dns_rule_save", **self.rule(devices=["vpn-" + phone["id"]]))
        gid = self.pihole.groups[1]["id"]
        self.assertEqual({c["client"]: c["groups"] for c in self.pihole.clients}, {ip4: [0, gid], ip6: [0, gid]})
        # Supprimé : son adresse est donnée au suivant, qui ne doit pas hériter de la règle
        self.root("device_remove", id=phone["id"])
        other = self.device("Autre")
        self.assertEqual(other["host"], phone["host"])
        self.assertEqual(self.pihole.clients, [])

    def test_listed_once_with_its_vpn_name(self):
        phone = self.device("Téléphone de Camille")
        ip = self.s.cfg.ip4(phone["host"])
        self.pihole.add_vpn([(ip, "nom-dns"), ("10.8.0.77", "supprimé")], time.time())
        self.engine.devices._cache = (0.0, [])
        rows = self.root("dns_devices")["devices"]
        mine = [d for d in rows if ip in d["ips"]]
        self.assertEqual([(d["id"], d["name"], d["vpn"]) for d in mine], [("vpn-" + phone["id"], "Téléphone de Camille", True)])
        self.assertGreater(mine[0]["total"], 0)
        self.assertFalse([d for d in rows if "10.8.0.77" in d["ips"]])
        self.assertEqual(sum(not d["vpn"] for d in rows), len(DEVICES))
        self.assertIn("Modifier", self.s.call({"action": "dns_device_name", "args": {"id": "vpn-" + phone["id"], "name": "x"}}, root=True)["error"])

    def test_rules_wait_for_the_vpn_list(self):
        """Sans la liste du VPN, une synchronisation effacerait les règles de ses appareils."""
        self.engine.devices.vpn = None
        self.assertIn("démarre", self.s.call({"action": "dns_rule_save", "args": self.rule()}, root=True)["error"])
        self.pihole.calls.clear()
        self.engine._sync()
        self.assertEqual(self.pihole.calls, [])

    def test_todo_box(self):
        self.assertNotIn("box", self.root("status")["todo"])
        self.pihole.queries.clear()
        self.engine.devices._cache = (0.0, [])
        self.poll()
        self.assertIn("box", self.root("status")["todo"])


class FamilyRules(Base):
    def setUp(self):
        super().setUp()
        self.fam = self.engine.family

    def test_isolated_to_chosen_devices(self):
        self.fam.save(self.rule(categories=["social", "adult"], domains=["jeu.example"]))
        gid = self.pihole.groups[1]["id"]
        self.assertEqual([d["groups"] for d in self.pihole.domains], [[gid], [gid]])  # jamais le groupe 0 = tout le monde
        self.assertEqual(self.pihole.lists[-1]["groups"], [gid])
        self.assertEqual([(c["client"], c["groups"]) for c in self.pihole.clients], [(TABLET, [0, gid])])

    def test_user_config_untouched(self):
        mine = {"id": 9, "client": TABLET.upper(), "comment": "à moi", "groups": [0, 77]}
        self.pihole.clients.append(mine)
        self.pihole.groups.append({"id": 77, "name": "perso", "comment": None, "enabled": True})
        self.pihole.domains.append({"id": 5, "domain": "x", "type": "deny", "kind": "regex", "comment": None, "groups": [0], "enabled": True})
        rule = self.fam.save(self.rule())
        self.assertEqual((77 in mine["groups"], len(mine["groups"])), (True, 3))
        self.fam.delete(rule["id"])
        self.assertEqual((mine["groups"], mine["comment"]), ([0, 77], "à moi"))
        self.assertEqual([g["name"] for g in self.pihole.groups], ["Default", "perso"])
        self.assertEqual([d["domain"] for d in self.pihole.domains], ["x"])

    def test_managed_items_are_protected(self):
        self.fam.save(self.rule(categories=["social", "adult"]))
        for action, args in (("domain_delete", {"type": "deny", "kind": "regex", "value": self.pihole.domains[0]["domain"]}),
                             ("list_delete", {"address": self.pihole.lists[-1]["address"]})):
            self.assertIn("contrôle parental", self.s.call({"action": "dns_" + action, "args": args}, root=True)["error"])

    def test_two_rules_share_category_and_idempotent(self):
        a = self.fam.save(self.rule())
        self.fam.save(self.rule(devices=[TV]))
        self.assertEqual((len(self.pihole.domains), len(self.pihole.domains[0]["groups"])), (1, 2))
        self.pihole.calls.clear()
        self.fam.sync()
        self.assertEqual(self.pihole.calls, [])
        self.fam.delete(a["id"])
        self.assertEqual(len(self.pihole.domains[0]["groups"]), 1)
        self.assertEqual([c["client"] for c in self.pihole.clients], [TV])

    def test_pause_ends_by_itself(self):
        rule = self.fam.save(self.rule())
        self.assertTrue(self.pihole.groups[1]["enabled"])
        self.fam.pause(rule["id"], 30)
        self.assertFalse(self.pihole.groups[1]["enabled"])
        with mock.patch.object(family.time, "time", return_value=time.time() + 1900):
            self.fam.tick()
        self.assertTrue(self.pihole.groups[1]["enabled"])

    def test_validation(self):
        for bad in ({"devices": []}, {"devices": ["x"]}, {"devices": ["vpn-xyz"]}, {"categories": []}, {"categories": ["zz"]},
                    {"categories": [[]]}, {"name": ""}, {"schedule": {"days": [], "start": "10:00", "end": "11:00"}},
                    {"schedule": {"days": [9], "start": "10:00", "end": "11:00"}},
                    {"schedule": {"days": [1], "start": "25:00", "end": "11:00"}},
                    {"schedule": {"days": [1], "start": "10:00", "end": "10:00"}}):
            with self.assertRaises(VpnError, msg=bad):
                self.fam.save(self.rule(**bad))

    def test_schedule(self):
        rule = {"enabled": True, "schedule": {"days": [4], "start": "21:00", "end": "07:00"}}  # vendredi soir

        def at(d, h, m=0):
            return family.is_active(rule, dt.datetime(2026, 12, d, h, m).timestamp())
        self.assertEqual([at(25, 20, 59), at(25, 21), at(26, 6, 59), at(26, 7), at(26, 22), at(25, 3)],
                         [False, True, True, False, False, False])
        rule["schedule"] = {"days": [4], "start": "08:00", "end": "17:00"}
        self.assertEqual([at(25, 8), at(25, 17), at(26, 9)], [True, False, False])

    def test_regex(self):
        rx = re.compile(family.domains_regex(["tiktok.com", "a-b.fr"]))
        self.assertTrue(rx.search("www.tiktok.com") and rx.search("tiktok.com") and rx.search("x.a-b.fr"))
        self.assertFalse(rx.search("nottiktok.com") or rx.search("tiktok.com.pirate.fr") or rx.search("tiktokXcom"))


class Alerting(Base):
    def setUp(self):
        super().setUp()
        self.s.state["alerts"] = alerts.clean_settings({"threshold": 5, "watch": ["tiktok.com"]}, {})
        self.poll()
        self.engine.watch.poll()

    def add(self, n, domain, status, device=DEVICES[3]):
        for _ in range(n):
            self.pihole.add_query(time.time(), device, domain, status)
        self.engine.watch.poll()
        self.assertIsNone(self.engine.watch.error)
        self.poll()
        return [k for k, _ in self.sent]

    def test_threshold_and_watched_domain(self):
        self.assertEqual(self.sent, [])               # premier passage : silence
        self.assertEqual(self.add(4, "samsungads.com", "GRAVITY"), [])
        self.assertEqual(self.add(1, "samsungads.com", "GRAVITY"), ["blocks"])
        self.assertEqual(self.add(9, "samsungads.com", "GRAVITY"), ["blocks"])      # pas de répétition
        self.assertEqual(self.add(1, "nottiktok.com", "FORWARDED"), ["blocks"])
        self.assertEqual(self.add(1, "www.tiktok.com", "FORWARDED"), ["blocks", "watch"])
        self.assertEqual((self.s.events[0]["kind"], self.s.events[0]["device"]), ("alert", TV))
        self.assertIn("a demandé www.tiktok.com (autorisé)", self.s.events[0]["text"])

    def test_new_device(self):
        with mock.patch("vpnmaison.dns.fake.DEVICES", [*DEVICES, ("aa:bb:cc:00:00:99", "192.168.1.99", "inconnu", "")]):
            self.engine.devices._cache = (0.0, [])
            self.assertEqual(self.add(0, "", ""), ["home"])
            self.assertEqual(self.add(0, "", ""), ["home"])
        self.assertIn("inconnu", self.s.events[0]["text"])

    def test_new_device_waits_for_its_mac(self):
        """Vu par son adresse seulement : on attend, sinon il serait annoncé deux fois."""
        ghost = (None, "192.168.1.98", "fantome", "")
        self.engine.devices._cache = (0.0, [])
        self.assertEqual(self.add(1, "a.example", "CACHE", ghost), [])
        with mock.patch.object(watch.time, "time", return_value=time.time() + 200):
            self.engine.watch.poll()
        self.poll()
        self.assertEqual([k for k, _ in self.sent], ["home"])

    def test_vpn_device_is_not_a_newcomer(self):
        self.device()
        self.sent.clear()
        self.assertEqual(self.add(0, "", ""), [])

    def test_pihole_reset(self):
        self.pihole.queries.clear()
        self.pihole.next_id = 0
        self.assertEqual(self.add(5, "samsungads.com", "GRAVITY"), ["blocks"])

    def test_few_writes_on_the_sd_card(self):
        with mock.patch.object(self.engine.store, "edit", side_effect=AssertionError("écriture")):
            for _ in range(5):
                self.add(1, "github.com", "CACHE")

    def test_dns_down(self):
        with mock.patch.object(watch, "dns_probe", side_effect=TimeoutError):
            for _ in range(2):
                self.engine.health.tick()
            self.poll()
            self.assertEqual(self.sent, [])
            for _ in range(5):
                self.engine.health.tick()
        self.poll()
        self.assertEqual([k for k, _ in self.sent], ["service"])

    def test_discreet_message(self):
        out = []
        a = alerts.Alerts(lambda: s, send=lambda s, title, text: out.append(text), log=lambda m: None)
        s = alerts.clean_settings({"channel": "ntfy", "topic": "sujet-tres-long-123"}, {})
        a.push("watch", "VPN Maison", "iphone a demandé secret.example")
        a.push("service", "VPN Maison", "Unbound est arrêté")
        time.sleep(.3)
        self.assertEqual(out, [alerts.SHORT["watch"], "Unbound est arrêté"])
        s["discreet"] = False
        for i in range(40):
            a.push("watch", "VPN Maison", f"appareil {i}")
        a.push("security", "VPN Maison", "5 échecs de connexion")
        time.sleep(.5)
        self.assertEqual(sum("appareil" in t for t in out), alerts.PER_HOUR - 1)     # plafond par heure…
        self.assertIn("5 échecs de connexion", out)                                  # … sauf pour la sécurité

    def test_settings_from_an_older_version(self):
        old = {"channel": "ntfy", "server": "https://ntfy.sh", "topic": "sujet-tres-long-123", "token": "", "chat": "",
               "kinds": {"security": False}}
        shown = alerts.public_settings(old)
        self.assertEqual((shown["kinds"]["security"], shown["kinds"]["home"], shown["threshold"]), (False, True, 50))
        for bad in ({"watch": ["pas un domaine"]}, {"threshold": -1}, {"window": "10"}, {"watch": "x"}):
            with self.assertRaises(VpnError):
                alerts.clean_settings(bad, {})

    def test_report(self):
        report = self.root("dns_report_build")["report"]
        self.assertEqual((report["total"] > 0, len(report["top_devices"])), (True, 5))
        sunday = dt.datetime(2026, 12, 27, 18, 5)
        with mock.patch("vpnmaison.dns.reports.dt", mock.Mock(datetime=mock.Mock(now=lambda: sunday))):
            self.engine.reports.tick()
            self.engine.reports.tick()
        self.poll()
        self.assertEqual([k for k, _ in self.sent], ["report"])

    def test_journal_survives_a_restart(self):
        self.s.paths["journal"] = self.tmp / "journal.json"
        self.s.event("alert", "à garder")
        self.s.tick()
        again = type(self.s)(self.s.cfg, self.s.sys, self.s.paths, log=lambda m: None, alerts=self.s.alerts)
        self.assertIn("à garder", [e["text"] for e in again.events])
        self.s.paths["journal"].write_text("{abîmé")
        self.assertEqual(self.s._load_journal(), [])


class Points(Base):
    def test_round_trip(self):
        self.engine.devices.rename(TABLET, "Tablette de Lou")
        self.root("dns_rule_save", **self.rule())
        self.root("dns_domain", type="deny", domain="pub.example")
        name = self.root("dns_point_create")["name"]
        phone = self.device()
        for rule in self.root("dns_family")["rules"]:
            self.root("dns_rule_delete", id=rule["id"])
        self.engine.devices.rename(TABLET, "")
        self.root("device_remove", id=phone["id"])
        with mock.patch("vpnmaison.dns.points.time.strftime", return_value="filtrage_20300101-000000.zip"):
            self.root("dns_point_restore", name=name)
        self.assertEqual([r["name"] for r in self.root("dns_family")["rules"]], ["Règle"])
        self.assertEqual(self.root("dns_device", id=TABLET)["device"]["name"], "Tablette de Lou")
        self.assertIn("pub.example", [d["label"] for d in self.root("dns_filters")["domains"]])
        self.assertEqual(self.s.state["devices"], [])                   # le téléphone supprimé ne revient pas
        self.assertEqual(len(self.root("dns_settings")["points"]), 2)     # filet de sécurité

    @unittest.skipUnless(shutil.which("gpg") and sys.platform != "win32", "GnuPG absent")
    def test_one_backup_for_everything(self):
        self.engine.devices.rename(TABLET, "Tablette de Lou")
        phrase = "une phrase vraiment longue"
        res = self.root("backup", passphrase=phrase)
        content = backup.decrypt(base64.b64decode(res["data"]), phrase)
        self.assertEqual((res["warning"], content["dns"]["names"]), ("", {TABLET: "Tablette de Lou"}))
        self.assertTrue(self.engine.call({"action": "import", "args": content["dns"]})["ok"])
        self.pihole.password = "changé"          # Pi-hole injoignable : le VPN est sauvegardé quand même
        self.pihole.sids.clear()
        res = self.root("backup", passphrase=phrase)
        self.assertIn("filtrage", res["warning"])
        self.assertNotIn("dns", backup.decrypt(base64.b64decode(res["data"]), phrase))

    def test_only_eight_are_kept(self):
        for i in range(10):
            with mock.patch("vpnmaison.dns.points.time.strftime", return_value=f"filtrage_2026010{i % 9 + 1}-0000{i:02}.zip"):
                self.engine.points.create()
        self.assertEqual(len(self.engine.points.list()), 8)

    def test_damaged_content_changes_nothing(self):
        good = self.engine.points.content()
        self.pihole.calls.clear()
        for bad in ({}, None, {**good, "names": []}, {**good, "rules": [1]}, {**good, "rules": [{"name": "x"}]}, {**good, "teleporter": "%%"},
                    {**good, "names": {"../x": "y"}}, {**good, "rules": [self.rule()] * 31}):
            res = self.engine.call({"action": "import", "args": bad})
            self.assertFalse(res["ok"], bad)
        self.assertEqual(self.pihole.calls, [])
        self.root("dns_point_create")
        path = self.engine.points.folder / self.engine.points.list()[0]["name"]
        for blob in (b"", b"PK", path.read_bytes()[:-30]):
            path.write_bytes(blob)
            self.assertIn("abîmé", self.engine.call({"action": "point_restore", "args": {"name": path.name}})["error"])

    def test_teleporter_never_changes_the_system(self):
        self.engine._sync()
        content = self.engine.points.content()
        with mock.patch.object(self.engine.pihole, "raw", wraps=self.engine.pihole.raw) as raw:
            self.assertTrue(self.engine.call({"action": "import", "args": content})["ok"])
        sent = next(c for c in raw.call_args_list if c.args[:2] == ("POST", "/api/teleporter")).kwargs["raw"]
        self.assertIn(b'"config": false', sent)
        self.assertIn(b'"dhcp_leases": false', sent)
        self.assertTrue(zipfile.is_zipfile(io.BytesIO(base64.b64decode(content["teleporter"]))))


@unittest.skipUnless(shutil.which("openssl") and shutil.which("bash") and hasattr(socket, "AF_UNIX") and sys.platform != "win32", "Linux seulement")
class Encrypted(Base):
    """Vrai certificat, vrai DNS-over-TLS."""

    def setUp(self):
        super().setUp()
        self.tls = self.tmp / "tls"
        self.make()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.tls / "server.crt", self.tls / "server.key")
        self.dot = dot.DotServer("127.0.0.1", 0, context, ("127.0.0.1", self.pihole.start_dns()))
        self.dot.start()
        self.assertTrue(self.dot.ready.wait(5))

    def make(self, *ips):
        return subprocess.run(["bash", ROOT / "extras/certificat.sh", self.tls, "raspberrypi.local", *(ips or ("192.168.1.2", "10.8.0.1"))],
                              check=True, capture_output=True, text=True).stdout.strip()

    def openssl(self, *args):
        return subprocess.run(["openssl", *args], cwd=self.tls, capture_output=True)

    def ask(self, *messages, name="raspberrypi.local"):
        trust = ssl.create_default_context(cafile=self.tls / "ca.crt")
        with socket.create_connection(("127.0.0.1", self.dot.port), timeout=8) as raw, trust.wrap_socket(raw, server_hostname=name) as sock:
            for m in messages:
                sock.sendall(struct.pack(">H", len(m)) + m)
            f, out = sock.makefile("rb"), []
            for _ in messages:
                head = f.read(2)
                if not head:
                    break
                out.append(f.read(struct.unpack(">H", head)[0]))
            return out

    def test_dns_over_tls(self):
        answers = self.ask(question(), question("autre.example"))
        self.assertEqual(len(answers), 2)
        self.assertIn(bytes([192, 0, 2, 1]), answers[0])
        self.assertIsNone(dot._find_opt(answers[0]))  # la question n'avait pas d'EDNS : la réponse non plus
        self.assertEqual(self.ask(b"\0" * 5), [])
        for name in ("localhost", "10.8.0.1", "192.168.1.2"):
            self.assertIn(bytes([192, 0, 2, 1]), self.ask(question(), name=name)[0])

    def test_authority_is_limited(self):
        """Même volée, l'autorité locale ne peut pas certifier un site public."""
        self.openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "x.key",
                     "-out", "x.csr", "-subj", "/CN=banque.fr")
        (self.tls / "x.ext").write_text("subjectAltName=DNS:banque.fr")
        self.openssl("x509", "-req", "-in", "x.csr", "-CA", "ca.crt", "-CAkey", "../autorite/ca.key", "-set_serial", "9",
                     "-extfile", "x.ext", "-out", "x.crt")
        result = self.openssl("verify", "-CAfile", "ca.crt", "x.crt")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"permitted subtree", result.stderr + result.stdout)

    def test_renewed_only_when_needed(self):
        authority = (self.tls / "ca.crt").read_bytes()
        self.assertEqual(self.make(), "inchangé")
        self.assertEqual(self.make("192.168.1.3", "10.8.0.1"), "nouveau")      # le Pi a changé d'adresse
        self.assertEqual((self.tls / "ca.crt").read_bytes(), authority)          # rien à réinstaller sur les téléphones
        days = (int((self.tls / "expires").read_text()) - time.time()) / 86400
        self.assertTrue(799 <= days <= 800)

    def test_private_files(self):
        self.assertEqual((self.tls / "../autorite/ca.key").stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.tls / "server.key").stat().st_mode & 0o777, 0o640)
        self.assertEqual((self.tls / "ca.crt").stat().st_mode & 0o777, 0o644)


def question(name="example.org", extra=b"", ar=0):
    body = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\x01\0\x01"
    return b"\x12\x34\x01\0\0\x01\0\0\0\0" + struct.pack(">H", ar) + body + extra


class Units(unittest.TestCase):
    def test_hidden_line_break_is_refused(self):
        self.assertEqual(checks.clock("21:30", "Début"), "21:30")
        for bad in ("21:30\n", "24:00", "9:30", "٢١:٣٠"):
            with self.assertRaises(VpnError):
                checks.clock(bad, "Début")
        self.assertFalse(checks.is_mac("aa:bb:cc:dd:ee:ff\n") or checks.is_vpn("vpn-00000000\n"))

    def test_real_address_is_forwarded(self):
        fake_ecs = struct.pack(">HHHBB", 8, 8, 1, 32, 0) + bytes([9, 9, 9, 9])
        keep = struct.pack(">HH", 10, 2) + b"zz"
        opt = b"\0" + struct.pack(">HHIH", 41, 1232, 0x8000, len(fake_ecs + keep)) + fake_ecs + keep
        msg, had = dot.with_client(question(extra=opt, ar=1), "192.168.1.60")
        self.assertTrue(had)
        self.assertNotIn(bytes([9, 9, 9, 9]), msg)          # adresse usurpée retirée
        self.assertIn(bytes([192, 168, 1, 60]), msg)
        self.assertIn(keep, msg)
        self.assertEqual(dot._find_opt(msg)[1], len(msg))
        msg, had = dot.with_client(question(), "::ffff:192.168.1.7")
        self.assertFalse(had)
        self.assertEqual(dot.without_opt(msg), question())
        for bad in (b"", b"x" * 12, question()[:-3], question(ar=4), b"\x12\x34\x81" + question()[3:]):
            with self.assertRaises(ValueError):
                dot.with_client(bad, "192.168.1.7")

    def test_random_dns_messages(self):
        rng = random.Random(1)
        base = dot.with_client(question(), "192.168.1.7")[0]
        for _ in range(20000):
            msg = bytearray(base)
            for _ in range(rng.randint(1, 5)):
                msg[rng.randrange(len(msg))] = rng.randrange(256)
            try:
                dot.with_client(bytes(msg[:rng.randint(0, len(msg))]), "192.168.1.7")
            except ValueError:
                pass  # seule erreur admise

    def test_unbound_parse(self):
        got = unbound.parse("total.num.queries=10\nhistogram.000000.016384.to.000000.032768=4\n"
                            "histogram.000000.000001.to.000000.000002=3\ntotal.recursion.time.median=0.04\n")
        self.assertEqual([h["count"] for h in got["histogram"]][:2], [3, 4])
        with self.assertRaises(RuntimeError):
            unbound.parse("error")

    def test_local_only(self):
        for ip in ("192.168.1.4", "10.0.0.1", "127.0.0.1", "::1", "fe80::1%eth0", "::ffff:192.168.1.1"):
            self.assertTrue(checks.is_local(ip), ip)
        for ip in ("8.8.8.8", "2a01:cb00::1", "::ffff:8.8.8.8", "x"):
            self.assertFalse(checks.is_local(ip), ip)


class QrCodes(unittest.TestCase):
    def test_every_size_reads_back(self):
        """Relit chaque QR code : repères, format, puis texte (sans la correction d'erreurs)."""
        rng = random.Random(3)
        sizes = [int((qr.TOTAL[v] - qr.ECC[v] * qr.BLOCKS[v]) * .97) - 3 for v in range(1, qr.LAST + 1)]
        for ver, n in enumerate(sizes, 1):
            text = "".join(rng.choice("abcDEF0189=/+[]\n é") for _ in range(n))
            while len(text.encode()) > n:
                text = text[:-1]
            rows = qr.encode(text, only=ver % 8)
            self.assertEqual(len(rows), ver * 4 + 17)
            self.assertEqual(read_back(rows), text, ver)

    def test_too_long(self):
        with self.assertRaises(ValueError):
            qr.encode("x" * 1300)

    @unittest.skipUnless(shutil.which("qrencode"), "qrencode absent")
    def test_same_as_qrencode(self):
        """Comparaison, carré par carré, avec un autre programme."""
        for n in (10, 100, 260, 330, 420, 700):
            text = "".join(random.Random(n).choice("abcdefXYZ+/=\n .:") for _ in range(n))
            out = subprocess.run(["qrencode", "-8", "-t", "ASCII", "-m", "0", "-l", "L", "-o", "-"], input=text, capture_output=True, text=True).stdout
            theirs = ["".join("1" if c == "#" else "0" for c in row[::2]) for row in out.splitlines() if row]
            self.assertIn(theirs, [qr.encode(text, only=m) for m in range(8)], n)


def read_back(rows):
    size = len(rows)
    ver = (size - 17) // 4
    bits = [rows[i][8] for i in range(6)] + [rows[7][8], rows[8][8], rows[8][7]] + [rows[8][14 - i] for i in range(9, 15)]
    fmt = int("".join(reversed(bits)), 2) ^ 0x5412
    assert fmt >> 13 == 1, "correction L attendue"
    rule = qr.MASKS[fmt >> 10 & 7]
    fixed = [[x == 6 or y == 6 or (x < 9 and y < 9) or (x < 9 and y > size - 9) or (x > size - 9 and y < 9)
              or (ver >= 7 and ((x < 6 and y > size - 12) or (y < 6 and x > size - 12))) for x in range(size)] for y in range(size)]
    spots = qr._align(ver)
    for cy in spots:
        for cx in spots:
            if (cx, cy) not in ((6, 6), (6, size - 7), (size - 7, 6)):
                for y in range(cy - 2, cy + 3):
                    for x in range(cx - 2, cx + 3):
                        fixed[y][x] = True
    stream, up, x = [], True, size - 1
    while x > 0:
        x -= x == 6
        for y in range(size - 1, -1, -1) if up else range(size):
            for col in (x, x - 1):
                if not fixed[y][col]:
                    stream.append((rows[y][col] == "1") ^ rule(col, y))
        up, x = not up, x - 2
    words = [int("".join("1" if b else "0" for b in stream[i:i + 8]), 2) for i in range(0, qr.TOTAL[ver] * 8, 8)]
    count, capacity = qr.BLOCKS[ver], qr.TOTAL[ver] - qr.ECC[ver] * qr.BLOCKS[ver]
    short, longer = capacity // count, count - capacity % count
    blocks, pos = [[] for _ in range(count)], 0
    for i in range(short + 1):
        for b in range(count):
            if i < short or b >= longer:
                blocks[b].append(words[pos])
                pos += 1
    data = "".join(f"{w:08b}" for b in blocks for w in b)
    width = 16 if ver >= 10 else 8
    n = int(data[4:4 + width], 2)
    return bytes(int(data[4 + width + 8 * i:12 + width + 8 * i], 2) for i in range(n)).decode()


class AppleProfile(Base):
    def test_only_with_a_session(self):
        server = make_server(self.s, ROOT, 0, secure=False)
        threading.Thread(target=server.serve_forever, args=(.05,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        import urllib.error
        import urllib.request
        url = f"http://127.0.0.1:{server.server_port}/profil.mobileconfig?wifi=Maison%20%26%20Co"
        with self.assertRaises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(url, timeout=5)
        self.assertEqual(refused.exception.code, 403)
        refused.exception.close()
        req = urllib.request.Request(url, headers={"Cookie": "vpn=" + self.login()["token"]})
        with urllib.request.urlopen(req, timeout=5) as r:
            self.assertEqual(r.headers["Content-Type"], "application/x-apple-aspen-config")
            dns = plistlib.loads(r.read())["PayloadContent"][1]
        self.assertEqual(dns["DNSSettings"], {"DNSProtocol": "TLS", "ServerName": "raspberrypi.local", "ServerAddresses": ["192.168.1.20"]})
        self.assertEqual(dns["OnDemandRules"][0]["SSIDMatch"], ["Maison & Co"])
        self.assertEqual(dns["OnDemandRules"][-1], {"Action": "Disconnect"})


if __name__ == "__main__":
    unittest.main()
