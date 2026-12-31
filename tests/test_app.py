"""Tests sans Raspberry Pi :   python -m unittest discover -s tests"""

import http.client
import json
import os
import re
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vpnmaison import auth, backup                                                   # noqa: E402
from vpnmaison.core import (VpnError, check_state, clean_name, client_routes, import_v1,  # noqa: E402
                            load_state, render_nft, render_wg_conf)
from vpnmaison.demo import PASSWORD, build                                           # noqa: E402
from vpnmaison.web import make_server                                                # noqa: E402

REAL_COST = dict(auth.SCRYPT)
auth.SCRYPT["n"] = 2 ** 8     # calcul volontairement lent en vrai ; allégé pour les tests

HOME = {"internet": True, "lan": "all", "targets": [], "peers": False, "admin": False}
GUEST = {**HOME, "lan": "none"}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.s = build(self.dir, fill=False)
        self.clock = 1_800_000_000
        self.s.sys.now = lambda: self.clock

    def root(self, action, **args):
        return self.s.call({"action": action, "args": args}, root=True)

    def add(self, name="Téléphone", rights=HOME, hours=None):
        r = self.root("device_add", name=name, rights=rights, hours=hours)
        self.assertTrue(r["ok"], r)
        return r

    def dev(self, name):
        return next(d for d in self.s.state["devices"] if d["name"] == name)


class Rights(Base):
    def test_private_key_is_never_stored(self):
        r = self.add()
        key = re.search(r"PrivateKey = (\S+)", r["config"]).group(1)
        for f in self.dir.iterdir():
            self.assertNotIn(key, f.read_text(encoding="utf-8"), f.name)

    def test_guest_never_reaches_home(self):
        self.add("Invité", GUEST)
        rules = self.s.sys.nft.split("chain vers_reseau_2 {")[1].split("}")[0]
        self.assertNotIn("ip daddr 192.168.1.0/24 accept", rules)
        self.assertIn("!= @prive4 accept", rules)
        self.assertIn("reject", rules)

    def test_guest_expires_and_stays_out_after_clock_jump(self):
        self.add("Invité", GUEST, hours=2)
        pub = self.dev("Invité")["pub"]
        self.assertIn(pub, self.s.sys.peers)
        self.clock += 2 * 3600 + 1
        self.s.tick()
        self.assertNotIn(pub, self.s.sys.peers)
        self.assertNotIn("vers_reseau_2", self.s.sys.nft)
        self.assertNotIn(pub, (self.dir / "wg0.conf").read_text(encoding="utf-8"))
        self.clock -= 3600                       # horloge en retard après une coupure
        self.s.tick()
        self.assertNotIn(pub, self.s.sys.peers)
        self.assertTrue(self.root("device_update", id=self.dev("Invité")["id"], name="Invité", rights=GUEST, hours=24)["ok"])
        self.assertIn(pub, self.s.sys.peers)     # prolongé volontairement

    def test_pause_rekey_remove(self):
        self.add()
        d = self.dev("Téléphone")
        old = d["pub"]
        self.root("device_pause", id=d["id"], paused=True)
        self.assertNotIn(old, self.s.sys.peers)
        self.root("device_pause", id=d["id"], paused=False)
        self.assertIn(old, self.s.sys.peers)
        self.assertTrue(self.root("device_rekey", id=d["id"])["ok"])
        self.assertNotIn(old, self.s.sys.peers)
        self.root("device_remove", id=d["id"])
        self.assertEqual(self.s.sys.peers, {})

    def test_failed_change_is_rolled_back(self):
        self.add()
        before = json.dumps(self.s.state["devices"])
        self.s.sys.fail = VpnError("nft a refusé")
        r = self.root("device_add", name="Autre", rights=HOME)
        self.assertFalse(r["ok"])
        self.assertEqual(json.dumps(self.s.state["devices"]), before)
        self.assertEqual(json.dumps(load_state(self.dir / "state.json")["devices"]), before)

    def test_qr_needed_only_when_routes_change(self):
        self.add()
        i = self.dev("Téléphone")["id"]
        self.assertFalse(self.root("device_update", id=i, name="Téléphone", rights=GUEST)["stale"])
        self.assertTrue(self.root("device_update", id=i, name="Téléphone", rights={**HOME, "internet": False})["stale"])

    def test_no_ipv6_leak(self):
        self.assertIn("::/0", client_routes(self.s.cfg, HOME))

    def test_bad_input(self):
        for name in ("", "a\nb", "[Peer]", "x; rm", "<b>", "a" * 33, "$(id)"):
            self.assertFalse(self.root("device_add", name=name, rights=HOME)["ok"], name)
        for t in ("8.8.8.8", "10.8.0.3", "192.168.1.300", "192.168.1.5:0", "192.168.1.5 accept", "::1"):
            self.assertFalse(self.root("device_add", name="A", rights={**HOME, "lan": "some", "targets": [t]})["ok"], t)
        for hours in (-1, 1.5, "24", True, 10 ** 9):
            self.assertFalse(self.root("device_add", name="A", rights=GUEST, hours=hours)["ok"], hours)
        self.assertFalse(self.root("device_add", name="A", rights={**HOME, "admin": True}, hours=1)["ok"])
        self.assertEqual(self.s.state["devices"], [])
        self.assertEqual(clean_name(" Téléphone d'Anaïs "), "Téléphone d'Anaïs")

    def test_duplicate_name(self):
        self.add("Mon PC")
        self.assertFalse(self.root("device_add", name="mon-pc", rights=HOME)["ok"])

    def test_import_v1(self):
        k = "A" * 42 + "A="
        k2 = "B" * 42 + "A="
        text = "".join(f"### BEGIN client {n}\n[Peer]\nPublicKey = {p}\nPresharedKey = {k}\nAllowedIPs = 10.8.0.{h}/32, fd00::{h}/128\n"
                       f"### END client {n}\n" for n, p, h in (("pc_1", k, 7), ("pc-1", k2, 2)))
        devices, n = import_v1(text)
        self.assertEqual((n, [d["host"] for d in devices]), (2, [7, 2]))

    def test_import_v1_keeps_mode_and_flags_old_configs(self):
        cfg = self.s.cfg
        keys = [c * 42 + "A=" for c in "ABCD"]
        names = ("tel", "pc", "vieux", "sans-fichier")
        text = "".join(f"### BEGIN client {n}\n[Peer]\nPublicKey = {k}\nPresharedKey = {k}\nAllowedIPs = 10.8.0.{h}/32\n### END client {n}\n"
                       for h, (n, k) in enumerate(zip(names, keys), 2))
        common = f"DNS = 10.8.0.1, {cfg.ip6(1)}\nEndpoint = {cfg.endpoint_full()}\nAllowedIPs = "
        files = {"tel": common + "0.0.0.0/0, ::/0\n",
                 "pc": common + f"10.8.0.0/24, {cfg.lan4}, {cfg.subnet6}/64\n",      # --split, autre ordre
                 "vieux": common + "0.0.0.0/0\n"}                                     # d'avant l'IPv6 : fuite
        devices, _ = import_v1(text, files, cfg)
        got = {d["name"]: (d["rights"]["internet"], d["stale"]) for d in devices}
        self.assertEqual(got, {"tel": (True, False), "pc": (False, False), "vieux": (True, True), "sans-fichier": (True, False)})

    def test_device_sparkline(self):
        self.add()
        self.s.sys.connect(self.dev("Téléphone")["pub"], "203.0.113.5:1", 1000)
        for _ in range(500):
            self.clock += 5
            self.s.tick()
        d = self.root("status")["devices"][0]
        self.assertEqual(len(d["spark"]), 60)
        self.assertTrue(all(v > 0 for v in d["spark"][1:]))

    def test_corrupted_state_is_refused(self):
        (self.dir / "bad.json").write_text("{")
        with self.assertRaises(VpnError):
            load_state(self.dir / "bad.json")
        with self.assertRaises(VpnError):
            check_state({"version": 99})

    @unittest.skipIf(os.name == "nt", "liens symboliques")
    def test_hosts_file_does_not_follow_symlink(self):
        victim = self.dir / "victime"
        victim.write_text("intact")
        victim.chmod(0o600)
        self.dir.joinpath("hosts").unlink(missing_ok=True)
        self.dir.joinpath("hosts").symlink_to(victim)
        self.add()
        self.assertEqual(victim.read_text(), "intact")
        self.assertEqual(victim.stat().st_mode & 0o777, 0o600)

    @unittest.skipIf(os.name == "nt", "droits Unix")
    def test_files_are_private(self):
        self.add()
        for f in ("state.json", "wg0.conf", "vpn.nft"):
            self.assertEqual((self.dir / f).stat().st_mode & 0o777, 0o600, f)


class Login(Base):
    def test_many_addresses_share_one_limit(self):
        # Réseau partagé : changer d'adresse ne donne pas de nouveaux essais sans fin
        def attempt(ip, password):
            return self.s.call({"action": "login", "args": {"password": password}, "ip": ip})
        self.assertTrue(attempt("192.168.1.5", PASSWORD)["ok"])
        tested = sum("incorrect" in attempt(f"192.168.1.{i}", "mauvais-mot")["error"] for i in range(100, 140) for _ in range(5))
        self.assertEqual(tested, auth.ALL_TRIES)
        self.assertIn("plusieurs adresses", attempt("192.168.1.200", PASSWORD)["error"])
        self.assertTrue(attempt("192.168.1.5", PASSWORD)["ok"], "le propriétaire ne doit pas être enfermé dehors")
        self.clock += 3601
        self.assertTrue(attempt("192.168.1.200", PASSWORD)["ok"])

    def test_invalid_character_cannot_block_a_removal(self):
        # Gardé en mémoire, il ferait échouer tous les enregistrements suivants
        self.add("Volé")
        for action, args in (("alerts_save", {"channel": "", "topic": "\ud800"}), ("alerts_save", {"channel": "", "chat": "\udfff"})):
            self.assertIn("caractère invalide", self.root(action, **args)["error"])
        self.assertTrue(self.root("device_remove", id=self.dev("Volé")["id"])["ok"])

    def login(self, password=PASSWORD, ip="192.168.1.5", **more):
        return self.s.call({"action": "login", "ip": ip, "args": {"password": password, **more}})

    def web(self, r, action, csrf=None, **args):
        return self.s.call({"action": action, "token": r["token"], "csrf": csrf or r["csrf"], "ip": "192.168.1.5", "args": args})

    def test_everything_needs_a_session(self):
        for action in self.s.ACTIONS - {"login"}:
            r = self.s.call({"action": action, "args": {}})
            self.assertTrue(r.get("login"), action)

    def test_csrf_token(self):
        r = self.login()
        self.assertFalse(self.web(r, "status", csrf="faux")["ok"])
        self.assertTrue(self.web(r, "status")["ok"])

    def test_lockout(self):
        for _ in range(auth.FREE_TRIES):
            self.assertIn("incorrect", self.login("mauvais")["error"])
        self.assertIn("Trop d'essais", self.login()["error"])            # même le bon mot de passe attend
        self.assertTrue(self.login(ip="192.168.1.6")["ok"])              # les autres ne sont pas bloqués
        self.clock += 61
        self.assertTrue(self.login()["ok"])

    def test_lockout_ipv6_uses_whole_subnet(self):
        for i in range(auth.FREE_TRIES):
            self.login("mauvais", ip=f"2001:db8::{i}")
        self.assertIn("Trop d'essais", self.login(ip="2001:db8::ffff")["error"])

    def test_idle_session_expires_even_if_page_polls(self):
        r = self.login()
        for _ in range(31):
            self.clock += 60
            last = self.web(r, "status")
        self.assertTrue(last.get("login"))

    def test_two_factor(self):
        r = self.login()
        self.assertFalse(self.web(r, "totp_start", password="mauvais")["ok"])
        secret = self.web(r, "totp_start", password=PASSWORD)["secret"]
        codes = self.web(r, "totp_confirm", code=auth.totp(secret, self.clock // 30))["codes"]
        self.assertTrue(self.login()["need_code"])
        self.assertFalse(self.login(code="000000")["ok"])
        self.assertFalse(self.login(code=auth.totp(secret, self.clock // 30))["ok"], "code déjà utilisé")
        self.clock += 60
        self.assertTrue(self.login(code=auth.totp(secret, self.clock // 30))["ok"])
        self.assertTrue(self.login(code=codes[0])["ok"])
        self.assertFalse(self.login(code=codes[0])["ok"], "code de secours à usage unique")
        self.assertNotIn(codes[1], (self.dir / "state.json").read_text(encoding="utf-8"))

    def test_password_hash_is_slow_enough(self):
        self.assertGreaterEqual(REAL_COST["n"] * REAL_COST["r"] * 128, 32 * 1024 * 1024)

    def test_totp_rfc6238(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(auth.totp(secret, 59 // 30), "287082")
        self.assertEqual(auth.totp(secret, 1111111109 // 30), "081804")

    def test_password_change_closes_other_sessions(self):
        a, b = self.login(), self.login()
        self.assertTrue(self.web(a, "password", password=PASSWORD, new="une autre phrase")["ok"])
        self.assertTrue(self.web(a, "status")["ok"])
        self.assertFalse(self.web(b, "status")["ok"])

    def test_secrets_never_sent_to_browser(self):
        self.add()
        r = self.login()
        self.web(r, "alerts_save", channel="ntfy", topic="sujet-tres-secret", server="https://ntfy.sh")
        text = json.dumps(self.web(r, "status"))
        for secret in (self.s.server_key, self.dev("Téléphone")["psk"], self.s.state["auth"]["password"], "sujet-tres-secret"):
            self.assertNotIn(secret, text)

    def test_alert_server_must_be_https(self):
        r = self.login()
        self.assertFalse(self.web(r, "alerts_save", channel="ntfy", topic="sujet-tres-secret", server="http://127.0.0.1")["ok"])


@unittest.skipUnless(shutil.which("gpg") and os.name != "nt", "GnuPG sous Linux")
class Backup(Base):
    def test_round_trip(self):
        import base64
        self.add()
        r = self.root("backup", passphrase="phrase secrète longue")
        self.assertTrue(r["ok"], r)
        blob = base64.b64decode(r["data"])
        self.assertNotIn(self.s.server_key.encode(), blob)
        got = backup.decrypt(blob, "phrase secrète longue")
        self.assertEqual(got["server_key"], self.s.server_key)
        self.assertEqual(got["state"]["devices"][0]["name"], "Téléphone")
        with self.assertRaises(VpnError):
            backup.decrypt(blob, "mauvaise phrase secrète")
        with self.assertRaises(VpnError):
            backup.encrypt({}, "court")


class Web(Base):
    def setUp(self):
        super().setUp()
        (self.dir / "ca.crt").write_text("CERT")
        self.server = make_server(self.s, ROOT, 0, self.dir / "ca.crt")
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def req(self, method, path, body=None, **headers):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request(method, path, body, {k.replace("_", "-"): v for k, v in headers.items()})
        r = c.getresponse()
        data = r.read()
        c.close()
        return r, data

    def post(self, action, args=None, **headers):
        h = {"Origin": f"http://127.0.0.1:{self.port}", "Content_Type": "application/json", **headers}
        return self.req("POST", "/api/" + action, json.dumps(args or {}), **h)

    def test_closed_list_of_files(self):
        self.assertEqual(self.req("GET", "/")[0].status, 200)
        for path in ("/../vpnmaison/core.py", "/%2e%2e/config.env", "/state.json", "/web/app.js", "//etc/passwd"):
            self.assertEqual(self.req("GET", path)[0].status, 404, path)

    def test_security_headers(self):
        r, _ = self.req("GET", "/")
        self.assertIn("default-src 'none'", r.headers["Content-Security-Policy"])
        self.assertNotIn("unsafe", r.headers["Content-Security-Policy"])
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")

    def test_cross_site_requests_are_refused(self):
        self.assertEqual(self.post("login", Origin="https://mechant.example")[0].status, 403)
        self.assertEqual(self.post("login", Sec_Fetch_Site="cross-site")[0].status, 403)
        self.assertEqual(self.post("login", Content_Type="text/plain")[0].status, 403)
        self.assertEqual(self.req("POST", "/api/login", "{}", Content_Type="application/json")[0].status, 403)

    def test_refusal_always_reaches_the_visitor(self):
        # Le corps arrive souvent juste après les en-têtes. Répondre et fermer
        # sans l'attendre couperait la connexion, et la réponse serait perdue.
        head = (f"POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nOrigin: https://mechant.example\r\n"
                "Content-Type: application/json\r\nContent-Length: 2\r\n\r\n").encode()
        for _ in range(5):
            with socket.create_connection(("127.0.0.1", self.port), timeout=10) as c:
                c.sendall(head)
                time.sleep(0.1)
                c.sendall(b"{}")
                time.sleep(0.1)
                self.assertIn(b" 403 ", c.recv(4096).split(b"\r\n")[0])

    def test_error_pages_keep_the_security_headers(self):
        for method in ("PUT", "TRACE", "DELETE"):
            r, body = self.req(method, "/")
            self.assertEqual(r.status, 501)
            self.assertIn("default-src 'none'", r.headers["Content-Security-Policy"])
            self.assertNotIn(b"<", body if isinstance(body, bytes) else body.encode())

    def test_cookie(self):
        r, body = self.post("login", {"password": PASSWORD})
        cookie = r.headers["Set-Cookie"]
        for flag in ("__Host-vpn=", "HttpOnly", "Secure", "SameSite=Strict", "Path=/"):
            self.assertIn(flag, cookie)
        self.assertNotIn("token", json.loads(body))
        ok = json.loads(self.post("status", Cookie=cookie.split(";")[0], X_CSRF=json.loads(body)["csrf"])[1])
        self.assertTrue(ok["ok"])

    def test_bad_bodies(self):
        h = {"Origin": f"http://127.0.0.1:{self.port}", "Content_Type": "application/json"}
        self.assertEqual(self.req("POST", "/api/login", "{", **h)[0].status, 400)
        self.assertEqual(self.req("POST", "/api/login", "x" * 70000, **h)[0].status, 413)
        self.assertFalse(json.loads(self.req("POST", "/api/login", "[]", **h)[1])["ok"])
        self.assertFalse(json.loads(self.post("inconnue")[1])["ok"])

    def test_page_has_no_inline_code(self):
        html = (ROOT / "web/index.html").read_text(encoding="utf-8")
        self.assertNotRegex(html, r"\son\w+=|style=|<style|javascript:")
        js = (ROOT / "web/app.js").read_text(encoding="utf-8")
        self.assertNotRegex(js, r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(")


class Render(Base):
    def test_firewall_before_tunnel(self):
        conf = render_wg_conf(self.s.cfg, [], "k", "/etc/wireguard/vpn-maison.nft")
        self.assertIn("PreUp = nft -f", conf)

    def test_unknown_source_is_dropped(self):
        text = render_nft(self.s.cfg, [])
        self.assertIn("drop", text.split("chain depuis_vpn {")[1].split("    }")[0])


if __name__ == "__main__":
    unittest.main()
