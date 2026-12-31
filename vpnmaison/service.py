"""
Le service (root) : seul programme autorisé à modifier le VPN.

Il répond à une liste FERMÉE d'actions. Celles qui viennent du serveur web
exigent une session valide, vérifiée ici ; celles de la commande « vpn »
(lancée par root sur le Pi) n'en ont pas besoin.

Les actions « dns_… » concernent Pi-hole. Une fois la session vérifiée, elles
sont transmises au programme de filtrage, qui n'a aucun droit sur le VPN.
"""

import base64
import os
import threading
import time
from collections import deque

from . import __version__, auth, backup, qr
from .alerts import FILTER, KINDS, Alerts, clean_settings, public_settings
from .core import (VpnError, check_unique, clean_expiry, clean_name, clean_rights, client_config, client_routes, find,
                   is_active, load_state, new_device, render_hosts, render_nft, render_wg_conf,
                   render_wg_sync, slug, write_private)

import json

EVERY = 5                  # secondes entre deux mesures
HISTORY = 360              # 30 minutes
SPARK = 60                 # points du mini-graphe de chaque appareil, sur la même durée
ONLINE = 180               # un appareil connecté refait un échange toutes les 2 min
HOT = 80.0
BACKUP_AGE = 30 * 86400
CERT_DAYS = 20
DNS_EVERY = 10             # secondes entre deux échanges avec le filtrage


class Service:
    def __init__(self, cfg, system, paths, log=print, alerts=None, dns=None):
        """paths : state, key, conf, nft, hosts (None si pas de Pi-hole), journal (facultatif)
        dns : le programme de filtrage (None si pas de Pi-hole)"""
        self.cfg, self.sys, self.paths, self.log, self.dns = cfg, system, paths, log, dns
        self.lock = threading.RLock()
        self.state = load_state(paths["state"])
        with open(paths["key"], encoding="utf-8") as f:
            self.server_key = f.read().strip()
        self.server_pub = system.pubkey(self.server_key)
        self.sessions, self.throttle = auth.Sessions(), auth.Throttle()
        self.alerts = alerts or Alerts(lambda: self.state["alerts"], log=log)
        self.lan6 = system.lan6_prefixes() or []
        self.active_ids = None      # appareils actuellement chargés dans WireGuard
        self.apply_error = ""
        self.events = deque(self._load_journal(), maxlen=200)
        self.journal_saved, self.journal_dirty = 0, False
        self.dns_state, self.dns_wake = {"error": "", "home": None}, threading.Event()
        self.history = deque(maxlen=HISTORY)
        self.day = deque(maxlen=288)     # température et mémoire sur 24 h, toutes les 5 min
        self.live, self.prev, self.prev_t = {}, {}, None
        self.sparks, self.spark_sum, self.ticks = {}, {}, 0
        self.services, self.health, self.last_tick, self.down = {}, {}, 0, {}
        self.event("info", "Service démarré")

    # -- utilitaires --------------------------------------------------------
    def event(self, kind, text, alert=None, device=""):
        self.events.appendleft({"t": int(self.sys.now()), "kind": kind, "text": text, "device": device})
        self.journal_dirty = True
        self.log(text)
        if alert:
            self.alerts.push(alert, "VPN Maison", text)

    def _load_journal(self):
        try:
            with open(self.paths["journal"], encoding="utf-8") as f:
                rows = json.load(f)
            return [{"t": int(r["t"]), "kind": str(r["kind"]), "text": str(r["text"]), "device": str(r["device"])}
                    for r in rows[:200]]
        except (KeyError, TypeError, ValueError, OSError):
            return []       # premier démarrage, ou journal abîmé : rien d'indispensable

    def save_journal(self, now):
        """Au plus une fois par minute, pour ménager la carte SD."""
        if not self.journal_dirty or not self.paths.get("journal") or now - self.journal_saved < 60:
            return
        self.journal_saved, self.journal_dirty = now, False
        write_private(self.paths["journal"], json.dumps(list(self.events), ensure_ascii=False))

    def save(self):
        write_private(self.paths["state"], json.dumps(self.state, ensure_ascii=False, indent=1))

    def write_files(self):
        """Fichiers relus au démarrage du Pi."""
        now = self.sys.now()
        write_private(self.paths["nft"], render_nft(self.cfg, self.state["devices"], self.lan6, now))
        write_private(self.paths["conf"], render_wg_conf(
            self.cfg, self.state["devices"], self.server_key, self.paths["nft"], now))

    def apply(self):
        """Applique droits et appareils. Le pare-feu passe TOUJOURS en premier :
        un nouvel appareil n'entre jamais avant que ses limites soient en place."""
        now = self.sys.now()
        self.write_files()
        if self.sys.interface_up():
            self.sys.apply_nft(render_nft(self.cfg, self.state["devices"], self.lan6, now))
            self.sys.apply_wg(render_wg_sync(self.cfg, self.state["devices"], self.server_key, now))
        self.active_ids = {d["id"] for d in self.state["devices"] if is_active(d, now)}
        if self.paths.get("hosts") and os.path.isdir(os.path.dirname(self.paths["hosts"])):
            try:
                # Le dossier appartient à Pi-hole : écriture atomique, qui remplace
                # un éventuel lien piégé au lieu de le suivre avec les droits root.
                write_private(self.paths["hosts"], render_hosts(self.cfg, self.state["devices"]), 0o644)
                self.sys.reload_pihole()
            except OSError as e:      # le confort des noms ne doit pas bloquer une révocation
                self.log(f"Noms Pi-hole non mis à jour : {e}")

    def commit(self, before):
        """Enregistre et applique ; en cas d'échec, revient à l'état précédent."""
        try:
            self.save()
            self.apply()
            self.dns_wake.set()       # les règles du filtrage suivent sans attendre
        except (VpnError, OSError, ValueError) as e:
            self.state = json.loads(before)
            self.save()
            try:
                self.apply()
            except (VpnError, OSError):
                self.active_ids = None    # nouvel essai à la prochaine mesure
            raise VpnError(f"Changement annulé, rien n'a été modifié. {e}") from None

    # -- mesures ------------------------------------------------------------
    def tick(self):
        with self.lock:
            now = self.sys.now()
            devices = self.state["devices"]

            # 1) Droits : expiration d'un invité, préfixe IPv6 changé par le FAI
            lan6 = self.sys.lan6_prefixes()
            wanted = {d["id"] for d in devices if is_active(d, now)}
            if wanted != self.active_ids or (lan6 is not None and lan6 != self.lan6):
                gone = (self.active_ids or set()) - wanted
                if lan6 is not None:
                    self.lan6 = lan6
                over = [d for d in devices if d["expires"] and d["expires"] <= now and not d["ended"]]
                for d in over:
                    d["ended"] = True
                if over:
                    self.save()
                try:
                    self.apply()
                    self.apply_error = ""
                    for d in devices:
                        if d["id"] in gone and d["ended"]:
                            self.event("down", f"L'accès de « {d['name']} » a expiré", "device")
                except (VpnError, OSError) as e:
                    self.active_ids = None
                    if str(e) != self.apply_error:
                        self.event("alert", f"Droits non appliqués : {e}", "service")
                    self.apply_error = str(e)

            # 2) Trafic
            dump = {}
            up = self.sys.interface_up()
            if up:
                try:
                    dump = self.sys.dump()
                except VpnError as e:
                    self.log(str(e))
                    up = False
            dt = now - self.prev_t if self.prev_t else 0
            live, total_rx, total_tx, dirty = {}, 0.0, 0.0, False
            for d in devices:
                ep, hs, rx, tx = dump.get(d["pub"], ("", 0, 0, 0))
                old = self.prev.get(d["id"])
                rate_rx = max(0, rx - old[0]) / dt if old and dt > 0 else 0
                rate_tx = max(0, tx - old[1]) / dt if old and dt > 0 else 0
                online = hs > 0 and now - hs < ONLINE
                was = self.live.get(d["id"], {})
                if self.prev_t is None:
                    pass    # première mesure : on découvre l'état, rien n'a changé
                elif online and not was.get("online"):
                    self.event("up", f"« {d['name']} » s'est connecté", "presence")
                elif was.get("online") and not online:
                    self.event("down", f"« {d['name']} » s'est déconnecté")
                    dirty = True
                elif online and was.get("from") and was["from"].rsplit(":", 1)[0] != ep.rsplit(":", 1)[0]:
                    self.event("info", f"« {d['name']} » a changé de réseau")
                if hs > d["last_seen"]:
                    d["last_seen"] = hs
                live[d["id"]] = {"online": online, "from": ep, "rx": rx, "tx": tx,
                                 "rate_rx": round(rate_rx), "rate_tx": round(rate_tx)}
                self.prev[d["id"]] = (rx, tx)
                self.spark_sum[d["id"]] = self.spark_sum.get(d["id"], 0) + rate_rx + rate_tx
                total_rx += rate_rx
                total_tx += rate_tx
            self.live, self.prev_t = live, now
            self.history.append([int(now), round(total_rx), round(total_tx)])
            self.ticks += 1
            step = HISTORY // SPARK
            if self.ticks % step == 0:      # un point = moyenne de 30 secondes
                self.sparks = {d["id"]: (self.sparks.get(d["id"], []) + [round(self.spark_sum.get(d["id"], 0) / step)])[-SPARK:]
                               for d in devices}
                self.spark_sum = {}
            if dirty:
                self.save()

            # 3) Services et santé
            services = self.sys.service_states()
            names = {"wireguard": "WireGuard", "web": "L'interface web", "https": "Caddy (HTTPS)",
                     "pihole": "Pi-hole", "unbound": "Unbound", "filter": "Le filtrage"}
            for k, ok in services.items():
                # Signalé après 30 s d'arrêt : un simple redémarrage n'alerte personne
                count = 0 if ok else self.down.get(k, 0) + 1
                if count == 6:
                    self.event("alert", f"{names[k]} est arrêté", "service")
                elif ok and self.down.get(k, 0) >= 6:
                    self.event("up", f"{names[k]} fonctionne de nouveau", "service")
                self.down[k] = count
            h = self.sys.health()
            hot, was_hot = (h["temp"] or 0) >= HOT, (self.health.get("temp") or 0) >= HOT
            if hot and not was_hot:
                self.event("alert", f"Le Pi chauffe : {h['temp']:.0f} °C", "health")
            full = h["disk_total"] and h["disk_used"] / h["disk_total"] > 0.9
            if full and not self.health.get("full"):
                self.event("alert", "Le stockage du Pi est presque plein (plus de 90 %)", "health")
            days = h.get("cert_days")
            late = days is not None and days < CERT_DAYS
            if late and not self.health.get("late"):
                self.event("alert", f"Le certificat expire dans {days} jours : relance install.sh", "service")
            if self.ticks % 60 == 1:
                self.day.append([int(now), h["temp"], round(100 * h["mem_used"] / h["mem_total"]) if h["mem_total"] else None])
            self.services, self.health, self.last_tick = services, {**h, "full": bool(full), "late": late}, now
            self.save_journal(now)

    def loop(self):
        while True:
            try:
                self.tick()
            except Exception as e:  # une mesure ratée ne doit pas arrêter la surveillance
                self.log(f"Mesure impossible : {type(e).__name__}: {e}")
            time.sleep(EVERY)

    # -- filtrage ------------------------------------------------------------
    def dns_poll(self):
        """Donne au filtrage les appareils du VPN et les réglages d'alerte ; reprend ses alertes."""
        with self.lock:
            cfg, settings = self.cfg, public_settings(self.state["alerts"])
            vpn = [{"id": "vpn-" + d["id"], "name": d["name"], "ips": [cfg.ip4(d["host"]), cfg.ip6(d["host"])]}
                   for d in self.state["devices"]]
        res = self.dns.call({"action": "poll", "args": {
            "vpn": vpn, "networks": [cfg.subnet4 + ".0/24", cfg.subnet6 + "/64"],
            "settings": {k: settings[k] for k in FILTER}}})
        if res.get("ok") is not True:
            self.dns_state = {"error": str(res.get("error"))[:300], "home": None}
            return
        home = res.get("home")
        self.dns_state = {"error": str(res.get("error") or "")[:300], "home": home if isinstance(home, int) else None}
        for a in list(res.get("alerts") or [])[:100]:
            kind = a.get("kind") if a.get("kind") in KINDS else "service"
            self.event("info" if kind in ("home", "report") else "alert", str(a.get("text"))[:300], kind,
                       str(a.get("device") or "")[:60])

    def dns_loop(self):
        while True:
            self.dns_wake.clear()
            try:
                self.dns_poll()
            except Exception as e:  # la surveillance du VPN ne dépend pas du filtrage
                self.log(f"Filtrage injoignable : {type(e).__name__}: {e}")
            self.dns_wake.wait(DNS_EVERY)

    def _filter(self, action, args, ctx):
        """Transmet une demande au filtrage. Le verrou du VPN n'est jamais tenu pendant ce temps."""
        if not self.dns:
            raise VpnError("Le blocage des publicités n'est pas installé : mets PIHOLE=\"yes\" dans config.env, puis relance install.sh.")
        if action == "point_restore":
            self._confirm(args, ctx)
        res = self.dns.call({"action": action, "args": {k: v for k, v in args.items() if k != "password"}})
        if res.get("ok") is not True:
            raise VpnError(str(res.get("error"))[:500])
        if res.get("event"):
            self.event("info", str(res["event"])[:200])
        # Le filtrage ne peut ni ouvrir une session, ni se faire passer pour le service.
        return {k: v for k, v in res.items() if k not in ("ok", "event", "token", "csrf", "login", "need_code")}

    # -- entrée unique ------------------------------------------------------
    PUBLIC = {"login"}
    NO_CSRF = {"session", "dns_profile"}     # lecture seule, demandées sans jeton par la page
    DNS_READ = {"dns_" + a for a in ("overview", "queries", "devices", "device", "family", "filters", "settings", "profile")}
    DNS_WRITE = {"dns_" + a for a in (
        "blocking", "domain", "domain_delete", "list_add", "list_toggle", "list_delete", "lists_update", "device_name",
        "rule_save", "rule_delete", "rule_pause", "report_build", "point_create", "point_delete", "point_restore")}
    ACTIONS = {"login", "session", "logout", "status", "device_add", "device_update", "device_pause",
               "device_rekey", "device_remove", "password", "totp_start", "totp_confirm", "totp_off",
               "sessions", "session_close", "alerts_save", "alerts_test", "backup"} | DNS_READ | DNS_WRITE

    def call(self, req, root=False):
        """req : {action, token, csrf, ip, agent, args}. Renvoie toujours {ok, …}."""
        try:
            action = req.get("action")
            args = req.get("args")
            if action not in self.ACTIONS or not isinstance(args, dict):
                raise VpnError("Demande inconnue.")
            try:
                json.dumps(args, ensure_ascii=False).encode()
            except UnicodeEncodeError:      # impossible à enregistrer : bloquerait toute écriture suivante
                raise VpnError("La demande contient un caractère invalide.") from None
            session = None
            now = self.sys.now()
            if not root and action not in self.PUBLIC:
                # L'actualisation automatique ne prolonge pas la session : un écran
                # oublié ouvert finit par se déconnecter.
                auto = action == "status" or (action in self.DNS_READ and args.get("auto") is True)
                session = self.sessions.get(req.get("token"), now, touch=not auto)
                if action not in self.NO_CSRF and not auth.hmac.compare_digest(
                        str(req.get("csrf") or "").encode(), session["csrf"].encode()):
                    raise VpnError("Jeton de sécurité invalide : recharge la page.")
            ctx = {"session": session, "ip": str(req.get("ip") or "?")[:64],
                   "agent": str(req.get("agent") or "")[:120], "root": root}
            if action.startswith("dns_"):
                return {"ok": True, **self._filter(action[4:], args, ctx)}
            return {"ok": True, **(getattr(self, "do_" + action)(args, ctx) or {})}
        except auth.NotLoggedIn as e:
            return {"ok": False, "error": str(e), "login": True}
        except VpnError as e:
            return {"ok": False, "error": str(e)}
        except Exception as e:
            self.log(f"Erreur interne ({req.get('action')!r}) : {type(e).__name__}: {e}")
            return {"ok": False, "error": "Erreur interne. Détails : sudo journalctl -u vpn-service"}

    # -- connexion ----------------------------------------------------------
    def do_login(self, a, ctx):
        now = self.sys.now()
        stored = self.state["auth"]
        if not stored["password"]:
            raise VpnError("Aucun mot de passe défini. Sur le Pi : sudo vpn passwd")
        tries = self.throttle.reserve(ctx["ip"], now)
        good = auth.check_password(a.get("password"), stored["password"])
        if good and stored["totp"]:
            code = str(a.get("code") or "").strip()
            if not code:
                self.throttle.undo(ctx["ip"])
                return {"need_code": True}
            good = self._second_factor(code, now)
        if not good:
            self.event("alert", f"Échec de connexion à l'interface depuis {ctx['ip']}")
            if tries == auth.FREE_TRIES:
                self.event("alert", f"Interface bloquée pour {ctx['ip']} après {tries} échecs")
                self.alerts.push("security", "VPN Maison", f"{tries} échecs de connexion à l'interface : accès bloqué temporairement.")
            raise VpnError("Mot de passe ou code incorrect.")
        self.throttle.success(ctx["ip"])
        token = self.sessions.create(ctx["ip"], ctx["agent"], now)
        self.event("info", f"Connexion à l'interface depuis {ctx['ip']}")
        self.alerts.push("security", "VPN Maison", "Quelqu'un vient de se connecter à l'interface.")
        return {"token": token, "csrf": self.sessions.get(token, now)["csrf"]}

    def _second_factor(self, code, now):
        with self.lock:
            st = self.state["auth"]
            counter = auth.check_totp(st["totp"], code, st["totp_last"], now)
            if counter is not None:
                st["totp_last"] = counter
                self.save()
                return True
            digest = auth.recovery_hash(code)
            if digest in st["recovery"]:
                st["recovery"].remove(digest)
                self.save()
                self.event("alert", f"Code de secours utilisé (il en reste {len(st['recovery'])})", "security")
                return True
            return False

    def _confirm(self, a, ctx):
        """Action sensible : on redemande le mot de passe, avec le même blocage."""
        if ctx["root"]:
            return
        self.throttle.reserve(ctx["ip"], self.sys.now())
        if not auth.check_password(a.get("password"), self.state["auth"]["password"]):
            raise VpnError("Mot de passe incorrect.")
        self.throttle.success(ctx["ip"])

    def do_session(self, a, ctx):
        return {"csrf": ctx["session"]["csrf"]} if ctx["session"] else {}

    def do_logout(self, a, ctx):
        if ctx["session"]:
            self.sessions.drop(ctx["session"]["public"])

    def do_sessions(self, a, ctx):
        with self.sessions.lock:
            return {"sessions": [{"id": s["public"], "ip": s["ip"], "agent": s["agent"], "seen": int(s["seen"]),
                                  "created": int(s["created"]), "me": s is ctx["session"]}
                                 for s in sorted(self.sessions.items.values(), key=lambda s: -s["seen"])]}

    def do_session_close(self, a, ctx):
        self.sessions.drop(str(a.get("id") or "") if not a.get("all") else None, keep=ctx["session"])

    def do_password(self, a, ctx):
        self._confirm(a, ctx)
        digest = auth.hash_password(a.get("new"))
        with self.lock:
            self.state["auth"]["password"] = digest
            self.save()
        self.sessions.drop(keep=ctx["session"])   # les autres navigateurs sont déconnectés
        self.event("info", "Mot de passe de l'interface changé", "security")

    def do_totp_start(self, a, ctx):
        if not ctx["session"]:
            raise VpnError("À faire depuis l'interface web.")
        self._confirm(a, ctx)
        if self.state["auth"]["totp"]:
            raise VpnError("La double authentification est déjà active.")
        secret = auth.new_totp_secret()
        ctx["session"]["pending"] = secret
        uri = f"otpauth://totp/VPN%20Maison:admin?secret={secret}&issuer=VPN%20Maison"
        return {"secret": secret, "qr": qr.encode(uri)}

    def do_totp_confirm(self, a, ctx):
        secret = ctx["session"] and ctx["session"]["pending"]
        if not secret:
            raise VpnError("Recommence l'activation depuis le début.")
        counter = auth.check_totp(secret, a.get("code"), 0, self.sys.now())
        if counter is None:
            raise VpnError("Code incorrect. Vérifie que l'heure du téléphone et du Pi est juste.")
        codes, hashes = auth.new_recovery_codes()
        with self.lock:
            self.state["auth"].update(totp=secret, totp_last=counter, recovery=hashes)
            self.save()
        ctx["session"]["pending"] = None
        self.sessions.drop(keep=ctx["session"])
        self.event("info", "Double authentification activée", "security")
        return {"codes": codes}

    def do_totp_off(self, a, ctx):
        self._confirm(a, ctx)
        with self.lock:
            self.state["auth"].update(totp="", totp_last=0, recovery=[])
            self.save()
        self.event("alert", "Double authentification désactivée", "security")

    # -- appareils ----------------------------------------------------------
    def _handout(self, dev, priv):
        """Configuration à donner à l'appareil. La clé privée n'est écrite nulle part."""
        text = client_config(self.cfg, dev, priv, self.server_pub, self.lan6)
        return {"name": dev["name"], "file": slug(dev["name"])[:15].strip("-") + ".conf",
                "config": text, "qr": qr.encode(text)}

    def _need_endpoint(self):
        if not self.cfg.endpoint:
            raise VpnError("L'adresse publique du VPN n'est pas réglée : renseigne WG_ENDPOINT dans config.env puis relance install.sh.")

    def do_device_add(self, a, ctx):
        self._need_endpoint()
        rights = clean_rights(a.get("rights"), self.cfg)
        expires = clean_expiry(a.get("hours"), self.sys.now())
        if expires and rights["admin"]:
            raise VpnError("Un accès temporaire ne peut pas être administrateur.")
        priv, pub = self.sys.genkey()
        psk = self.sys.genpsk()
        with self.lock:
            before = json.dumps(self.state)
            dev = new_device(self.state, a.get("name"), rights, pub, psk, expires, self.sys.now())
            self.commit(before)
            self.event("info", f"Appareil « {dev['name']} » ajouté", "device")
            return {"device": dev["id"], **self._handout(dev, priv)}

    def do_device_update(self, a, ctx):
        rights = clean_rights(a.get("rights"), self.cfg)
        name = clean_name(a.get("name"))
        with self.lock:
            before = json.dumps(self.state)
            dev = find(self.state, a.get("id"))
            check_unique(self.state, name, dev["id"])
            if "hours" in a:
                dev["expires"], dev["ended"] = clean_expiry(a["hours"], self.sys.now()), False
            if dev["expires"] and rights["admin"]:
                self.state = json.loads(before)
                raise VpnError("Un accès temporaire ne peut pas être administrateur.")
            old = dev["rights"]
            # Le chemin pris par l'appareil est écrit dans SA configuration :
            # si ce chemin change, il faut rescanner un QR code.
            if client_routes(self.cfg, old, self.lan6) != client_routes(self.cfg, rights, self.lan6):
                dev["stale"] = True
            dev["name"], dev["rights"] = name, rights
            self.commit(before)
            self.event("info", f"Droits de « {name} » modifiés", "device")
            return {"stale": dev["stale"]}

    def do_device_pause(self, a, ctx):
        with self.lock:
            before = json.dumps(self.state)
            dev = find(self.state, a.get("id"))
            dev["paused"] = a.get("paused") is True
            self.commit(before)
            self.event("info", f"« {dev['name']} » mis en pause" if dev["paused"] else f"« {dev['name']} » réactivé", "device")

    def do_device_rekey(self, a, ctx):
        self._need_endpoint()
        priv, pub = self.sys.genkey()
        psk = self.sys.genpsk()
        with self.lock:
            before = json.dumps(self.state)
            dev = find(self.state, a.get("id"))
            dev.update(pub=pub, psk=psk, stale=False)
            self.commit(before)
            self.prev.pop(dev["id"], None)
            self.event("info", f"Nouvelle clé pour « {dev['name']} » : l'ancienne ne marche plus", "device")
            return self._handout(dev, priv)

    def do_device_remove(self, a, ctx):
        with self.lock:
            before = json.dumps(self.state)
            dev = find(self.state, a.get("id"))
            self.state["devices"].remove(dev)
            self.commit(before)
            self.live.pop(dev["id"], None)
            self.prev.pop(dev["id"], None)
            self.event("info", f"Appareil « {dev['name']} » supprimé", "device")

    # -- alertes et sauvegarde ----------------------------------------------
    def do_alerts_save(self, a, ctx):
        with self.lock:
            self.state["alerts"] = clean_settings(a, self.state["alerts"])
            self.save()
        self.dns_wake.set()
        self.event("info", "Réglages des alertes modifiés")

    def do_alerts_test(self, a, ctx):
        s = self.state["alerts"]
        if not s.get("channel"):
            raise VpnError("Choisis et enregistre d'abord un service d'alerte.")
        self.alerts.send(s, "VPN Maison", "Test réussi : les alertes arrivent bien ici.")

    def do_backup(self, a, ctx):
        self._confirm(a, ctx)
        content, warning = {}, ""
        if self.dns:       # listes, domaines et règles du contrôle parental
            res = self.dns.call({"action": "export", "args": {}})
            if res.get("ok") is True:
                content["dns"] = {k: res.get(k) for k in ("names", "rules", "teleporter")}
            else:          # Pi-hole en panne : le VPN reste sauvegardé
                warning = "Sans les réglages du filtrage : " + str(res.get("error"))[:300]
        with self.lock:
            now = int(self.sys.now())
            blob = backup.encrypt({
                "kind": "vpn-maison", "created": now, "app": __version__, "server_key": self.server_key,
                "network": {k: getattr(self.cfg, k) for k in ("port", "subnet4", "subnet6", "endpoint")},
                "state": self.state, **content}, a.get("passphrase"))
            self.state["last_backup"] = now
            self.save()
        self.event("info", "Sauvegarde chiffrée téléchargée", "security")
        return {"file": time.strftime("vpn-maison-%Y-%m-%d.json.gpg", time.localtime(now)),
                "data": base64.b64encode(blob).decode(), "warning": warning}

    # -- état ---------------------------------------------------------------
    def do_status(self, a, ctx):
        with self.lock:
            now, st, cfg = self.sys.now(), self.state, self.cfg
            devices = []
            for d in st["devices"]:
                devices.append({**{k: d[k] for k in ("id", "name", "created", "expires", "paused", "rights", "stale", "last_seen")},
                                "ip": cfg.ip4(d["host"]), "ip6": cfg.ip6(d["host"]), "active": is_active(d, now),
                                "spark": s if any(s := self.sparks.get(d["id"], [])) else [],
                                **self.live.get(d["id"], {"online": False, "from": "", "rx": 0, "tx": 0, "rate_rx": 0, "rate_tx": 0})})
            todo = []
            if self.apply_error:
                todo.append("apply")
            if not cfg.endpoint:
                todo.append("endpoint")
            if not st["devices"]:
                todo.append("device")
            if self.dns and self.dns_state["home"] == 0:
                todo.append("box")
            if not st["auth"]["totp"]:
                todo.append("totp")
            if st["devices"] and now - st["last_backup"] > BACKUP_AGE:
                todo.append("backup")
            if not st["alerts"].get("channel"):
                todo.append("alerts")
            return {"now": int(now), "version": __version__, "devices": devices, "todo": todo,
                    "history": list(self.history), "events": list(self.events)[:100],
                    "services": self.services, "health": self.health, "day": list(self.day),
                    "filter": self.dns_state if self.dns else None, "age": int(now - self.last_tick) if self.last_tick else None,
                    "server": {"endpoint": cfg.endpoint_full() if cfg.endpoint else "", "pub": self.server_pub,
                               "ip": cfg.ip4(1), "ip6": cfg.ip6(1), "lan": cfg.lan4, "lan_ip": cfg.lan_ip,
                               "port": cfg.port, "ipv6": cfg.home_ipv6, "pihole": cfg.pihole, "unbound": cfg.unbound,
                               "dns": cfg.dns},
                    "security": {"totp": bool(st["auth"]["totp"]), "recovery": len(st["auth"]["recovery"]),
                                 "last_backup": st["last_backup"]},
                    "alerts": public_settings(st["alerts"])}
