"""Commande « vpn » : gestion en ligne de commande et lancement des services."""

import argparse
import base64
import getpass
import grp
import ipaddress
import json
import os
import pwd
import re
import socket
import ssl
import subprocess
import struct
import sys
import threading
import time
import urllib.request
from pathlib import Path

from . import __version__, auth, backup, qr
from .alerts import clean_settings
from .core import (Config, VpnError, import_v1, is_active, load_state, render_nft, render_wg_conf, write_private)
from .ipc import DNS_SOCKET, SOCKET, Client, serve
from .service import Service
from .system import System, run

ROOT = Path(__file__).resolve().parent.parent
CONFIG = "/etc/vpn-maison/vpn.json"
CA = "/etc/vpn-maison/tls/ca.crt"
OLD_DNS = "/var/lib/maison-dns/reglages.json"
WEB_USER = "vpnweb"
WEB_PORT = 8090
DOT_PORT = 853


def dns_link():
    return Client(DNS_SOCKET, "Le filtrage", "vpn-dns")


def paths(cfg):
    return {"state": "/var/lib/vpn-maison/state.json", "key": "/etc/wireguard/server.key",
            "conf": f"/etc/wireguard/{cfg.interface}.conf", "nft": "/etc/wireguard/vpn-maison.nft",
            "hosts": "/etc/pihole/vpn-maison.hosts" if cfg.pihole else None, "journal": "/var/lib/vpn-maison/journal.json"}


def ask(action, **args):
    res = Client().call({"action": action, "args": args})
    if not res["ok"]:
        raise VpnError(res["error"])
    return res


def by_name(name):
    for d in ask("status")["devices"]:
        if name.casefold() in (d["name"].casefold(), d["id"]):
            return d
    raise VpnError(f"Aucun appareil ne s'appelle « {name} » (sudo vpn list).")


def show_handout(res):
    print(qr.terminal(res["qr"]))
    print("Scanne ce QR code avec l'application WireGuard. Il ne sera plus jamais affiché.\n"
          "Pour un ordinateur, copie le texte ci-dessous dans un fichier " + res["file"] + " :\n")
    print(res["config"])


def new_secret(label, minimum):
    if not sys.stdin.isatty():
        raise VpnError("Lance cette commande dans un terminal.")
    while True:
        a = getpass.getpass(f"{label} ({minimum} caractères minimum) : ")
        if len(a) < minimum:
            print("Trop court.")
        elif a != getpass.getpass("Encore une fois : "):
            print("Les deux saisies sont différentes.")
        else:
            return a


# ---------------------------------------------------------------------------
def cmd_list(a):
    rows = ask("status")["devices"]
    if not rows:
        print("Aucun appareil. Ajoute le premier : sudo vpn add \"Mon téléphone\" --admin")
    now = time.time()
    if rows:
        print(f"{'APPAREIL':<33}{'ADRESSE':<14}{'ÉTAT':<12}{'VU':<14}{'REÇU':>9}{'ENVOYÉ':>9}  {'DEPUIS':<24}ACCÈS")
    for d in rows:
        state = ("en pause" if d["paused"] else "expiré" if not d["active"] else
                 "connecté" if d["online"] else "hors ligne")
        print(f"{d['name']:<33}{d['ip']:<14}{state:<12}{ago(now - d['last_seen']) if d['last_seen'] else 'jamais':<14}"
              f"{size(d['tx']):>9}{size(d['rx']):>9}  {d['from'] or '-':<24}{rights_text(d['rights'])}")


def ago(s):
    n, unit = (s, "s") if s < 60 else (s / 60, "min") if s < 3600 else (s / 3600, "h") if s < 86400 else (s / 86400, "j")
    return f"il y a {max(0, int(n))} {unit}"


def size(n):
    for unit in ("o", "Ko", "Mo", "Go"):
        if n < 1000:
            return f"{n:.0f} {unit}"
        n /= 1000
    return f"{n:.1f} To"


def rights_text(r):
    parts = ["Internet"] if r["internet"] else []
    parts += {"all": ["toute la maison"], "some": [", ".join(r["targets"])], "none": []}[r["lan"]]
    parts += ["autres appareils"] if r["peers"] else []
    parts += ["administration"] if r["admin"] else []
    return " + ".join(parts)


def cmd_add(a):
    lan = "some" if a.machine else "none" if a.internet_seul else "all"
    rights = {"internet": not a.maison_seule, "lan": lan, "targets": a.machine or [], "peers": False, "admin": a.admin}
    show_handout(ask("device_add", name=a.name, hours=a.heures, rights=rights))


def cmd_pause(a):
    ask("device_pause", id=by_name(a.name)["id"], paused=True)
    print("En pause : coupé immédiatement.")


def cmd_resume(a):
    ask("device_pause", id=by_name(a.name)["id"], paused=False)
    print("Réactivé.")


def cmd_remove(a):
    d = by_name(a.name)
    if not a.yes and input(f"Supprimer définitivement « {d['name']} » ? [o/N] ").strip().lower() not in ("o", "oui"):
        return print("Annulé.")
    ask("device_remove", id=d["id"])
    print("Supprimé : cet appareil ne peut plus se connecter.")


def cmd_rekey(a):
    show_handout(ask("device_rekey", id=by_name(a.name)["id"]))


def cmd_passwd(a):
    ask("password", new=new_secret("Nouveau mot de passe de l'interface", auth.MIN_PASSWORD))
    print("Mot de passe enregistré. Tous les navigateurs sont déconnectés.")


def cmd_reset2fa(a):
    ask("totp_off")
    print("Double authentification désactivée. Réactive-la dans l'interface, page Sécurité.")


def cmd_blocage(a):
    if a.etat:
        ask("dns_blocking", on=a.etat == "on", minutes=a.minutes)
    res = ask("dns_overview")
    left = f", retour dans {res['timer'] / 60:.0f} min" if res.get("timer") else ""
    print(("Blocage des publicités actif" if res["blocking"] else "Blocage des publicités coupé" + left)
          + f" : {res['blocked']} requêtes bloquées sur {res['total']} depuis 24 h.")


def cmd_backup(a):
    res = ask("backup", passphrase=new_secret("Phrase secrète de la sauvegarde", backup.MIN_PASSPHRASE))
    if res.get("warning"):
        print("ATTENTION. " + res["warning"])
    out = Path(a.file or res["file"])
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)   # n'écrase jamais un fichier
    with os.fdopen(fd, "wb") as f:
        f.write(base64.b64decode(res["data"]))
    print(f"Écrit dans {out}. Copie ce fichier AILLEURS que sur le Pi.")


def cmd_restore(a):
    cfg = Config.load(CONFIG)
    content = backup.decrypt(Path(a.file).read_bytes(), getpass.getpass("Phrase secrète : "))
    net = {k: v for k, v in content["network"].items() if k in ("port", "subnet4", "subnet6", "endpoint")}
    new = Config(**{**cfg.__dict__, **net})
    new.validate()
    made = time.strftime("%d/%m/%Y", time.localtime(int(content["created"])))
    print(f"Sauvegarde du {made} : {len(content['state']['devices'])} appareil(s) du VPN"
          + (", listes et règles du filtrage." if content.get("dns") else ", sans le filtrage."))
    if input("Remplacer la configuration actuelle de ce Pi ? [o/N] ").strip().lower() not in ("o", "oui"):
        return print("Annulé.")
    p = paths(new)
    subprocess.run(["systemctl", "stop", "vpn-service", f"wg-quick@{cfg.interface}"], check=False)
    for f in (p["state"], p["key"], CONFIG):
        if os.path.exists(f):
            os.replace(f, f + ".avant-restauration")
    write_private(p["key"], content["server_key"] + "\n")
    write_private(p["state"], json.dumps(content["state"], ensure_ascii=False, indent=1))
    new.save(CONFIG)
    cmd_render(a)
    run(["systemctl", "start", f"wg-quick@{new.interface}", "vpn-service"])
    if content.get("dns") and cfg.pihole:
        res = dns_link().call({"action": "import", "args": content["dns"]})
        print("Filtrage restauré : les listes se retéléchargent." if res.get("ok") else
              f"ATTENTION, le filtrage n'a pas été restauré : {res.get('error')}")
    print("Restauré. Les appareils se reconnectent sans rien changer.\n"
          f"Pour finir : mets WG_PORT=\"{new.port}\", WG_SUBNET=\"{new.subnet4}\" et WG_ENDPOINT=\"{new.endpoint}\"\n"
          "dans config.env, puis lance sudo ./install.sh.")


def cmd_render(a):
    """Au démarrage, avant le tunnel : un invité expiré Pi éteint n'est pas rechargé."""
    cfg = Config.load(CONFIG)
    p = paths(cfg)
    state = load_state(p["state"])
    lan6 = System(cfg).lan6_prefixes() or []
    key = Path(p["key"]).read_text().strip()
    write_private(p["nft"], render_nft(cfg, state["devices"], lan6))
    write_private(p["conf"], render_wg_conf(cfg, state["devices"], key, p["nft"]))


def cmd_import(a):
    """Reprend les appareils de wireguard-pi5 et les alertes de Maison DNS (appelé par install.sh)."""
    cfg = Config.load(CONFIG)
    p = paths(cfg)
    import_devices(cfg, p)
    import_alerts(p["state"], OLD_DNS)


def import_alerts(state_path, old_path):
    try:
        old = json.loads(Path(old_path).read_text(encoding="utf-8"))["alerts"]
        state = load_state(state_path)
        if state["alerts"].get("channel") or not old["ntfy_topic"]:
            return
        state["alerts"] = clean_settings({
            "channel": "ntfy", "server": old.get("ntfy_url"), "topic": old["ntfy_topic"], "discreet": old.get("discreet", True),
            "threshold": old.get("threshold", 50), "window": old.get("window_min", 10), "cooldown": old.get("cooldown_min", 60),
            "watch": old.get("watch", []),
            "kinds": {"home": old.get("new_device", True), "health": old.get("health", True), "report": old.get("report", True)}}, {})
    except FileNotFoundError:
        return
    except (ValueError, KeyError, TypeError, AttributeError, VpnError):
        return print("Alertes de « Maison DNS » illisibles : règle-les de nouveau dans l'interface.")
    write_private(state_path, json.dumps(state, ensure_ascii=False, indent=1))
    print("Alertes de « Maison DNS » reprises : même sujet ntfy.")


def import_devices(cfg, p):
    if not os.path.exists(p["conf"]):
        return
    text = Path(p["conf"]).read_text(encoding="utf-8")
    if text.startswith("# Généré par VPN Maison"):
        return
    files = {f.stem: f.read_text(encoding="utf-8", errors="replace") for f in Path(p["conf"]).parent.glob("clients/*.conf")}
    devices, count = import_v1(text, files, cfg, System(cfg).lan6_prefixes() or [])
    if text.count("[Peer]") != count:
        raise VpnError(f"{p['conf']} contient une autre configuration WireGuard (PiVPN ?). Déplace ce fichier puis relance.")
    if os.path.exists(p["state"]):
        return
    if count:
        state = load_state(p["state"])
        state["devices"] = devices
        write_private(p["state"], json.dumps(state, ensure_ascii=False, indent=1))
        print(f"{count} appareil(s) repris de l'ancienne version, avec accès à toute la maison.")
        stale = [d["name"] for d in devices if d["stale"]]
        if stale:
            print("Nouveau QR code conseillé, leur configuration a changé : " + ", ".join(stale))


def cmd_serve(a):
    cfg = Config.load(CONFIG)
    user = pwd.getpwnam(WEB_USER)
    service = Service(cfg, System(cfg), paths(cfg), log=lambda m: print(m, flush=True),
                      dns=dns_link() if cfg.pihole else None)
    server = serve(service, SOCKET, {0, user.pw_uid}, grp.getgrnam(WEB_USER).gr_gid)
    threading.Thread(target=service.loop, daemon=True).start()
    if service.dns:
        threading.Thread(target=service.dns_loop, daemon=True).start()
    server.serve_forever()


def cmd_dns(a):
    from .dns.engine import main as run_filter
    if os.geteuid() == 0:
        raise VpnError("Le filtrage ne doit pas tourner en root.")
    run_filter()


def cmd_web(a):
    from .web import make_server
    if os.geteuid() == 0:
        raise VpnError("Le serveur web ne doit pas tourner en root.")
    make_server(Client(), ROOT, WEB_PORT, CA).serve_forever()


def cmd_doctor(a):
    cfg = Config.load(CONFIG)
    p, bad = paths(cfg), 0

    def check(label, test, hint=""):
        nonlocal bad
        try:
            good = test()
        except Exception:
            good = False
        bad += not good
        print(("  \033[32mOK\033[0m   " if good else "  \033[31mNON\033[0m  ") + label + ("" if good or not hint else f"\n         -> {hint}"))

    def out(*cmd):
        return subprocess.run(cmd, capture_output=True, text=True, timeout=15).stdout

    def private(path):
        st = os.stat(path)
        return st.st_uid == 0 and not st.st_mode & 0o077

    def sysctl(name, value):
        return Path("/proc/sys/" + name.replace(".", "/")).read_text().strip() == value

    def dig(name, *opts):
        return out("dig", name, "+time=5", "+tries=1", *opts)

    print("Services")
    for unit in (f"wg-quick@{cfg.interface}", "vpn-service", "vpn-web", "caddy",
                 *(["vpn-dns", "pihole-FTL"] if cfg.pihole else []), *(["unbound"] if cfg.unbound else [])):
        check(unit, lambda: out("systemctl", "is-active", unit).strip() == "active", f"sudo journalctl -u {unit} -n 30")
    print("Tunnel et pare-feu")
    check(f"interface {cfg.interface} présente", lambda: os.path.exists(f"/sys/class/net/{cfg.interface}"))
    check(f"écoute sur UDP {cfg.port}", lambda: out("ss", "-Hlun", f"sport = :{cfg.port}").strip())
    check("routage IPv4 activé", lambda: sysctl("net.ipv4.ip_forward", "1"), "sudo sysctl --system")
    check(f"route vers Internet par {cfg.lan_if}", lambda: f"dev {cfg.lan_if} " in out("ip", "-4", "route", "show", "default") + " ",
          "La carte réseau a changé ? Relance sudo ./install.sh")
    check("pare-feu des appareils chargé", lambda: "chain depuis_vpn " in out("nft", "list", "table", "inet", "vpn_maison"), "sudo systemctl restart vpn-service")
    check("heure du Pi synchronisée", lambda: out("timedatectl", "show", "-p", "NTPSynchronized", "--value").strip() == "yes", "timedatectl")
    if cfg.home_ipv6:
        print("IPv6")
        check("routage IPv6 activé", lambda: sysctl("net.ipv6.conf.all.forwarding", "1"), "sudo sysctl --system")
        # Un routeur ignore les annonces de la box, sauf avec accept_ra=2 ou NetworkManager
        check("le Pi garde la route IPv6 de la box", lambda: sysctl(f"net.ipv6.conf.{cfg.lan_if}.accept_ra", "2")
              or out("systemctl", "is-active", "NetworkManager").strip() == "active", "sudo sysctl --system")
        check("route IPv6 par défaut", lambda: out("ip", "-6", "route", "show", "default").strip())
        check("traduction d'adresses IPv6 (NAT66)", lambda: "ip6 saddr" in out("nft", "list", "chain", "inet", "vpn_maison", "sortie_nat"),
              "sudo systemctl restart vpn-service")
    print("Protection des secrets")
    for f in (p["key"], p["conf"], p["state"], CONFIG):
        check(f"{f} lisible par root seulement", lambda: private(f), f"sudo chmod 600 {f}")
    check("le serveur web ne tourne pas en root", lambda: out("systemctl", "show", "vpn-web", "-p", "User", "--value").strip() == WEB_USER)
    check("mot de passe de l'interface défini", lambda: load_state(p["state"])["auth"]["password"], "sudo vpn passwd")

    def loopback_only(port):
        rows = [r for r in out("ss", "-Hltn", f"sport = :{port}").split("\n") if r]
        return rows and all("127.0.0.1:" in r or "[::1]:" in r for r in rows)
    check("serveur web caché derrière Caddy", lambda: loopback_only(WEB_PORT))
    print("Interface HTTPS")

    def https():
        ctx = ssl.create_default_context(cafile=CA)
        with urllib.request.urlopen(f"https://localhost:{cfg.https_port}/", timeout=8, context=ctx) as r:
            return r.status == 200
    check("page servie avec un certificat valide", https, "sudo journalctl -u caddy -n 30")

    check("certificat valable encore au moins 20 jours", lambda: (System(cfg).health()["cert_days"] or 0) >= 20,
          "sudo systemctl start vpn-cert.service")
    if cfg.pihole:
        print("Filtrage")
        check("Pi-hole répond aux appareils", lambda: dig("pi-hole.net", "+short", "@" + cfg.ip4(1)).strip(), "sudo systemctl restart pihole-FTL")
        check("les publicités sont bloquées", lambda: dig("doubleclick.net", "+short", "@" + cfg.ip4(1)).strip() == "0.0.0.0",
              "Blocage en pause ? sudo vpn blocage on. Sinon, page Filtrage, « Domaines et listes » : Mettre à jour")
        check("l'interface sait parler à Pi-hole", lambda: "total" in ask("dns_overview"), "Relance sudo ./install.sh")
        check("l'interface d'origine de Pi-hole est cachée", lambda: loopback_only(8081), "Relance sudo ./install.sh")

        def encrypted_dns():
            ctx = ssl.create_default_context(cafile=CA)
            query = b"\0\x2a\x01\0\0\x01\0\0\0\0\0\0\x07pi-hole\x03net\0\0\x01\0\x01"
            with socket.create_connection((cfg.lan_ip or "127.0.0.1", DOT_PORT), 6) as raw, \
                    ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                tls.sendall(struct.pack(">H", len(query)) + query)
                return tls.recv(4096)[2:4] == b"\0\x2a"
        if out("ss", "-Hltn", f"sport = :{DOT_PORT}").strip() or "DOT=yes" in out("systemctl", "show", "vpn-dns", "-p", "Environment"):
            check("le DNS chiffré répond (port 853)", encrypted_dns, "sudo journalctl -u vpn-dns -n 30")
        check("Pi-hole n'écoute que la maison et le VPN", lambda: "LOCAL" in out("pihole-FTL", "--config", "dns.listeningMode").upper(),
              "sudo pihole-FTL --config dns.listeningMode LOCAL")
        check(f"noms des appareils connus (pi.{cfg.vpn_domain})",
              lambda: dig(f"pi.{cfg.vpn_domain}", "+short", "@" + cfg.ip4(1)).strip() == cfg.ip4(1), "sudo systemctl restart vpn-service pihole-FTL")
    if cfg.unbound:
        at = ("@127.0.0.1", "-p", "5335")
        dot = "forward-tls-upstream: yes" in out("cat", "/etc/unbound/unbound.conf.d/pi-hole.conf")
        check("Pi-hole passe par Unbound", lambda: "127.0.0.1#5335" in out("pihole-FTL", "--config", "dns.upstreams"), "sudo ./install.sh")
        check("Unbound trouve les sites", lambda: "status: NOERROR" in dig("pi-hole.net", *at),
              "Port 853 bloqué, ou heure du Pi fausse" if dot else "Heure du Pi fausse, ou DNS intercepté par la box : essaie UNBOUND_MODE=\"dot\"")
        check("DNSSEC : une fausse signature est refusée", lambda: "status: SERVFAIL" in dig("fail01.dnssec.works", *at))
        check("DNSSEC : une vraie signature est reconnue", lambda: re.search(r"^;; flags:[^;]* ad[ ;]", dig("dnssec.works", "+ad", *at), re.M))
        if dot:
            def encrypted():
                dig(f"doctor-{int(time.time())}.dnssec.works", *at)     # nom unique : jamais en cache
                return out("ss", "-Htn", "state", "established", "( dport = :853 )").strip()
            check("les requêtes DNS partent chiffrées", encrypted, "sudo journalctl -u unbound -n 30")
    print("Accès depuis Internet")
    check("adresse publique réglée", lambda: cfg.endpoint, "WG_ENDPOINT dans config.env")
    if cfg.endpoint:
        def resolve(family):
            try:
                return {r[4][0] for r in socket.getaddrinfo(cfg.endpoint, cfg.port, family)}
            except OSError:
                return set()
        v4, v6 = resolve(socket.AF_INET), resolve(socket.AF_INET6)
        check(f"{cfg.endpoint} existe", lambda: v4 or v6, "Vérifie WG_ENDPOINT, et duckdns.org si tu l'utilises")
        if v4 and all(ipaddress.ip_address(a).is_private for a in v4):
            print("  --   Essai sur place : le VPN ne marche que sur le même réseau que le Pi")
            check("cette adresse est celle du Pi", lambda: cfg.lan_ip in v4, "L'adresse du Pi a changé : corrige WG_ENDPOINT")
        elif v4:
            public = out("curl", "-4", "-fsS", "--max-time", "8", "https://api.ipify.org").strip()
            check(f"son IPv4 est bien celle de la maison ({public or 'inconnue'})", lambda: public in v4,
                  "L'adresse a changé : utilise DuckDNS (guide, chapitre 2)")
        if v4 and cfg.endpoint.lower().endswith((".fbxos.fr", ".freeboxos.fr")):
            pass   # nom d'une Freebox : son IPv6 est celle de la box, et les applications WireGuard préfèrent l'IPv4
        elif v6:
            mine = re.findall(r"inet6 ([0-9a-f:]+)/", out("ip", "-6", "addr", "show", "dev", cfg.lan_if, "scope", "global"))
            check("son IPv6 est bien celle du Pi", lambda: v6 & set(mine), "Relance sudo ./install.sh, ou vérifie DuckDNS")
    print("\nTout va bien côté Pi." if not bad else f"\n{bad} point(s) à corriger.")
    print(f"À vérifier sur la box : UDP {cfg.port} redirigé vers {cfg.lan_ip or 'le Pi'}"
          + (f", et DNS réglé sur {cfg.lan_ip or 'le Pi'}." if cfg.pihole else ".")
          + f" Ne redirige JAMAIS les ports {cfg.https_port}, 53 et 853.")
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(prog="vpn", description="VPN Maison : VPN, blocage des publicités et contrôle parental")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="commande")

    def add(name, func, text=None, **kw):
        s = sub.add_parser(name, **({"help": text} if text else {}), **kw)
        s.set_defaults(func=func)
        return s
    add("list", cmd_list, "liste les appareils")
    s = add("add", cmd_add, "ajoute un appareil et affiche son QR code")
    s.add_argument("name")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--internet-seul", action="store_true", help="aucun accès à la maison")
    g.add_argument("--machine", action="append", metavar="IP[:PORT]", help="seulement cette machine de la maison (répétable)")
    s.add_argument("--maison-seule", action="store_true", help="son Internet ne passe pas par la maison")
    s.add_argument("--admin", action="store_true", help="peut ouvrir l'interface et se connecter en SSH")
    s.add_argument("--heures", type=int, help="accès temporaire")
    for name, func, text in (("pause", cmd_pause, "coupe un appareil sans le supprimer"), ("resume", cmd_resume, "réactive un appareil"),
                             ("rekey", cmd_rekey, "donne une nouvelle clé (nouveau QR code)")):
        add(name, func, text).add_argument("name")
    s = add("remove", cmd_remove, "supprime un appareil")
    s.add_argument("name")
    s.add_argument("-y", "--yes", action="store_true")
    s = add("blocage", cmd_blocage, "montre, coupe ou remet le blocage des publicités")
    s.add_argument("etat", nargs="?", choices=("on", "off"))
    s.add_argument("--minutes", type=int, default=0, help="avec « off » : remis automatiquement après ce délai")
    add("passwd", cmd_passwd, "change le mot de passe de l'interface")
    add("reset-2fa", cmd_reset2fa, "désactive la double authentification (téléphone perdu)")
    add("backup", cmd_backup, "crée une sauvegarde chiffrée").add_argument("file", nargs="?")
    add("restore", cmd_restore, "restaure une sauvegarde").add_argument("file")
    add("doctor", cmd_doctor, "vérifie toute l'installation")
    for name, func in (("render", cmd_render), ("import-v1", cmd_import), ("serve", cmd_serve), ("web", cmd_web), ("dns", cmd_dns)):
        add(name, func)
    a = ap.parse_args()
    if a.cmd not in ("web", "dns") and os.geteuid() != 0:
        sys.exit("Lance cette commande avec sudo.")
    os.umask(0o077)
    try:
        sys.exit(a.func(a) or 0)
    except VpnError as e:
        sys.exit(f"Erreur : {e}")
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nAnnulé.")
    except OSError as e:
        sys.exit(f"Erreur : {e}")


if __name__ == "__main__":
    main()
