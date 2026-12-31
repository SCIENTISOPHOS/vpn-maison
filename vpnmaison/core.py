"""
Cœur du VPN : réglages, appareils, droits, et génération des deux fichiers
qui comptent vraiment :

  - wg0.conf : QUI a le droit d'entrer (clés publiques des appareils)
  - le pare-feu nftables : OÙ chacun a le droit d'aller une fois entré

Ce module ne lance aucune commande : il transforme des données en texte.
C'est ce qui permet de le tester entièrement sans Raspberry Pi.
"""

import ipaddress
import json
import os
import re
import secrets
import tempfile
import time
import unicodedata
from dataclasses import asdict, dataclass, field

STATE_VERSION = 1
NFT_TABLE = "vpn_maison"
MAX_GUEST_DAYS = 365
MAX_TARGETS = 20

# Adresses qui ne sont pas "Internet" : interdites à un appareil limité à Internet
PRIVATE4 = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
            "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3"]
PRIVATE6 = ["::/8", "fc00::/7", "fe80::/10", "ff00::/8"]


class VpnError(Exception):
    """Erreur prévue, dont le message (en français) peut être montré à l'utilisateur."""


# ---------------------------------------------------------------------------
# Réglages du serveur (écrits par install.sh)
# ---------------------------------------------------------------------------
@dataclass
class Config:
    interface: str = "wg0"
    port: int = 51820
    subnet4: str = "10.8.0"            # réseau /24
    subnet6: str = "fd00:0:0::"        # préfixe privé /64, terminé par "::"
    endpoint: str = ""                 # nom ou IP publique
    dns: list = field(default_factory=lambda: ["9.9.9.9", "149.112.112.112"])
    lan_if: str = "eth0"
    lan4: str = ""
    lan_ip: str = ""
    home_ipv6: bool = False
    pihole: bool = False
    unbound: bool = False
    vpn_domain: str = "vpn"
    https_port: int = 8443
    admin_ports: list = field(default_factory=lambda: [22, 8443])
    allow_extra: list = field(default_factory=list)

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
        cfg = cls(**{k: v for k, v in raw.items() if k in cls.__dataclass_fields__})
        cfg.validate()
        return cfg

    def save(self, path):
        write_private(path, json.dumps(asdict(self), indent=2, ensure_ascii=False) + "\n")

    def validate(self):
        """Ces valeurs finissent dans des fichiers lus par root : tout est contrôlé."""
        for name in (self.interface, self.lan_if):
            if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", str(name)):
                raise VpnError(f"Nom d'interface invalide : {name!r}")
        for port in [self.port, self.https_port, *self.admin_ports]:
            if not (isinstance(port, int) and 1 <= port <= 65535):
                raise VpnError(f"Port invalide : {port!r}")
        try:
            ipaddress.IPv4Network(self.subnet4 + ".0/24")
            net6 = ipaddress.IPv6Network(self.subnet6 + "/64")
            if self.lan4:
                lan = ipaddress.IPv4Network(self.lan4)
                if lan.overlaps(ipaddress.IPv4Network(self.subnet4 + ".0/24")):
                    raise VpnError("Le réseau du VPN et celui de la maison se chevauchent : change WG_SUBNET.")
            if self.lan_ip:
                ipaddress.IPv4Address(self.lan_ip)
            for d in self.dns:
                ipaddress.ip_address(d)
            for n in self.allow_extra:
                ipaddress.ip_network(n)
        except ValueError as e:
            raise VpnError(f"Adresse invalide dans les réglages : {e}") from None
        if not net6.is_private or not self.subnet6.endswith("::"):
            raise VpnError("Le préfixe IPv6 du VPN doit être privé (fd…) et finir par « :: ».")
        if self.endpoint and not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", self.endpoint):
            raise VpnError(f"Adresse publique invalide : {self.endpoint!r}")
        if not re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?", self.vpn_domain):
            raise VpnError(f"Domaine VPN invalide : {self.vpn_domain!r}")

    def ip4(self, host):
        return f"{self.subnet4}.{host}"

    def ip6(self, host):
        # Même numéro écrit pareil : 10.8.0.25 <-> fd…::25
        return str(ipaddress.ip_address(f"{self.subnet6}{host}"))

    def endpoint_full(self):
        host = f"[{self.endpoint}]" if ":" in self.endpoint else self.endpoint
        return f"{host}:{self.port}"


# ---------------------------------------------------------------------------
# Fichiers
# ---------------------------------------------------------------------------
def write_private(path, text, mode=0o600):
    """Écriture atomique : en cas de coupure de courant, on garde l'ancien
    fichier ou le nouveau, jamais un fichier à moitié écrit."""
    path = os.fspath(path)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            if hasattr(os, "fchmod"):      # sur le fichier ouvert : pas de lien piégé possible
                os.fchmod(f.fileno(), mode)
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def empty_state():
    return {
        "version": STATE_VERSION,
        "devices": [],
        "auth": {"password": "", "totp": "", "totp_last": 0, "recovery": []},
        "alerts": {},
        "last_backup": 0,
    }


def load_state(path):
    try:
        with open(path, encoding="utf-8") as f:
            state = json.load(f)
    except FileNotFoundError:
        return empty_state()
    except ValueError as e:
        # Surtout ne pas repartir de zéro : cela effacerait appareils et mot de passe
        raise VpnError(f"{path} est illisible ({e}). Restaure une sauvegarde.") from None
    return check_state(state)


def check_state(state):
    """Contrôle un état lu sur disque ou issu d'une sauvegarde."""
    if not isinstance(state, dict) or state.get("version") != STATE_VERSION:
        raise VpnError("Format de données inconnu (version différente ?).")
    base = empty_state()
    for key, default in base.items():
        if not isinstance(state.get(key, default), type(default)):
            raise VpnError(f"Données incohérentes : champ {key}.")
    auth = {**base["auth"], **state.get("auth", {})}
    out = {**base, **{k: state[k] for k in base if k in state}, "auth": auth}
    hosts, keys = set(), set()
    for d in out["devices"]:
        try:
            ok = (re.fullmatch(r"[0-9a-f]{8}", d["id"]) and clean_name(d["name"])
                  and type(d["host"]) is int and 2 <= d["host"] <= 254
                  and is_key(d["pub"]) and is_key(d["psk"])
                  and d["host"] not in hosts and d["pub"] not in keys)
            d["rights"] = clean_rights(d["rights"], None)
            d["paused"] = bool(d.get("paused"))
            d["expires"] = int(d["expires"]) if d.get("expires") else None
            for k in ("created", "last_seen"):
                d[k] = int(d.get(k) or 0)
            d["stale"] = bool(d.get("stale"))
            d["ended"] = bool(d.get("ended"))
        except (KeyError, TypeError, ValueError):
            ok = False
        if not ok:
            raise VpnError("Données incohérentes : un appareil est invalide.")
        hosts.add(d["host"])
        keys.add(d["pub"])
    return out


# ---------------------------------------------------------------------------
# Validation de ce qui vient de l'utilisateur
# ---------------------------------------------------------------------------
def is_key(text):
    return isinstance(text, str) and re.fullmatch(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=", text) is not None


def clean_name(name):
    name = unicodedata.normalize("NFC", str(name or "")).strip()
    if not re.fullmatch(r"\w[\w .'’-]{0,31}", name) or name[0] == "_":
        raise VpnError("Nom invalide : 1 à 32 lettres, chiffres, espaces ou tirets, en commençant par une lettre ou un chiffre.")
    return name


def slug(name):
    """« Téléphone d'Anaïs » -> « telephone-d-anais » (nom DNS et nom de fichier)."""
    text = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", text).strip("-") or "appareil"


def clean_target(text, cfg):
    """« 192.168.1.20 » ou « 192.168.1.20:445 » -> (ip, port ou None), dans la maison seulement."""
    m = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?", str(text).strip(), re.ASCII)
    try:
        ip = ipaddress.IPv4Address(m.group(1)) if m else None
        port = int(m.group(2)) if m and m.group(2) else None
    except ValueError:
        ip = None
    if ip is None or (port is not None and not 1 <= port <= 65535):
        raise VpnError(f"Adresse invalide : « {str(text)[:40]} ». Exemple : 192.168.1.20 ou 192.168.1.20:445.")
    if cfg and cfg.lan4 and ip not in ipaddress.IPv4Network(cfg.lan4):
        raise VpnError(f"{ip} n'est pas dans le réseau de la maison ({cfg.lan4}).")
    return f"{ip}:{port}" if port else str(ip)


def clean_rights(raw, cfg):
    if not isinstance(raw, dict):
        raise VpnError("Droits manquants.")
    lan = raw.get("lan", "none")
    if lan not in ("none", "all", "some"):
        raise VpnError("Accès à la maison invalide.")
    targets = raw.get("targets") or []
    if not isinstance(targets, list) or len(targets) > MAX_TARGETS:
        raise VpnError(f"{MAX_TARGETS} machines au maximum.")
    targets = list(dict.fromkeys(clean_target(t, cfg) for t in targets)) if lan == "some" else []
    if lan == "some" and not targets:
        raise VpnError("Indique au moins une machine autorisée.")
    rights = {"internet": raw.get("internet") is True, "lan": lan, "targets": targets,
              "peers": raw.get("peers") is True, "admin": raw.get("admin") is True}
    if not (rights["internet"] or lan != "none" or rights["peers"] or rights["admin"]):
        raise VpnError("Cet appareil n'aurait accès à rien : choisis au moins un droit.")
    return rights


# ---------------------------------------------------------------------------
# Appareils
# ---------------------------------------------------------------------------
def is_active(dev, now=None):
    now = time.time() if now is None else now
    # « ended » reste vrai même si l'horloge du Pi retarde après une coupure de courant
    return not dev["paused"] and not dev["ended"] and not (dev["expires"] and dev["expires"] <= now)


def find(state, dev_id):
    for d in state["devices"]:
        if d["id"] == dev_id:
            return d
    raise VpnError("Appareil introuvable (déjà supprimé ?).")


def check_unique(state, name, ignore_id=None):
    for d in state["devices"]:
        if d["id"] != ignore_id and slug(d["name"]) == slug(name):
            raise VpnError(f"Un appareil s'appelle déjà « {d['name']} ».")


def new_device(state, name, rights, pub, psk, expires=None, now=None):
    now = int(time.time() if now is None else now)
    name = clean_name(name)
    check_unique(state, name)
    used = {d["host"] for d in state["devices"]}
    host = next((i for i in range(2, 255) if i not in used), None)
    if host is None:
        raise VpnError("Plus d'adresse libre : 253 appareils au maximum.")
    dev = {"id": secrets.token_hex(4), "name": name, "host": host, "pub": pub, "psk": psk,
           "created": now, "expires": expires, "paused": False, "rights": rights,
           "stale": False, "ended": False, "last_seen": 0}
    state["devices"].append(dev)
    return dev


def clean_expiry(hours, now=None):
    """Durée en heures -> date d'expiration (None = permanent)."""
    if hours in (None, 0, ""):
        return None
    if type(hours) is not int or not 1 <= hours <= MAX_GUEST_DAYS * 24:
        raise VpnError(f"Durée invalide : de 1 heure à {MAX_GUEST_DAYS} jours.")
    return int(time.time() if now is None else now) + hours * 3600


def client_routes(cfg, rights, lan6=()):
    """Ce que l'appareil envoie dans le tunnel. Déduit de ses droits."""
    if rights["internet"]:
        # ::/0 même si la maison n'a pas l'IPv6 : sinon l'IPv6 du téléphone
        # passerait À CÔTÉ du VPN, en clair (fuite IPv6).
        return ["0.0.0.0/0", "::/0"]
    routes = [f"{cfg.subnet4}.0/24", f"{cfg.subnet6}/64"]
    if rights["lan"] == "all":
        routes += [r for r in [cfg.lan4, *lan6] if r]
    elif rights["lan"] == "some":
        routes += sorted({t.split(":")[0] + "/32" for t in rights["targets"]})
    return routes


def client_config(cfg, dev, private_key, server_pub, lan6=()):
    """Fichier à importer dans l'application WireGuard. Contient la clé PRIVÉE
    de l'appareil : il est montré une fois et n'est jamais enregistré."""
    dns = [cfg.ip4(1), cfg.ip6(1)] if cfg.pihole else (cfg.dns if dev["rights"]["internet"] else [])
    lines = ["[Interface]",
             f"PrivateKey = {private_key}",
             f"Address = {cfg.ip4(dev['host'])}/32, {cfg.ip6(dev['host'])}/128"]
    if dns:
        lines.append("DNS = " + ", ".join(dns))
    lines += ["", "[Peer]",
              f"PublicKey = {server_pub}",
              f"PresharedKey = {dev['psk']}",
              f"Endpoint = {cfg.endpoint_full()}",
              "AllowedIPs = " + ", ".join(client_routes(cfg, dev["rights"], lan6)),
              "PersistentKeepalive = 25"]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# WireGuard
# ---------------------------------------------------------------------------
def render_peers(cfg, devices, now=None):
    out = []
    for d in devices:
        if is_active(d, now):
            # AllowedIPs côté serveur = "cette clé n'a droit qu'à CETTE adresse" :
            # un appareil ne peut pas prendre l'adresse (donc les droits) d'un autre.
            out.append(f"\n# {d['id']}\n[Peer]\nPublicKey = {d['pub']}\nPresharedKey = {d['psk']}\n"
                       f"AllowedIPs = {cfg.ip4(d['host'])}/32, {cfg.ip6(d['host'])}/128\n")
    return "".join(out)


def render_wg_sync(cfg, devices, server_key, now=None):
    """Version pour « wg syncconf » : applique les changements sans couper personne."""
    return (f"[Interface]\nPrivateKey = {server_key}\nListenPort = {cfg.port}\n"
            + render_peers(cfg, devices, now))


def render_wg_conf(cfg, devices, server_key, nft_path, now=None):
    """Version pour wg-quick, au démarrage du Pi."""
    return (
        "# Généré par VPN Maison : ne pas modifier, utilise l'interface web ou « sudo vpn »\n"
        "[Interface]\n"
        f"Address = {cfg.ip4(1)}/24, {cfg.ip6(1)}/64\n"
        f"ListenPort = {cfg.port}\n"
        f"PrivateKey = {server_key}\n"
        # PreUp : le pare-feu est en place AVANT le tunnel. S'il échoue, le VPN ne démarre pas.
        f"PreUp = nft -f {nft_path}\n"
        f"PostDown = nft delete table inet {NFT_TABLE} || true\n"
        + render_peers(cfg, devices, now))


# ---------------------------------------------------------------------------
# Pare-feu
# ---------------------------------------------------------------------------
def render_nft(cfg, devices, lan6=(), now=None):
    wg, lan = f'"{cfg.interface}"', f'"{cfg.lan_if}"'
    lan6 = [str(ipaddress.IPv6Network(n)) for n in lan6]
    active = [d for d in devices if is_active(d, now)]
    reject = "reject with icmpx type admin-prohibited"
    ports = "{ " + ", ".join(str(p) for p in sorted(set(cfg.admin_ports) | {cfg.https_port})) + " }"
    private4 = PRIVATE4 + ([cfg.lan4] if cfg.lan4 else [])

    o = ["#!/usr/sbin/nft -f",
         "# Généré par VPN Maison : droits de chaque appareil. Ne pas modifier.",
         f"table inet {NFT_TABLE}", f"delete table inet {NFT_TABLE}", "",
         f"table inet {NFT_TABLE} {{",
         "    # Tout ce qui n'est pas Internet",
         "    set prive4 { type ipv4_addr; flags interval; auto-merge; elements = { " + ", ".join(private4) + " }; }",
         "    set prive6 { type ipv6_addr; flags interval; auto-merge; elements = { " + ", ".join(PRIVATE6 + lan6) + " }; }",
         ""]

    for d in active:
        r, h = d["rights"], d["host"]
        o.append(f"    chain vers_reseau_{h} {{")
        for t in r["targets"]:
            ip, _, port = t.partition(":")
            if port:
                o.append(f"        oifname {lan} ip daddr {ip} meta l4proto {{ tcp, udp }} th dport {port} accept")
            else:
                o.append(f"        oifname {lan} ip daddr {ip} accept")
        if r["lan"] == "all":
            if cfg.lan4:
                o.append(f"        oifname {lan} ip daddr {cfg.lan4} accept")
            for n in lan6:
                o.append(f"        oifname {lan} ip6 daddr {n} accept")
        if r["peers"]:
            o.append(f"        oifname {wg} accept")
        if r["internet"]:
            o.append(f"        oifname {lan} ip daddr != @prive4 accept")
            if cfg.home_ipv6:
                o.append(f"        oifname {lan} ip6 daddr != @prive6 accept")
        o += [f"        {reject}", "    }"]

        o.append(f"    chain vers_pi_{h} {{")
        if r["admin"]:
            o.append("        accept")
        else:
            # SSH et l'interface web : réservés aux appareils administrateurs
            o.append(f"        tcp dport {ports} {reject}")
            for t in r["targets"]:
                ip, _, port = t.partition(":")
                if ip == cfg.lan_ip:
                    o.append(f"        ip daddr {ip} "
                             + (f"meta l4proto {{ tcp, udp }} th dport {port} " if port else "") + "accept")
            if r["lan"] == "all":
                o.append("        accept")
            o.append(f"        {reject}")
        o += ["    }", ""]

    def dispatch(prefix):
        rows = []
        if active:
            rows.append("        ip saddr vmap { " + ", ".join(
                f"{cfg.ip4(d['host'])} : jump {prefix}_{d['host']}" for d in active) + " }")
            rows.append("        ip6 saddr vmap { " + ", ".join(
                f"{cfg.ip6(d['host'])} : jump {prefix}_{d['host']}" for d in active) + " }")
        return rows + ["        drop"]

    o += ["    # Paquets d'un appareil VPN vers la maison, Internet ou un autre appareil.",
          "    # Seules les RÉPONSES passent d'office : retirer un droit coupe donc aussi",
          "    # les connexions déjà ouvertes, pas seulement les nouvelles.",
          "    chain depuis_vpn {",
          "        ct direction reply ct state established,related accept",
          *dispatch("vers_reseau"), "    }", "",
          "    # Paquets d'un appareil VPN vers le Pi lui-même",
          "    chain depuis_vpn_pi {",
          "        ct direction reply ct state established,related accept"]
    if cfg.pihole:
        o.append("        meta l4proto { tcp, udp } th dport 53 accept")
    o += ["        icmp type echo-request accept",
          "        icmpv6 type { echo-request, nd-neighbor-solicit, nd-neighbor-advert } accept",
          *dispatch("vers_pi"), "    }", "",
          "    chain transit {",
          "        type filter hook forward priority filter; policy accept;",
          f"        iifname {wg} tcp flags syn / syn,rst tcp option maxseg size set rt mtu",
          f"        oifname {wg} tcp flags syn / syn,rst tcp option maxseg size set rt mtu",
          f"        iifname {wg} jump depuis_vpn",
          "        # Personne à la maison ou sur Internet ne peut ouvrir une connexion vers un appareil",
          f"        iifname != {wg} oifname {wg} ct state established,related accept",
          f"        iifname != {wg} oifname {wg} drop",
          "    }",
          "    chain entree {",
          "        type filter hook input priority filter; policy accept;",
          f"        iifname {wg} jump depuis_vpn_pi",
          "    }",
          "    chain sortie_nat {",
          "        type nat hook postrouting priority srcnat; policy accept;",
          f"        ip saddr {cfg.subnet4}.0/24 oifname {lan} masquerade"]
    if cfg.home_ipv6 or lan6:
        o.append(f"        ip6 saddr {cfg.subnet6}/64 oifname {lan} masquerade")
    o += ["    }", "}", ""]
    return "\n".join(o)


# ---------------------------------------------------------------------------
# Noms des appareils dans Pi-hole, et reprise de l'ancienne version
# ---------------------------------------------------------------------------
def render_hosts(cfg, devices):
    rows = ["# Généré par VPN Maison"]
    for host, name in [(1, "pi")] + [(d["host"], slug(d["name"])) for d in devices]:
        rows += [f"{cfg.ip4(host)} {name}.{cfg.vpn_domain}", f"{cfg.ip6(host)} {name}.{cfg.vpn_domain}"]
    return "\n".join(rows) + "\n"


def import_v1(text, files=None, cfg=None, lan6=(), now=None):
    """Récupère les clients du wg0.conf de la première version. « files » :
    anciennes configurations {nom: texte}, pour garder le mode de chacun et
    signaler celles qui ne correspondent plus au serveur."""
    state, count = empty_state(), 0
    def routed(conf):      # en ensembles : l'ordre des adresses ne compte pas
        return {k: set(v.replace(",", " ").split()) for k, v in re.findall(r"^(DNS|Endpoint|AllowedIPs) = (.+)$", conf, re.M)}
    for name, body in re.findall(r"^### BEGIN client (\S+)\n(.*?)^### END client ", text, re.M | re.S):
        val = dict(re.findall(r"^(\w+) = (.+)$", body, re.M))
        m = re.match(r"\d+\.\d+\.\d+\.(\d+)/32", val.get("AllowedIPs", ""))
        if m and is_key(val.get("PublicKey")) and is_key(val.get("PresharedKey")):
            conf = routed((files or {}).get(name, ""))
            # Mode « --split » : son trafic Internet ne passait pas par la maison
            split = "AllowedIPs" in conf and "0.0.0.0/0" not in conf["AllowedIPs"]
            rights = {"internet": not split, "lan": "all", "targets": [], "peers": False, "admin": False}
            name = name.lstrip("_-")[:28] or "appareil"
            if any(slug(d["name"]) == slug(name) for d in state["devices"]):
                name += "-" + m.group(1)      # « pc_1 » et « pc-1 » auraient le même nom DNS
            dev = new_device(state, name, rights, val["PublicKey"], val["PresharedKey"], now=now)
            dev["host"] = int(m.group(1))
            if conf and cfg:
                wanted = routed(client_config(cfg, dev, "", "", lan6))
                dev["stale"] = any(conf.get(k) != v for k, v in wanted.items())
            count += 1
    return check_state(state)["devices"], count
