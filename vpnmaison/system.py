"""Tout ce qui touche au système : wg, nft, services, capteurs. Remplacé par
un faux système en mode démo et dans les tests."""

import os
import signal
import subprocess
import time

from .core import VpnError


def run(cmd, text=None):
    """Jamais de shell : les arguments ne peuvent pas être interprétés. Les
    secrets passent par l'entrée standard, invisible dans « ps »."""
    try:
        p = subprocess.run(cmd, input=text, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise VpnError(f"Commande {cmd[0]} impossible : {type(e).__name__}") from None
    if p.returncode:
        raise VpnError(f"{cmd[0]} a refusé : {p.stderr.strip()[:300]}")
    return p.stdout


class System:
    services = {"wireguard": "wg-quick@{}", "web": "vpn-web", "https": "caddy", "pihole": "pihole-FTL", "unbound": "unbound", "filter": "vpn-dns"}

    def __init__(self, cfg):
        self.cfg = cfg

    # --- clés ---
    def genkey(self):
        priv = run(["wg", "genkey"]).strip()
        return priv, self.pubkey(priv)

    def pubkey(self, priv):
        return run(["wg", "pubkey"], priv + "\n").strip()

    def genpsk(self):
        return run(["wg", "genpsk"]).strip()

    # --- application ---
    def interface_up(self):
        return os.path.exists(f"/sys/class/net/{self.cfg.interface}")

    def apply_nft(self, text):
        run(["nft", "-f", "-"], text)      # nft applique tout ou rien

    def apply_wg(self, text):
        run(["wg", "syncconf", self.cfg.interface, "/dev/stdin"], text)

    def dump(self):
        """{clé publique: (adresse, dernier échange, reçu, envoyé)}. La première
        ligne de « wg show dump » contient la clé privée : elle est ignorée."""
        out = {}
        for line in run(["wg", "show", self.cfg.interface, "dump"]).splitlines()[1:]:
            f = line.split("\t")
            if len(f) >= 8:
                out[f[0]] = ("" if f[2] == "(none)" else f[2], int(f[4]), int(f[5]), int(f[6]))
        return out

    def lan6_prefixes(self):
        """Préfixes IPv6 publics de la maison. Le FAI peut les changer : relu
        régulièrement, sinon « Internet seulement » laisserait passer vers la maison."""
        try:
            out = run(["ip", "-6", "route", "show", "dev", self.cfg.lan_if])
        except VpnError:
            return None
        found = []
        for line in out.splitlines():
            w = line.split()
            if w and "/" in w[0] and w[0][0] in "23" and "via" not in w:
                found.append(w[0])
        return sorted(set(found))

    def reload_pihole(self):
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                with open(f"/proc/{pid}/comm") as f:
                    if f.read().strip() == "pihole-FTL":
                        os.kill(int(pid), signal.SIGHUP)
            except OSError:
                pass

    # --- état ---
    def service_states(self):
        names = ["wireguard", "web", "https"]
        names += ["filter", "pihole"] if self.cfg.pihole else []
        names += ["unbound"] if self.cfg.unbound else []
        out = {}
        for n in names:
            unit = self.services[n].format(self.cfg.interface)
            p = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=10)
            out[n] = p.stdout.strip() == "active"
        return out

    def health(self):
        def read(path, default="0"):
            try:
                with open(path) as f:
                    return f.read()
            except OSError:
                return default
        mem = {}
        for line in read("/proc/meminfo", "").splitlines():
            k, v = line.split(":", 1)
            mem[k] = int(v.split()[0]) * 1024
        disk = os.statvfs("/")
        temp = read("/sys/class/thermal/thermal_zone0/temp").strip()
        expires = read("/etc/vpn-maison/tls/expires", "").strip()
        return {"host": os.uname().nodename,
                "temp": round(int(temp) / 1000, 1) if temp.isdigit() and temp != "0" else None,
                "load": float(read("/proc/loadavg", "0 0 0").split()[0]), "cores": os.cpu_count() or 1,
                "mem_used": mem.get("MemTotal", 0) - mem.get("MemAvailable", 0), "mem_total": mem.get("MemTotal", 0),
                "disk_used": (disk.f_blocks - disk.f_bfree) * disk.f_frsize, "disk_total": disk.f_blocks * disk.f_frsize,
                "cert_days": int((int(expires) - time.time()) // 86400) if expires.isdigit() else None,
                "uptime": int(float(read("/proc/uptime", "0 0").split()[0]))}

    def now(self):
        return time.time()
