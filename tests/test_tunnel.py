"""
Essai réel sous Linux : vrai tunnel WireGuard, vrai pare-feu, vrai Caddy, dans
un réseau jetable. Ne touche ni au système ni au réseau de la machine :

    unshare -Urnm python3 tests/test_tunnel.py

             box 192.168.1.1, machines .30 et .40, « Internet » 203.0.113.9
              |  eth0
   tel ---- [ Pi 192.168.1.20 ] ---- invite
     198.51.100.2             198.51.100.3
"""

import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from vpnmaison.core import Config           # noqa: E402
from vpnmaison.service import Service       # noqa: E402
from vpnmaison.system import System         # noqa: E402

HOME = {"internet": True, "lan": "all", "targets": [], "peers": False, "admin": False}
GUEST = {**HOME, "lan": "none"}
bad = 0


def sh(cmd, ns=None, **kw):
    pre = ["nsenter", f"--net=/run/netns/{ns}"] if ns else []
    return subprocess.run([*pre, *cmd.split()], check=True, capture_output=True, text=True, **kw).stdout


def check(label, got, want=True):
    global bad
    good = got == want
    bad += not good
    print(("OK   " if good else "NON  ") + label + ("" if good else f"   (obtenu {got!r}, attendu {want!r})"), flush=True)


SERVER = """
import socket, sys, threading
def serve(fam, addr, port):
    s = socket.socket(fam); s.setsockopt(1, 2, 1)
    if fam == socket.AF_INET6: s.setsockopt(41, 26, 1)
    s.bind((addr, port)); s.listen(20)
    while True:
        c, a = s.accept()
        def talk(c=c, a=a):
            try:
                while c.recv(100): c.sendall((a[0] + "\\n").encode())
            except OSError: pass
        threading.Thread(target=talk, daemon=True).start()
for p in map(int, sys.argv[1:]):
    threading.Thread(target=serve, args=(socket.AF_INET, "0.0.0.0", p), daemon=True).start()
    threading.Thread(target=serve, args=(socket.AF_INET6, "::", p), daemon=True).start()
print("pret", flush=True)
threading.Event().wait()
"""
ASK = """
import socket, sys
try:
    kw = {"source_address": (sys.argv[3], 0)} if len(sys.argv) > 3 else {}
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 1.5, **kw)
    s.settimeout(1.5); s.sendall(b"x"); print(s.recv(100).decode().strip())
except OSError as e: print("bloque")
"""
KEEP = """
import socket, sys
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 2); s.settimeout(2)
for line in sys.stdin:
    try: s.sendall(b"x"); print(s.recv(100).decode().strip(), flush=True)
    except OSError: print("coupe", flush=True)
"""


def ask(ns, host, port, *src):
    return sh_py(ns, ASK, host, str(port), *src)


def sh_py(ns, code, *args):
    return subprocess.run(["nsenter", f"--net=/run/netns/{ns}", sys.executable, "-c", code, *args],
                          capture_output=True, text=True).stdout.strip()


def network():
    sh("mount -t tmpfs tmpfs /run")
    os.mkdir("/run/netns")
    sh("mount -t sysfs sysfs /sys")
    sh("ip link set lo up")
    for ns in ("box", "tel", "invite"):
        sh(f"ip netns add {ns}")
        sh("ip link set lo up", ns)
    sh("ip link add eth0 type veth peer name eth0 netns box")
    sh("ip addr add 192.168.1.20/24 dev eth0")
    sh("ip -6 addr add 2001:db8:1::20/64 dev eth0 nodad")
    sh("ip link set eth0 up")
    for a in ("192.168.1.1/24", "192.168.1.30/24", "192.168.1.40/24", "203.0.113.9/32"):
        sh(f"ip addr add {a} dev eth0", "box")
    for a in ("2001:db8:1::1/64", "2001:db8:1::30/64", "2001:db8:9::9/128"):
        sh(f"ip -6 addr add {a} dev eth0 nodad", "box")
    sh("ip link set eth0 up", "box")
    sh("ip route add default via 192.168.1.1")
    sh("ip -6 route add default via 2001:db8:1::1")
    sh("ip addr add 198.51.100.1/32 dev lo")
    for i, ns in enumerate(("tel", "invite"), 2):
        sh(f"ip link add wan{i} type veth peer name wan netns {ns}")
        sh(f"ip link set wan{i} up")
        sh(f"ip route add 198.51.100.{i}/32 dev wan{i} src 198.51.100.1")
        sh(f"ip addr add 198.51.100.{i}/32 dev wan", ns)
        sh("ip link set wan up", ns)
        sh("ip route add 198.51.100.1/32 dev wan", ns)
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
    Path("/proc/sys/net/ipv6/conf/all/forwarding").write_text("1")


def client(ns, config):
    """Importe la configuration remise à l'appareil, comme l'application WireGuard."""
    subprocess.run(["nsenter", f"--net=/run/netns/{ns}", "ip", "link", "del", "wg"], capture_output=True)
    sh("ip link add wg type wireguard", ns)
    text = re.sub(r"^(Address|DNS) = .*\n", "", config, flags=re.M)
    sh("wg setconf wg /dev/stdin", ns, input=text)
    a4, a6 = re.search(r"Address = (\S+), (\S+)", config).groups()
    sh(f"ip addr add {a4} dev wg", ns)
    sh(f"ip -6 addr add {a6} dev wg nodad", ns)
    sh("ip link set wg mtu 1420 up", ns)
    sh("ip route add default dev wg", ns)
    sh("ip -6 route add default dev wg", ns)


class TestSystem(System):
    shift = 0

    def service_states(self):
        return {"wireguard": True}

    def now(self):
        return time.time() + self.shift


def main():
    network()
    tmp = Path(tempfile.mkdtemp(prefix="vpn-essai-"))
    procs = []
    try:
        cfg = Config(subnet6="fd3a:4f12:9bc0::", endpoint="198.51.100.1", lan_if="eth0", lan4="192.168.1.0/24",
                     lan_ip="192.168.1.20", home_ipv6=True, pihole=True)
        (tmp / "server.key").write_text(sh("wg genkey"))
        system = TestSystem(cfg)
        paths = {"state": tmp / "state.json", "key": tmp / "server.key", "conf": tmp / "wg0.conf", "nft": tmp / "vpn.nft", "hosts": None}
        svc = Service(cfg, system, paths, log=lambda m: None)
        svc.write_files()
        sh(f"wg-quick up {tmp}/wg0.conf")
        check("démarrage par wg-quick, pare-feu chargé avant", "chain depuis_vpn " in sh("nft list table inet vpn_maison"))
        check("préfixe IPv6 de la maison détecté", system.lan6_prefixes(), ["2001:db8:1::/64"])

        def do(action, **args):
            r = svc.call({"action": action, "args": args}, root=True)
            if not r["ok"]:
                raise SystemExit(f"{action} : {r['error']}")
            return r
        for ns, ports in ((None, "22 53 8443 80"), ("box", "80 445 8096")):
            pre = ["nsenter", f"--net=/run/netns/{ns}"] if ns else []
            p = subprocess.Popen([*pre, sys.executable, "-c", SERVER, *ports.split()], stdout=subprocess.PIPE, text=True)
            p.stdout.readline()
            procs.append(p)

        phone = do("device_add", name="Téléphone", rights=HOME)
        guest = do("device_add", name="Invité", rights=GUEST, hours=2)
        client("tel", phone["config"])
        client("invite", guest["config"])

        n = len(phone["qr"])
        check("QR code carré avec ses repères", n > 40 and all(len(r) == n for r in phone["qr"])
              and phone["qr"][0][:8] == "11111110" and phone["qr"][n - 1][:8] == "11111110")

        print("\nTéléphone : toute la maison")
        check("joint une machine de la maison, caché derrière le Pi", ask("tel", "192.168.1.30", 445), "192.168.1.20")
        check("joint Internet", ask("tel", "203.0.113.9", 80), "192.168.1.20")
        check("joint Internet en IPv6", ask("tel", "2001:db8:9::9", 80), "2001:db8:1::20")
        check("joint la maison en IPv6", ask("tel", "2001:db8:1::30", 445), "2001:db8:1::20")
        check("utilise le DNS du Pi", ask("tel", "10.8.0.1", 53), "10.8.0.2")
        for host in ("10.8.0.1", "192.168.1.20", "2001:db8:1::20", "fd3a:4f12:9bc0::1"):
            check(f"pas administrateur : SSH et interface fermés sur {host}", [ask("tel", host, 22), ask("tel", host, 8443)], ["bloque"] * 2)

        print("\nInvité : Internet seulement")
        check("joint Internet", ask("invite", "203.0.113.9", 80), "192.168.1.20")
        check("utilise le DNS du Pi", ask("invite", "10.8.0.1", 53), "10.8.0.3")
        for host, port in (("192.168.1.30", 445), ("192.168.1.1", 80), ("2001:db8:1::30", 445), ("10.8.0.1", 80), ("192.168.1.20", 80),
                           ("10.8.0.1", 22), ("10.8.0.2", 80)):
            check(f"bloqué vers {host} port {port}", ask("invite", host, port), "bloque")
        sh("ip addr add 10.8.0.2/32 dev wg", "invite")
        check("ne peut pas prendre l'adresse du téléphone", ask("invite", "192.168.1.30", 445, "10.8.0.2"), "bloque")
        sh("ip addr del 10.8.0.2/32 dev wg", "invite")

        print("\nDepuis la maison vers un appareil")
        sh("ip route add 10.8.0.0/24 via 192.168.1.20", "box")
        p = subprocess.Popen(["nsenter", "--net=/run/netns/tel", sys.executable, "-c", SERVER, "7000"], stdout=subprocess.PIPE, text=True)
        p.stdout.readline()
        procs.append(p)
        check("personne ne peut ouvrir une connexion vers le téléphone", ask("box", "10.8.0.2", 7000), "bloque")

        print("\nChangements à chaud")
        ids = {d["name"]: d["id"] for d in svc.state["devices"]}
        k = subprocess.Popen(["nsenter", "--net=/run/netns/tel", sys.executable, "-c", KEEP, "192.168.1.30", "445"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        procs.append(k)

        def say():
            k.stdin.write("\n")
            k.stdin.flush()
            return k.stdout.readline().strip()
        check("connexion ouverte vers la maison", say(), "192.168.1.20")
        do("device_add", name="Autre", rights=HOME)
        check("ajouter un appareil ne la coupe pas", say(), "192.168.1.20")
        do("device_update", id=ids["Téléphone"], name="Téléphone", rights=GUEST)
        check("retirer le droit la coupe aussitôt", say(), "coupe")
        do("device_update", id=ids["Téléphone"], name="Téléphone", rights={**HOME, "admin": True})
        check("administrateur : SSH ouvert", ask("tel", "10.8.0.1", 22), "10.8.0.2")
        do("device_update", id=ids["Invité"], name="Invité", rights={**GUEST, "lan": "some", "targets": ["192.168.1.40:8096"]})
        check("une machine autorisée : bon port, autre port, autre machine",
              [ask("invite", "192.168.1.40", 8096), ask("invite", "192.168.1.40", 445), ask("invite", "192.168.1.30", 8096)],
              ["192.168.1.20", "bloque", "bloque"])
        check("les appareils ne se voient pas", ask("invite", "10.8.0.2", 7000), "bloque")
        do("device_update", id=ids["Invité"], name="Invité", rights={**GUEST, "peers": True})
        check("sauf si on l'autorise", ask("invite", "10.8.0.2", 7000), "10.8.0.3")
        svc.tick()
        check("les deux sont vus connectés", sorted(i for i, v in svc.live.items() if v["online"]) == sorted(ids.values()))
        do("device_pause", id=ids["Téléphone"], paused=True)
        check("en pause : plus rien ne passe", ask("tel", "203.0.113.9", 80), "bloque")
        do("device_pause", id=ids["Téléphone"], paused=False)
        t0 = time.time()    # l'appareil garde son ancienne session : il renégocie après 15 s sans réponse
        while (got := ask("tel", "203.0.113.9", 80)) == "bloque" and time.time() - t0 < 35:
            time.sleep(0.5)
        check(f"réactivé avec la même configuration (après {time.time() - t0:.0f} s)", got, "192.168.1.20")
        system.shift = 2 * 3600 + 5
        svc.tick()
        check("invité expiré : coupé tout seul", ask("invite", "203.0.113.9", 80), "bloque")

        if shutil.which("caddy"):
            caddy(cfg, svc, tmp, procs)
        else:
            print("\nCaddy absent : essai HTTPS ignoré")
        sh(f"wg-quick down {tmp}/wg0.conf")
        check("arrêt propre : table du pare-feu retirée", "vpn_maison" in sh("nft list tables"), False)
    finally:
        for p in procs:
            p.kill()
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n{bad} échec(s)" if bad else "\nTout est bon.")
    sys.exit(bool(bad))


def caddy(cfg, svc, tmp, procs):
    """Le Caddyfile est extrait d'install.sh : c'est bien celui qui sera installé."""
    print("\nInterface HTTPS (Caddy)")
    from vpnmaison.web import make_server
    procs[0].kill()                      # libère 8443
    procs[0].wait()
    text = (ROOT / "install.sh").read_text(encoding="utf-8")
    sites = re.search(r"^SITES=.*$", text, re.M).group(0)
    body = re.search(r'^cat > "\$CADDYFILE" <<CADDY\n.*?^CADDY$', text, re.M | re.S).group(0)
    first = re.search(r"^ *printf .*CADDYFILE.*$", text, re.M).group(0)
    env = {**os.environ, "MARK": "# test", "LAN_IP": cfg.lan_ip, "HOST_LOCAL": "raspberrypi.local", "ETC": str(tmp),
           "HTTPS_PORT": "8443", "WG_SUBNET": cfg.subnet4, "SUBNET6": cfg.subnet6, "LAN_SUBNET": cfg.lan4,
           "WEB_ALLOW": "192.168.50.0/24, 192.168.60.0/24", "CADDYFILE": str(tmp / "Caddyfile"),
           "XDG_DATA_HOME": str(tmp / "data"), "XDG_CONFIG_HOME": str(tmp / "conf"), "HOME": str(tmp)}
    # Certificat créé par le vrai script, pour les mêmes adresses que sur le Pi
    subprocess.run(["bash", ROOT / "extras/certificat.sh", tmp / "tls", "raspberrypi.local", cfg.lan_ip, cfg.subnet4 + ".1"],
                   env=env, check=True, capture_output=True)
    subprocess.run(["bash", "-euc", first], env=env, check=True)
    v = subprocess.run(["caddy", "validate", "--config", tmp / "Caddyfile", "--adapter", "caddyfile"], env=env, capture_output=True, text=True)
    check("configuration provisoire, avant le paquet, acceptée par Caddy", v.returncode, 0)
    subprocess.run(["bash", "-euc", sites + "\n" + body], env=env, check=True)
    v = subprocess.run(["caddy", "validate", "--config", tmp / "Caddyfile", "--adapter", "caddyfile"], env=env, capture_output=True, text=True)
    check("configuration acceptée par Caddy", v.returncode, 0)
    if v.returncode:
        return print(v.stderr[-800:])
    server = make_server(svc, ROOT, 8090)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with open(tmp / "caddy.log", "w") as log:
        procs.append(subprocess.Popen(["caddy", "run", "--config", tmp / "Caddyfile", "--adapter", "caddyfile"], env=env, stdout=log, stderr=log))
    root = tmp / "tls/ca.crt"
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", 8443), 1).close()
            break
        except OSError:
            pass
        time.sleep(0.1)
    time.sleep(0.5)

    def curl(ns, url, *args):
        pre = ["nsenter", f"--net=/run/netns/{ns}"] if ns else []
        return subprocess.run([*pre, "curl", "-s", "-m", "5", "--cacert", root, "-w", "\n%{http_code}", *args, url],
                              capture_output=True, text=True).stdout.strip().rsplit("\n", 1)
    page = "https://192.168.1.20:8443/"
    check("depuis la maison, certificat vérifié", curl("box", page, "--interface", "192.168.1.30")[-1], "200")
    check("depuis l'appareil administrateur du VPN", curl("tel", "https://10.8.0.1:8443/")[-1], "200")
    check("adresse Internet refusée", curl("box", page, "--interface", "203.0.113.9")[-1], "403")
    check("adresse Internet refusée même avec un faux en-tête",
          curl("box", page, "--interface", "203.0.113.9", "-H", "X-Forwarded-For: 192.168.1.5")[-1], "403")
    svc.state["auth"]["password"] = "scrypt$256$8$1$AAAA$AAAA"
    curl("box", page + "api/login", "--interface", "192.168.1.30", "-H", "Origin: https://192.168.1.20:8443", "-H",
         "Content-Type: application/json", "-H", "X-Forwarded-For: 1.2.3.4", "-d", '{"password":"mauvais"}')
    check("le blocage vise la vraie adresse, pas celle inventée", list(svc.throttle.fails), ["192.168.1.30"])
    check("Caddy n'ouvre pas le port 80", ":80 " in sh("ss -Hltn"), False)
    check("aucune autorité créée par Caddy", (tmp / "data/caddy/pki").exists(), False)
    server.shutdown()
    server.server_close()


main()
