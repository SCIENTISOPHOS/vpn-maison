#!/usr/bin/env bash
# shellcheck disable=SC2016     # les vérifications sont évaluées plus tard, par « verifie »
# Vérifie install.sh, uninstall.sh et la reprise des anciens projets.
#     unshare -Urm bash tests/test_reprise.sh [neuf|anciens]
# Tout se passe dans des dossiers en mémoire : /etc, /opt… de ta machine
# ne sont pas touchés. Les programmes qui modifient le système (systemctl,
# apt, nft, Pi-hole…) sont remplacés par des leurres. Il faut le vrai « wg ».
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Lance : unshare -Urm bash $0"; exit 1; }
if [[ $(awk 'NR==1{print $2}' /proc/self/uid_map) == 0 && ${FORCE:-} != 1 ]]; then
    echo "Pas avec sudo : lance  unshare -Urm bash $0"; exit 1     # vrai root : on refuse
fi
command -v wg >/dev/null || { echo "Il manque wireguard-tools"; exit 1; }
UNBOUND_VRAI=$(command -v unbound-checkconf || true)      # facultatif : relit la configuration écrite
HERE="$(cd "$(dirname "$0")/.." && pwd)"

# --- machine en mémoire ---
T=$(mktemp -d); mount -t tmpfs tmpfs "$T"
trap 'cd /; umount -l "$T" && rmdir "$T"' EXIT      # ne laisse rien derrière lui
mkdir "$T/etc" "$T/projet" "$T/bin" "$T/reserve"
for f in alternatives passwd group nsswitch.conf ld.so.cache ssl; do cp -r "/etc/$f" "$T/etc/" 2>/dev/null || true; done   # /etc/ssl/private : illisible, et inutile
tar -C "$HERE" --exclude=__pycache__ -cf - . | tar -C "$T/projet" -xf -
mount --bind "$T/etc" /etc
for d in /opt /run /var/lib /var/log /usr/local/sbin /usr/local/bin; do mount -t tmpfs tmpfs "$d"; done
mkdir -p /run/systemd/system /etc/systemd/system /etc/cron.d /etc/sysctl.d /etc/apt/apt.conf.d /etc/wireguard /etc/caddy
W=/etc/wireguard ETC=/etc/vpn-maison P="$T/projet"

leurre() { printf '#!/bin/bash\necho "%s $*" >> %s/journal\n%s\n' "$1" "$T" "${2:-}" > "$T/bin/$1"; chmod +x "$T/bin/$1"; }
for c in apt-get nft userdel sysctl modprobe logger chgrp nmcli nohup unbound unbound-checkconf caddy runuser sleep who sshd iw; do leurre "$c"; done
leurre hostname 'echo raspberrypi'
leurre id 'grep -q "^$1:" /etc/passwd'
leurre useradd 'u="${@: -1}"; echo "$u:x:0:0::/:/bin/false" >> /etc/passwd; echo "$u:x:0:" >> /etc/group'
leurre ufw 'echo "Status: active"'
leurre ss
leurre timeout      # joint les serveurs DNS chiffrés : pas depuis un essai
leurre ip 'C=${CARTE:-eth0}
case "$*" in
  "-4 route show default") echo "default via 192.168.1.1 dev $C proto static" ;;
  "-4 route show dev $C scope link") echo "192.168.1.0/24 proto kernel src 192.168.1.20" ;;
  "-4 addr show dev $C scope global") echo "    inet 192.168.1.20/24 brd 192.168.1.255 scope global $C" ;;
  "-4 -o addr show dev $C scope global") echo "2: $C    inet 192.168.1.20/24 brd 192.168.1.255 scope global ${DYNAMIC-} $C" ;;
  "-6 route show default") echo "default via fe80::1 dev $C" ;;
  "-6 addr show"*) echo "    inet6 2a01:db8::20/64 scope global" ;;
esac'
leurre dig 'case "$*" in
  *fail01*) echo ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1" ;;
  *) echo ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1"; echo ";; flags: qr aa ad; QUERY: 1"; echo 192.0.2.1 ;;
esac'
# systemctl : lance vraiment le service du certificat, et suit l'état de Pi-hole
cat > "$T/bin/systemctl" <<LEURRE
#!/bin/bash
echo "systemctl \$*" >> $T/journal
case "\$*" in
  "start vpn-cert.service")
    unit=/etc/systemd/system/vpn-cert.service
    eval "export \$(sed -n 's/^Environment=//p' \$unit)"
    \$(sed -n 's/^ExecStart=//p' \$unit) ;;
  "stop pihole-FTL") touch $T/pihole-arrete ;;
  "start pihole-FTL") rm -f $T/pihole-arrete ;;
esac
LEURRE
# Pi-hole : un vrai pihole.toml et une vraie base SQLite, sans le programme
cat > "$T/reserve/pihole-FTL" <<'LEURRE'
#!/usr/bin/env python3
import json, os, re, sqlite3, sys, tomllib
TOML = "/etc/pihole/pihole.toml"
if sys.argv[1] == "sqlite3":
    base = sqlite3.connect(sys.argv[2])
    for row in base.execute(sys.argv[3]):
        print("|".join(map(str, row)))
    base.commit()
    sys.exit()
assert sys.argv[1] == "--config"
key, value = sys.argv[2], sys.argv[3]
if not os.path.exists(os.environ["T"] + "/pihole-arrete"):
    sys.exit("réglage écrit pendant que Pi-hole tourne")
conf = tomllib.load(open(TOML, "rb")) if os.path.exists(TOML) else {}
section, name = key.split(".")
if value in ("true", "false") or value.startswith("["):
    value = json.loads(value)
conf.setdefault(section, {})[name] = value
with open(TOML, "w") as f:
    for s, values in conf.items():
        f.write(f"[{s}]\n" + "".join(f"  {k} = {json.dumps(v)}\n" for k, v in values.items()))
LEURRE
cat > "$T/reserve/pihole" <<'LEURRE'
#!/usr/bin/env python3
import sqlite3, sys
if sys.argv[1] == "setpassword":
    one, two = sys.stdin.read().splitlines()
    assert one == two and one
    open("/etc/pihole/essai-mdp", "w").write(one)
elif sys.argv[1] == "-g":
    base = sqlite3.connect("/etc/pihole/gravity.db")
    base.executescript("""CREATE TABLE IF NOT EXISTS adlist (address TEXT, enabled INT, comment TEXT);
        CREATE TABLE IF NOT EXISTS gravity (domain TEXT); CREATE TABLE IF NOT EXISTS "group" (name TEXT, enabled INT); DELETE FROM gravity;""")
    for (address,) in base.execute("SELECT address FROM adlist").fetchall():
        base.execute("INSERT INTO gravity VALUES ('pub.exemple')")
    base.commit()
LEURRE
chmod +x "$T"/reserve/* "$T/bin/systemctl"
export T
cat > "$T/bin/curl" <<LEURRE
#!/bin/bash
echo "curl \$*" >> $T/journal
case "\$*" in
  *ipify*) echo 203.0.113.7 ;;
  *install.pi-hole.net*)                       # faux installateur : pose les leurres
    while [[ \$1 != -o ]]; do shift; done
    echo '[[ \$* == --unattended && -s /etc/pihole/pihole.toml ]] || exit 1; cp \$T/reserve/pihole* \$T/bin/' > "\$2" ;;
  *--data-binary*) [[ \$(cat) == "{\"password\":\"\$(cat /etc/pihole/essai-mdp 2>/dev/null)\"}" ]] || exit 22 ;;
  *api/auth*) ;;
  *) cat >/dev/null; echo OK ;;
esac
LEURRE
chmod +x "$T/bin/curl"
export PATH="$T/bin:$PATH"

bad=0
verifie() { if eval "$2" >/dev/null 2>"$T/erreur"; then echo "  OK   $1"; else echo "  NON  $1"; sed 's/^/         /' "$T/erreur" | tail -3; bad=1; fi; }
json() { python3 -c "import json;v=json.load(open('$ETC/vpn.json'));assert $1"; }
etat() { python3 -c "import json;s=json.load(open('/var/lib/vpn-maison/state.json'));d={x['name']:x for x in s['devices']};assert $1"; }
toml() { python3 -c "import tomllib;c=tomllib.load(open('/etc/pihole/pihole.toml','rb'));assert $1, c"; }
installe() { (cd "$P" && bash install.sh < /dev/null) > "$T/sortie" 2>&1 || { cat "$T/sortie"; echo "ÉCHEC : install.sh"; exit 1; }; }
refuse() {   # nom, réglage modifié (sed), message attendu
    cp "$P/config.env" "$T/bon"; sed -i "$2" "$P/config.env"
    verifie "refusé : $1" '! (cd "$P" && bash install.sh < /dev/null) > "$T/refus" 2>&1 && grep -q "'"$3"'" "$T/refus"'
    cp "$T/bon" "$P/config.env"
}
unbound_accepte() {   # le vrai programme relit la configuration, dans un dossier à part
    [[ -n $UNBOUND_VRAI ]] || return 0
    { echo 'server:'; echo '  chroot: ""'; echo '  username: ""'; echo '  directory: "/etc/unbound"'; cat /etc/unbound/unbound.conf.d/*.conf; } > "$T/unbound.conf"
    "$UNBOUND_VRAI" "$T/unbound.conf" >&2
}
unites() {   # systemd relit les services écrits, s'il est là
    command -v systemd-analyze >/dev/null || return 0
    mkdir -p "$T/unites"; cp /etc/systemd/system/vpn-* "$T/unites/"
    # Le leurre de systemctl n'est pas concerné ; seules les fautes d'écriture comptent
    ! systemd-analyze verify "$T"/unites/vpn-*.service "$T"/unites/vpn-*.timer 2>&1 | grep -E "Unknown|Failed to parse|Invalid|ignoring" >&2
}

if [[ ${1:-neuf} == neuf ]]; then
    echo "Pi neuf"
    sed -i -e 's/^WG_ENDPOINT=.*/WG_ENDPOINT="maison.duckdns.org"/' -e 's/$/\r/' "$P/config.env"      # enregistré sous Windows
    installe
    verifie "fins de ligne Windows corrigées"          'tr -d "\r" < "$P/config.env" | cmp - "$P/config.env"'
    verifie "adresse publique"                         'json "v[\"endpoint\"]==\"maison.duckdns.org\" and v[\"pihole\"] and v[\"unbound\"]"'
    verifie "Pi-hole : réponses locales, page cachée"  'toml "c[\"dns\"][\"listeningMode\"]==\"LOCAL\" and c[\"webserver\"][\"port\"]==\"127.0.0.1:8081\""'
    verifie "Pi-hole : passe par Unbound"              'toml "c[\"dns\"][\"upstreams\"]==[\"127.0.0.1#5335\"] and c[\"dns\"][\"EDNS0ECS\"] and not c[\"dns\"][\"dnssec\"]"'
    verifie "Pi-hole : noms des appareils du VPN"      'toml "\"addn-hosts=/etc/pihole/vpn-maison.hosts\" in c[\"misc\"][\"dnsmasq_lines\"]"'
    verifie "Pi-hole : DHCP éteint"                    'toml "not c.get(\"dhcp\",{}).get(\"active\")"'
    verifie "une liste de blocage, téléchargée"        '[[ $(pihole-FTL sqlite3 /etc/pihole/gravity.db "SELECT (SELECT COUNT(*) FROM adlist)*(SELECT COUNT(*) FROM gravity)") == 1 ]]'
    verifie "mot de passe de Pi-hole au hasard, protégé" '[[ $(stat -c %a $ETC/pihole-password) == 600 && $(cat $ETC/pihole-password) =~ ^[0-9a-f]{48}$ ]]'
    verifie "ce mot de passe n est jamais un argument" '! grep -qF "$(cat $ETC/pihole-password)" "$T/journal"'
    verifie "certificat valable, clé protégée"         'openssl verify -CAfile $ETC/tls/ca.crt $ETC/tls/server.crt && [[ $(stat -c %a $ETC/autorite/ca.key) == 600 && $(stat -c %a $ETC/tls/server.key) == 640 ]]'
    verifie "certificat pour les adresses du Pi"       'openssl x509 -in $ETC/tls/server.crt -noout -ext subjectAltName | grep -q "raspberrypi.local.*192.168.1.20.*10.8.0.1"'
    verifie "Caddy utilise ce certificat"              'grep -q "tls $ETC/tls/server.crt $ETC/tls/server.key" /etc/caddy/Caddyfile'
    verifie "service du filtrage"                      'grep -q "UNBOUND=yes.*HOSTNAME_LOCAL=raspberrypi.local LAN_IP=192.168.1.20" /etc/systemd/system/vpn-dns.service && grep -q "restart vpn-dns" "$T/journal"'
    verifie "services bien écrits"                     'unites'
    verifie "programme complet copié"                  '[[ -f /opt/vpn-maison/vpnmaison/dns/engine.py && -f /opt/vpn-maison/web/filtrage.js && -x /opt/vpn-maison/extras/certificat.sh ]]'
    verifie "UFW : DNS ouvert à la maison seulement"   'grep -q "ufw allow from 192.168.1.0/24 to any port 53" "$T/journal" && grep -q "ufw allow from 192.168.1.0/24 to any port 853 proto tcp" "$T/journal"'
    verifie "corrections de sécurité automatiques"     'grep -q Unattended-Upgrade /etc/apt/apt.conf.d/20auto-upgrades'
    verifie "Unbound accepte sa configuration"         'unbound_accepte'
    vpn doctor > "$T/doctor" 2>&1 || true              # des erreurs sont normales ici, pas un plantage
    [[ -z ${VOIR_DOCTOR:-} ]] || cat "$T/doctor"
    verifie "vpn doctor va jusqu au bout"              '! grep -q Traceback "$T/doctor" && (( $(wc -l < "$T/doctor") > 15 ))'

    : > "$T/journal"
    cp "$HERE/config.env" "$P/config.env"              # dossier recopié depuis l'ordinateur
    installe
    verifie "relancer garde l adresse publique"        'json "v[\"endpoint\"]==\"maison.duckdns.org\""'
    verifie "relancer ne coupe pas le DNS"             '! grep -qE "(stop|restart) (pihole-FTL|unbound)$" "$T/journal"'
    verifie "relancer garde certificat et mot de passe" '! grep -q "try-restart\|setpassword" "$T/journal"'

    sed -i -e 's/^STATIC_IP=""/STATIC_IP="192.168.1.2\/24"/' -e 's/^GATEWAY=""/GATEWAY="192.168.1.1"/' -e 's/^DHCP="no"/DHCP="yes"/' "$P/config.env"
    installe
    verifie "DHCP par Pi-hole"                         'toml "c[\"dhcp\"][\"active\"] and c[\"dhcp\"][\"router\"]==\"192.168.1.1\" and c[\"dhcp\"][\"start\"]==\"192.168.1.100\""'
    verifie "nouvelle adresse partout"                 'json "v[\"lan_ip\"]==\"192.168.1.2\"" && grep -q "https://192.168.1.2:8443" /etc/caddy/Caddyfile && openssl x509 -in $ETC/tls/server.crt -noout -ext subjectAltName | grep -q "192.168.1.2,"'
    verifie "certificat renouvelé : services relancés" 'grep -q "try-restart caddy" "$T/journal" && grep -q "try-restart vpn-dns" "$T/journal"'
    refuse "adresse fixe hors de la maison"     's/^STATIC_IP=.*/STATIC_IP="10.0.0.2\/24"/' "STATIC_IP"
    refuse "adresse fixe dans la plage du DHCP" 's/^STATIC_IP=.*/STATIC_IP="192.168.1.150\/24"/' "DHCP_START"
    refuse "adresse fixe sans masque"           's/^STATIC_IP=.*/STATIC_IP="192.168.1.2"/' "STATIC_IP"
    refuse "adresse fixe sans passerelle"       's/^GATEWAY=.*/GATEWAY=""/' "GATEWAY"
    refuse "port de l interface déjà pris"      's/^HTTPS_PORT="8443"/HTTPS_PORT="853"/' "HTTPS_PORT"
    refuse "nom public invalide"                's/^WG_ENDPOINT=.*/WG_ENDPOINT="pas un nom"/' "Adresse publique invalide"
    sed -i 's/^UNBOUND_MODE=.*/UNBOUND_MODE="dot"/' "$P/config.env"
    installe
    verifie "Unbound accepte aussi le mode chiffré"    'unbound_accepte && grep -q "forward-tls-upstream: yes" /etc/unbound/unbound.conf.d/*.conf'
    sed -i -e 's/^PIHOLE="yes"/PIHOLE="no"/' -e 's/^UNBOUND="yes"/UNBOUND="no"/' -e 's/^DHCP="yes"/DHCP="no"/' "$P/config.env"
    installe
    verifie "sans Pi-hole : service du filtrage retiré" '[[ ! -e /etc/systemd/system/vpn-dns.service ]]'

    # Pi sans câble : la carte Wi-Fi est trouvée toute seule, et ne s'endort plus
    # shellcheck disable=SC2034     # utilisée dans les vérifications
    VEILLE=/etc/NetworkManager/conf.d/zz-vpn-maison.conf
    mkdir -p /etc/NetworkManager; mount -t tmpfs tmpfs /sys/class/net; mkdir -p /sys/class/net/wlan0/wireless
    verifie "par câble : le Wi-Fi n est pas touché"    '[[ ! -e $VEILLE ]] && ! grep -q "^iw " "$T/journal"'
    export CARTE=wlan0; installe
    verifie "en Wi-Fi : carte détectée partout"        'json "v[\"lan_if\"]==\"wlan0\"" && grep -q "conf.wlan0.accept_ra" /etc/sysctl.d/99-vpn-maison.conf'
    verifie "en Wi-Fi : mise en veille coupée"         'grep -qx "wifi.powersave=2" $VEILLE && grep -q "^iw dev wlan0 set power_save off" "$T/journal"'
    export CARTE=eth0; installe
    verifie "retour au câble : réglage Wi-Fi retiré"   '[[ ! -e $VEILLE ]]'
    export CARTE=wlan0; installe

    pihole-FTL sqlite3 /etc/pihole/gravity.db "INSERT INTO \"group\" VALUES ('maisondns-soir', 1), ('perso', 1);"
    (cd "$P" && bash uninstall.sh) > "$T/sortie" 2>&1 || { cat "$T/sortie"; bad=1; }
    verifie "désinstaller : plus aucun service"        '! ls /etc/systemd/system/vpn-* && [[ ! -e /opt/vpn-maison && ! -e /etc/caddy/Caddyfile && ! -e $VEILLE ]]'
    verifie "désinstaller : clés et appareils gardés"  '[[ -s $W/server.key && -s $ETC/vpn.json ]]'
    verifie "désinstaller : règles parentales coupées" '[[ $(pihole-FTL sqlite3 /etc/pihole/gravity.db "SELECT name FROM \"group\" WHERE enabled = 1") == perso ]]'
    verifie "désinstaller : page de Pi-hole revenue"   'toml "c[\"webserver\"][\"port\"].startswith(\"80o\")"'
else
    echo "Anciens projets : wireguard-pi5 et maison-dns"
    mkdir -p $W/clients /opt/wg-dashboard /opt/maison-dns /etc/maison-dns /var/lib/maison-dns /etc/pihole
    cp "$T"/reserve/pihole* "$T/bin/"
    umask 077
    wg genkey > $W/server.key
    cat > $W/vpn.env <<'V'
WG_INTERFACE=wg0
WG_PORT=51900
WG_SUBNET=10.9.0
IPV6_ENABLED=1
WG_SUBNET6=fd12:abcd:7::
WG_ENDPOINT=ancien.duckdns.org
WG_DNS=10.9.0.1\,\ fd12:abcd:7::1
PIHOLE=yes
PIHOLE_UPSTREAMS=9.9.9.9\,\ 149.112.112.112
PIHOLE_VPN_DOMAIN=chezmoi
UNBOUND_MODE=dot
UNBOUND_DOT_SERVERS=1.1.1.1@853#cloudflare-dns.com
DASHBOARD_ALLOW=192.168.50.0/24
DASHBOARD_HTTPS_PORT=9443
V
    { echo "[Interface]"; echo "PrivateKey = $(cat $W/server.key)"; } > $W/wg0.conf
    client() {  # nom hôte AllowedIPs
        local priv psk; priv=$(wg genkey); psk=$(wg genpsk)
        printf '\n### BEGIN client %s\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 10.9.0.%s/32, fd12:abcd:7::%s/128\n### END client %s\n' \
            "$1" "$(wg pubkey <<< "$priv")" "$psk" "$2" "$2" "$1" >> $W/wg0.conf
        printf '[Interface]\nPrivateKey = %s\nAddress = 10.9.0.%s/32, fd12:abcd:7::%s/128\nDNS = 10.9.0.1, fd12:abcd:7::1\n\n[Peer]\nPresharedKey = %s\nEndpoint = ancien.duckdns.org:51900\nAllowedIPs = %s\n' \
            "$priv" "$2" "$2" "$psk" "$3" > $W/clients/"$1".conf
    }
    client tel 2 "0.0.0.0/0, ::/0"
    client pc-portable 5 "10.9.0.0/24, 192.168.1.0/24"
    printf 'DUCK_DOMAIN=ancien\nDUCK_TOKEN=essai\nDUCK_IPV6=0\n' > $W/duckdns.env
    touch $W/nat-wg0.nft /usr/local/sbin/wg-client /usr/local/sbin/duckdns-update /etc/cron.d/duckdns
    echo "# wg-dashboard : généré par install-dashboard.sh" > /etc/caddy/Caddyfile
    # Maison DNS, avec un Pi-hole déjà personnalisé
    printf 'MODE=native\n' > /etc/maison-dns/install.conf
    printf 'mot-de-passe-pihole' | tee /etc/maison-dns/pihole-password > /etc/pihole/essai-mdp
    bash "$P/extras/certificat.sh" /etc/maison-dns/tls pihole.local 192.168.1.20 >/dev/null
    touch /etc/systemd/system/maison-dns.service /etc/systemd/system/maison-dns-tls.timer /usr/local/bin/maisondns
    cat > /var/lib/maison-dns/reglages.json <<'V'
{"names": {"aa:bb:cc:00:00:01": "Tablette de Lou"},
 "rules": [{"id": "abc123", "name": "Coucher", "devices": ["aa:bb:cc:00:00:01"], "categories": ["internet"], "domains": [], "schedule": null, "enabled": true, "paused_until": 0}],
 "alerts": {"threshold": 80, "window_min": 5, "cooldown_min": 60, "new_device": true, "health": true, "watch": ["exemple.com"],
            "ntfy_url": "https://ntfy.sh", "ntfy_topic": "sujet-de-la-maison", "discreet": true, "report": false}}
V
    cat > /etc/pihole/pihole.toml <<'V'
[dns]
  upstreams = [ "127.0.0.1#5335" ]
[dhcp]
  active = true
  start = "192.168.1.50"
  end = "192.168.1.90"
  router = "192.168.1.1"
[misc]
  dnsmasq_lines = [ "edns-packet-max=1232", "addn-hosts=/etc/pihole/wireguard.hosts", "dhcp-option=42,192.168.1.1" ]
V
    pihole -g; pihole-FTL sqlite3 /etc/pihole/gravity.db "INSERT INTO adlist VALUES ('https://ma-liste.exemple/hosts', 1, 'à moi')"; pihole -g
    # shellcheck disable=SC2034     # utilisées dans les vérifications plus bas
    KEY=$(cat $W/server.key) PUB=$(awk '$1=="PublicKey"{print $3; exit}' $W/wg0.conf) CA=$(sha256sum < /etc/maison-dns/tls/ca.crt)
    umask 022
    sed -i -e 's/^UNBOUND="yes"/UNBOUND="no"/' -e 's/^HTTPS_PORT="8443"/HTTPS_PORT="8444"/' "$P/config.env"    # choix de l'utilisateur
    installe

    verifie "clé du serveur conservée"               '[[ $(cat $W/server.key) == "$KEY" ]]'
    verifie "port et réseau repris"                  'json "v[\"port\"]==51900 and v[\"subnet4\"]==\"10.9.0\""'
    verifie "préfixe IPv6 repris"                    'json "v[\"subnet6\"]==\"fd12:abcd:7::\""'
    verifie "nom public repris"                      'json "v[\"endpoint\"]==\"ancien.duckdns.org\""'
    verifie "domaine et réseau autorisé repris"      'json "v[\"vpn_domain\"]==\"chezmoi\" and v[\"allow_extra\"]==[\"192.168.50.0/24\"]"'
    verifie "mode DNS chiffré et serveur repris"     'grep -q "^UNBOUND_MODE=\"dot\"" "$P/config.env" && grep -q "^UNBOUND_DOT_SERVERS=\"1.1.1.1@853#cloudflare-dns.com\"" "$P/config.env"'
    verifie "choix de l utilisateur respecté"        'json "v[\"https_port\"]==8444"'
    verifie "appareils repris, mêmes adresses"       'etat "d[\"tel\"][\"host\"]==2 and d[\"pc-portable\"][\"host\"]==5"'
    verifie "téléphone : rien à rescanner"           'etat "not d[\"tel\"][\"stale\"]"'
    verifie "PC en mode split : Internet direct"     'etat "not d[\"pc-portable\"][\"rights\"][\"internet\"]"'
    verifie "nouveau wg0.conf avec l ancien appareil" 'grep -q "Généré par VPN Maison" $W/wg0.conf && grep -qF "$PUB" $W/wg0.conf && grep -q "10.9.0.2/32, fd12:abcd:7::2/128" $W/wg0.conf'
    verifie "DuckDNS toujours actif"                 'grep -q "vpn-duckdns update" /etc/cron.d/vpn-duckdns && [[ -x /usr/local/sbin/vpn-duckdns && -f $ETC/duckdns.env && ! -e $W/duckdns.env ]]'
    verifie "anciens programmes du VPN enlevés"      '[[ ! -e /usr/local/sbin/wg-client && ! -e /opt/wg-dashboard && ! -e /etc/cron.d/duckdns && ! -e $W/nat-wg0.nft ]]'
    verifie "Caddy : nouvelle configuration"         'grep -q "VPN Maison" /etc/caddy/Caddyfile && grep -q "192.168.50.0/24" /etc/caddy/Caddyfile'
    verifie "Maison DNS enlevé"                      '[[ ! -e /opt/maison-dns && ! -e /etc/maison-dns && ! -e /usr/local/bin/maisondns && ! -e /etc/systemd/system/maison-dns.service ]] && grep -q "disable --now maison-dns" "$T/journal"'
    verifie "règles et noms d appareils repris"      'python3 -c "import json;d=json.load(open(\"/var/lib/vpn-dns/filtrage.json\"));assert d[\"names\"] and d[\"rules\"][0][\"name\"]==\"Coucher\""'
    verifie "alertes reprises"                       'etat "s[\"alerts\"][\"topic\"]==\"sujet-de-la-maison\" and s[\"alerts\"][\"threshold\"]==80 and s[\"alerts\"][\"window\"]==5 and s[\"alerts\"][\"watch\"]==[\"exemple.com\"] and not s[\"alerts\"][\"kinds\"][\"report\"]"'
    verifie "même autorité : certificat déjà connu"  '[[ $(sha256sum < $ETC/tls/ca.crt) == "$CA" ]] && openssl verify -CAfile $ETC/tls/ca.crt $ETC/tls/server.crt'
    verifie "même mot de passe Pi-hole"              '[[ $(cat $ETC/pihole-password) == mot-de-passe-pihole ]]'
    verifie "le DHCP de Pi-hole reste allumé"        'toml "c[\"dhcp\"][\"active\"] and c[\"dhcp\"][\"start\"]==\"192.168.1.50\"" && grep -q "^DHCP=\"yes\"" "$P/config.env" && grep -q "^DHCP_END=\"192.168.1.90\"" "$P/config.env"'
    verifie "tes lignes dnsmasq gardées"             'toml "c[\"misc\"][\"dnsmasq_lines\"]==[\"edns-packet-max=1232\",\"dhcp-option=42,192.168.1.1\",\"addn-hosts=/etc/pihole/vpn-maison.hosts\"]"'
    verifie "tes listes gardées, aucune ajoutée"     '[[ $(pihole-FTL sqlite3 /etc/pihole/gravity.db "SELECT address FROM adlist") == https://ma-liste.exemple/hosts ]]'
    cp "$P/config.env" "$T/avant"; cp /var/lib/vpn-maison/state.json "$T/etat"
    installe
    verifie "relancer ne change rien"                'cmp "$P/config.env" "$T/avant" && cmp /var/lib/vpn-maison/state.json "$T/etat"'
fi
if (( bad )); then echo "--- sortie"; tail -40 "$T/sortie"; exit 1; fi
echo "Installation simulée (${1:-neuf}) : tout est bon."
