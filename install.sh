#!/usr/bin/env bash
# =====================================================================
#  VPN Maison - installation sur Raspberry Pi OS / Debian 12 et suivants
#      sudo ./install.sh
#  Installe tout : VPN, blocage des publicités, contrôle parental et
#  interface. Peut être relancé sans risque : appareils, règles et mot de
#  passe sont gardés.
# =====================================================================
set -euo pipefail
umask 022

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP=/opt/vpn-maison
ETC=/etc/vpn-maison
LIB=/var/lib/vpn-maison
WG=/etc/wireguard
CADDYFILE=/etc/caddy/Caddyfile
MARK="# VPN Maison : fichier généré"

info() { printf '\e[1;34m[i]\e[0m %s\n' "$*"; }
ok()   { printf '\e[1;32m[ok]\e[0m %s\n' "$*"; }
warn() { printf '\e[1;33m[!]\e[0m %s\n' "$*" >&2; }
die()  { printf '\e[1;31m[x]\e[0m %s\n' "$*" >&2; exit 1; }
trap 'printf "\e[1;31m[x]\e[0m Arrêt à la ligne %s. Corrige puis relance : rien n est perdu.\n" "$LINENO" >&2' ERR

[[ $EUID -eq 0 ]] || die "Lance avec sudo : sudo ./install.sh"
command -v apt-get >/dev/null && [[ -d /run/systemd/system ]] \
    || die "Il faut Raspberry Pi OS ou Debian, avec systemd."
if grep -qs '^MODE=docker' /etc/maison-dns/install.conf; then
    die "« Maison DNS » tourne dans Docker sur ce Pi. Arrête-le d'abord, dans son dossier docker : sudo docker compose down. Puis : sudo rm -r /etc/maison-dns"
fi
# ---------------------------------------------------------------------
# 1. Réglages
# ---------------------------------------------------------------------
if grep -q $'\r' "$HERE/config.env"; then sed -i 's/\r$//' "$HERE/config.env"; fi      # fichier modifié sous Windows
# Première installation par-dessus un ancien projet : ses réglages sont
# recopiés dans config.env, sauf ce que tu y as déjà changé.
if [[ -f $WG/vpn.env && ! -f $ETC/vpn.json ]]; then
    info "Réglages de « wireguard-pi5 » trouvés."
    bash "$HERE/extras/ancienne-version.sh" reglages "$HERE/config.env"
fi
if [[ -f /etc/pihole/pihole.toml && ! -s $ETC/pihole-password ]]; then
    bash "$HERE/extras/ancienne-version.sh" dhcp "$HERE/config.env"
fi
# shellcheck source=config.env
source "$HERE/config.env"
: "${PIHOLE:=no}" "${UNBOUND:=no}" "${UNBOUND_MODE:=recursive}" "${WEB_ALLOW:=}" "${WG_ENDPOINT:=}" "${UNBOUND_DOT_SERVERS:=}" "${VPN_DOMAIN:=vpn}"
: "${WG_PORT:=51820}" "${WG_SUBNET:=10.8.0}" "${HTTPS_PORT:=8443}" "${DNS:=9.9.9.9, 149.112.112.112}" "${AUTO_UPDATES:=no}"
: "${STATIC_IP:=}" "${GATEWAY:=}" "${DHCP:=no}" "${DHCP_START:=}" "${DHCP_END:=}"
for v in PIHOLE UNBOUND DHCP AUTO_UPDATES; do
    [[ ${!v} =~ ^(yes|no)$ ]] || die "$v doit valoir yes ou no."
done
[[ $UNBOUND == no || $PIHOLE == yes ]] || die "UNBOUND=\"yes\" demande PIHOLE=\"yes\"."
[[ $DHCP == no || $PIHOLE == yes ]] || die "DHCP=\"yes\" demande PIHOLE=\"yes\"."
[[ $UNBOUND_MODE =~ ^(recursive|dot)$ ]] || die "UNBOUND_MODE : recursive ou dot."
for p in "$WG_PORT" "$HTTPS_PORT"; do
    [[ $p =~ ^[1-9][0-9]{0,4}$ ]] && (( p <= 65535 )) || die "Port invalide : $p"
done
case $HTTPS_PORT in 22|53|80|853|5335|8081|8090) die "HTTPS_PORT=$HTTPS_PORT est réservé : garde 8443." ;; esac
[[ -z $STATIC_IP || -n $GATEWAY ]] || die "STATIC_IP demande GATEWAY, l'adresse de la box."

installed() {   # réglage de l'installation en place, vide s'il n'y en a pas
    python3 -I -c 'import json, sys; print(json.load(open("/etc/vpn-maison/vpn.json")).get(sys.argv[1], ""))' "$1" 2>/dev/null || true
}
# Dossier recopié depuis l'ordinateur : config.env est peut-être revenu à zéro
if [[ -z $WG_ENDPOINT ]]; then
    before="$(installed endpoint)"
    if [[ $before == *[a-zA-Z]* && $before != *:* ]]; then
        WG_ENDPOINT=$before
        warn "WG_ENDPOINT est vide dans config.env : je garde « $before »."
    fi
fi
for pair in "port $WG_PORT WG_PORT" "subnet4 $WG_SUBNET WG_SUBNET"; do
    read -r key new name <<< "$pair"
    before="$(installed "$key")"
    if [[ -n $before && $before != "$new" ]]; then
        warn "$name passe de $before à $new : tous tes appareils auront besoin d'un nouveau QR code."
        if [[ -t 0 ]]; then
            read -rp "    Continuer ? [o/N] " answer
            [[ $answer =~ ^[oOyY] ]] || die "Arrêté, rien n'a changé. Remets $name=\"$before\" dans config.env."
        fi
    fi
done

# ---------------------------------------------------------------------
# 2. Paquets
# ---------------------------------------------------------------------
info "Installation des paquets…"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq wireguard-tools nftables gnupg openssl curl python3 iproute2 bind9-dnsutils ca-certificates >/dev/null
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || die "Python 3.11 ou plus récent est nécessaire (Debian 12+)."
modprobe wireguard || die "Le noyau n'a pas WireGuard : mets le Pi à jour (sudo apt full-upgrade) puis redémarre."
ok "Paquets installés"

# ---------------------------------------------------------------------
# 3. Réseau de la maison
# ---------------------------------------------------------------------
[[ -n ${LAN_INTERFACE:-} ]] || LAN_INTERFACE="$(ip -4 route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')"
[[ -n $LAN_INTERFACE ]] && ip link show "$LAN_INTERFACE" >/dev/null 2>&1 || die "Carte réseau introuvable : renseigne LAN_INTERFACE."
[[ -n ${LAN_SUBNET:-} ]] || LAN_SUBNET="$(ip -4 route show dev "$LAN_INTERFACE" scope link | awk '$1 ~ /\// && $1 !~ /^169\.254/ {print $1; exit}')"
CURRENT_IP="$(ip -4 addr show dev "$LAN_INTERFACE" scope global | awk '/inet / {sub(/\/.*/, "", $2); print $2; exit}')"
[[ -n $LAN_SUBNET && -n $CURRENT_IP ]] || die "Le Pi n'a pas d'adresse IPv4 sur $LAN_INTERFACE."
LAN_IP=${STATIC_IP%/*}
LAN_IP=${LAN_IP:-$CURRENT_IP}
HOST_LOCAL="$(hostname -s | tr '[:upper:]' '[:lower:]').local"
# Ces adresses finissent dans la configuration du réseau : tout est contrôlé
E_LAN="$LAN_SUBNET" E_STATIC="$STATIC_IP" E_GW="$GATEWAY" E_DHCP="$DHCP" E_START="$DHCP_START" E_END="$DHCP_END" python3 -I - <<'PY' || die "Corrige config.env, puis relance."
import ipaddress, os, sys
e = os.environ
try:
    lan = ipaddress.IPv4Network(e["E_LAN"])
    def inside(name, value):
        ip = ipaddress.IPv4Address(value)
        if ip not in lan or ip in (lan.network_address, lan.broadcast_address):
            sys.exit(f"  {name}={value} n'est pas une adresse du réseau de la maison ({lan}).")
        return ip
    if e["E_STATIC"]:
        if ipaddress.IPv4Interface(e["E_STATIC"]).network != lan or "/" not in e["E_STATIC"]:
            sys.exit(f"  STATIC_IP doit être dans {lan} et finir par /{lan.prefixlen}.")
        if inside("STATIC_IP", e["E_STATIC"].split("/")[0]) == inside("GATEWAY", e["E_GW"]):
            sys.exit("  STATIC_IP et GATEWAY sont identiques : GATEWAY est l'adresse de la box.")
    if e["E_DHCP"] == "yes":
        inside("GATEWAY", e["E_GW"])
        first, last = inside("DHCP_START", e["E_START"]), inside("DHCP_END", e["E_END"])
        if first >= last:
            sys.exit("  DHCP_START doit être avant DHCP_END.")
        if e["E_STATIC"] and first <= ipaddress.IPv4Address(e["E_STATIC"].split("/")[0]) <= last:
            sys.exit("  STATIC_IP doit être HORS de la plage DHCP_START - DHCP_END.")
except ValueError as err:
    sys.exit(f"  Adresse invalide : {err}")
PY
if [[ $DHCP == yes && -z $STATIC_IP ]] && ip -4 -o addr show dev "$LAN_INTERFACE" scope global | grep -q ' dynamic '; then
    die "DHCP=\"yes\" demande une adresse fixe pour le Pi : remplis STATIC_IP et GATEWAY."
fi
HOME_IPV6=no
if ip -6 route show default | grep -q .; then HOME_IPV6=yes; fi
ok "Maison : $LAN_SUBNET, Pi : $LAN_IP ($LAN_INTERFACE), IPv6 : $HOME_IPV6"

stable_ipv6() {   # ni temporaire, ni privée
    ip -6 addr show dev "$LAN_INTERFACE" scope global | awk '$1=="inet6" && !/temporary|deprecated|tentative/ {sub(/\/.*/,"",$2); if ($2 !~ /^f[cd]/) {print $2; exit}}'
}
case ${WG_ENDPOINT,,} in
    "")   WG_ENDPOINT="$(curl -4 -fsS --max-time 10 https://api.ipify.org || true)"
          if [[ $WG_ENDPOINT =~ ^[0-9.]+$ ]]; then
              warn "Adresse publique actuelle : $WG_ENDPOINT. Elle peut changer : préfère un nom DuckDNS (guide, chapitre 2)."
          else
              WG_ENDPOINT=""; warn "Adresse publique non détectée : renseigne WG_ENDPOINT, sinon aucun appareil ne peut être ajouté."
          fi ;;
    ipv6) WG_ENDPOINT="$(stable_ipv6)"; [[ -n $WG_ENDPOINT ]] || die "Le Pi n'a pas d'IPv6 publique." ;;
esac
if [[ $WG_ENDPOINT =~ ^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\. ]]; then
    warn "Cette adresse est partagée par ton opérateur (CGNAT) : utilise WG_ENDPOINT=\"ipv6\" (guide, chapitre 11)."
fi

# ---------------------------------------------------------------------
# 4. Programme, et deux utilisateurs sans aucun droit
#    vpnweb : le serveur web ; vpndns : le filtrage
# ---------------------------------------------------------------------
for u in vpnweb vpndns; do
    id "$u" >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$u"
done
install -d -m 0755 "$APP" "$APP/vpnmaison" "$APP/vpnmaison/dns" "$APP/web" "$APP/extras"
install -d -m 0700 "$LIB" "$WG"
install -d -m 0711 "$ETC"          # le certificat public y est lisible, rien d'autre
install -m 0644 "$HERE"/vpnmaison/*.py "$APP/vpnmaison/"
install -m 0644 "$HERE"/vpnmaison/dns/*.py "$APP/vpnmaison/dns/"
install -m 0644 "$HERE"/web/* "$APP/web/"
install -m 0644 "$HERE/GUIDE.md" "$HERE/COMPRENDRE.md" "$APP/"
install -m 0755 "$HERE/extras/certificat.sh" "$APP/extras/"
cat > /usr/local/sbin/vpn <<'SH'
#!/bin/sh
# -P et -s : Python n'ajoute ni le dossier courant ni celui de l'utilisateur
export PYTHONPATH=/opt/vpn-maison PYTHONDONTWRITEBYTECODE=1
exec /usr/bin/python3 -s -P -m vpnmaison "$@"
SH
chmod 0755 /usr/local/sbin/vpn

# ---------------------------------------------------------------------
# 5. Clé du serveur et réglages résolus
# ---------------------------------------------------------------------
if [[ ! -s $WG/server.key ]]; then
    (umask 077; wg genkey > "$WG/server.key")
    ok "Clé du serveur créée"
fi
chmod 0600 "$WG/server.key"
# Préfixe IPv6 de l'ancienne version : sans lui, les appareils repris perdraient l'IPv6
OLD_SUBNET6=""
if [[ -f $WG/vpn.env ]]; then
    # shellcheck disable=SC2016
    OLD_SUBNET6="$(bash -c 'source "$1"; printf %s "${WG_SUBNET6-}"' _ "$WG/vpn.env")"
fi
SSH_PORTS="$( { sshd -T 2>/dev/null || true; } | awk '$1=="port"{print $2}' | tr '\n' ' ')"

# Les valeurs passent par l'environnement, jamais dans du code
E_PORT="$WG_PORT" E_SUBNET="$WG_SUBNET" E_ENDPOINT="$WG_ENDPOINT" E_DNS="$DNS" E_LANIF="$LAN_INTERFACE" \
E_LAN="$LAN_SUBNET" E_LANIP="$LAN_IP" E_V6="$HOME_IPV6" E_PIHOLE="$PIHOLE" E_UNBOUND="$UNBOUND" \
E_HTTPS="$HTTPS_PORT" E_SSH="${SSH_PORTS:-22}" E_ALLOW="$WEB_ALLOW" E_OLD6="$OLD_SUBNET6" E_DOMAIN="$VPN_DOMAIN" E_FILE="$ETC/vpn.json" \
PYTHONPATH="$APP" PYTHONDONTWRITEBYTECODE=1 python3 -s -P - <<'PY' || die "Réglages refusés (voir ci-dessus)."
import json, os, secrets, sys
from vpnmaison.core import Config, VpnError
e = os.environ
split = lambda s: [x for x in s.replace(",", " ").split() if x]
try:
    old = json.load(open(e["E_FILE"]))
except FileNotFoundError:
    old = {}
# Préfixe IPv6 privé tiré au hasard une seule fois (RFC 4193)
rnd = secrets.token_hex(5)
sub6 = old.get("subnet6") or e["E_OLD6"] or f"fd{rnd[:2]}:{int(rnd[2:6], 16):x}:{int(rnd[6:], 16):x}::"
https = int(e["E_HTTPS"])
try:
    cfg = Config(port=int(e["E_PORT"]), subnet4=e["E_SUBNET"], subnet6=sub6, endpoint=e["E_ENDPOINT"], dns=split(e["E_DNS"]),
                 lan_if=e["E_LANIF"], lan4=e["E_LAN"], lan_ip=e["E_LANIP"], home_ipv6=e["E_V6"] == "yes",
                 pihole=e["E_PIHOLE"] == "yes", unbound=e["E_UNBOUND"] == "yes",
                 vpn_domain=e["E_DOMAIN"].lower(), https_port=https,
                 admin_ports=sorted({https, *map(int, split(e["E_SSH"]))}), allow_extra=split(e["E_ALLOW"]))
    cfg.validate()
except VpnError as err:
    sys.exit(f"  {err}")
cfg.save(e["E_FILE"])
PY
SUBNET6="$(installed subnet6)"
# Réglages acceptés : les anciens projets peuvent maintenant être remplacés
if [[ -e /usr/local/sbin/wg-client || -e /opt/wg-dashboard || -f $WG/duckdns.env ]]; then
    bash "$HERE/extras/ancienne-version.sh" wireguard-pi5
fi
if [[ -d /etc/maison-dns || -e /etc/systemd/system/dns-dashboard.service ]]; then
    bash "$HERE/extras/ancienne-version.sh" maison-dns
fi
vpn import-v1
# Restes de l'ancienne version : clés privées des appareils et copies de la config
if [[ -d $WG/clients ]] || compgen -G "$WG/*.conf.bak.*" >/dev/null; then
    warn "$WG contient d'anciennes clés privées d'appareils, devenues inutiles."
    if [[ -t 0 ]]; then
        read -rp "    Les effacer maintenant ? [o/N] " answer
        if [[ $answer =~ ^[oOyY] ]]; then
            rm -rf "${WG:?}/clients"
            rm -f "${WG:?}"/*.conf.bak.*
            ok "Effacées"
        fi
    fi
fi
vpn render

# ---------------------------------------------------------------------
# 6. Routage
# ---------------------------------------------------------------------
cat > /etc/sysctl.d/99-vpn-maison.conf <<SYS
# Le Pi transmet les paquets du VPN. accept_ra=2 : il garde quand même
# la route IPv6 donnée par la box (Linux l'ignore sinon sur un routeur).
net.ipv4.ip_forward = 1
net.ipv6.conf.$LAN_INTERFACE.accept_ra = 2
net.ipv6.conf.all.forwarding = 1
SYS
sysctl -q -p /etc/sysctl.d/99-vpn-maison.conf || warn "Routage IPv6 indisponible sur ce noyau."
# En Wi-Fi, la carte s'endort entre deux paquets : un serveur doit rester joignable.
# Le nom commence par zz pour passer après les réglages du système.
WIFI_CONF=/etc/NetworkManager/conf.d/zz-vpn-maison.conf
if [[ -d /sys/class/net/$LAN_INTERFACE/wireless && -d /etc/NetworkManager ]]; then
    install -d /etc/NetworkManager/conf.d
    printf '# VPN Maison : le Wi-Fi reste éveillé\n[connection]\nwifi.powersave=2\n' > "$WIFI_CONF"
    iw dev "$LAN_INTERFACE" set power_save off 2>/dev/null || true      # tout de suite, sans couper le Wi-Fi
    ok "Wi-Fi : mise en veille désactivée"
else
    rm -f "$WIFI_CONF"
fi

# ---------------------------------------------------------------------
# 7. Tunnel, service du VPN et serveur web
# ---------------------------------------------------------------------
install -d /etc/systemd/system/wg-quick@wg0.service.d
cat > /etc/systemd/system/wg-quick@wg0.service.d/vpn-maison.conf <<'UNIT'
[Service]
# Recalcule qui a le droit d'entrer avant chaque démarrage (invités expirés)
ExecStartPre=/usr/local/sbin/vpn render
UNIT
cat > /etc/systemd/system/vpn-service.service <<'UNIT'
[Unit]
Description=VPN Maison : appareils, droits et connexion à l'interface
After=wg-quick@wg0.service network.target
Wants=wg-quick@wg0.service

[Service]
ExecStart=/usr/local/sbin/vpn serve
Restart=always
RestartSec=3
Group=vpnweb
RuntimeDirectory=vpn-maison
RuntimeDirectoryMode=0750
UMask=0077
# root, mais seulement avec les pouvoirs utiles : réseau, fichiers de
# Pi-hole, signal à Pi-hole. Le reste du système est en lecture seule.
CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_OVERRIDE CAP_CHOWN CAP_KILL
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/etc/wireguard /var/lib/vpn-maison -/etc/pihole
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/vpn-web.service <<'UNIT'
[Unit]
Description=VPN Maison : serveur web (sans privilège)
After=vpn-service.service

[Service]
User=vpnweb
Group=vpnweb
ExecStart=/usr/local/sbin/vpn web
Restart=always
RestartSec=3
# Ne parle qu'au Pi lui-même : même piraté, il ne peut rien envoyer dehors
IPAddressDeny=any
IPAddressAllow=localhost
CapabilityBoundingSet=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ProtectProc=invisible
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
MemoryMax=150M
TasksMax=80

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable -q wg-quick@wg0 vpn-service vpn-web
systemctl restart wg-quick@wg0 || die "Le tunnel ne démarre pas : sudo journalctl -u wg-quick@wg0 -n 30"
systemctl restart vpn-service vpn-web
ok "Tunnel et services démarrés"

# ---------------------------------------------------------------------
# 8. HTTPS avec Caddy. Un seul certificat, signé par le Pi lui-même, pour
#    l'interface et pour le DNS chiffré.
# ---------------------------------------------------------------------
if [[ -f $CADDYFILE ]] && ! grep -qF "$MARK" "$CADDYFILE"; then
    if grep -q "The Caddyfile is an easy way to configure" "$CADDYFILE"; then
        [[ -e $CADDYFILE.orig ]] || cp "$CADDYFILE" "$CADDYFILE.orig"
    else
        die "$CADDYFILE contient déjà ta propre configuration : je ne l'écrase pas (guide, chapitre 11)."
    fi
fi
install -d -m 0755 /etc/caddy
if ! command -v caddy >/dev/null; then
    # Une configuration sans aucun site, AVANT le paquet : sinon Caddy
    # démarre tout seul avec sa page d'accueil sur le port 80.
    printf '%s\n{\n\tauto_https off\n}\n' "$MARK" > "$CADDYFILE"
    apt-get install -y -qq -o Dpkg::Options::=--force-confold caddy >/dev/null
fi
cat > /etc/systemd/system/vpn-cert.service <<UNIT
[Unit]
Description=VPN Maison : crée ou renouvelle le certificat si besoin

[Service]
Type=oneshot
Environment=TLS_GROUP=caddy "TLS_RELOAD=caddy vpn-dns"
ExecStart=$APP/extras/certificat.sh $ETC/tls $HOST_LOCAL $LAN_IP $WG_SUBNET.1
ProtectSystem=strict
ReadWritePaths=$ETC
ProtectHome=yes
PrivateTmp=yes
UNIT
cat > /etc/systemd/system/vpn-cert.timer <<'UNIT'
[Unit]
Description=VPN Maison : vérifie le certificat chaque semaine

[Timer]
OnCalendar=weekly
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl start vpn-cert.service || die "Le certificat n'a pas pu être créé : sudo journalctl -u vpn-cert -n 20"
systemctl enable -q --now vpn-cert.timer
SITES="https://$LAN_IP:$HTTPS_PORT, https://$WG_SUBNET.1:$HTTPS_PORT, https://$HOST_LOCAL:$HTTPS_PORT, https://localhost:$HTTPS_PORT"
cat > "$CADDYFILE" <<CADDY
$MARK, relance install.sh pour le changer
{
	auto_https disable_redirects
	servers {
		timeouts {
			read_header 10s
			read_body 15s
		}
	}
}

$SITES {
	tls $ETC/tls/server.crt $ETC/tls/server.key
	@dehors not remote_ip 127.0.0.0/8 ::1/128 $WG_SUBNET.0/24 $SUBNET6/64 $LAN_SUBNET ${WEB_ALLOW//,/ }
	respond @dehors "Accès refusé : réseau non autorisé." 403
	header -Server
	reverse_proxy 127.0.0.1:8090
}
CADDY
chmod 0644 "$CADDYFILE"
# Vérifié sous l'utilisateur caddy : il doit pouvoir lire la clé
runuser -u caddy -- env HOME=/var/lib/caddy caddy validate --config "$CADDYFILE" --adapter caddyfile >/dev/null 2>&1 \
    || die "Caddy refuse sa configuration : sudo -u caddy caddy validate --config $CADDYFILE"
systemctl enable -q caddy
systemctl restart caddy || die "Caddy ne démarre pas : sudo journalctl -u caddy -n 30"
NEW_CERT=no
if [[ -e $APP/ca.crt ]]; then NEW_CERT=yes; rm -f "$APP/ca.crt"; fi      # certificat d'une version précédente
ok "HTTPS actif sur le port $HTTPS_PORT"

# ---------------------------------------------------------------------
# 9. Pare-feu UFW, seulement s'il est déjà utilisé
# ---------------------------------------------------------------------
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
    while n="$(ufw status numbered | grep 'vpn-maison' | head -1 | sed -E 's/^\[ *([0-9]+)\].*/\1/')"; [[ -n $n ]]; do
        ufw --force delete "$n" >/dev/null || break
    done
    ufw allow "$WG_PORT/udp" comment vpn-maison >/dev/null
    ufw allow in on wg0 comment vpn-maison >/dev/null       # filtré ensuite, appareil par appareil
    ufw route allow in on wg0 comment vpn-maison >/dev/null
    for net in "$LAN_SUBNET" ${WEB_ALLOW//,/ }; do
        ufw allow from "$net" to any port "$HTTPS_PORT" proto tcp comment vpn-maison >/dev/null
    done
    if [[ $PIHOLE == yes ]]; then
        ufw allow from "$LAN_SUBNET" to any port 53 comment vpn-maison >/dev/null
        ufw allow from "$LAN_SUBNET" to any port 853 proto tcp comment vpn-maison >/dev/null
        if [[ $DHCP == yes ]]; then ufw allow in on "$LAN_INTERFACE" to any port 67 proto udp comment vpn-maison >/dev/null; fi
    fi
    ok "Règles UFW ajoutées"
fi

# ---------------------------------------------------------------------
# 10. Filtrage : Unbound, Pi-hole, puis le service qui les pilote
# ---------------------------------------------------------------------
export LAN_IP LAN_INTERFACE HOME_IPV6 UNBOUND UNBOUND_MODE UNBOUND_DOT_SERVERS DNS DHCP DHCP_START DHCP_END GATEWAY
if [[ $PIHOLE == yes ]]; then
    if [[ $UNBOUND == yes ]]; then bash "$HERE/extras/unbound.sh"; fi
    bash "$HERE/extras/pihole.sh"
    GROUPS_LINE=""
    if getent group unbound >/dev/null; then GROUPS_LINE="SupplementaryGroups=unbound"; fi
    cat > /etc/systemd/system/vpn-dns.service <<UNIT
[Unit]
Description=VPN Maison : filtrage, contrôle parental et DNS chiffré
Wants=network-online.target
After=network-online.target pihole-FTL.service unbound.service

[Service]
User=vpndns
Group=vpndns
$GROUPS_LINE
Environment=DOT=yes UNBOUND=$UNBOUND PIHOLE_URL=http://127.0.0.1:8081 HOSTNAME_LOCAL=$HOST_LOCAL LAN_IP=$LAN_IP
# systemd lit ces secrets en root et les prête au service, sans lui ouvrir les dossiers
LoadCredential=pihole-password:$ETC/pihole-password
LoadCredential=server.crt:$ETC/tls/server.crt
LoadCredential=server.key:$ETC/tls/server.key
LoadCredential=ca.crt:$ETC/tls/ca.crt
ExecStart=/usr/local/sbin/vpn dns
Restart=always
RestartSec=5
StateDirectory=vpn-dns
StateDirectoryMode=0700
RuntimeDirectory=vpn-dns
RuntimeDirectoryMode=0700
UMask=0077
# Un seul pouvoir : ouvrir le port 853. Même piraté, il ne peut ni modifier
# le système, ni lire les clés du VPN, ni devenir administrateur.
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ProtectProc=invisible
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
MemoryMax=512M
TasksMax=300

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable -q vpn-dns
    systemctl restart vpn-dns || die "Le filtrage ne démarre pas : sudo journalctl -u vpn-dns -n 30"
    systemctl restart vpn-service      # il voit maintenant le dossier de Pi-hole
    ok "Filtrage et DNS chiffré démarrés"
elif [[ -e /etc/systemd/system/vpn-dns.service ]]; then
    systemctl disable --now vpn-dns >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/vpn-dns.service
    systemctl daemon-reload
fi

# ---------------------------------------------------------------------
# 11. Corrections de sécurité du système, chaque nuit
# ---------------------------------------------------------------------
if [[ $AUTO_UPDATES == yes ]]; then
    apt-get install -y -qq unattended-upgrades >/dev/null
    printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades
    ok "Corrections de sécurité automatiques"
fi

# ---------------------------------------------------------------------
# 12. Mot de passe : sans lui, l'interface refuse toute connexion
# ---------------------------------------------------------------------
for _ in $(seq 10); do [[ -S /run/vpn-maison/service.sock ]] && break; sleep 1; done
if ! python3 -c 'import json,sys; sys.exit(not json.load(open("/var/lib/vpn-maison/state.json"))["auth"]["password"])' 2>/dev/null; then
    if [[ -t 0 ]]; then
        echo; info "Choisis le mot de passe de l'interface."
        vpn passwd
    else
        warn "Aucun mot de passe : l'interface reste fermée tant que tu n'as pas lancé  sudo vpn passwd"
    fi
fi

FINGER="$(openssl x509 -noout -fingerprint -sha256 -in "$ETC/tls/ca.crt" | cut -d= -f2)"
cat <<FIN

=====================================================================
 Installation terminée
=====================================================================
 1. Sur ta box, redirige le port UDP $WG_PORT vers $LAN_IP.
    N'ouvre AUCUN autre port.
 2. Ouvre l'interface :  https://$LAN_IP:$HTTPS_PORT
    Un avertissement est normal la première fois (guide, chapitre 4).
    Empreinte SHA-256 du certificat, à comparer :
    $FINGER
 3. Dans « Appareils », ajoute ton téléphone.
FIN
if [[ $DHCP == yes ]]; then
    echo " 4. Coupe le DHCP de ta box : c'est le Pi qui distribue les adresses."
elif [[ $PIHOLE == yes ]]; then
    cat <<FIN
 4. Pour bloquer les pubs dans toute la maison, sans VPN : mets $LAN_IP
    comme seul serveur DNS dans ta box (guide, chapitre 6).
FIN
fi
cat <<'FIN'

 Guide complet : page « Aide » ou GUIDE.md      Vérifier : sudo vpn doctor
=====================================================================
FIN
if [[ $NEW_CERT == yes ]]; then warn "Le certificat a changé : installe le nouveau sur tes appareils (guide, chapitre 4)."; fi

# ---------------------------------------------------------------------
# 13. Adresse fixe : en dernier, car la connexion SSH peut se couper
# ---------------------------------------------------------------------
if [[ -n $STATIC_IP ]]; then
    CON="$(command -v nmcli >/dev/null && nmcli -g GENERAL.CONNECTION device show "$LAN_INTERFACE" 2>/dev/null || true)"
    if [[ -z $CON ]]; then
        warn "Adresse fixe non appliquée (NetworkManager absent) : réserve $LAN_IP pour le Pi dans ta box."
    else
        # Le Pi garde la box comme DNS : même si le filtrage tombe, il peut se mettre à jour
        nmcli connection modify "$CON" ipv4.method manual ipv4.addresses "$STATIC_IP" ipv4.gateway "$GATEWAY" \
            ipv4.dns "$GATEWAY" ipv4.ignore-auto-dns yes
        if [[ $CURRENT_IP == "$LAN_IP" ]]; then
            ok "Adresse fixe : $STATIC_IP"
        else
            warn "Le Pi passe maintenant sur $LAN_IP. Si SSH se coupe : ssh $(logname 2>/dev/null || echo pi)@$LAN_IP"
            sleep 2
            nohup nmcli connection up "$CON" >/dev/null 2>&1 &
        fi
    fi
fi
