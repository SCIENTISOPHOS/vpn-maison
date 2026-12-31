#!/usr/bin/env bash
# =====================================================================
#  sudo ./uninstall.sh           retire VPN Maison, garde clés, appareils
#                                et règles pour une prochaine installation
#  sudo ./uninstall.sh --purge   efface AUSSI clés, appareils et réglages
#  Pi-hole et Unbound restent : ta maison garde son DNS.
# =====================================================================
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "Lance avec sudo." >&2; exit 1; }
case ${1:-} in
    "") ;;
    --purge)
        read -rp "Effacer définitivement clés, appareils, règles et réglages ? Tape EFFACER : " answer
        [[ $answer == EFFACER ]] || { echo "Annulé, rien n'a été modifié."; exit 0; } ;;
    *) echo "Usage : sudo ./uninstall.sh [--purge]" >&2; exit 1 ;;
esac

systemctl disable --now vpn-web vpn-service vpn-dns vpn-cert.timer wg-quick@wg0 2>/dev/null
nft delete table inet vpn_maison 2>/dev/null
rm -f /etc/systemd/system/vpn-{web,service,dns,cert}.service /etc/systemd/system/vpn-cert.timer
rm -f /etc/systemd/system/wg-quick@wg0.service.d/vpn-maison.conf
rmdir /etc/systemd/system/wg-quick@wg0.service.d 2>/dev/null
systemctl daemon-reload
rm -f /usr/local/sbin/vpn /usr/local/sbin/vpn-duckdns /etc/cron.d/vpn-duckdns /etc/sysctl.d/99-vpn-maison.conf
rm -f /etc/NetworkManager/conf.d/zz-vpn-maison.conf
rm -rf /opt/vpn-maison
sysctl -q net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0 2>/dev/null
userdel vpnweb 2>/dev/null
userdel vpndns 2>/dev/null
[[ ! -d /var/lib/vpn-dns ]] || chown -R root:root /var/lib/vpn-dns
if grep -qs "VPN Maison : fichier généré" /etc/caddy/Caddyfile; then
    systemctl disable --now caddy 2>/dev/null
    rm -f /etc/caddy/Caddyfile
    if [[ -f /etc/caddy/Caddyfile.orig ]]; then mv /etc/caddy/Caddyfile.orig /etc/caddy/Caddyfile; fi
fi
if command -v ufw >/dev/null; then
    while n="$(ufw status numbered 2>/dev/null | grep 'vpn-maison' | head -1 | sed -E 's/^\[ *([0-9]+)\].*/\1/')"; [[ -n $n ]]; do
        ufw --force delete "$n" >/dev/null || break
    done
    if ufw status | grep -q "Status: active"; then
        echo "UFW : le port 53 est refermé. Si ta maison utilise encore Pi-hole : sudo ufw allow from <ton réseau> to any port 53"
    fi
fi

if command -v pihole-FTL >/dev/null; then
    # Sans l'application, une règle « plus d'Internet le soir » resterait bloquée
    # pour toujours : on les coupe. Et Pi-hole retrouve son interface d'origine.
    if [[ -s /etc/pihole/gravity.db ]]; then
        pihole-FTL sqlite3 /etc/pihole/gravity.db "UPDATE \"group\" SET enabled = 0 WHERE name LIKE 'maisondns-%';"
    fi
    systemctl stop pihole-FTL
    if [[ -f /etc/pihole/vpn-maison.hosts ]]; then rm -f /etc/pihole/vpn-maison.hosts; install -m 0644 /dev/null /etc/pihole/vpn-maison.hosts; fi
    pihole-FTL --config webserver.port "80o,443os,[::]:80o,[::]:443os" >/dev/null
    systemctl start pihole-FTL
fi

if [[ ${1:-} == --purge ]]; then
    rm -rf /etc/vpn-maison /var/lib/vpn-maison /var/lib/vpn-dns
    rm -f /etc/wireguard/server.key /etc/wireguard/server.key.avant-restauration /etc/wireguard/wg0.conf /etc/wireguard/vpn-maison.nft
    rm -f /etc/wireguard/vpn.env /etc/wireguard/server.pub      # restes de l'ancienne version
    rm -rf /etc/wireguard/clients
    echo "Clés, appareils, règles et réglages effacés."
else
    echo "Clés, appareils et règles conservés : relance install.sh pour tout retrouver."
fi
cat <<'FIN'
VPN Maison est retiré. Pense à enlever la redirection de port sur ta box,
et le certificat « VPN Maison » de tes appareils.
FIN
if command -v pihole-FTL >/dev/null; then
    cat <<'FIN'
Pi-hole continue de bloquer les publicités de la maison. Son interface est de
nouveau sur http://<ip-du-pi>/admin. Choisis son mot de passe :
  sudo pihole setpassword
Pour le retirer aussi, remets D'ABORD le DNS automatique dans ta box, puis :
  sudo pihole uninstall
  sudo apt purge unbound
FIN
fi
echo "Caddy reste installé, à l'arrêt : sudo apt purge caddy"
