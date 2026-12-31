#!/usr/bin/env bash
# =====================================================================
#  extras/ancienne-version.sh - Passage des anciens projets à VPN Maison.
#  Appelé par install.sh, rien à lancer à la main.
#
#  reglages <config.env> : recopie les réglages de « wireguard-pi5 » dans
#                          config.env, sauf ceux que tu as déjà changés
#  dhcp <config.env>     : pareil pour le DHCP, si Pi-hole le fait déjà
#  wireguard-pi5         : enlève les anciens programmes (wg-client…).
#                          Clés et appareils restent dans /etc/wireguard.
#  maison-dns            : reprend règles, noms d'appareils et certificat
#                          de « Maison DNS », puis enlève ses programmes
# =====================================================================
set -euo pipefail

WG=/etc/wireguard
OLD_ENV=$WG/vpn.env
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

info() { printf '\e[1;34m[i]\e[0m %s\n' "$*"; }
ok()   { printf '\e[1;32m[ok]\e[0m %s\n' "$*"; }
die()  { printf '\e[1;31m[x]\e[0m %s\n' "$*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "Lance avec sudo."

# Lit une valeur de l'ancien vpn.env (fichier de root, écrit avec printf %q)
old() {
    [[ -f $OLD_ENV ]] || return 0
    # shellcheck disable=SC2016
    bash -c 'source "$1"; printf %s "${!2-}"' _ "$OLD_ENV" "$1"
}

reprendre() {  # reprendre <fichier> <NOUVEAU_NOM> <valeur par défaut> <ancienne valeur>
    local file=$1 key=$2 default=$3 value=$4
    [[ -n $value && $value != "$default" ]] || return 0
    [[ $value =~ ^[A-Za-z0-9\ .,:/@#-]+$ ]] || { info "$key : ancienne valeur illisible, ignorée."; return 0; }
    # Seulement si config.env contient encore la valeur d'origine : ton choix passe avant
    if grep -qF "$key=\"$default\"" "$file"; then
        sed -i "s|^$key=\"[^\"]*\"|$key=\"$value\"|" "$file"
        ok "Réglage repris : $key=\"$value\""
    fi
}

reglages() {
    local file=${1:?} endpoint servers
    endpoint="$(old WG_ENDPOINT)"
    if [[ $endpoint =~ ^[0-9.]+$ ]]; then endpoint=""; fi         # IPv4 : détectée à nouveau par install.sh
    if [[ $endpoint == *:* ]]; then endpoint="ipv6"; fi
    servers="$(old UNBOUND_DOT_SERVERS)"
    if [[ $servers == *"2620:fe::9@853"* ]]; then servers=""; fi   # l'ancienne liste d'origine
    reprendre "$file" WG_PORT 51820 "$(old WG_PORT)"
    reprendre "$file" WG_SUBNET 10.8.0 "$(old WG_SUBNET)"
    reprendre "$file" WG_ENDPOINT "" "$endpoint"
    reprendre "$file" DNS "9.9.9.9, 149.112.112.112" "$(old PIHOLE_UPSTREAMS)"
    reprendre "$file" UNBOUND_MODE recursive "$(old UNBOUND_MODE)"
    reprendre "$file" UNBOUND_DOT_SERVERS \
        "9.9.9.9@853#dns.quad9.net, 149.112.112.112@853#dns.quad9.net, 2620:fe::fe@853#dns.quad9.net" "$servers"
    reprendre "$file" VPN_DOMAIN vpn "$(old PIHOLE_VPN_DOMAIN)"
    reprendre "$file" HTTPS_PORT 8443 "$(old DASHBOARD_HTTPS_PORT)"
    reprendre "$file" WEB_ALLOW "" "$(old DASHBOARD_ALLOW)"
}

dhcp() {
    local file=${1:?} values start end router
    values="$(python3 -I -c '
import tomllib
with open("/etc/pihole/pihole.toml", "rb") as f:
    d = tomllib.load(f).get("dhcp", {})
if d.get("active"):
    print(d.get("start", ""), d.get("end", ""), d.get("router", ""))' 2>/dev/null || true)"
    [[ -n $values ]] || return 0
    info "Pi-hole distribue déjà les adresses de la maison : je garde ce réglage."
    read -r start end router <<< "$values"
    reprendre "$file" DHCP no yes
    reprendre "$file" DHCP_START 192.168.1.100 "$start"
    reprendre "$file" DHCP_END 192.168.1.200 "$end"
    reprendre "$file" GATEWAY "" "$router"
}

maison_dns() {
    local old=/etc/maison-dns new=/etc/vpn-maison data=/var/lib/maison-dns
    info "« Maison DNS » trouvé : je reprends règles, noms d'appareils et certificat."
    systemctl disable --now maison-dns maison-dns-tls.timer dns-dashboard >/dev/null 2>&1 || true
    if [[ -f $data/reglages.json && ! -e /var/lib/vpn-dns/filtrage.json ]]; then
        install -d -m 0700 -o vpndns -g vpndns /var/lib/vpn-dns
        install -m 0600 -o vpndns -g vpndns "$data/reglages.json" /var/lib/vpn-dns/filtrage.json
    fi
    if [[ -s $old/pihole-password && ! -e $new/pihole-password ]]; then
        install -m 0600 "$old/pihole-password" "$new/pihole-password"
    fi
    # Même autorité : le certificat déjà installé sur tes appareils reste bon
    if [[ -s $old/tls/ca.crt && -s $old/autorite/ca.key && ! -e $new/tls/ca.crt ]]; then
        install -d -m 0711 "$new/tls"
        install -d -m 0700 "$new/autorite"
        install -m 0644 "$old/tls/ca.crt" "$new/tls/ca.crt"
        install -m 0600 "$old/autorite/ca.key" "$new/autorite/ca.key"
    fi
    rm -f /etc/systemd/system/maison-dns.service /etc/systemd/system/maison-dns-tls.service /etc/systemd/system/maison-dns-tls.timer
    rm -f /etc/systemd/system/dns-dashboard.service /usr/local/bin/maisondns
    rm -rf /opt/maison-dns /opt/dns-dashboard /etc/maison-dns
    systemctl daemon-reload
    if [[ -d $data ]]; then
        chown -R root:root "$data"
        info "Tes anciennes sauvegardes restent dans $data. Efface ce dossier quand tu n'en as plus besoin."
    fi
    userdel maisondns 2>/dev/null || true
    ok "« Maison DNS » réuni à VPN Maison"
}

wireguard_pi5() {
    local ifc subnet n
    ifc="$(old WG_INTERFACE)"; ifc=${ifc:-wg0}
    subnet="$(old WG_SUBNET)"
    if [[ -n $subnet ]] && who | grep -qF "($subnet."; then
        die "Tu es connecté au Pi À TRAVERS l'ancien VPN, qui va s'arrêter. Relance depuis la maison."
    fi
    info "« wireguard-pi5 » trouvé : je l'enlève en gardant clés et appareils."
    systemctl disable --now "wg-quick@$ifc" wg-dashboard wg-dashboard-collector >/dev/null 2>&1 || true
    nft delete table inet wireguard_nat 2>/dev/null || true
    nft delete table ip wireguard_nat 2>/dev/null || true
    rm -f /usr/local/sbin/wg-client /usr/local/sbin/wg-dashboard-collector /etc/sysctl.d/99-wireguard-forward.conf
    rm -f /etc/systemd/system/wg-dashboard.service /etc/systemd/system/wg-dashboard-collector.service
    rm -f "$WG/nat-$ifc.nft"
    rm -rf /opt/wg-dashboard /etc/wg-dashboard /run/wg-dashboard
    systemctl daemon-reload
    userdel wgdash 2>/dev/null || true
    if [[ $ifc != wg0 && -f $WG/$ifc.conf && ! -e $WG/wg0.conf ]]; then mv "$WG/$ifc.conf" "$WG/wg0.conf"; fi

    # Caddy : l'ancien fichier est remplacé plus loin
    if grep -qs "wg-dashboard : généré" /etc/caddy/Caddyfile; then
        systemctl stop caddy 2>/dev/null || true
        rm -f /etc/caddy/Caddyfile
    fi
    if command -v ufw >/dev/null; then
        while n="$(ufw status numbered 2>/dev/null | grep -E 'wg-dashboard|# WireGuard (clients -> Pi|-> LAN/Internet)' | head -1 | sed -E 's/^\[ *([0-9]+)\].*/\1/')"; [[ -n $n ]]; do
            ufw --force delete "$n" >/dev/null || break
        done
    fi

    # DuckDNS : sans cette reprise, ton nom cesserait de suivre ton adresse
    rm -f /usr/local/sbin/duckdns-update /etc/cron.d/duckdns
    if [[ -f $WG/duckdns.env ]]; then
        install -d -m 0700 /etc/vpn-maison
        if [[ ! -e /etc/vpn-maison/duckdns.env ]]; then
            install -m 0600 "$WG/duckdns.env" /etc/vpn-maison/duckdns.env
        fi
        rm -f "$WG/duckdns.env"
        bash "$HERE/duckdns.sh" activer
        ok "DuckDNS repris"
    fi
    ok "« wireguard-pi5 » enlevé"
}

case ${1:-} in
    reglages)      shift; reglages "$@" ;;
    dhcp)          shift; dhcp "$@" ;;
    wireguard-pi5) wireguard_pi5 ;;
    maison-dns)    maison_dns ;;
    *) die "Ce script est lancé par install.sh." ;;
esac
