#!/usr/bin/env bash
# =====================================================================
#  extras/unbound.sh - Installe Unbound, qui trouve l'adresse des sites
#  pour Pi-hole, sans passer par Google & co.
#  Appelé par install.sh quand UNBOUND="yes" : rien à lancer à la main.
#
#  Deux modes (UNBOUND_MODE dans config.env) :
#   recursive : Pi-hole -> Unbound -> serveurs racine, puis ceux de .fr,
#               puis ceux de exemple.fr... Aucun intermédiaire ne voit
#               l'ensemble, mais les requêtes circulent en clair (port 53).
#   dot       : Pi-hole -> Unbound -> fournisseur DNS-over-TLS (port 853).
#               Tout est chiffré jusqu'au fournisseur, qui voit tout.
#  Dans les deux cas, Unbound vérifie lui-même les signatures DNSSEC.
#
#  Configuration reprise du guide officiel Pi-hole :
#  https://docs.pi-hole.net/guides/dns/unbound/
# =====================================================================
set -euo pipefail

UNBOUND_CONF="/etc/unbound/unbound.conf.d/pi-hole.conf"
UNBOUND_PORT="5335"

info() { printf '\e[1;34m[i]\e[0m %s\n' "$*"; }
ok()   { printf '\e[1;32m[ok]\e[0m %s\n' "$*"; }
warn() { printf '\e[1;33m[!]\e[0m %s\n' "$*" >&2; }
die()  { printf '\e[1;31m[x]\e[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Lance avec sudo."
[[ -n ${LAN_IP:-} ]] || die "Ce script est lancé par install.sh."
umask 022
if [[ ${HOME_IPV6:-no} == yes ]]; then HOME_IPV6=1; else HOME_IPV6=0; fi
UNBOUND_MODE="${UNBOUND_MODE:-recursive}"
UNBOUND_DOT_SERVERS="${UNBOUND_DOT_SERVERS:-9.9.9.9@853#dns.quad9.net, 149.112.112.112@853#dns.quad9.net}"
[[ $UNBOUND_MODE =~ ^(recursive|dot)$ ]] || die "UNBOUND_MODE doit valoir recursive ou dot : $UNBOUND_MODE"

# Liste "IP@port#nom, ..." -> tableau DOT_SERVERS (validé)
DOT_SERVERS=()
if [[ $UNBOUND_MODE == dot ]]; then
    IFS=',' read -ra _entries <<< "$UNBOUND_DOT_SERVERS"
    for e in "${_entries[@]}"; do
        e="$(tr -d '[:space:]' <<< "$e")"
        [[ -n $e ]] || continue
        [[ $e =~ ^[0-9a-fA-F.:]+@[0-9]{1,5}#[A-Za-z0-9.-]+$ ]] \
            || die "Serveur DoT invalide '$e' (format attendu : 9.9.9.9@853#dns.quad9.net)"
        DOT_SERVERS+=("$e")
    done
    (( ${#DOT_SERVERS[@]} > 0 )) || die "UNBOUND_DOT_SERVERS est vide."
fi

# ---------------------------------------------------------------------
# 1. Le réseau laisse-t-il parler directement aux serveurs racine ?
#    Un résolveur récursif contacte des serveurs DNS du monde entier sur
#    le port 53. Certains réseaux interceptent ce trafic : dans ce cas la
#    réponse n'a pas le drapeau "aa" (réponse faisant autorité).
#    En mode DoT, on vérifie plutôt que le port TCP 853 est ouvert.
# ---------------------------------------------------------------------
if [[ $UNBOUND_MODE == recursive ]]; then
    ROOT_TEST="$(dig @198.41.0.4 . NS +norec +time=3 +tries=1 2>/dev/null || true)"
    if grep -qE '^;; flags:[^;]* aa[ ;]' <<< "$ROOT_TEST"; then
        ok "Les serveurs racine sont joignables directement (a.root-servers.net)"
    else
        warn "Réponse inattendue de a.root-servers.net : ta box ou ton FAI intercepte"
        warn "peut-être le DNS sortant (port 53). Essaie UNBOUND_MODE=\"dot\"."
    fi
else
    REACHABLE=0
    for e in "${DOT_SERVERS[@]}"; do
        addr="${e%%@*}"; port="${e#*@}"; port="${port%%#*}"
        if [[ $addr == *:* ]] && (( ! HOME_IPV6 )); then continue; fi
        if timeout 4 bash -c "exec 3<>/dev/tcp/$addr/$port" 2>/dev/null; then
            ok "Serveur DoT joignable : $addr port $port (TCP)"
            REACHABLE=1
        else
            warn "Serveur DoT injoignable : $addr port $port"
        fi
    done
    (( REACHABLE )) || die "Aucun serveur DNS-over-TLS joignable : le port 853 sortant est-il bloqué ?"
fi

# ---------------------------------------------------------------------
# 2. Configuration - écrite AVANT d'installer le paquet : Debian démarre
#    Unbound dès l'installation, sur le port 53 par défaut, ce qui
#    entrerait en conflit avec Pi-hole. Avec ce fichier déjà en place,
#    il démarre directement sur le port 5335.
# ---------------------------------------------------------------------
if (( HOME_IPV6 )); then DO_IP6="yes"; else DO_IP6="no"; fi

mkdir -p "$(dirname "$UNBOUND_CONF")"
BEFORE="$(cat "$UNBOUND_CONF" 2>/dev/null || true)"
cat > "$UNBOUND_CONF" <<EOF
# Généré par extras/unbound.sh - d'après https://docs.pi-hole.net/guides/dns/unbound/
server:
    # Journal minimal (0 = erreurs seulement ; monter à 1-2 pour apprendre)
    verbosity: 0

    # N'écoute QUE dans le Pi : seul Pi-hole lui parle
    interface: 127.0.0.1
    port: $UNBOUND_PORT
    access-control: 127.0.0.0/8 allow
    do-ip4: yes
    do-udp: yes
    do-tcp: yes

    # IPv6 vers les serveurs DNS d'Internet : seulement si la maison l'a
    do-ip6: $DO_IP6
    prefer-ip6: no

    # Durcissement : refuse les réponses incohérentes ou sans DNSSEC
    # alors que la zone est signée (attaque par "dégradation")
    harden-glue: yes
    harden-dnssec-stripped: yes
    harden-referral-path: no
    # Ne dit à chaque serveur que le nécessaire, et rien sur lui-même
    qname-minimisation: yes
    aggressive-nsec: yes
    hide-identity: yes
    hide-version: yes
    # La randomisation de casse (0x20) peut provoquer des erreurs DNSSEC
    use-caps-for-id: no

    # Taille UDP max sans fragmentation IP (DNS Flag Day 2020)
    edns-buffer-size: 1232

    # Mémoire (le Pi 5 en a largement), et noms populaires rafraîchis à l'avance
    msg-cache-size: 32m
    rrset-cache-size: 64m
    prefetch: yes
    prefetch-key: yes
    # Un serveur lointain est en panne ? Il redonne la dernière réponse connue
    serve-expired: yes
    serve-expired-ttl: 86400
    serve-expired-client-timeout: 1800

    # Compteurs lus par l'interface
    extended-statistics: yes
    statistics-cumulative: no

    # Un seul thread suffit largement pour une maison
    num-threads: 1
    so-rcvbuf: 1m
$( [[ $UNBOUND_MODE == dot ]] && printf '\n    # Autorités de certification pour vérifier les serveurs DNS-over-TLS\n    tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt\n' )

    # Protection contre le "DNS rebinding" : un domaine public ne doit pas
    # renvoyer une adresse privée de ta maison (RFC 1918, ULA, lien-local...)
    private-address: 192.168.0.0/16
    private-address: 169.254.0.0/16
    private-address: 172.16.0.0/12
    private-address: 10.0.0.0/8
    private-address: fd00::/8
    private-address: fe80::/10
    # Plages réservées à la documentation (RFC 6303)
    private-address: 192.0.2.0/24
    private-address: 198.51.100.0/24
    private-address: 203.0.113.0/24
    private-address: 255.255.255.255/32
    private-address: 2001:db8::/32
EOF
if [[ $UNBOUND_MODE == dot ]]; then
    {
        echo
        echo "# DNS-over-TLS : toutes les requêtes (zone racine \".\") partent chiffrées"
        echo "# vers ces serveurs. forward-first: no = jamais de repli en clair."
        echo "forward-zone:"
        echo "    name: \".\""
        echo "    forward-tls-upstream: yes"
        echo "    forward-first: no"
        for e in "${DOT_SERVERS[@]}"; do
            echo "    forward-addr: $e"
        done
    } >> "$UNBOUND_CONF"
fi
ok "Configuration écrite dans $UNBOUND_CONF (mode $UNBOUND_MODE, IPv6 sortant : $DO_IP6)"

# so-rcvbuf 1m : le noyau doit autoriser un tampon de réception de 1 Mo
cat > /etc/sysctl.d/99-unbound.conf <<'EOF'
# Généré par extras/unbound.sh - tampon de réception pour Unbound (so-rcvbuf: 1m)
net.core.rmem_max = 1048576
EOF
sysctl -q -p /etc/sysctl.d/99-unbound.conf

# ---------------------------------------------------------------------
# 3. Paquet
#    unbound       : le résolveur
#    dns-root-data : liste des 13 serveurs racine (root.hints) et clé DNSSEC
#                    de la racine, tenues à jour par apt (dépendance d'unbound)
# ---------------------------------------------------------------------
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq unbound dns-root-data >/dev/null
# L'interface lit ses compteurs par ce fichier, réservé au groupe « unbound ».
# Debian le crée d'habitude ; sinon, on l'ajoute.
if ! grep -rqs '^[[:space:]]*control-enable:' /etc/unbound/unbound.conf /etc/unbound/unbound.conf.d; then
    printf 'remote-control:\n    control-enable: yes\n    control-interface: /run/unbound.ctl\n' \
        > /etc/unbound/unbound.conf.d/vpn-maison-control.conf
fi
ok "Unbound installé ($(unbound -V 2>/dev/null | awk 'NR==1 {print $2}'))"

# ---------------------------------------------------------------------
# 4. Correctif Debian (Bookworm et suivants) : le service
#    unbound-resolvconf écrit "nameserver 127.0.0.1" (sans le port 5335)
#    dans /etc/resolv.conf, ce qui casserait la résolution du Pi lui-même.
# ---------------------------------------------------------------------
if systemctl is-enabled --quiet unbound-resolvconf.service 2>/dev/null \
   || systemctl is-active --quiet unbound-resolvconf.service 2>/dev/null; then
    systemctl disable --now unbound-resolvconf.service >/dev/null 2>&1 || true
    ok "Service unbound-resolvconf désactivé"
fi
if [[ -f /etc/resolvconf.conf ]]; then
    sed -Ei 's/^unbound_conf=/#unbound_conf=/' /etc/resolvconf.conf
fi
rm -f /etc/unbound/unbound.conf.d/resolvconf_resolvers.conf

# ---------------------------------------------------------------------
# 5. Démarrage
# ---------------------------------------------------------------------
unbound-checkconf >/dev/null || die "Configuration Unbound invalide : sudo unbound-checkconf"
systemctl enable unbound >/dev/null 2>&1
# Rien de changé : pas de redémarrage, la maison ne perd pas son DNS une seconde
if [[ $BEFORE != "$(cat "$UNBOUND_CONF")" ]] || ! systemctl is-active --quiet unbound; then
    systemctl restart unbound
    sleep 2
fi
systemctl is-active --quiet unbound || die "Unbound ne démarre pas : journalctl -u unbound"
ok "Unbound actif sur 127.0.0.1#$UNBOUND_PORT"

# ---------------------------------------------------------------------
# 6. Tests (ceux du guide Pi-hole)
# ---------------------------------------------------------------------
dig_status() {  # dig_status <nom> [options dig...] -> NOERROR / SERVFAIL / ...
    local name=$1; shift
    dig "$name" @127.0.0.1 -p "$UNBOUND_PORT" +time=5 +tries=2 "$@" 2>/dev/null \
        | awk '/status:/ {gsub(",", "", $6); print $6; exit}' || true   # pas de réponse : signalé, pas fatal
}

info "Tests (la première requête peut prendre quelques secondes : cache vide)..."
s="$(dig_status pi-hole.net)"
[[ $s == NOERROR ]] && ok "Résolution récursive : pi-hole.net -> NOERROR" \
                    || warn "Résolution de pi-hole.net : ${s:-pas de réponse}"

s="$(dig_status fail01.dnssec.works)"
[[ $s == SERVFAIL ]] && ok "DNSSEC : signature invalide rejetée (fail01.dnssec.works -> SERVFAIL)" \
                     || warn "DNSSEC : fail01.dnssec.works devrait donner SERVFAIL (reçu : ${s:-rien})"

if dig dnssec.works @127.0.0.1 -p "$UNBOUND_PORT" +ad +time=5 2>/dev/null \
     | grep -qE '^;; flags:[^;]* ad[ ;]'; then
    ok "DNSSEC : signature valide reconnue (drapeau ad sur dnssec.works)"
else
    warn "DNSSEC : pas de drapeau ad sur dnssec.works"
fi

if [[ $UNBOUND_MODE == dot ]]; then
    # Unbound garde quelques secondes ses connexions TLS ouvertes : on doit
    # en voir une vers le port 853 juste après une requête.
    dig "test-$(date +%s).dnssec.works" @127.0.0.1 -p "$UNBOUND_PORT" +time=5 >/dev/null 2>&1 || true
    if ss -Htn state established '( dport = :853 )' 2>/dev/null | grep -q .; then
        ok "DNS-over-TLS : connexion chiffrée établie vers le port 853"
    else
        warn "DNS-over-TLS : aucune connexion vers le port 853 observée (journalctl -u unbound)"
    fi
fi
