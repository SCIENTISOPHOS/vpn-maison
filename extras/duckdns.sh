#!/usr/bin/env bash
# =====================================================================
#  duckdns.sh - Garde un nom DNS gratuit (xxx.duckdns.org) pointé sur
#  ton IP publique, même si ton FAI la change.
#
#  1. Crée un compte sur https://www.duckdns.org, choisis un sous-domaine
#     et récupère ton token.
#  2. sudo ./extras/duckdns.sh setup <sous-domaine> [--ipv6]
#     --ipv6 : publie aussi l'IPv6 stable du Pi (enregistrement AAAA).
#              Pense alors à ouvrir UDP 51820 vers le Pi dans le pare-feu
#              IPv6 de ta box.
#  3. Dans config.env : WG_ENDPOINT="<sous-domaine>.duckdns.org"
#     puis relance : sudo ./install.sh
#
#  Le script s'installe en tâche cron (toutes les 5 minutes).
# =====================================================================
set -euo pipefail

ENV_FILE="/etc/vpn-maison/duckdns.env"
BIN="/usr/local/sbin/vpn-duckdns"
CRON="/etc/cron.d/vpn-duckdns"

# IPv6 publique stable du Pi (ni temporaire, ni ULA, ni lien-local)
stable_ipv6() {
    ip -6 addr show scope global 2>/dev/null | awk '
        $1 == "inet6" && !/temporary|deprecated|tentative/ {
            sub(/\/.*/, "", $2); if ($2 !~ /^f[cd]/) { print $2; exit }
        }'
}

die() { printf '\e[1;31m[x]\e[0m %s\n' "$*" >&2; exit 1; }
ok()  { printf '\e[1;32m[ok]\e[0m %s\n' "$*"; }

update() {
    [[ -f $ENV_FILE ]] || die "$ENV_FILE absent : lance d'abord 'setup'."
    # shellcheck source=/dev/null
    source "$ENV_FILE"
    # Le token est passé via stdin (-K -) pour ne pas apparaître dans "ps"
    # ip= vide : DuckDNS prend l'IPv4 d'où vient la requête.
    # L'IPv6, elle, doit être fournie explicitement.
    local answer ipv6=""
    if [[ ${DUCK_IPV6:-0} == 1 ]]; then
        ipv6="$(stable_ipv6)"
        [[ -n $ipv6 ]] || logger -t duckdns "pas d'IPv6 publique stable trouvée, AAAA non mis à jour"
    fi
    answer="$(curl -fsS --max-time 15 -K - <<< "url = \"https://www.duckdns.org/update?domains=${DUCK_DOMAIN}&token=${DUCK_TOKEN}&ip=&ipv6=${ipv6}\"" || true)"
    if [[ $answer == "OK" ]]; then
        logger -t duckdns "mise à jour OK pour ${DUCK_DOMAIN}.duckdns.org${ipv6:+ (AAAA $ipv6)}"
        echo "OK"
    else
        logger -t duckdns "échec de mise à jour (${answer:-pas de réponse})"
        echo "KO" >&2
        return 1
    fi
}

activer() {  # tâche automatique, toutes les 5 minutes
    [[ $EUID -eq 0 ]] || die "Lance avec sudo."
    install -m 0755 "$(readlink -f "$0")" "$BIN"
    cat > "$CRON" <<EOF
# Mise à jour DuckDNS toutes les 5 minutes
*/5 * * * * root $BIN update >/dev/null 2>&1
EOF
}

setup() {
    [[ $EUID -eq 0 ]] || die "Lance avec sudo."
    local domain=${1:-} token want6=0
    if [[ ${2:-} == "--ipv6" ]]; then want6=1; fi
    [[ $domain =~ ^[a-z0-9-]+$ ]] || die "Sous-domaine invalide (sans .duckdns.org) : '$domain'"
    # Demandé ici : un token donné en argument resterait dans l'historique
    read -rsp "Token DuckDNS (affiché en haut de ta page duckdns.org) : " token; echo
    [[ $token =~ ^[a-f0-9-]{36}$ ]] || die "Token invalide (format attendu : UUID)."

    install -d -m 0700 /etc/vpn-maison
    (umask 077; printf 'DUCK_DOMAIN=%q\nDUCK_TOKEN=%q\nDUCK_IPV6=%q\n' "$domain" "$token" "$want6" > "$ENV_FILE")
    activer
    update || die "DuckDNS a refusé la mise à jour : vérifie le sous-domaine et le token."
    ok "$domain.duckdns.org suit maintenant ton IP publique (cron toutes les 5 min)."
    echo "Étape suivante : WG_ENDPOINT=\"$domain.duckdns.org\" dans config.env, puis sudo ./install.sh"
}

case ${1:-} in
    setup)  shift; setup "$@" ;;
    update) update ;;
    activer) activer ;;     # utilisé pour reprendre l'ancienne version
    *) echo "Usage : sudo $0 setup <sous-domaine> [--ipv6]   |   $0 update"; exit 1 ;;
esac
