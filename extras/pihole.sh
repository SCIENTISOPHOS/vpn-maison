#!/usr/bin/env bash
# =====================================================================
#  extras/pihole.sh - Installe Pi-hole (v6), le moteur de blocage, et le
#  règle pour que l'interface de VPN Maison le pilote.
#  Appelé par install.sh quand PIHOLE="yes" : rien à lancer à la main.
#
#   1. installe Pi-hole sans questions ;
#   2. le règle : réponses à la maison et au VPN seulement, interface
#      d'origine cachée (elle n'écoute plus que dans le Pi) ;
#   3. lui donne un mot de passe que seule l'application connaît ;
#   4. ajoute une première liste de blocage s'il n'en a aucune.
#  Relancé, il ne redémarre Pi-hole que si un réglage a changé.
# =====================================================================
set -euo pipefail

TOML=/etc/pihole/pihole.toml
HOSTS=/etc/pihole/vpn-maison.hosts
DB=/etc/pihole/gravity.db
PASSWORD_FILE=/etc/vpn-maison/pihole-password
LOG=/var/log/vpn-maison-pihole.log
API=127.0.0.1:8081
BLOCKLIST="https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"

info() { printf '\e[1;34m[i]\e[0m %s\n' "$*"; }
ok()   { printf '\e[1;32m[ok]\e[0m %s\n' "$*"; }
warn() { printf '\e[1;33m[!]\e[0m %s\n' "$*" >&2; }
die()  { printf '\e[1;31m[x]\e[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Lance avec sudo."
[[ -n ${LAN_IP:-} && -n ${LAN_INTERFACE:-} ]] || die "Ce script est lancé par install.sh."
umask 022   # Pi-hole doit pouvoir lire ses propres fichiers
export UPSTREAMS="${DNS:-9.9.9.9, 149.112.112.112}" UNBOUND="${UNBOUND:-no}" HOSTS API LAN_INTERFACE
export DHCP="${DHCP:-no}" DHCP_START="${DHCP_START:-}" DHCP_END="${DHCP_END:-}" GATEWAY="${GATEWAY:-}"
TMP="" STOPPED=no
cleanup() {   # quoi qu'il arrive, la maison garde son DNS
    if [[ $STOPPED == yes ]]; then systemctl start pihole-FTL || true; fi
    if [[ -n $TMP ]]; then rm -rf "${TMP:?}"; fi
}
trap cleanup EXIT
# Avec Unbound, Pi-hole n'a qu'un seul serveur amont : le résolveur du Pi
if [[ $UNBOUND == yes ]]; then UPSTREAMS="127.0.0.1#5335"; fi

# ---------------------------------------------------------------------
# 1. Installation
# ---------------------------------------------------------------------
if ! command -v pihole-FTL >/dev/null 2>&1; then
    users="$(ss -Hlntup 'sport = :53' 2>/dev/null || true)"
    if [[ -n $users ]]; then
        printf '%s\n' "$users" >&2
        die "Le port 53 est déjà pris par un autre programme (ci-dessus). Arrête-le, puis relance."
    fi
    # Avec ce fichier déjà en place, l'installateur ne pose aucune question,
    # et l'interface d'origine n'est jamais visible depuis le réseau.
    mkdir -p /etc/pihole
    if [[ ! -s $TOML ]]; then
        cat > "$TOML" <<CONF
[dns]
  upstreams = [ $(sed -E 's/[^,[:space:]]+/"&"/g' <<< "$UPSTREAMS") ]
  listeningMode = "LOCAL"
[webserver]
  port = "$API"
CONF
    fi
    # Téléchargé dans un fichier plutôt que « curl | bash » : une coupure au
    # milieu ne lance pas la moitié d'un script.
    TMP="$(mktemp -d)"
    curl -fsSL --proto '=https' --max-time 60 https://install.pi-hole.net -o "$TMP/pihole.sh" \
        || die "Téléchargement impossible depuis https://install.pi-hole.net"
    info "Installation de Pi-hole, de 2 à 5 minutes (détails : $LOG)"
    bash "$TMP/pihole.sh" --unattended > "$LOG" 2>&1 < /dev/null || { tail -n 25 "$LOG" >&2; die "L'installation de Pi-hole a échoué."; }
    command -v pihole-FTL >/dev/null 2>&1 || { tail -n 25 "$LOG" >&2; die "L'installation de Pi-hole a échoué."; }
    ok "Pi-hole installé"
fi

# ---------------------------------------------------------------------
# 2. Réglages : seuls ceux qui diffèrent sont écrits
# ---------------------------------------------------------------------
[[ -f $HOSTS && ! -L $HOSTS ]] || { rm -f "$HOSTS"; install -m 0644 /dev/null "$HOSTS"; }

changes() {   # une ligne « réglage <tabulation> valeur » par différence
    TOML="$TOML" python3 -I - <<'PY'
import json, os, re, sys, tomllib
e = os.environ
try:
    with open(e["TOML"], "rb") as f:
        conf = tomllib.load(f)
except FileNotFoundError:
    conf = {}
except tomllib.TOMLDecodeError as err:
    sys.exit(f"pihole.toml est illisible : {err}")

def current(key):
    value = conf
    for part in key.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value

servers = [s for s in re.split(r"[,\s]+", e["UPSTREAMS"]) if s]
if not servers or not all(re.fullmatch(r"[0-9a-fA-F.:#]+", s) for s in servers):
    sys.exit(f"Serveurs DNS invalides : {e['UPSTREAMS']}")
want = {
    "dns.upstreams": servers,
    "dns.interface": e["LAN_INTERFACE"],
    "dns.listeningMode": "LOCAL",        # la maison et le VPN, jamais Internet
    "dns.domainNeeded": True,
    "dns.bogusPriv": True,
    "dns.EDNS0ECS": True,                # reconnaît l'appareil derrière le DNS chiffré
    "webserver.port": e["API"],          # interface d'origine : seulement dans le Pi
}
if e["UNBOUND"] == "yes":
    want["dns.dnssec"] = False           # déjà vérifié par Unbound
# Tes propres lignes dnsmasq sont gardées ; celles des anciennes versions partent
old = "addn-hosts=/etc/pihole/wireguard.hosts"
ours = ["edns-packet-max=1232", "addn-hosts=" + e["HOSTS"]]
lines = [x for x in current("misc.dnsmasq_lines") or [] if x != old]
want["misc.dnsmasq_lines"] = lines + [x for x in ours if x not in lines]
if e["DHCP"] == "yes":
    want |= {"dhcp.start": e["DHCP_START"], "dhcp.end": e["DHCP_END"], "dhcp.router": e["GATEWAY"],
             "dhcp.leaseTime": "24h", "dhcp.active": True}
elif current("dhcp.active"):
    want["dhcp.active"] = False

for key, value in want.items():
    if current(key) != value:
        print(key, value if isinstance(value, str) else json.dumps(value, ensure_ascii=False), sep="\t")
PY
}
TODO="$(changes)" || die "Réglages de Pi-hole refusés (voir ci-dessus)."
if [[ -n $TODO ]]; then
    # Arrêté pendant l'écriture : sinon il relit et réécrit le fichier en même temps
    STOPPED=yes
    systemctl stop pihole-FTL
    while IFS=$'\t' read -r key value; do
        pihole-FTL --config "$key" "$value" >/dev/null || die "Pi-hole refuse le réglage $key"
    done <<< "$TODO"
    systemctl start pihole-FTL || die "Pi-hole ne démarre pas : sudo journalctl -u pihole-FTL -n 30"
    STOPPED=no
    ok "Pi-hole réglé"
fi
systemctl is-active --quiet pihole-FTL || systemctl start pihole-FTL

# ---------------------------------------------------------------------
# 3. Mot de passe de Pi-hole : tiré au hasard, connu de l'application seule
# ---------------------------------------------------------------------
login() {   # par l'entrée standard : jamais visible dans la liste des programmes
    printf '{"password":"%s"}' "$(< "$PASSWORD_FILE")" \
        | curl -fsS --max-time 10 -H 'Content-Type: application/json' --data-binary @- -o /dev/null "http://$API/api/auth" 2>/dev/null
}
for _ in $(seq 20); do curl -sS --max-time 3 -o /dev/null "http://$API/api/auth" 2>/dev/null && break; sleep 1; done
[[ -s $PASSWORD_FILE ]] || (umask 077; openssl rand -hex 24 > "$PASSWORD_FILE")
chmod 0600 "$PASSWORD_FILE"
if ! login; then
    printf '%s\n%s\n' "$(< "$PASSWORD_FILE")" "$(< "$PASSWORD_FILE")" | pihole setpassword >/dev/null \
        || die "Pi-hole refuse son nouveau mot de passe."
    for _ in $(seq 20); do login && break; sleep 1; done
    login || die "L'application n'arrive pas à se connecter à Pi-hole : sudo journalctl -u pihole-FTL -n 30"
fi

# ---------------------------------------------------------------------
# 4. Une liste de blocage au moins : l'installation sans questions n'en
#    ajoute aucune. Tes propres listes ne sont jamais touchées.
# ---------------------------------------------------------------------
sql() { pihole-FTL sqlite3 "$DB" "$1"; }
if [[ ! -s $DB ]]; then pihole -g >> "$LOG" 2>&1 || true; fi
if [[ $(sql 'SELECT COUNT(*) FROM adlist;') == 0 ]]; then
    sql "INSERT INTO adlist (address, enabled, comment) VALUES ('$BLOCKLIST', 1, 'StevenBlack (publicités et traqueurs)');"
fi
if [[ $(sql 'SELECT COUNT(*) FROM gravity;') == 0 ]]; then
    info "Téléchargement de la liste de blocage"
    pihole -g >> "$LOG" 2>&1 || warn "Liste non téléchargée. Réessaie dans l'interface : Filtrage, « Mettre les listes à jour »."
fi

for _ in $(seq 20); do
    if [[ -n $(dig +short +time=2 +tries=1 @127.0.0.1 pi-hole.net A 2>/dev/null) ]]; then
        ok "Pi-hole répond, $(sql 'SELECT COUNT(DISTINCT domain) FROM gravity;') domaines bloqués"
        exit 0
    fi
    sleep 1
done
die "Pi-hole ne répond pas : sudo journalctl -u pihole-FTL -n 30"
