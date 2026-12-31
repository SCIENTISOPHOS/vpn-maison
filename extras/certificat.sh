#!/usr/bin/env bash
#
# Crée (ou renouvelle) le certificat qui chiffre l'interface et le DNS.
# Appelé par install.sh, puis chaque semaine par vpn-cert.timer.
#
#   Usage : certificat.sh DOSSIER NOM_LOCAL IP [IP…]
#
# - ca.key / ca.crt          autorité de certification de la maison (10 ans).
#   ca.key est rangée à part, dans le dossier voisin « autorite », lisible par root seul.
#   Elle est BRIDÉE : elle ne peut signer que pour des adresses privées et des
#   noms locaux. Même volée, elle ne permet pas d'imiter le site d'une banque.
# - server.key / server.crt  certificat du Pi (800 jours), renouvelé s'il expire
#   dans moins de 30 jours ou si l'adresse du Pi a changé.
#
# TLS_GROUP=nom : groupe qui a le droit de lire la clé du Pi (jamais ca.key).
# TLS_RELOAD="service…" : services à redémarrer quand le certificat a changé.
#
# Affiche « nouveau » si le certificat du Pi a changé, sinon « inchangé ».

set -euo pipefail
umask 077

DIR="$1"; NAME="$2"; shift 2
mkdir -p "$DIR" "$(dirname "$DIR")/autorite"
CA_KEY="$(cd "$(dirname "$DIR")/autorite" && pwd)/ca.key"
cd "$DIR"

san="DNS:${NAME},DNS:localhost,IP:127.0.0.1"
for ip in "$@"; do [[ $san == *"IP:${ip}"* ]] || san+=",IP:${ip}"; done

permissions() {
  chmod 700 "$(dirname "$CA_KEY")"
  chmod 600 "$CA_KEY"
  chmod 640 server.key
  chmod 644 ca.crt server.crt expires san
  chmod 711 .        # ca.crt est public : l'interface le propose au téléchargement
  [[ -z ${TLS_GROUP:-} ]] || chgrp "$TLS_GROUP" server.key
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if [[ ! -s $CA_KEY || ! -s ca.crt ]]; then
  cat >"$work/ca.cnf" <<CNF
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = VPN Maison (autorite locale)
[ext]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
nameConstraints = critical,@limits
[limits]
permitted;DNS.0 = local
permitted;DNS.1 = localhost
permitted;DNS.2 = lan
permitted;DNS.3 = home.arpa
permitted;IP.0 = 10.0.0.0/255.0.0.0
permitted;IP.1 = 172.16.0.0/255.240.0.0
permitted;IP.2 = 192.168.0.0/255.255.0.0
permitted;IP.3 = 127.0.0.0/255.0.0.0
permitted;IP.4 = fc00::/fe00::
CNF
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -sha256 -days 3650 \
    -keyout "$CA_KEY" -out ca.crt -config "$work/ca.cnf" 2>/dev/null
  rm -f server.crt
fi

if [[ -s server.crt && -s server.key && -s san && "$(cat san)" == "$san" ]] \
  && openssl x509 -in server.crt -noout -checkend $((30 * 86400)) >/dev/null; then
  permissions
  echo "inchangé"
  exit 0
fi

openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -sha256 \
  -keyout "$work/server.key" -out "$work/server.csr" -subj "/CN=${NAME}" 2>/dev/null
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=%s\nauthorityKeyIdentifier=keyid\n' \
  "$san" >"$work/ext"
openssl x509 -req -in "$work/server.csr" -CA ca.crt -CAkey "$CA_KEY" -sha256 -days 800 \
  -set_serial "0x$(openssl rand -hex 16)" -extfile "$work/ext" -out "$work/server.crt" 2>/dev/null
openssl verify -CAfile ca.crt "$work/server.crt" >/dev/null

mv "$work/server.key" server.key
mv "$work/server.crt" server.crt
printf '%s' "$san" >san
date -d "$(openssl x509 -in server.crt -noout -enddate | cut -d= -f2)" +%s | tr -d '\n' >expires
permissions
echo "nouveau"
for service in ${TLS_RELOAD:-}; do systemctl try-restart "$service" 2>/dev/null || true; done     # absent ou arrêté : rien à faire
