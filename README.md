# VPN Maison

Une seule application pour ta maison, sur un Raspberry Pi 5 :

- **VPN** : accède à tes fichiers, ton imprimante ou tes caméras depuis n'importe où, dans un tunnel chiffré.
- **Filtrage** : publicités et traqueurs bloqués sur tous les appareils de la maison, télés comprises, et à distance.
- **Contrôle parental** : des catégories de sites bloquées par appareil, tout le temps ou à certaines heures.

Une seule installation, une seule interface, un seul mot de passe, une seule sauvegarde.

## Commencer

Copie ce dossier sur le Pi, puis suis le **[guide d'utilisation](GUIDE.md)**. En bref :

```bash
scp -r vpn-maison pi@raspberrypi.local:    # depuis ton ordinateur
ssh pi@raspberrypi.local                   # puis, sur le Pi :
cd ~/vpn-maison && chmod +x *.sh extras/*.sh
sudo ./install.sh
```

Il te faut Raspberry Pi OS 64 bits (Debian 12 ou plus récent). Si un de mes anciens projets est déjà installé (`wireguard-pi5`, `maison-dns`, `pihole-unbound`), l'installation reprend ses réglages puis l'enlève.

## Essayer sans Raspberry Pi

Sur Windows, Mac ou Linux, avec Python 3.11 ou plus récent :

```bash
python -X utf8 -m vpnmaison.demo
```

Ouvre <http://localhost:8090>. Le mot de passe s'affiche dans le terminal. Rien n'est installé et aucune donnée n'est réelle.

## Ce que l'interface permet

| Page | Ce que tu y fais |
|---|---|
| Accueil | Voir en un coup d'œil si tout va bien, mettre le blocage en pause |
| Appareils | Ajouter un appareil au VPN avec un QR code, régler ses droits, nommer ceux de la maison |
| Filtrage | Chercher ce qui est bloqué, autoriser un site, gérer les listes, revenir en arrière |
| Famille | Créer les règles du contrôle parental |
| Sécurité | Code à 6 chiffres, mot de passe, sauvegarde chiffrée, journal |
| Réglages | Alertes sur téléphone, DNS chiffré, apparence |

Tout se fait aussi en ligne de commande avec `sudo vpn --help`.

## Les fichiers

| Fichier | Rôle |
|---|---|
| `config.env` | Tes réglages, le seul fichier à modifier |
| `install.sh`, `uninstall.sh` | Installation et désinstallation |
| `GUIDE.md`, `COMPRENDRE.md` | Mode d'emploi, et explications du projet |
| `vpnmaison/` | Le programme, en Python, sans bibliothèque à installer |
| `vpnmaison/dns/` | La partie filtrage et contrôle parental |
| `web/` | L'interface |
| `extras/` | Pi-hole, Unbound, DuckDNS, certificat, reprise des anciens projets |
| `tests/` | Les tests |

## Tests

```bash
python -X utf8 -m unittest tests.test_app tests.test_dns     # partout
unshare -Urnm python3 tests/test_tunnel.py                   # Linux : vrai tunnel, vrai pare-feu
unshare -Urm bash tests/test_reprise.sh neuf                 # Linux : installation simulée, Pi neuf
unshare -Urm bash tests/test_reprise.sh anciens              # Linux : par-dessus les anciens projets
```

## Sécurité

- Un seul port ouvert sur Internet : celui de WireGuard, qui ne répond qu'aux appareils que tu as ajoutés.
- Le serveur web n'a aucun droit sur le Pi : il transmet les demandes à un service qui vérifie chaque session.
- La clé d'un appareil n'est jamais gardée sur le Pi, et ses droits sont appliqués par le pare-feu.
- Connexion : mot de passe, code à 6 chiffres en option, et essais limités par adresse et au total.
- Ne publie jamais une sauvegarde, un QR code, un fichier `.conf` ou ton `config.env` rempli.

## Limites

- L'adresse que voient les sites reste celle de ta maison : ce VPN protège ta connexion, il ne te rend pas anonyme.
- Si le Pi, la box ou le courant est coupé, le VPN l'est aussi. Si la box envoie le DNS au Pi, la maison perd Internet avec lui ([que faire](GUIDE.md#11-en-cas-de-panne)).
- Le contrôle parental aide, mais la 4G ou un autre VPN le contournent.
