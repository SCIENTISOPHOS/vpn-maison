# Guide d'utilisation

VPN Maison fait deux choses avec un seul Raspberry Pi et une seule interface :

- **à distance**, il te connecte à ta maison comme si tu y étais ;
- **à la maison**, il bloque les publicités et propose un contrôle parental, sans rien installer sur les appareils.

Ce guide part de zéro. Compte une à deux heures la première fois, surtout pour les réglages de la box. Les chapitres 1 à 5 mettent le VPN en route, le chapitre 6 protège toute la maison. Pour savoir comment tout cela fonctionne, lis « Comprendre le projet » (`COMPRENDRE.md`, aussi dans la page Aide).

- [1. Installer sur le Raspberry Pi](#1-installer-sur-le-raspberry-pi)
- [2. Donner une adresse à ta maison](#2-donner-une-adresse-à-ta-maison)
- [3. Régler la box](#3-régler-la-box)
- [4. Ouvrir l'interface](#4-ouvrir-linterface)
- [5. Connecter ton premier appareil](#5-connecter-ton-premier-appareil)
- [6. Filtrer toute la maison](#6-filtrer-toute-la-maison)
- [7. Contrôle parental](#7-contrôle-parental)
- [8. Droits et invités](#8-droits-et-invités)
- [9. Sécurité et téléphone perdu](#9-sécurité-et-téléphone-perdu)
- [10. Alertes et sauvegardes](#10-alertes-et-sauvegardes)
- [11. En cas de panne](#11-en-cas-de-panne)

## 1. Installer sur le Raspberry Pi

Il te faut un Raspberry Pi 5, une carte microSD de 32 Go (16 Go suffisent avec la version Lite), une box chez toi et un ordinateur sur le même réseau. Un câble entre le Pi et la box est plus stable, mais le Wi-Fi suffit.

1. **Prépare la carte SD** avec [Raspberry Pi Imager](https://www.raspberrypi.com/software/) et les choix ci-dessous. Mets-la ensuite dans le Pi, relie-le à la box si tu as un câble, et allume-le : le premier démarrage prend quelques minutes. Si ton Pi marche déjà, passe à la suite.

| Écran d'Imager | Ton choix |
|---|---|
| Appareil | Raspberry Pi 5 |
| OS | Raspberry Pi OS (64-bit) |
| Stockage | Ta carte SD. **Tout ce qu'elle contient sera effacé** |
| Nom d'hôte | `raspberrypi` |
| Localisation | Ta capitale, par exemple Paris. Ce choix règle aussi le pays du Wi-Fi |
| Utilisateur | `pi`, et un mot de passe à toi |
| Wi-Fi | Sans câble : le nom et le mot de passe du Wi-Fi de ta box. Imager propose le Wi-Fi actuel de ton ordinateur : corrige-le si c'en est un autre. Avec un câble : laisse vide |
| Accès à distance | Activer SSH, avec un mot de passe |

2. Depuis ton ordinateur, copie le dossier `vpn-maison` sur le Pi. Remplace `pi` par ton nom d'utilisateur si besoin.

```
scp -r vpn-maison pi@raspberrypi.local:
```

3. Connecte-toi au Pi.

```
ssh pi@raspberrypi.local
```

4. Mets le Pi à jour, puis redémarre-le si on te le demande.

```
sudo apt update && sudo apt full-upgrade
```

5. Fais le chapitre 2 maintenant : l'installation a besoin de l'adresse de ta maison.
6. Lance l'installation. Elle dure de 10 à 20 minutes et te demande un mot de passe pour l'interface.

```
cd ~/vpn-maison
chmod +x *.sh extras/*.sh
sudo ./install.sh
```

> Garde l'écran de fin ouvert : il affiche l'adresse de l'interface et une empreinte dont tu auras besoin au chapitre 4.

Tu peux relancer `sudo ./install.sh` autant de fois que tu veux, par exemple après avoir modifié `config.env`. Tes appareils, tes règles et ton mot de passe sont conservés.

### Sans câble, ou sans accès à la box

**Le Pi est trop loin de la box ?** Mets-le en Wi-Fi avec l'écran « Wi-Fi » d'Imager : tout fonctionne de la même façon, en un peu moins rapide. L'ordinateur doit être sur le même Wi-Fi, et pas sur le réseau « invité » de la box, souvent isolé du reste.

**Tu ne peux pas changer les réglages de la box ?** C'est le cas dans une résidence, une école ou avec le partage de connexion d'un téléphone. Tu peux installer l'application et la découvrir sur place, mais le VPN ne sera pas joignable de l'extérieur : personne n'envoie le port 51820 au Pi.

Pour essayer quand même le VPN sur place, mets l'adresse du Pi dans `config.env`, par exemple `WG_ENDPOINT="192.168.1.20"`, puis lance `sudo ./install.sh`. Au chapitre 5, laisse alors le téléphone **sur le même Wi-Fi que le Pi**, au lieu de passer en 4G. Sur un réseau partagé, donne à tes appareils le droit « Internet » seulement.

> N'installe pas l'application sur un Wi-Fi public ou partagé avec des inconnus. Pour elle, tous ceux qui sont sur ce réseau sont « à la maison » : ils verraient la page de connexion et pourraient utiliser ton DNS.

### Mettre à jour VPN Maison

Sur le Pi, mets d'abord ton `config.env` de côté : `cp ~/vpn-maison/config.env ~/mes-reglages.env`. Recopie le dossier depuis ton ordinateur, remets ton fichier avec `cp ~/mes-reglages.env ~/vpn-maison/config.env`, puis lance `sudo ./install.sh`.

### Tu avais déjà un de mes anciens projets

Lance simplement `sudo ./install.sh`, **depuis la maison**. L'installation reconnaît l'ancien projet, reprend ce qui compte, puis enlève ses programmes.

| Ancien projet | Ce qui est repris | Ce que tu refais |
|---|---|---|
| `wireguard-pi5` | Clé du serveur, appareils, DuckDNS et réglages. Aucun QR code à refaire en général | Mot de passe de l'interface, certificat (chapitre 4) |
| `maison-dns` ou `pihole-unbound` | Pi-hole et ses listes, règles du contrôle parental, noms des appareils, alertes ntfy, certificat | Mot de passe de l'interface, code à 6 chiffres |
| `vpn-maison`, version précédente | Tout | Certificat (chapitre 4) |

Si un appareil porte la mention « QR code à refaire », il marche encore, mais avec d'anciens réglages. La version Docker de `maison-dns` n'est pas reprise : arrête-la d'abord.

## 2. Donner une adresse à ta maison

De l'extérieur, ton téléphone doit savoir où se trouve ta maison. L'adresse donnée par ton opérateur change souvent : un nom gratuit la suit automatiquement.

**Tu as une Freebox ?** Elle a déjà un nom, sans rien créer. Ouvre `http://192.168.1.254/api_version` depuis la maison et relève la valeur de `api_domain`, qui finit par `.fbxos.fr`. Écris-la dans `WG_ENDPOINT`, comme aux étapes 3 et 4 ci-dessous. Si tu changes de box, il faudra mettre le nouveau nom.

**Avec une autre box, utilise DuckDNS :**

1. Va sur [duckdns.org](https://www.duckdns.org), connecte-toi et crée un nom. Dans les exemples, remplace `mamaison`, déjà pris, par le tien.
2. Sur le Pi, lance la commande suivante avec ton nom. Elle demande le « token » affiché en haut de la page DuckDNS.

```
cd ~/vpn-maison
sudo bash extras/duckdns.sh setup mamaison
```

3. Ouvre les réglages avec `nano config.env` et écris ton adresse. Pour enregistrer : Ctrl+O, Entrée, puis Ctrl+X.

```
WG_ENDPOINT="mamaison.duckdns.org"
```

4. Lance `sudo ./install.sh`.

## 3. Régler la box

La box bloque tout ce qui arrive d'Internet. Il faut lui dire d'envoyer **un seul port** au Pi. Ouvre la page de ta box (souvent `http://192.168.1.1`, `http://192.168.1.254` ou `http://192.168.0.1`).

1. **Adresse fixe pour le Pi.** Dans la partie DHCP ou « baux statiques », réserve au Pi son adresse actuelle. Si elle changeait, le VPN s'arrêterait, et toute la maison perdrait Internet une fois le chapitre 6 fait.
2. **Redirection de port.** Dans la partie NAT, « redirection » ou « gestion des ports », crée cette règle :

| Réglage | Valeur |
|---|---|
| Protocole | **UDP** (pas TCP) |
| Port externe | 51820 |
| Port interne | 51820 |
| Machine | l'adresse du Pi, par exemple 192.168.1.20 |

> N'ouvre aucun autre port. En particulier, ne redirige jamais les ports 8443 (l'interface), 53 et 853 (le DNS) ni 22 (SSH) : tu y accéderas à travers le VPN.

**Ta box ne sait pas réserver une adresse ?** Dans `config.env`, remplis `STATIC_IP` avec une adresse hors de la plage que la box distribue, et `GATEWAY` avec l'adresse de la box. Relance ensuite `sudo ./install.sh`.

## 4. Ouvrir l'interface

Depuis la maison, ouvre `https://192.168.1.20:8443` avec l'adresse de ton Pi, celle affichée à la fin de l'installation. Sur un téléphone, le menu du navigateur propose « Ajouter à l'écran d'accueil » : l'interface s'ouvre alors comme une application.

Le navigateur affiche un avertissement. C'est normal la première fois : le certificat est signé par ton Pi, que ton navigateur ne connaît pas encore. Voici comment le lui présenter, une fois par appareil qui ouvrira l'interface :

1. Passe l'avertissement (« Paramètres avancés », puis « Continuer »), **mais ne tape pas encore ton mot de passe**.
2. Clique sur « Télécharge le certificat du Pi ».
3. Compare son empreinte SHA-256 avec celle affichée par l'installation. Sous Windows, ouvre PowerShell :

```
certutil -dump $HOME\Downloads\vpn-maison-ca.crt | findstr /i sha256
```

4. Si elle est identique, installe le certificat :

| Système | Où l'installer |
|---|---|
| Windows | Double-clic, Installer un certificat, Utilisateur actuel, « Autorités de certification racines de confiance » |
| Mac | Double-clic, puis dans Trousseaux d'accès : ouvrir, Se fier, Toujours approuver |
| iPhone, iPad | Réglages, Profil téléchargé, Installer. Puis Général, Informations, Réglages de confiance des certificats |
| Android | Paramètres, rechercher « certificat CA », Installer quand même |
| Firefox | Paramètres, Certificats, Afficher, Autorités, Importer |

5. Ferme puis rouvre le navigateur : l'avertissement a disparu.

> Pourquoi comparer l'empreinte ? C'est la preuve que tu parles bien à ton Pi, et pas à quelqu'un qui se placerait entre vous deux. Ce certificat ne vaut que pour des adresses locales : même volé, il ne permet pas d'imiter le site de ta banque.

## 5. Connecter ton premier appareil

1. Installe l'application **WireGuard** sur ton téléphone (App Store ou Play Store, gratuite).
2. Dans l'interface, page **Appareils**, clique sur « Ajouter un appareil ». Donne-lui un nom et garde les choix proposés.
3. Dans l'application WireGuard, touche **+**, puis « Scanner un QR code ».
4. **Coupe le Wi-Fi** du téléphone pour passer en 4G ou 5G, et active le tunnel.
5. Ouvre un site web, puis la page de ta box, par exemple `http://192.168.1.1` : si elle s'affiche, tu es chez toi. Dans l'interface, l'appareil apparaît « Connecté ».

**Pour un ordinateur**, installe WireGuard depuis [wireguard.com/install](https://www.wireguard.com/install/). Dans l'interface, choisis « Télécharger le fichier », puis importe ce fichier dans l'application. Efface-le ensuite du dossier Téléchargements : il contient la clé de l'appareil.

> Le QR code n'est affiché qu'une fois, car le Pi ne garde pas la clé de l'appareil. Si tu l'as perdu, ouvre l'appareil et choisis « Nouveau QR code ».

Un appareil = un QR code. Le même code sur deux téléphones les ferait se déconnecter l'un l'autre.

Les appareils connectés au VPN profitent déjà du blocage des publicités. Pour ceux qui restent à la maison, continue avec le chapitre 6.

## 6. Filtrer toute la maison

Il suffit que ta box donne l'adresse du Pi comme **serveur DNS**. Les télés, consoles et téléphones sont alors filtrés sans rien installer.

Dans ta box, partie **DHCP** ou **DNS** :

1. Mets l'adresse du Pi comme **seul** serveur DNS. Si la box en veut deux, mets deux fois la même : un second DNS différent laisserait passer les publicités.
2. Coupe le **DNS IPv6** annoncé par la box, sinon des appareils contournent le filtre.
3. Coupe puis rallume le Wi-Fi de tes appareils.

Après quelques minutes, ils apparaissent dans la page **Appareils**, partie « À la maison ». Donne-leur un nom : il sert partout, alertes comprises.

> À partir de là, la maison dépend du Pi. S'il tombe en panne, remets le DNS automatique dans la box : tout remarche sans lui, et tu peux chercher tranquillement.

### Ta box ne permet pas de changer le DNS

C'est le cas de certaines Livebox. Le Pi peut distribuer les adresses à la place de la box :

1. Dans `config.env`, mets `DHCP="yes"` et remplis `STATIC_IP`, `GATEWAY`, `DHCP_START` et `DHCP_END`.
2. Lance `sudo ./install.sh`.
3. Coupe le DHCP de la box : jamais deux sur le même réseau.

### Un site ou une application ne marche plus

1. Page **Accueil** : mets le blocage en pause 5 minutes, puis réessaie. Si ça remarche, un domaine utile était bloqué.
2. Page **Filtrage**, onglet **Requêtes** : choisis ton appareil, cherche ce qui vient d'être bloqué, puis « Autoriser ».

Entre 10 et 30 % de requêtes bloquées, c'est courant. Une seule bonne liste suffit : plus tu en ajoutes, plus des sites utiles cassent. Les publicités de YouTube et de certaines applications viennent du même endroit que leur contenu, et ne peuvent pas être bloquées ainsi.

### Un appareil inconnu

Ouvre-le dans la page **Appareils** : sa marque et les sites demandés donnent souvent la réponse. Tu ne le reconnais toujours pas ? Change le mot de passe de ton Wi-Fi.

Certains téléphones changent d'identité et reviennent comme nouveaux. Pour ton Wi-Fi seulement, coupe *Adresse Wi-Fi privée* (iPhone) ou *Adresse MAC aléatoire* (Android).

### DNS chiffré à la maison

Sur ton Wi-Fi, les questions DNS circulent normalement en clair jusqu'au Pi. Un iPhone, un iPad ou un Mac peut les chiffrer :

1. Page **Réglages**, « DNS chiffré à la maison » : écris le nom exact de ton Wi-Fi et télécharge le profil sur l'appareil.
2. Sur iPhone : Réglages, *Profil téléchargé*, *Installer*.
3. Puis Réglages, *Général*, *Informations*, *Réglages de confiance des certificats*, et active **VPN Maison**.

Le profil ne s'active que sur ton Wi-Fi. Avec un Linux récent, installe le certificat du chapitre 4, puis ajoute dans `/etc/systemd/resolved.conf`, sous `[Resolve]` : `DNS=192.168.1.20#raspberrypi.local` et `DNSOverTLS=yes`.

**Ce n'est pas possible avec tous les appareils.** Le « DNS privé » d'Android exige un certificat reconnu dans le monde entier, qu'une adresse locale ne peut pas avoir. Windows propose un autre système. Les télés et consoles ne connaissent que le DNS classique. Ils restent donc en clair, mais seulement à l'intérieur de ta maison. Et à distance, le VPN chiffre déjà tout, pour tous.

## 7. Contrôle parental

Une règle bloque des catégories de sites pour les appareils que tu choisis, tout le temps ou à certaines heures.

**Exemple : plus de réseaux sociaux sur la tablette après 21 h**

1. Page **Famille**, « Nouvelle règle ».
2. Coche la tablette, puis *Réseaux sociaux*.
3. Choisis « À certaines heures », les jours, de 21:00 à 07:00. La nuit du vendredi au samedi compte pour le vendredi.

**Faire une exception ce soir** : « Pause 30 min » sur la règle. Elle reprend toute seule.

| Catégorie | Contenu |
|---|---|
| Réseaux sociaux, Vidéo, Jeux, Messageries | Les services les plus connus |
| Contenu adulte, Jeux d'argent | Listes publiques, mises à jour chaque semaine |
| Tout Internet | Tous les sites, pour l'heure du coucher |

Un téléphone qui utilise aussi le VPN apparaît deux fois : avec son adresse dans la maison, et « À distance ». Coche les deux pour que la règle le suive partout.

> Ces règles aident, mais ne sont pas un mur. La 4G sans VPN, un autre VPN ou le « DNS sécurisé » d'un navigateur les contournent. Un site déjà ouvert peut encore marcher quelques minutes, et un domaine que tu as autorisé toi-même reste autorisé.

## 8. Droits et invités

Chaque appareil du VPN a ses propres droits, et c'est le Pi qui les fait respecter : modifier la configuration sur le téléphone n'y change rien.

| Droit | Ce que ça permet |
|---|---|
| Toute la maison | Fichiers, imprimante, caméras, page de la box |
| Certaines machines seulement | Les adresses que tu écris, une par ligne |
| Rien | Aucun accès à la maison. Conseillé pour un invité |
| Passer par la maison pour aller sur Internet | Navigation protégée sur un Wi-Fi public, publicités bloquées |
| Joindre les autres appareils du VPN (droits avancés) | Accéder à ton PC portable depuis ton téléphone, où qu'il soit |
| Administrer le VPN (droits avancés) | Ouvrir cette interface à distance et se connecter au Pi en SSH |

**Exemples de machines.** `192.168.1.30` autorise tout sur cette machine. `192.168.1.40:8096` n'autorise que le port 8096, par exemple un serveur de films.

**Recevoir un invité.** Ajoute un appareil, choisis une durée, et « Rien » pour l'accès à la maison. À la fin, l'accès se coupe tout seul. Pour le prolonger, ouvre l'appareil, puis « Modifier ».

**Changer les droits.** L'effet est immédiat, même sur ce qui est déjà ouvert. Si la mention « QR code à refaire » apparaît, l'appareil doit en plus recevoir une nouvelle configuration.

> Donne le droit d'administrer à un ou deux appareils à toi, jamais à un invité.

## 9. Sécurité et téléphone perdu

**Active le code à 6 chiffres** (page Sécurité). Il te faut une application comme Aegis, 2FAS ou Google Authenticator. Note les codes de secours sur papier.

### Un téléphone est perdu ou volé

1. Connecte-toi à l'interface depuis un autre appareil.
2. Page **Appareils** : ouvre l'appareil perdu, puis « Supprimer ». Il est coupé tout de suite.
3. Si ce téléphone servait à ouvrir l'interface, va dans **Sécurité**, clique sur « Déconnecter les autres », puis change le mot de passe.

Tu hésites, il est peut-être sous le canapé ? « Mettre en pause » le coupe aussi, et se défait d'un clic.

### Tu ne peux plus entrer dans l'interface

- **Mot de passe oublié** : sur le Pi, lance `sudo vpn passwd`.
- **Application de codes perdue** : utilise un code de secours, ou lance `sudo vpn reset-2fa` sur le Pi.
- **Code refusé alors qu'il est bon** : chaque code ne sert qu'une fois. Attends le suivant.
- **« Trop d'essais »** : attends le délai indiqué. Il s'allonge à chaque nouvel échec.

### Au quotidien

- Le système installe seul ses corrections de sécurité, la nuit. Pi-hole, lui, se met à jour avec `sudo pihole -up` : pense à le faire tous les deux ou trois mois.
- Supprime les appareils que tu n'utilises plus : la liste indique quand chacun a été vu.
- Lance `sudo vpn doctor` si tu as un doute. Il vérifie toute l'installation.
- L'historique des sites visités par la famille se trouve sur le Pi. Dis à tes proches qu'il existe, et garde le mot de passe pour toi.

## 10. Alertes et sauvegardes

### Alertes avec ntfy (le plus simple)

1. Installe l'application **ntfy** sur ton téléphone.
2. Dans l'interface, page **Réglages**, choisis ntfy, puis « Inventer un sujet ». Toute personne qui connaît ce sujet peut lire tes alertes : garde-le secret.
3. Dans l'application ntfy, abonne-toi au même sujet.
4. Enregistre, puis « Envoyer un test ».

### Alertes avec Telegram

1. Dans Telegram, écris à **@BotFather**, envoie `/newbot` et suis ses questions. Il te donne un jeton.
2. Envoie un message à ton nouveau bot, sinon il n'a pas le droit de t'écrire.
3. Écris à **@userinfobot** pour connaître ton identifiant.
4. Recopie le jeton et l'identifiant dans **Réglages**, enregistre, puis « Envoyer un test ».

Tu choisis ensuite ce qui mérite un message : connexion à l'interface, nouvel appareil dans la maison, service arrêté, domaine surveillé, rapport du dimanche. Trop d'alertes de blocage ? Monte le seuil : certaines télés bloquent beaucoup sans être malveillantes. Le **mode discret** n'envoie ni nom d'appareil ni site.

### Sauvegarder

Page **Sécurité**, « Télécharger une sauvegarde ». Un seul fichier contient tout : tes appareils et leurs droits, la clé du serveur, tes règles, tes listes et ton mot de passe sous forme protégée. Il est chiffré avec une phrase secrète que tu choisis.

> Garde le fichier ailleurs que sur le Pi, et la phrase secrète ailleurs que dans le fichier. Sans la phrase, personne ne peut l'ouvrir, toi compris.

Tu as fait une bêtise dans les filtres ou les règles ? Pas besoin de sauvegarde : page **Filtrage**, onglet « Domaines et listes », « Revenir en arrière ». Le Pi garde une copie par semaine, pendant 8 semaines.

### Restaurer, par exemple sur une nouvelle carte SD

1. Installe VPN Maison sur le nouveau Pi (chapitre 1).
2. Copie la sauvegarde sur le Pi, puis lance :

```
sudo vpn restore vpn-maison-2026-01-31.json.gpg
```

3. Suis la dernière indication affichée : recopier trois valeurs dans `config.env`, puis lancer `sudo ./install.sh`.

Tes appareils se reconnectent sans rien rescanner. Le certificat de l'interface, lui, est nouveau : refais le chapitre 4.

## 11. En cas de panne

**Plus personne n'a Internet à la maison ?** Remets d'abord le DNS automatique dans la box, puis reconnecte les appareils. Tu répareras le Pi ensuite.

Commence toujours par cette commande sur le Pi. Elle dit ce qui ne va pas et comment le corriger.

```
sudo vpn doctor
```

### Le VPN

| Problème | Que faire |
|---|---|
| L'appareil n'apparaît jamais « Connecté » | Vérifie la redirection : UDP, pas TCP, vers la bonne adresse. Vérifie aussi que `WG_ENDPOINT` est ta bonne adresse |
| Ça marche en 4G mais pas depuis la maison | Normal avec certaines box. Coupe le VPN quand tu es chez toi |
| Connecté, mais aucun site ne s'ouvre | Le DNS ne répond pas : `sudo vpn doctor`, puis `sudo systemctl restart unbound pihole-FTL` |
| Connecté, mais la maison est injoignable depuis un autre Wi-Fi | Les deux réseaux utilisent peut-être les mêmes adresses, comme 192.168.1.x. Change celles de ta box |
| Avec un nom en IPv4 et IPv6, ça marche sur un réseau mais pas sur l'autre | L'appareil choisit l'un ou l'autre : ouvre les deux chemins sur la box, redirection IPv4 et pare-feu IPv6 |
| Docker est installé sur le Pi et bloque le VPN | `sudo iptables -I DOCKER-USER -i wg0 -j ACCEPT`, et la même chose avec `-o wg0` |

### Le filtrage

| Problème | Que faire |
|---|---|
| Des publicités passent encore | Coupe le DNS IPv6 de la box, le second serveur DNS et le « DNS sécurisé » du navigateur |
| Un appareil n'apparaît pas | Reconnecte-le au Wi-Fi. Vérifie qu'aucun DNS n'est écrit à la main dans ses réglages |
| Une règle ne bloque rien | L'appareil est peut-être en 4G, ou revenu avec une nouvelle identité (chapitre 6) |
| Aucun site ne s'ouvre, et `vpn doctor` signale Unbound | Heure du Pi fausse (`timedatectl`), ou box qui intercepte le DNS : essaie `UNBOUND_MODE="dot"` |
| Un service local, comme Plex, ne marche plus | Ajoute `private-domain: "plex.direct"` sous `server:` dans un nouveau fichier `/etc/unbound/unbound.conf.d/local.conf`, puis `sudo systemctl restart unbound` |
| « Pi-hole refuse son mot de passe » | Quelqu'un l'a changé dans Pi-hole. Relance `sudo ./install.sh` pour les remettre d'accord |

### L'interface et l'installation

| Problème | Que faire |
|---|---|
| Le Pi en Wi-Fi reste introuvable | Le nom ou le mot de passe du Wi-Fi est sans doute faux : réécris la carte SD, ou branche un écran et un clavier au Pi et lance `sudo nmtui` |
| L'interface affiche « Accès refusé » | Ouvre-la depuis la maison ou depuis un appareil administrateur du VPN |
| L'interface ne s'ouvre plus, l'adresse du Pi a changé | Réserve l'adresse dans la box (chapitre 3), puis relance `sudo ./install.sh` |
| Les codes à 6 chiffres sont toujours refusés | L'heure du Pi ou du téléphone est fausse : `timedatectl` sur le Pi |
| Port 53 déjà utilisé pendant l'installation | Un autre DNS tourne : `sudo ss -lunp 'sport = :53'` montre lequel. Arrête-le, puis relance |
| `/bin/bash^M` ou « commande introuvable » bizarre | Le dossier est passé par un éditeur Windows : `sed -i 's/\r$//' *.sh extras/*.sh` |

### Ton opérateur partage ton adresse (CGNAT)

Certains opérateurs donnent la même adresse IPv4 à plusieurs clients. La redirection de port est alors impossible. Pour le savoir, compare l'adresse affichée par ta box avec celle affichée par [api.ipify.org](https://api.ipify.org) : si elles diffèrent, tu es concerné. Deux solutions :

- **Demander une adresse à toi.** Chez beaucoup d'opérateurs, c'est une option gratuite, appelée « IPv4 full stack » ou « IP fixe ».
- **Passer par l'IPv6.** Mets `WG_ENDPOINT="ipv6"` dans `config.env` et relance `sudo ./install.sh`. Dans le pare-feu IPv6 de la box, autorise UDP 51820 vers le Pi. Le téléphone doit alors avoir l'IPv6 là où il se trouve. Pour garder un nom, utilise `sudo bash extras/duckdns.sh setup mamaison --ipv6`.

Le filtrage de la maison, lui, marche dans tous les cas.

### Tu utilises déjà Caddy ou WireGuard sur ce Pi

L'installation s'arrête au lieu d'écraser ta configuration. Déplace `/etc/caddy/Caddyfile` ou `/etc/wireguard/wg0.conf` si tu n'en as plus besoin, ou installe VPN Maison sur un autre Pi.

### L'interface d'origine de Pi-hole

Tu n'en as normalement pas besoin : VPN Maison la remplace, et elle n'est plus visible sur le réseau. Pour un réglage rare, ouvre un passage depuis ton ordinateur, puis va sur `http://localhost:8081/admin` :

```
ssh -L 8081:127.0.0.1:8081 pi@raspberrypi.local
```

Son mot de passe s'affiche avec `sudo cat /etc/vpn-maison/pihole-password`. Ne le change pas : VPN Maison s'en sert.

### Tout retirer

1. Remets le DNS automatique dans la box, et supprime la redirection de port.
2. Lance `sudo ./uninstall.sh`. Tes appareils et tes règles sont gardés pour une prochaine installation ; `sudo ./uninstall.sh --purge` efface tout.
3. Pi-hole et Unbound restent installés. Le script affiche les commandes pour les retirer.

### Commandes utiles sur le Pi

| Commande | Effet |
|---|---|
| `sudo vpn doctor` | Vérifie toute l'installation |
| `sudo vpn list` | Liste les appareils du VPN, leur état, leur trafic et leurs droits |
| `sudo vpn add "PC" --admin` | Ajoute un appareil et affiche son QR code |
| `sudo vpn add "Karim" --internet-seul --heures 48` | Ajoute un invité pour deux jours |
| `sudo vpn pause "PC"` et `sudo vpn resume "PC"` | Coupe et réactive |
| `sudo vpn rekey "PC"` | Nouveau QR code |
| `sudo vpn remove "PC"` | Supprime |
| `sudo vpn blocage off --minutes 30` | Met le blocage des publicités en pause |
| `sudo vpn passwd` | Change le mot de passe de l'interface |
| `sudo vpn backup` | Sauvegarde chiffrée |
| `sudo journalctl -u vpn-service -u vpn-dns -n 50` | Derniers messages des services |
