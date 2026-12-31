# Comprendre le projet

Ce document explique ce qui se passe derrière l'interface, et comment le voir de tes propres yeux. Il n'est pas nécessaire pour utiliser l'application.

- [1. Le VPN](#1-le-vpn)
- [2. Les clés publiques](#2-les-clés-publiques)
- [3. Le NAT](#3-le-nat)
- [4. La redirection de port](#4-la-redirection-de-port)
- [5. Le pare-feu et les droits](#5-le-pare-feu-et-les-droits)
- [6. L'IPv6](#6-lipv6)
- [7. Le DNS : Pi-hole et Unbound](#7-le-dns--pi-hole-et-unbound)
- [8. Les règles par appareil](#8-les-règles-par-appareil)
- [9. Le HTTPS et les certificats](#9-le-https-et-les-certificats)
- [10. Pourquoi le programme est coupé en trois](#10-pourquoi-le-programme-est-coupé-en-trois)
- [11. Expériences à faire](#11-expériences-à-faire)

Les commandes se lancent sur le Pi. `eth0` est sa carte réseau par câble : remplace par `wlan0` s'il est en Wi-Fi.

## 1. Le VPN

Un VPN crée un **réseau privé virtuel** par-dessus Internet. Le Pi possède une carte réseau virtuelle, `wg0`, à l'adresse `10.8.0.1`. Chaque appareil reçoit une adresse `10.8.0.x`. Tout ce qu'ils échangent est chiffré, puis placé dans des paquets UDP ordinaires. Sur le Wi-Fi d'un hôtel, on voit seulement du trafic illisible vers ta maison.

```
Téléphone en 4G              Internet              Maison
10.8.0.2  ==== tunnel chiffré, UDP 51820 ====> box --> Raspberry Pi 10.8.0.1
                                                         |--> fichiers, imprimante
                                                         |--> Internet
```

La ligne `AllowedIPs` de la configuration d'un appareil décide de ce qui entre dans le tunnel :

| « Passer par la maison pour aller sur Internet » | AllowedIPs | Effet |
|---|---|---|
| Coché | `0.0.0.0/0, ::/0` | Tout passe par la maison (« full tunnel ») |
| Décoché | `10.8.0.0/24, 192.168.1.0/24…` | Seul le trafic vers la maison passe dans le tunnel (« split tunnel ») |

Le deuxième mode est plus rapide, mais ne protège pas ta navigation sur un Wi-Fi public.

## 2. Les clés publiques

WireGuard n'utilise ni mot de passe ni certificat, seulement des clés.

- Chaque machine a une **clé privée**, secrète, et une **clé publique** qui en découle. On ne peut pas retrouver la première à partir de la seconde.
- Le Pi connaît la clé publique de chaque appareil, et chaque appareil celle du Pi. Grâce à l'échange **Diffie-Hellman**, les deux calculent la même clé de session sans jamais l'envoyer.
- Cette clé de session change environ toutes les deux minutes. Une clé volée plus tard ne permet donc pas de lire le trafic passé : c'est la **confidentialité persistante**.
- Une **clé pré-partagée** s'ajoute à l'ensemble, en prévision d'ordinateurs quantiques qui casseraient l'échange Diffie-Hellman.
- Côté Pi, `AllowedIPs = 10.8.0.2/32` veut dire « cette clé n'a droit qu'à cette adresse ». Un appareil ne peut pas se faire passer pour un autre.
- WireGuard est **silencieux** : un paquet qui ne vient pas d'une clé connue ne reçoit aucune réponse. Quelqu'un qui teste tes ports ne voit rien.

> La clé privée d'un appareil n'existe que dans son QR code. Le Pi la crée, l'affiche une fois, puis l'oublie.

## 3. Le NAT

Ta box possède **une seule** adresse IPv4 publique et la partage entre tous tes appareils : c'est la **traduction d'adresses**, ou NAT.

Le Pi fait de même pour le VPN, avec cette règle :

```
ip saddr 10.8.0.0/24 oifname "eth0" masquerade
```

Un paquet du téléphone (`10.8.0.2`) vers ton imprimante ressort avec l'adresse du Pi. Sans cela, l'imprimante recevrait un paquet venant d'un réseau qu'elle ne connaît pas et ne saurait pas où répondre.

Pour transmettre des paquets d'une carte réseau à l'autre, le Pi doit aussi accepter de jouer les routeurs : c'est le réglage `net.ipv4.ip_forward = 1`.

## 4. La redirection de port

La box ne sait pas à qui donner un paquet qui arrive d'Internet sans avoir été demandé, alors elle le jette. La **redirection de port** lui dit : « ce qui arrive en UDP sur le port 51820 est pour le Pi ». C'est le seul port ouvert de ta maison, et il ne répond qu'aux clés connues.

Dans l'autre sens, `PersistentKeepalive = 25` fait envoyer à l'appareil un petit paquet toutes les 25 secondes. La « porte » que l'opérateur mobile a ouverte pour lui reste ainsi ouverte.

## 5. Le pare-feu et les droits

WireGuard décide **qui entre**. Le pare-feu nftables décide **où chacun peut aller**. Chaque appareil a son propre bloc de règles, qui se termine par un refus : ce qui n'est pas autorisé est interdit.

- Le pare-feu est chargé **avant** le tunnel. S'il échoue, le VPN ne démarre pas.
- Seules les réponses passent d'office. Retirer un droit coupe donc aussi les connexions déjà ouvertes.
- « Internet seul » exclut toutes les adresses privées, y compris celles de ta maison en IPv6.

```
sudo nft list table inet vpn_maison
```

## 6. L'IPv6

**Dans le tunnel.** Le VPN reçoit un préfixe IPv6 privé (`fd…`), tiré au hasard à la première installation pour ne pas entrer en conflit avec un autre réseau. Chaque appareil garde le même numéro : `10.8.0.5` et `fd…::5`.

**Les fuites.** Un VPN qui ne s'occupe que de l'IPv4 laisse l'IPv6 du téléphone passer **à côté**, en clair. Ici, `::/0` entre toujours dans le tunnel. Si ta maison n'a pas l'IPv6, ce trafic est refusé et les applications repassent en IPv4.

**La sortie vers Internet.** En IPv6, chaque appareil a normalement sa propre adresse publique. Mais la box ne donne qu'un seul bloc d'adresses, impossible à redécouper simplement pour le VPN. Le Pi traduit donc aussi les adresses en IPv6 : c'est le **NAT66**.

**Le piège.** Dès qu'il devient routeur, Linux ignore les annonces de la box et perdrait sa propre route IPv6 au bout de quelques minutes. Le réglage `accept_ra = 2` l'en empêche.

**Contre l'adresse partagée (CGNAT).** Il n'y a pas de NAT sur la box en IPv6 : le Pi a sa propre adresse publique, et il suffit d'autoriser UDP 51820 dans le pare-feu IPv6 de la box. L'installation choisit son adresse **stable**, pas les adresses temporaires qui changent sans cesse.

## 7. Le DNS : Pi-hole et Unbound

Le DNS transforme un nom, comme `exemple.fr`, en adresse. Qui répond à ces questions connaît tous les sites que tu visites.

**Pi-hole** donne une fausse réponse, `0.0.0.0`, pour les domaines de publicité et de pistage : l'appareil ne les contacte jamais. Il répond à la maison et au VPN, jamais à Internet.

- **À la maison**, la box donne l'adresse du Pi à chaque appareil qui se connecte au Wi-Fi. C'est pour cela qu'il n'y a rien à installer.
- **À distance**, la question voyage dans le tunnel : ni l'opérateur mobile ni le Wi-Fi public ne la voient. Chaque appareil du VPN porte un nom, par exemple `telephone-de-camille.vpn`.

Le filtre voit des noms de sites, pas des pages. Une publicité servie par le même domaine que la vidéo, comme sur YouTube, ne peut donc pas être bloquée ainsi.

**Unbound** cherche les réponses lui-même, en descendant l'arbre du DNS :

```
Pi-hole --> Unbound
              1. « .fr ? »             --> serveur racine    : demande aux serveurs de .fr
              2. « exemple.fr ? »      --> serveurs de .fr   : demande à ns1.exemple.fr
              3. « www.exemple.fr ? »  --> ns1.exemple.fr    : voici l'adresse
```

Personne n'a la vue d'ensemble. La première visite d'un site est un peu plus lente ; ensuite, la réponse est en mémoire.

**DNSSEC.** Les domaines signés publient des signatures, encore une histoire de clés publiques. Unbound les vérifie depuis la racine et rejette une réponse falsifiée.

**DNS-over-TLS.** Avec `UNBOUND_MODE="dot"`, Unbound ne cherche plus lui-même : il envoie tout à un fournisseur, dans une connexion chiffrée. Il vérifie le certificat du fournisseur et ne repasse jamais en clair.

| | `recursive` | `dot` |
|---|---|---|
| Ton opérateur peut lire tes requêtes | Oui | Non |
| Un fournisseur DNS voit tout | Non | Oui |
| Signatures DNSSEC vérifiées par le Pi | Oui | Oui |
| Marche si la box intercepte le DNS | Non | Oui |

On ne peut pas se cacher de tout le monde à la fois. Et dans les deux cas, ton opérateur voit les adresses des sites visités, et souvent leur nom au début de la connexion HTTPS.

## 8. Les règles par appareil

Pour appliquer « pas de réseaux sociaux sur la tablette », il faut savoir **qui** pose la question.

- **À la maison**, Pi-hole reconnaît un appareil à l'adresse de sa carte réseau (adresse MAC), plus stable que son adresse IP. Un téléphone qui change d'adresse MAC exprès passe donc pour un nouvel appareil.
- **Dans le VPN**, l'adresse `10.8.0.x` suffit : elle est liée à une clé, personne ne peut l'emprunter.

Chaque règle devient un **groupe** de Pi-hole, avec ses appareils et ses domaines interdits. À l'heure prévue, le programme active ou coupe le groupe, rien de plus. Pour « Tout Internet », l'interdiction vise tous les noms.

**Le DNS chiffré à la maison.** Un iPhone peut poser ses questions dans une connexion TLS, sur le port 853. Le programme la déchiffre et transmet à Pi-hole. Mais Pi-hole croirait alors que toutes les questions viennent du Pi : le programme ajoute donc l'adresse de l'appareil dans la question (option **EDNS Client Subnet**), et remplace celle que l'appareil aurait mise pour tricher.

## 9. Le HTTPS et les certificats

Sans HTTPS, ton mot de passe circulerait en clair sur le Wi-Fi de la maison. **Caddy** se place donc devant l'interface.

**Pourquoi pas un certificat public ?** Let's Encrypt doit vérifier que tu possèdes un nom, en général en joignant le serveur depuis Internet. Or cette interface ne doit justement pas être joignable depuis Internet.

L'installation crée donc une **autorité de certification** pour ta maison :

1. Elle génère une clé racine, qui ne quitte jamais le Pi.
2. Avec elle, elle signe un certificat pour les adresses du Pi. Il sert à l'interface et au DNS chiffré, et se renouvelle tout seul.
3. Ton navigateur vérifie la signature, à condition de connaître l'autorité. C'est pourquoi tu installes son certificat une fois par appareil.

C'est exactement le mécanisme des sites publics, sauf que l'autorité, c'est toi.

> En général, une autorité installée peut signer un certificat pour n'importe quel site, même celui de ta banque. Celle-ci est **bridée** : elle ne vaut que pour des adresses privées et des noms locaux, et les navigateurs vérifient cette limite.

## 10. Pourquoi le programme est coupé en trois

Pour toi, c'est une seule application. À l'intérieur, trois programmes se surveillent. Modifier un VPN demande les droits root, or une page web et un serveur DNS sont les parties les plus exposées du Pi :

```
navigateur ==HTTPS==> Caddy --> vpn-web --> vpn-service --> WireGuard, nftables
                                aucun       root, vérifie la session,
                                droit       liste fermée d'actions
                                                 |
                                                 v
iPhone ====DNS chiffré, port 853========>    vpn-dns   --> Pi-hole --> Unbound
                                             aucun droit root
```

- **`vpn-web`**, même piraté, ne pourrait que transmettre des demandes, et `vpn-service` les refuse sans session valide. Il verrait toutefois passer ce que tu tapes ou affiches à ce moment-là, comme ton mot de passe.
- **`vpn-service`** est la seule porte : lui seul vérifie les mots de passe, les codes et les droits. Il ne parle pas au réseau de la maison.
- **`vpn-dns`** lit des données venues de tous les appareils : il n'a accès ni aux clés du VPN, ni aux mots de passe de l'interface.

L'interface d'origine de Pi-hole n'est plus visible sur le réseau : une porte de moins, et un mot de passe de moins.

## 11. Expériences à faire

Installe d'abord l'outil d'observation : `sudo apt install tcpdump`.

**Voir le chiffrement.** La première commande n'affiche que du bruit ; la seconde montre le même trafic, à l'intérieur du tunnel.

```
sudo tcpdump -ni eth0 udp port 51820 -X
sudo tcpdump -ni wg0
```

**Voir tes requêtes DNS sortir.** En mode `recursive`, les noms défilent en clair avec la première commande. En mode `dot`, seule la seconde montre du trafic, illisible.

```
sudo tcpdump -ni eth0 port 53
sudo tcpdump -ni eth0 port 853
```

**Suivre une résolution, de la racine au site.**

```
dig +trace exemple.fr
```

**Vérifier DNSSEC.** Le premier domaine a une signature volontairement fausse et doit donner `SERVFAIL`. Le second doit afficher `ad` parmi les « flags ».

```
dig fail01.dnssec.works @127.0.0.1 -p 5335
dig +ad dnssec.works @127.0.0.1 -p 5335
```

**Vérifier le blocage.** La réponse doit être `0.0.0.0`.

```
dig @10.8.0.1 doubleclick.net
```

**Interroger le DNS chiffré du Pi.** La réponse arrive par TLS, avec le certificat de ta maison.

```
dig +tls +tls-ca=/etc/vpn-maison/tls/ca.crt +tls-hostname=localhost @127.0.0.1 exemple.fr
```

**Mesurer le débit du tunnel.** Installe `iperf3` sur le Pi et sur un appareil administrateur, puis lance la première commande sur le Pi et la seconde sur l'appareil.

```
iperf3 -s
iperf3 -c 10.8.0.1
```

**Aller plus loin.** Demande à ta box un second bloc IPv6 (délégation de préfixe) pour te passer du NAT66. Ou, avec un nom de domaine à toi et le « défi DNS » de Let's Encrypt, obtiens un certificat public sans ouvrir de port.
