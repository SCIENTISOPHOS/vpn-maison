"""
Connexion à l'interface : mot de passe, code à 6 chiffres, sessions, et
blocage après plusieurs échecs. Exécuté dans le service root, PAS dans le
serveur web : un serveur web piraté ne peut rien faire sans une session valide.
"""

import base64
import hashlib
import hmac
import ipaddress
import secrets
import struct
import threading
import time

from .core import VpnError

MIN_PASSWORD = 10
IDLE = 30 * 60               # déconnexion après 30 min sans activité
LIFETIME = 12 * 3600         # et au bout de 12 h dans tous les cas
FREE_TRIES = 5               # essais avant le premier blocage
ALL_TRIES = 50               # essais par heure, toutes adresses inconnues réunies
SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1}   # 32 Mo de mémoire par essai


class NotLoggedIn(VpnError):
    pass


# --- Mot de passe ----------------------------------------------------------
_scrypt_lock = threading.Lock()   # un calcul à la fois : le Pi ne peut pas être noyé


def _scrypt(password, salt, n, r, p):
    with _scrypt_lock:
        return hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p,
                              maxmem=256 * n * r, dklen=32)


def hash_password(password):
    if not isinstance(password, str) or not MIN_PASSWORD <= len(password) <= 200:
        raise VpnError(f"Le mot de passe doit faire au moins {MIN_PASSWORD} caractères.")
    if len(set(password)) < 5:
        raise VpnError("Mot de passe trop simple : varie les caractères.")
    salt = secrets.token_bytes(16)
    digest = _scrypt(password, salt, **SCRYPT)
    return "scrypt${n}${r}${p}$".format(**SCRYPT) + base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def check_password(password, stored):
    if not isinstance(password, str) or len(password) > 200 or not stored:
        return False
    _, n, r, p, salt, digest = stored.split("$")
    got = _scrypt(password, base64.b64decode(salt), int(n), int(r), int(p))
    return hmac.compare_digest(got, base64.b64decode(digest))


# --- Code à 6 chiffres (TOTP, RFC 6238) ------------------------------------
def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def totp(secret, counter):
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", counter), "sha1").digest()
    pos = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[pos:pos + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def check_totp(secret, code, last, now=None):
    """Renvoie le compteur accepté (à mémoriser : un code ne sert qu'une fois), ou None."""
    code = "".join(str(code or "").split())
    if len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    current = int(time.time() if now is None else now) // 30
    for counter in (current - 1, current, current + 1):   # tolère une horloge décalée de 30 s
        if counter > last and hmac.compare_digest(totp(secret, counter), code):
            return counter
    return None


def new_recovery_codes():
    codes = [f"{secrets.token_hex(3)}-{secrets.token_hex(3)}-{secrets.token_hex(2)}" for _ in range(8)]
    return codes, [recovery_hash(c) for c in codes]


def recovery_hash(code):
    # 64 bits aléatoires : une empreinte simple suffit, contrairement à un mot de passe
    return hashlib.sha256("".join(str(code).lower().split()).encode()).hexdigest()


# --- Blocage après échecs --------------------------------------------------
class Throttle:
    """5 essais, puis attente de 1 min, 2 min, 4 min… jusqu'à 1 h, par adresse.

    Sur un réseau partagé, un voisin peut changer d'adresse à volonté : les adresses
    qui n'ont jamais réussi à se connecter ont donc aussi une limite commune. Celles
    qui ont déjà réussi n'y sont pas soumises : l'attaque n'enferme pas le propriétaire dehors."""

    def __init__(self):
        self.fails, self.known, self.strangers = {}, set(), []
        self.lock = threading.Lock()

    @staticmethod
    def key(ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return "?"
        # En IPv6, une machine dispose de milliards d'adresses : on bloque le /64
        return str(ipaddress.ip_network(f"{addr}/64", strict=False)) if addr.version == 6 else str(addr)

    def reserve(self, ip, now):
        """Compte l'essai AVANT de vérifier : des essais simultanés ne passent pas au travers."""
        with self.lock:
            for k in [k for k, v in self.fails.items() if now - v[1] > 86400]:
                del self.fails[k]
            count, last = self.fails.get(self.key(ip), (0, 0))
            if count >= FREE_TRIES:
                wait = min(3600, 60 * 2 ** min(count - FREE_TRIES, 10)) - (now - last)
                if wait > 0:
                    minutes = int(wait // 60) + 1
                    raise VpnError(f"Trop d'essais. Réessaie dans {minutes} min.")
            if self.key(ip) not in self.known:
                self.strangers = [t for t in self.strangers if now - t < 3600]
                if len(self.strangers) >= ALL_TRIES:
                    raise VpnError("Trop d'essais depuis plusieurs adresses. Réessaie dans une heure, "
                                   "ou depuis un appareil qui s'est déjà connecté.")
                self.strangers.append(now)
            self.fails[self.key(ip)] = (count + 1, now)
            return count + 1

    def undo(self, ip):
        """Mot de passe juste mais code pas encore demandé : cet essai ne compte pas
        (sans pour autant effacer les échecs précédents)."""
        with self.lock:
            count, last = self.fails.get(self.key(ip), (0, 0))
            if count:
                self.fails[self.key(ip)] = (count - 1, last)
                self._forget(ip)

    def success(self, ip):
        with self.lock:
            self.fails.pop(self.key(ip), None)
            self._forget(ip)
            self.known.add(self.key(ip))

    def _forget(self, ip):
        if self.key(ip) not in self.known and self.strangers:
            self.strangers.pop()


# --- Sessions --------------------------------------------------------------
class Sessions:
    """En mémoire seulement, et sous forme d'empreinte : rien à voler sur la carte SD."""

    def __init__(self):
        self.items = {}
        self.lock = threading.Lock()

    @staticmethod
    def _id(token):
        return hashlib.sha256(str(token).encode()).hexdigest()

    def create(self, ip, agent, now):
        token = secrets.token_urlsafe(32)
        with self.lock:
            self._purge(now)
            if len(self.items) >= 20:
                del self.items[min(self.items, key=lambda k: self.items[k]["seen"])]
            self.items[self._id(token)] = {
                "public": secrets.token_hex(4), "csrf": secrets.token_urlsafe(24),
                "ip": ip, "agent": agent, "created": now, "seen": now, "pending": None}
        return token

    def _purge(self, now):
        for k in [k for k, s in self.items.items()
                  if now - s["seen"] > IDLE or now - s["created"] > LIFETIME]:
            del self.items[k]

    def get(self, token, now, touch=True):
        with self.lock:
            self._purge(now)
            s = self.items.get(self._id(token)) if token else None
            if s is None:
                raise NotLoggedIn("Session expirée : reconnecte-toi.")
            if touch:
                s["seen"] = now
            return s

    def drop(self, public=None, keep=None):
        """Ferme une session, ou toutes sauf « keep »."""
        with self.lock:
            for k, s in list(self.items.items()):
                if s is not keep and (public is None or s["public"] == public):
                    del self.items[k]
