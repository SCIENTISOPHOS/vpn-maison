"""Validation de tout ce qui vient du navigateur ou d'un fichier de sauvegarde."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from ..core import VpnError

_LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")
_MAC = re.compile(r"([0-9a-f]{2}:){5}[0-9a-f]{2}")
_VPN = re.compile(r"vpn-[0-9a-f]{8}")
_TIME = re.compile(r"([01]\d|2[0-3]):[0-5]\d", re.ASCII)


def text(value, name: str, maximum: int = 80, *, required: bool = True) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str):
        raise VpnError(f"{name} : texte attendu.")
    value = "".join(c for c in value if c.isprintable()).strip()
    if required and not value:
        raise VpnError(f"{name} : ce champ est obligatoire.")
    if len(value) > maximum:
        raise VpnError(f"{name} : {maximum} caractères au maximum.")
    return value


def integer(value, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise VpnError(f"{name} : nombre entier attendu.")
    if not low <= value <= high:
        raise VpnError(f"{name} : choisis une valeur entre {low} et {high}.")
    return value


def boolean(value, name: str) -> bool:
    if not isinstance(value, bool):
        raise VpnError(f"{name} : oui ou non attendu.")
    return value


def domain(value) -> str:
    value = text(value, "Domaine", 253).lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    try:
        value = value.encode("idna").decode() if not value.isascii() else value
    except UnicodeError:
        raise VpnError("Ce nom de domaine n'est pas valide.") from None
    labels = value.split(".")
    if len(labels) < 2 or not all(_LABEL.fullmatch(part) for part in labels) or labels[-1].isdigit():
        raise VpnError(f"« {value} » n'est pas un nom de domaine valide (exemple : exemple.com).")
    return value


def domains(value, name: str, maximum: int = 200) -> list[str]:
    if not isinstance(value, list) or len(value) > maximum:
        raise VpnError(f"{name} : liste de {maximum} domaines au maximum.")
    return list(dict.fromkeys(domain(item) for item in value))


def https_url(value, name: str) -> str:
    value = text(value, name, 500)
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - lève ValueError si le port est invalide
    except ValueError:
        raise VpnError(f"{name} : adresse invalide.") from None
    if parts.scheme != "https" or not parts.hostname or parts.username or any(c in value for c in " \"'<>\\"):
        raise VpnError(f"{name} : l'adresse doit commencer par https://")
    return value


def clock(value, name: str) -> str:
    if not isinstance(value, str) or not _TIME.fullmatch(value):
        raise VpnError(f"{name} : heure attendue au format 21:30.")
    return value


def is_mac(value: str) -> bool:
    return bool(_MAC.fullmatch(value)) and value != "00:00:00:00:00:00"


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_vpn(value: str) -> bool:
    """Appareil du VPN : « vpn- » suivi de son identifiant (son adresse, elle, peut resservir à un autre)."""
    return bool(_VPN.fullmatch(value))


def device_key(value) -> str:
    value = text(value, "Appareil", 60).lower()
    if not (is_mac(value) or is_ip(value) or is_vpn(value)):
        raise VpnError("Appareil inconnu.")
    return value


def is_local(address: str) -> bool:
    """Vrai pour une adresse du réseau local (jamais Internet)."""
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_private or ip.is_loopback or ip.is_link_local
