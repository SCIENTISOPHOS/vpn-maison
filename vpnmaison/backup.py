"""
Sauvegarde chiffrée. Le chiffrement est fait par GnuPG (AES-256, clé dérivée
du mot de passe) : le fichier reste lisible sans ce programme, avec
« gpg -d fichier.gpg ».
"""

import json
import os
import subprocess
import tempfile

from .core import VpnError, check_state, is_key

MIN_PASSPHRASE = 12


def _gpg(args, passphrase, data):
    if os.name == "nt":
        raise VpnError("La sauvegarde chiffrée ne fonctionne que sur le Raspberry Pi, pas dans la démo sous Windows.")
    with tempfile.TemporaryDirectory(prefix="vpn-gpg-") as home:   # 0700, effacé ensuite
        read_fd, write_fd = os.pipe()     # la phrase secrète n'apparaît jamais dans « ps »
        try:
            os.write(write_fd, passphrase.encode() + b"\n")
            os.close(write_fd)
            p = subprocess.run(
                ["gpg", "--homedir", home, "--batch", "--quiet", "--no-tty", "--pinentry-mode", "loopback",
                 "--passphrase-fd", str(read_fd), *args],
                input=data, capture_output=True, pass_fds=(read_fd,), timeout=60)
        except FileNotFoundError:
            raise VpnError("GnuPG n'est pas installé (sudo apt install gnupg).") from None
        except subprocess.TimeoutExpired:
            raise VpnError("Le chiffrement a pris trop de temps.") from None
        finally:
            os.close(read_fd)
            subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True, check=False)
    return p


def encrypt(content, passphrase):
    if not isinstance(passphrase, str) or not MIN_PASSPHRASE <= len(passphrase) <= 200 or "\n" in passphrase:
        raise VpnError(f"La phrase secrète doit faire au moins {MIN_PASSPHRASE} caractères.")
    p = _gpg(["--symmetric", "--cipher-algo", "AES256", "--s2k-mode", "3", "--s2k-digest-algo", "SHA512",
              "--s2k-count", "65011712", "-o", "-"], passphrase, json.dumps(content).encode())
    if p.returncode or not p.stdout:
        raise VpnError("Le chiffrement de la sauvegarde a échoué.")
    return p.stdout


def decrypt(blob, passphrase):
    p = _gpg(["--decrypt", "-o", "-"], passphrase.replace("\n", ""), blob)
    if p.returncode:
        raise VpnError("Déchiffrement impossible : mauvaise phrase secrète ou fichier abîmé.")
    try:
        content = json.loads(p.stdout)
        if content["kind"] != "vpn-maison" or not is_key(content["server_key"]):
            raise ValueError
        content["state"] = check_state(content["state"])
        assert isinstance(content["network"], dict)
    except (ValueError, KeyError, TypeError, AssertionError):
        raise VpnError("Ce fichier n'est pas une sauvegarde VPN Maison valide.") from None
    return content
