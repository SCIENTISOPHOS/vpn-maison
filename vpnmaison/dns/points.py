"""
Points de retour du filtrage : listes, domaines, noms et règles, tels qu'ils
étaient. Un par semaine, les huit derniers sont gardés sur le Pi.

Les appareils du VPN n'en font pas partie : revenir en arrière ne doit jamais
rouvrir la porte à un téléphone volé.
"""

from __future__ import annotations

import base64
import binascii
import io
import json
import re
import secrets
import time
import zipfile
from pathlib import Path

from ..core import VpnError
from .checks import device_key, text
from .family import Family
from .pihole import Pihole
from .store import Store

NAME = re.compile(r"filtrage_\d{8}-\d{6}\.zip")
OURS, THEIRS = "filtrage.json", "pihole-teleporter.zip"
MAX_SIZE = 8 * 1024 * 1024
KEEP = 8


class Points:
    def __init__(self, pihole: Pihole, store: Store, family: Family, folder: Path):
        self.pihole, self.store, self.family, self.folder = pihole, store, family, Path(folder)

    # --- Contenu -------------------------------------------------------------
    def content(self) -> dict:
        data = self.store.read()
        teleporter = self.pihole.raw("GET", "/api/teleporter", timeout=60)
        if len(teleporter) > MAX_SIZE:
            raise VpnError("Les réglages de Pi-hole sont trop volumineux pour être sauvegardés.")
        return {"names": data["names"], "rules": data["rules"], "teleporter": base64.b64encode(teleporter).decode()}

    @staticmethod
    def checked(content) -> tuple[dict, list, bytes]:
        """Tout est revalidé AVANT de toucher à quoi que ce soit."""
        try:
            names, rules = content["names"], content["rules"]
            teleporter = base64.b64decode(content["teleporter"], validate=True)
            assert isinstance(names, dict) and len(names) <= 2000 and isinstance(rules, list) and len(rules) <= 30
            assert all(isinstance(r, dict) for r in rules) and 0 < len(teleporter) <= MAX_SIZE
        except (TypeError, KeyError, ValueError, AssertionError, binascii.Error):
            raise VpnError("Les réglages de filtrage de cette sauvegarde sont illisibles.") from None
        clean = []
        for rule in rules:
            ident = rule.get("id")
            valid = isinstance(ident, str) and re.fullmatch(r"[0-9a-f]{8}", ident)
            clean.append({**Family.clean(rule), "id": ident if valid else secrets.token_hex(4), "paused_until": 0})
        return {device_key(k): text(v, "Nom", 40) for k, v in names.items()}, clean, teleporter

    def apply(self, content) -> None:
        names, rules, teleporter = self.checked(content)
        self._import(teleporter)
        with self.store.edit() as d:
            d["names"], d["rules"] = names, rules
        if self.family.devices.vpn is not None:
            self.family.sync()

    def _import(self, teleporter: bytes) -> None:
        # Listes, domaines, groupes et appareils seulement : la configuration système
        # (mot de passe, ports, serveur DNS amont) n'est jamais remplacée.
        tables = ("group", "adlist", "adlist_by_group", "domainlist", "domainlist_by_group", "client", "client_by_group")
        options = {"config": False, "dhcp_leases": False, "gravity": {t: True for t in tables}}
        mark = "----filtrage" + secrets.token_hex(12)
        body = (f'--{mark}\r\nContent-Disposition: form-data; name="import"\r\n\r\n{json.dumps(options)}\r\n'
                f'--{mark}\r\nContent-Disposition: form-data; name="file"; filename="teleporter.zip"\r\n'
                "Content-Type: application/zip\r\n\r\n").encode() + teleporter + f"\r\n--{mark}--\r\n".encode()
        self.pihole.raw("POST", "/api/teleporter", raw=body, ctype=f"multipart/form-data; boundary={mark}", timeout=120)

    # --- Fichiers ------------------------------------------------------------
    def list(self) -> list[dict]:
        if not self.folder.is_dir():
            return []
        files = [p for p in self.folder.iterdir() if NAME.fullmatch(p.name)]
        return [{"name": p.name, "size": p.stat().st_size, "time": int(p.stat().st_mtime)}
                for p in sorted(files, key=lambda p: p.name, reverse=True)]

    def _path(self, name) -> Path:
        if not isinstance(name, str) or not NAME.fullmatch(name) or not (self.folder / name).is_file():
            raise VpnError("Ce point de retour n'existe plus.")
        return self.folder / name

    def create(self) -> str:
        content = self.content()
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(OURS, json.dumps({k: content[k] for k in ("names", "rules")}, ensure_ascii=False, indent=1))
            z.writestr(THEIRS, base64.b64decode(content["teleporter"]))
        self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        name = time.strftime("filtrage_%Y%m%d-%H%M%S.zip")
        target = self.folder / name
        target.touch(mode=0o600)
        target.write_bytes(buffer.getvalue())
        for old in self.list()[KEEP:]:
            (self.folder / old["name"]).unlink(missing_ok=True)
        return name

    def delete(self, name) -> None:
        self._path(name).unlink()

    def restore(self, name) -> None:
        try:
            with zipfile.ZipFile(self._path(name)) as z:
                if sum(i.file_size for i in z.infolist()) > 2 * MAX_SIZE:
                    raise ValueError
                content = {**json.loads(z.read(OURS)), "teleporter": base64.b64encode(z.read(THEIRS)).decode()}
        except (zipfile.BadZipFile, KeyError, ValueError, TypeError, EOFError):
            raise VpnError("Ce point de retour est abîmé.") from None
        self.checked(content)
        self.create()       # filet de sécurité : l'état actuel reste récupérable
        self.apply(content)

    def tick(self) -> None:
        """Un point de retour automatique par semaine."""
        existing = self.list()
        if not existing or time.time() - existing[0]["time"] > 7 * 86400:
            self.create()
