"""L'état du filtrage (noms, règles, rapports) : un fichier JSON, écrit d'un seul coup."""

from __future__ import annotations

import contextlib
import copy
import json
import threading
from pathlib import Path

from ..core import VpnError, write_private


class Store:
    def __init__(self, path: Path, default: dict):
        self.path, self.lock = Path(path), threading.RLock()
        self._data = copy.deepcopy(default)
        try:
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return
        except ValueError as err:
            # Surtout ne pas repartir de zéro : cela effacerait les règles du contrôle parental.
            raise VpnError(f"{self.path} est illisible ({err}).") from None
        # Une clé absente (ancienne version) ou d'un autre type prend la valeur par défaut.
        for key, value in default.items():
            if isinstance(loaded, dict) and isinstance(loaded.get(key), type(value)):
                self._data[key] = {**value, **loaded[key]} if isinstance(value, dict) else loaded[key]

    def read(self) -> dict:
        with self.lock:
            return copy.deepcopy(self._data)

    @contextlib.contextmanager
    def edit(self):
        """with store.edit() as d: d["x"] = 1   (enregistré seulement si aucune erreur)"""
        with self.lock:
            draft = self.read()
            yield draft
            write_private(self.path, json.dumps(draft, ensure_ascii=False, indent=1))
            self._data = draft
