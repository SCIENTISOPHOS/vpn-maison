"""Client de l'API REST de Pi-hole v6 (une session réutilisée, rouverte si elle expire)."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from urllib.parse import quote

from ..core import VpnError


class PiholeError(VpnError):
    """Pi-hole absent, en panne, ou qui refuse une demande."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def seg(value: str) -> str:
    """Échappe un morceau d'adresse (domaine, regex, URL de liste…)."""
    return quote(value, safe="")


class Pihole:
    def __init__(self, url: str, password: str):
        self.url = url.rstrip("/")
        self._password = password
        self._sid: str | None = None
        self._ready = False
        self._lock = threading.Lock()
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)

    def _send(self, method: str, path: str, body=None, *, raw: bytes | None = None,
              ctype: str = "application/json", timeout: float = 10) -> bytes:
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(self.url + path, data=data, method=method, headers={"Content-Type": ctype})
        if self._sid:
            req.add_header("X-FTL-SID", self._sid)
        with self._opener.open(req, timeout=timeout) as resp:
            return resp.read(64 * 1024 * 1024)

    def _login(self, stale: str | None) -> None:
        with self._lock:
            if self._ready and self._sid != stale:
                return  # un autre fil vient de rouvrir la session
            self._sid, self._ready = None, False
            try:
                session = json.loads(self._send("POST", "/api/auth", {"password": self._password}))["session"]
            except urllib.error.HTTPError as err:
                if err.code == 401:
                    raise PiholeError("Pi-hole refuse son mot de passe. Relance l'installation pour le corriger.") from None
                raise
            if not session.get("valid"):
                raise PiholeError("Pi-hole refuse son mot de passe. Relance l'installation pour le corriger.")
            self._sid, self._ready = session.get("sid"), True

    def raw(self, method: str, path: str, body=None, **kw) -> bytes:
        try:
            if not self._ready:
                self._login(self._sid)
            sid = self._sid
            try:
                return self._send(method, path, body, **kw)
            except urllib.error.HTTPError as err:
                if err.code != 401:
                    raise
                self._login(sid)
                return self._send(method, path, body, **kw)
        except urllib.error.HTTPError as err:
            try:
                detail = json.loads(err.read(65536))["error"]
                message = str(detail.get("message") or err)[:300]
            except Exception:  # noqa: BLE001 - réponse d'erreur illisible
                message = f"erreur {err.code}"
            raise PiholeError(f"Pi-hole a refusé la demande : {message}") from None
        except (urllib.error.URLError, OSError, KeyError, ValueError) as err:
            raise PiholeError(f"Pi-hole ne répond pas ({getattr(err, 'reason', None) or err}).") from None

    def call(self, method: str, path: str, body=None, **kw):
        data = self.raw(method, path, body, **kw)
        if not data:
            return {}
        try:
            result = json.loads(data)
        except ValueError:
            raise PiholeError("Réponse illisible de Pi-hole.") from None
        # Ajouts groupés : Pi-hole répond 201 même quand un élément est refusé.
        errors = (result.get("processed") or {}).get("errors") if isinstance(result, dict) else None
        if errors:
            raise PiholeError(f"Pi-hole a refusé la demande : {errors[0].get('error')}")
        return result

    def get(self, path: str):
        return self.call("GET", path)

    def logout(self) -> None:
        if self._sid:
            try:
                self._send("DELETE", "/api/auth", timeout=3)
            except Exception:  # noqa: BLE001 - on s'arrête de toute façon
                pass
