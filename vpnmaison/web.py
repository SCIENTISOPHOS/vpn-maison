"""
Serveur web. Sans aucun privilège : il ne connaît ni les clés ni les mots de
passe et ne fait que transmettre des demandes au service. Il n'écoute que sur
le Pi (127.0.0.1) ; c'est Caddy qui parle au réseau, en HTTPS.
"""

import base64
import http.server
import json
import os
import re
import socket
import threading
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

MAX_BODY = 64 * 1024
MAX_CONNECTIONS = 40
TIMEOUT = 15

HEADERS = {
    "Content-Security-Policy": ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
                                "connect-src 'self'; manifest-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


def make_server(backend, root, port, ca_cert=None, secure=True, host="127.0.0.1"):
    root = Path(root)
    files = {   # liste fermée : aucun autre fichier du Pi ne peut être demandé
        "/": (root / "web/index.html", "text/html; charset=utf-8"),
        "/style.css": (root / "web/style.css", "text/css; charset=utf-8"),
        "/app.js": (root / "web/app.js", "text/javascript; charset=utf-8"),
        "/filtrage.js": (root / "web/filtrage.js", "text/javascript; charset=utf-8"),
        "/icon.svg": (root / "web/icon.svg", "image/svg+xml"),
        "/manifest.json": (root / "web/manifest.json", "application/manifest+json"),
        "/guide.md": (root / "GUIDE.md", "text/plain; charset=utf-8"),
        "/comprendre.md": (root / "COMPRENDRE.md", "text/plain; charset=utf-8"),
    }
    if ca_cert:
        files["/ca.crt"] = (Path(ca_cert), "application/x-x509-ca-cert")
    cookie_name = "__Host-vpn" if secure else "vpn"
    cookie_flags = "; Path=/; HttpOnly; SameSite=Strict" + ("; Secure" if secure else "")

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version, sys_version = "vpn-maison", ""
        timeout = TIMEOUT      # une connexion lente est coupée au lieu de bloquer le serveur

        def log_message(self, *args):
            pass

        def reply(self, code, body, ctype="text/plain; charset=utf-8", extra=()):
            if isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            for k, v in [("Content-Type", ctype), ("Content-Length", str(len(body))), *HEADERS.items(), *extra]:
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def send_error(self, code, message=None, explain=None):
            # La page d'erreur de Python n'a pas les en-têtes de sécurité
            self.close_connection = True
            self.reply(code, "Demande refusée.\n")

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/profil.mobileconfig":
                return self.profile()
            if path not in files:
                return self.reply(404, "Page introuvable.\n")
            file, ctype = files[path]
            try:
                body = file.read_bytes()
            except OSError:
                return self.reply(404, "Fichier absent.\n")
            extra = [("Cache-Control", "no-cache")]
            if path == "/ca.crt":
                extra.append(("Content-Disposition", 'attachment; filename="vpn-maison-ca.crt"'))
            self.reply(200, body, ctype, extra)

        do_HEAD = do_GET

        def client_ip(self):
            # Caddy efface l'en-tête envoyé par le visiteur et écrit l'adresse qu'il voit
            return self.headers.get("X-Forwarded-For", self.client_address[0]).split(",")[-1].strip()

        def ask(self, action, args):
            token = SimpleCookie(self.headers.get("Cookie") or "").get(cookie_name)
            return backend.call({"action": action, "args": args, "token": token.value if token else None,
                                 "csrf": self.headers.get("X-CSRF"), "ip": self.client_ip(),
                                 "agent": self.headers.get("User-Agent", "")})

        def profile(self):
            """Profil DNS de l'iPhone : il doit venir d'un lien, avec son propre type de fichier."""
            try:
                res = self.ask("dns_profile", {"ssid": parse_qs(urlsplit(self.path).query).get("wifi", [""])[0]})
                body = base64.b64decode(res["data"], validate=True) if res.get("ok") else None
            except (ValueError, KeyError, TypeError, CookieError):
                return self.reply(400, "Demande illisible.\n")
            if body is None:
                return self.reply(403, str(res.get("error")) + "\n")
            self.reply(200, body, "application/x-apple-aspen-config", [
                ("Cache-Control", "no-store"), ("Content-Disposition", 'attachment; filename="dns-maison.mobileconfig"')])

        def refuse(self, code, body, size=""):
            # Lire le corps (borné) avant de fermer, sinon le visiteur peut perdre la réponse
            if re.fullmatch(r"[0-9]{1,9}", size):
                self.rfile.read(min(int(size), MAX_BODY))
            self.reply(code, body)

        def do_POST(self):
            self.close_connection = True
            size = self.headers.get("Content-Length", "")
            m = re.fullmatch(r"/api/([a-z_]{1,30})", self.path)
            # Un autre site ne doit pas pouvoir agir à travers le navigateur (CSRF)
            origin = urlsplit(self.headers.get("Origin") or "")
            if (not m or not origin.netloc or origin.netloc != self.headers.get("Host")
                    or self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin"
                    or self.headers.get_content_type() != "application/json"):
                return self.refuse(403, "Demande refusée.\n", size)
            if not re.fullmatch(r"[0-9]{1,9}", size) or int(size) > MAX_BODY:
                return self.refuse(413, "Demande trop longue.\n", size)
            try:
                action, args = m.group(1), json.loads(self.rfile.read(int(size)) or b"{}")
                res = self.ask(action, args)
            except (ValueError, CookieError, RecursionError):
                return self.reply(400, "Demande illisible.\n")
            extra = [("Cache-Control", "no-store")]
            new_token = res.pop("token", None)       # jamais visible par le JavaScript
            if new_token:
                extra.append(("Set-Cookie", f"{cookie_name}={new_token}{cookie_flags}"))
            elif action == "logout":
                extra.append(("Set-Cookie", f"{cookie_name}={cookie_flags}; Max-Age=0"))
            self.reply(200, json.dumps(res, ensure_ascii=False), "application/json; charset=utf-8", extra)

    class Server(http.server.ThreadingHTTPServer):
        daemon_threads = True
        slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

        def process_request(self, request, address):
            if not self.slots.acquire(blocking=False):
                return self.shutdown_request(request)
            try:
                super().process_request(request, address)
            except BaseException:
                self.slots.release()
                raise

        def process_request_thread(self, request, address):
            try:
                super().process_request_thread(request, address)
            finally:
                self.slots.release()

        def handle_error(self, request, address):
            pass   # connexion coupée par le visiteur : rien à signaler

        def server_bind(self):   # sans recherche DNS inverse au démarrage
            if os.name != "nt":    # sous Windows, cette option laisserait deux serveurs sur le même port
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.socket.bind(self.server_address)
            self.server_name, self.server_port = self.socket.getsockname()[:2]

    return Server((host, port), Handler)
