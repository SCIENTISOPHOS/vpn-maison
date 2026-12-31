"""
Dialogue entre les trois programmes, par des sockets Unix locales :

    serveur web (aucun droit)  ->  service (root)  ->  filtrage (aucun droit)

Une demande JSON par connexion.
"""

import json
import os
import socket
import socketserver
import struct

MAX = 256 * 1024            # demande venue de la page web
BIG = 32 * 1024 * 1024      # sauvegarde complète, filtrage compris
SOCKET = "/run/vpn-maison/service.sock"
DNS_SOCKET = "/run/vpn-dns/dns.sock"


def _read(sock, limit):
    parts, size = [], 0
    while True:
        part = sock.recv(65536)
        if not part:
            break
        parts.append(part)
        size += len(part)
        if size > limit:
            raise ValueError("message trop long")
        if part.endswith(b"\n"):
            break
    return json.loads(b"".join(parts))


class Client:
    def __init__(self, path=SOCKET, name="Le service du VPN", unit="vpn-service"):
        self.path, self.name, self.unit = path, name, unit

    def call(self, req, timeout=180):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect(self.path)
                s.sendall(json.dumps(req).encode() + b"\n")
                answer = _read(s, BIG)
                if not isinstance(answer, dict):
                    raise ValueError
                return answer
        except (OSError, ValueError, RecursionError):
            return {"ok": False, "error": f"{self.name} ne répond pas. Sur le Pi : sudo systemctl status {self.unit}"}


def serve(target, path, uids, gid=None, limit=MAX):
    """target.call(demande, root=…) répond. Seuls les utilisateurs de « uids » sont écoutés ;
    gid : groupe autorisé à ouvrir la socket (sinon, seulement son propriétaire et root)."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            # Le noyau dit QUI est au bout : impossible à falsifier
            cred = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            _, uid, _ = struct.unpack("3i", cred)
            if uid not in uids:
                return
            self.request.settimeout(10)
            try:
                req = _read(self.request, limit)
                answer = target.call(req if isinstance(req, dict) else {}, root=uid == 0)
                self.request.settimeout(30)
                self.request.sendall(json.dumps(answer).encode() + b"\n")
            except (OSError, ValueError, RecursionError):
                pass

    class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True
        request_queue_size = 32

    if os.path.exists(path):
        os.unlink(path)
    old = os.umask(0o177)
    try:
        server = Server(path, Handler)
    finally:
        os.umask(old)
    if gid is not None:
        os.chown(path, 0, gid)
        os.chmod(path, 0o660)
    return server
