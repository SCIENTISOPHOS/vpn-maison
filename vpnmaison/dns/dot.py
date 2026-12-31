"""
DNS chiffré (DNS-over-TLS, port 853) devant Pi-hole.

Les appareils parlent en TLS au Pi ; ce relais transmet à Pi-hole sur la machine
elle-même. Il joint l'adresse réelle de l'appareil (option EDNS « client subnet »,
que Pi-hole lit par défaut) : stats et contrôle parental restent donc par appareil.
"""

from __future__ import annotations

import asyncio
import collections
import ipaddress
import ssl
import struct
import sys
import threading
import time

from .checks import is_local

MAX_CONNECTIONS, MAX_PER_IP, IDLE, TIMEOUT = 256, 24, 60, 6
MAX_CLIENTS = 500        # adresses gardées en mémoire pour l'affichage


def _skip_name(msg: bytes, pos: int) -> int:
    while True:
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            return pos + 2
        if size & 0xC0:
            raise ValueError("nom invalide")
        pos += 1 + size
        if size == 0:
            return pos


def _find_opt(msg: bytes) -> tuple[int, int] | None:
    """Position (début, fin) de l'enregistrement OPT, ou None. ValueError si le message est mal formé."""
    if len(msg) < 12:
        raise ValueError("message trop court")
    qd, an, ns, ar = struct.unpack(">HHHH", msg[4:12])
    pos, found = 12, None
    try:
        for _ in range(qd):
            pos = _skip_name(msg, pos) + 4
        for i in range(an + ns + ar):
            start = pos
            pos = _skip_name(msg, pos)
            rtype, size = struct.unpack(">H", msg[pos:pos + 2])[0], struct.unpack(">H", msg[pos + 8:pos + 10])[0]
            pos += 10 + size
            if rtype == 41 and i >= an + ns:
                if found:
                    raise ValueError("deux OPT")
                found = (start, pos)
    except (IndexError, struct.error):
        raise ValueError("message tronqué") from None
    if pos > len(msg):
        raise ValueError("message tronqué")
    return found


def with_client(msg: bytes, client: str) -> tuple[bytes, bool]:
    """Ajoute l'adresse de l'appareil. Une adresse déjà fournie par l'appareil est remplacée (anti-usurpation)."""
    if len(msg) < 12 or msg[2] & 0x80:
        raise ValueError("ce n'est pas une question")
    ip = ipaddress.ip_address(client.split("%")[0])
    ip = getattr(ip, "ipv4_mapped", None) or ip
    family, bits = (1, 32) if ip.version == 4 else (2, 128)
    subnet = struct.pack(">HHHBB", 8, 4 + len(ip.packed), family, bits, 0) + ip.packed
    opt = _find_opt(msg)
    if not opt:
        count = struct.unpack(">H", msg[10:12])[0] + 1
        record = b"\0" + struct.pack(">HHIH", 41, 1232, 0, len(subnet)) + subnet
        return msg[:10] + struct.pack(">H", count) + msg[12:] + record, False
    start, end = opt
    options, pos, kept = msg[start + 11:end], 0, b""
    while pos + 4 <= len(options):
        code, size = struct.unpack(">HH", options[pos:pos + 4])
        if pos + 4 + size > len(options):
            raise ValueError("option tronquée")
        if code != 8:
            kept += options[pos:pos + 4 + size]
        pos += 4 + size
    kept += subnet
    return msg[:start + 9] + struct.pack(">H", len(kept)) + kept + msg[end:], True


def without_opt(msg: bytes) -> bytes:
    opt = _find_opt(msg)
    if not opt:
        return msg
    count = struct.unpack(">H", msg[10:12])[0] - 1
    return msg[:10] + struct.pack(">H", count) + msg[12:opt[0]] + msg[opt[1]:]


class _Udp(asyncio.DatagramProtocol):
    def __init__(self, query_id: bytes):
        self.query_id = query_id
        self.answer = asyncio.get_running_loop().create_future()

    def datagram_received(self, data, addr):
        if data[:2] == self.query_id and not self.answer.done():
            self.answer.set_result(data)

    def error_received(self, exc):
        if not self.answer.done():
            self.answer.set_exception(exc)


async def ask(upstream: tuple[str, int], msg: bytes) -> bytes:
    transport, proto = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: _Udp(msg[:2]), remote_addr=upstream)
    try:
        transport.sendto(msg)
        answer = await asyncio.wait_for(proto.answer, TIMEOUT)
    finally:
        transport.close()
    if len(answer) > 2 and answer[2] & 0x02:  # réponse tronquée : on redemande en TCP
        reader, writer = await asyncio.wait_for(asyncio.open_connection(*upstream), TIMEOUT)
        try:
            writer.write(struct.pack(">H", len(msg)) + msg)
            size = struct.unpack(">H", await asyncio.wait_for(reader.readexactly(2), TIMEOUT))[0]
            answer = await asyncio.wait_for(reader.readexactly(size), TIMEOUT)
        finally:
            writer.close()
    return answer


class DotServer:
    def __init__(self, bind: str, port: int, context: ssl.SSLContext, upstream: tuple[str, int]):
        self.bind, self.port, self.context, self.upstream = bind, port, context, upstream
        self.per_ip: collections.Counter = collections.Counter()
        self.clients: dict[str, float] = {}   # adresse -> dernière question chiffrée
        self.answered = 0
        self.error: str | None = None
        self.ready = threading.Event()

    async def _client(self, reader, writer) -> None:
        ip = writer.get_extra_info("peername")[0]
        if not is_local(ip) or self.per_ip[ip] >= MAX_PER_IP or self.per_ip.total() >= MAX_CONNECTIONS:
            writer.close()
            return
        self.per_ip[ip] += 1
        slots, lock, tasks = asyncio.Semaphore(32), asyncio.Lock(), set()

        async def handle(msg: bytes) -> None:
            try:
                question, had_opt = with_client(msg, ip)
                answer = await ask(self.upstream, question)
                if not had_opt:
                    answer = without_opt(answer)
                async with lock:
                    writer.write(struct.pack(">H", len(answer)) + answer)
                    await asyncio.wait_for(writer.drain(), TIMEOUT)
                self.clients.pop(ip, None)
                self.clients[ip] = time.time()
                while len(self.clients) > MAX_CLIENTS:      # les plus anciennes d'abord
                    del self.clients[next(iter(self.clients))]
                self.answered += 1
            except (ValueError, OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
                pass  # l'appareil redemandera
            finally:
                slots.release()

        try:
            while True:
                size = struct.unpack(">H", await asyncio.wait_for(reader.readexactly(2), IDLE))[0]
                if not 12 <= size <= 4096:
                    break
                msg = await asyncio.wait_for(reader.readexactly(size), 10)
                await slots.acquire()
                task = asyncio.create_task(handle(msg))
                tasks.add(task)
                task.add_done_callback(tasks.discard)
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError, ssl.SSLError):
            pass
        finally:
            if tasks:
                await asyncio.wait(tasks, timeout=TIMEOUT)
            self.per_ip[ip] -= 1
            if self.per_ip[ip] <= 0:
                del self.per_ip[ip]
            writer.close()

    async def _serve(self) -> None:
        server = await asyncio.start_server(self._client, self.bind, self.port, ssl=self.context,
                                            ssl_handshake_timeout=8, limit=8192)
        self.port = server.sockets[0].getsockname()[1]
        self.ready.set()
        async with server:
            await server.serve_forever()

    def start(self) -> None:
        def run() -> None:
            try:
                asyncio.run(self._serve())
            except Exception as err:  # noqa: BLE001 - affiché dans l'interface
                self.error = str(err)
                print(f"DNS chiffré arrêté : {err}", file=sys.stderr, flush=True)
                self.ready.set()

        threading.Thread(target=run, daemon=True, name="dot").start()

    def describe(self) -> dict:
        return {"ok": self.error is None, "error": self.error, "port": self.port,
                "clients": sorted(self.clients), "answered": self.answered}
