"""Faux Pi-hole v6 avec état, pour la démo et les tests. Il suit la spécification officielle de l'API."""

from __future__ import annotations

import io
import json
import random
import re
import secrets
import socket
import struct
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

DEVICES = [("aa:bb:cc:00:00:21", "192.168.1.21", "pc-salon", "Dell"), ("aa:bb:cc:00:00:31", "192.168.1.31", "iphone-camille", "Apple"),
           ("aa:bb:cc:00:00:32", "192.168.1.32", "galaxy-sam", "Samsung"), ("aa:bb:cc:00:00:41", "192.168.1.41", "tv-samsung", "Samsung"),
           ("aa:bb:cc:00:00:50", "192.168.1.50", "switch", "Nintendo"), ("aa:bb:cc:00:00:60", "192.168.1.60", "tablette-lou", "Lenovo"),
           ("aa:bb:cc:00:00:70", "192.168.1.70", None, "Hewlett Packard")]
OK = ["www.google.com", "api.spotify.com", "fr.wikipedia.org", "www.lemonde.fr", "i.ytimg.com", "graph.instagram.com",
      "www.netflix.com", "github.com", "time.apple.com", "outlook.office365.com", "www.leboncoin.fr", "www.tiktok.com"]
BAD = ["doubleclick.net", "googleads.g.doubleclick.net", "app-measurement.com", "ads.tiktok.com", "samsungads.com",
       "metrics.icloud.com", "browser.events.data.msn.com", "logs.netflix.com"]


class FakeUnbound:
    def stats(self) -> dict:
        from .unbound import LABELS
        counts = [740, 3530, 1970, 1310, 450, 140, 66]
        return {"ok": True, "uptime": 264200, "queries": 21651, "hits": 13423, "misses": 8228, "median_ms": 41.0,
                "secure": 4546, "bogus": 3, "histogram": [{"label": a, "count": b} for a, b in zip(LABELS, counts)]}


class FakePihole:
    def __init__(self, password: str = "demo"):
        self.password, self.rng, self.lock = password, random.Random(7), threading.RLock()
        self.sids: set[str] = set()
        self.calls: list[tuple[str, str, object]] = []
        self.blocking, self.until = True, 0.0
        self.next_id, self.queries, self.vpn = 1000, [], []
        self.groups = [{"id": 0, "name": "Default", "comment": "The default group", "enabled": True}]
        self.domains: list[dict] = []
        self.clients: list[dict] = []
        self.lists = [{"address": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", "enabled": True,
                       "comment": "StevenBlack (publicités et traqueurs)", "groups": [0], "number": 81234, "type": "block",
                       "status": 1, "date_updated": int(time.time()) - 3 * 86400, "id": 1}]
        self.live = True
        now = time.time()
        for i in range(4000, 0, -1):
            self.add_query(now - i * 21.5)

    def add_query(self, when: float, device=None, domain: str | None = None, status: str | None = None) -> None:
        dev = device or self.rng.choices(DEVICES, [30, 22, 18, 14, 6, 8, 2])[0]
        status = status or self.rng.choices(["GRAVITY", "CACHE", "FORWARDED"], [25, 40, 35])[0]
        self.next_id += 1
        self.queries.append({
            "id": self.next_id, "time": when, "type": self.rng.choice(["A", "A", "AAAA", "HTTPS"]), "status": status,
            "domain": domain or self.rng.choice(BAD if status == "GRAVITY" else OK), "client": {"ip": dev[1], "name": dev[2]},
            "dnssec": "INSECURE", "reply": {"type": "IP", "time": self.rng.uniform(.0002, .09)}, "cname": None})

    def add_vpn(self, devices: list[tuple[str, str]], when: float) -> None:
        """Des appareils du VPN (adresse, nom) : Pi-hole les voit sans adresse MAC."""
        self.vpn += devices
        for i in range(500, 0, -1):
            ip, name = self.rng.choice(devices)
            self.add_query(when - i * 160, (None, ip, name, ""))
        self.queries.sort(key=lambda q: q["id"])

    # --- Réponses de l'API ---------------------------------------------------
    def _active(self) -> bool:
        if not self.blocking and self.until and time.time() > self.until:
            self.blocking, self.until = True, 0.0
        return self.blocking

    def _day(self) -> list[dict]:
        limit = time.time() - 86400
        return [q for q in self.queries if q["time"] > limit]

    def handle(self, method: str, path: str, q: dict, body):
        with self.lock:
            return self._handle(method, path, q, body)

    def _handle(self, method: str, path: str, q: dict, body):
        parts = [unquote(p) for p in path.split("/")[2:]]
        head, blocked = parts[0], q.get("blocked") == "true"
        if head == "stats":
            rows = self._day() if parts[1] != "database" else self.queries
            if parts[-1] == "summary":
                n = {s: sum(x["status"] == s for x in rows) for s in ("GRAVITY", "CACHE", "FORWARDED")}
                if parts[1] == "database":
                    return {"sum_queries": len(rows) * 7, "sum_blocked": n["GRAVITY"] * 7, "percent_blocked": 25, "total_clients": 7}
                return {"queries": {"total": len(rows), "blocked": n["GRAVITY"], "cached": n["CACHE"], "forwarded": n["FORWARDED"],
                                    "percent_blocked": 100 * n["GRAVITY"] / max(len(rows), 1), "unique_domains": 20},
                        "clients": {"active": 7, "total": 7},
                        "gravity": {"domains_being_blocked": 81234, "last_update": int(time.time()) - 3 * 86400}}
            rows = [x for x in rows if (x["status"] == "GRAVITY") == blocked or (parts[-1] == "top_clients" and not blocked)]
            counts: dict = {}
            for x in rows:
                key = x["domain"] if parts[-1] == "top_domains" else (x["client"]["ip"], x["client"]["name"])
                counts[key] = counts.get(key, 0) + 1
            top = sorted(counts.items(), key=lambda kv: -kv[1])[:int(q.get("count", 10))]
            return ({"domains": [{"domain": k, "count": v} for k, v in top]} if parts[-1] == "top_domains"
                    else {"clients": [{"ip": k[0], "name": k[1], "count": v} for k, v in top]})
        if head == "history":
            slots: dict = {}
            for x in self._day():
                t = int(x["time"]) // 600 * 600
                s = slots.setdefault(t, {"timestamp": t, "total": 0, "blocked": 0, "cached": 0, "forwarded": 0})
                s["total"] += 1
                s[{"GRAVITY": "blocked", "CACHE": "cached"}.get(x["status"], "forwarded")] += 1
            return {"history": sorted(slots.values(), key=lambda s: s["timestamp"])}
        if head == "queries":
            if self.live and self.rng.random() < .6:
                self.add_query(time.time())
            rows = [x for x in reversed(self.queries) if x["time"] >= float(q.get("from", 0))]
            if "client_ip" in q:
                rows = [x for x in rows if x["client"]["ip"] == q["client_ip"]]
            if "domain" in q:
                pattern = re.compile(re.escape(q["domain"]).replace(r"\*", ".*"))
                rows = [x for x in rows if pattern.fullmatch(x["domain"])]
            start = int(q.get("start", 0))
            return {"queries": rows[start:start + int(q.get("length", 100))]}
        if head == "network":
            now = int(time.time())
            return {"devices": [{"id": i, "hwaddr": mac, "macVendor": vendor, "firstSeen": now - (9 - i) * 86400, "lastQuery": now,
                                 "numQueries": 1, "ips": [{"ip": ip, "name": name, "lastSeen": now}]}
                                for i, (mac, ip, name, vendor) in enumerate(
                                    DEVICES + [("ip-" + ip, ip, name, None) for ip, name in self.vpn])]}
        if head == "dns":
            if method == "POST":
                self.blocking, timer = body["blocking"], body.get("timer")
                self.until = time.time() + timer if timer else 0.0
            on = self._active()
            return {"blocking": "enabled" if on else "disabled", "timer": max(self.until - time.time(), 0) if self.until else None}
        if head == "action":
            for item in self.lists:
                item["number"], item["date_updated"] = item["number"] or 24100, int(time.time())
            time.sleep(.3)
            return {}
        if head == "teleporter":
            if method == "GET":
                out = io.BytesIO()
                with zipfile.ZipFile(out, "w") as z:
                    z.writestr("gravity.json", json.dumps([self.groups, self.domains, self.clients, self.lists]))
                return out.getvalue()
            raw = body[body.index(b"PK"):body.rindex(b"\r\n--")]
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                self.groups, self.domains, self.clients, self.lists = json.loads(z.read("gravity.json"))
            return {"files": ["gravity.json"]}
        return self._table(method, head, parts[1:], q, body)

    def _table(self, method: str, head: str, rest: list[str], q: dict, body):
        table, key = {"groups": (self.groups, "name"), "domains": (self.domains, "domain"),
                      "clients": (self.clients, "client"), "lists": (self.lists, "address")}[head]
        base = {}
        if head == "domains" and len(rest) >= 2:
            base, rest = {"type": rest[0], "kind": rest[1]}, rest[2:]
        elif head == "lists":
            base = {"type": q.get("type", "block")}

        def same(row):
            return all(row.get(k) == v for k, v in base.items())
        if method == "GET":
            return {head: [r for r in table if same(r) and (not rest or r[key] == rest[0])]}
        if method == "POST":
            if any(same(r) and r[key].lower() == body[key].lower() for r in table):
                return {"processed": {"success": [], "errors": [{"item": body[key], "error": "The item is already present"}]}}
            row = {"id": max([r["id"] for r in table], default=0) + 1, "enabled": True, "comment": None, **base, **body}
            if head != "groups":
                row.setdefault("groups", [0])
            if head == "lists":
                row.update(number=0, status=0, date_updated=0)
            table.append(row)
            return {"processed": {"success": [{"item": body[key]}], "errors": []}}
        row = next((r for r in table if same(r) and r[key] == rest[0]), None)
        if not row:
            raise LookupError
        if method == "PUT":
            row.update(body)
        else:
            table.remove(row)
            if head == "groups":
                for t in (self.domains, self.clients, self.lists):
                    for r in t:
                        r["groups"] = [g for g in r["groups"] if g != row["id"]]
            return None
        return {"processed": None}

    def start(self, port: int = 0) -> str:
        fake = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def answer(self, status: int, obj) -> None:
                data = obj if isinstance(obj, bytes) else b"" if obj is None else json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def go(self) -> None:
                url = urlsplit(self.path)
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                body = json.loads(raw) if raw and "json" in self.headers.get("Content-Type", "") else raw
                if url.path == "/api/auth":
                    if self.command == "DELETE":
                        fake.sids.discard(self.headers.get("X-FTL-SID"))
                        return self.answer(204, None)
                    if body.get("password") != fake.password:
                        return self.answer(401, {"session": {"valid": False, "sid": None}})
                    sid = secrets.token_hex(16)
                    fake.sids.add(sid)
                    return self.answer(200, {"session": {"valid": True, "sid": sid, "totp": False}})
                if self.headers.get("X-FTL-SID") not in fake.sids:
                    return self.answer(401, {"error": {"key": "unauthorized", "message": "Unauthorized"}})
                if self.command != "GET":
                    fake.calls.append((self.command, unquote(url.path), body))
                try:
                    result = fake.handle(self.command, url.path, {k: v[0] for k, v in parse_qs(url.query).items()}, body)
                except LookupError:
                    return self.answer(404, {"error": {"key": "not_found", "message": "Not found"}})
                self.answer(204 if result is None else 200, result)

            do_GET = do_POST = do_PUT = do_DELETE = go

        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, args=(.05,), daemon=True).start()
        return f"http://127.0.0.1:{self.httpd.server_port}"

    def start_dns(self, host: str = "127.0.0.1", port: int = 0) -> int:
        """Répond 192.0.2.1 à toute question, et garde les questions reçues."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((host, port))
        self.dns_seen: list[bytes] = []

        def loop() -> None:
            while True:
                try:
                    msg, who = sock.recvfrom(4096)
                except OSError:
                    continue
                self.dns_seen.append(msg)
                end = msg.index(b"\0", 12) + 5
                answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 1])
                extra = b"\0" + struct.pack(">HHIH", 41, 1232, 0, 0)
                sock.sendto(msg[:2] + b"\x81\x80\0\x01\0\x01\0\0\0\x01" + msg[12:end] + answer + extra, who)

        threading.Thread(target=loop, daemon=True).start()
        return sock.getsockname()[1]
