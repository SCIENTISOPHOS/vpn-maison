"""Statistiques d'Unbound, lues comme le fait unbound-control (socket Unix uniquement)."""

from __future__ import annotations

import socket

# Unbound range les durées dans des cases en puissances de 2 : on garde ces limites.
EDGES = [0.0, 0.016384, 0.065536, 0.131072, 0.262144, 0.524288, 1.048576]
LABELS = ["< 16 ms", "16–66 ms", "66–131 ms", "131–262 ms", "262–524 ms", "0,5–1 s", "> 1 s"]


def command(path: str, text: str, timeout: float = 3.0) -> str:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(path)
        sock.sendall(f"UBCT1 {text}\n".encode())
        chunks = []
        while chunk := sock.recv(65536):
            chunks.append(chunk)
    return b"".join(chunks).decode(errors="replace")


def parse(text: str) -> dict:
    raw: dict[str, float] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            try:
                raw[key.strip()] = float(value)
            except ValueError:
                continue
    if "total.num.queries" not in raw:
        raise RuntimeError("réponse inattendue d'Unbound")
    hist = [0] * len(LABELS)
    for key, value in raw.items():
        if key.startswith("histogram."):
            try:
                low = int(key.split(".")[1]) + int(key.split(".")[2]) / 1e6
            except (IndexError, ValueError):
                continue
            hist[max(i for i, edge in enumerate(EDGES) if low >= edge)] += int(value)
    get = raw.get
    return {
        "ok": True, "uptime": get("time.up", 0), "queries": int(get("total.num.queries", 0)),
        "hits": int(get("total.num.cachehits", 0)), "misses": int(get("total.num.cachemiss", 0)),
        "median_ms": round(get("total.recursion.time.median", 0) * 1000, 1),
        "secure": int(get("num.answer.secure", 0)), "bogus": int(get("num.answer.bogus", 0)),
        "histogram": [{"label": a, "count": b} for a, b in zip(LABELS, hist)],
    }


class Unbound:
    def __init__(self, path: str):
        self.path = path

    def stats(self) -> dict:
        try:
            return parse(command(self.path, "stats_noreset"))
        except Exception as err:  # noqa: BLE001 - affiché dans l'interface
            return {"ok": False, "error": str(err)}
