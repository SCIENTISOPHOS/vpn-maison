"""
QR codes, dessinés ici même : une configuration WireGuard contient une clé
privée, elle ne doit passer ni par un site, ni par un autre programme.
Texte en octets, correction L, versions 1 à 25 (jusqu'à 1273 octets).
"""

from __future__ import annotations

LAST = 25
# Norme ISO 18004, correction L : octets de correction par bloc, puis nombre de blocs
ECC = [0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26]
BLOCKS = [0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12]


def _total(ver: int) -> int:
    """Octets disponibles, une fois retirés les repères."""
    bits = (16 * ver + 128) * ver + 64
    if ver >= 2:
        n = ver // 7 + 2
        bits -= (25 * n - 10) * n - 55 + (36 if ver >= 7 else 0)
    return bits // 8


def _align(ver: int) -> list[int]:
    """Position des petits repères d'alignement."""
    if ver == 1:
        return []
    n = ver // 7 + 2
    step = (ver * 4 + n * 2 + 1) // (n * 2 - 2) * 2
    return [6, *(ver * 4 + 10 - i * step for i in range(n - 2, -1, -1))]


TOTAL = [0] + [_total(v) for v in range(1, LAST + 1)]


def _mul(x: int, y: int) -> int:
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _divisor(degree: int) -> list[int]:
    poly = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            poly[j] = _mul(poly[j], root)
            if j + 1 < degree:
                poly[j] ^= poly[j + 1]
        root = _mul(root, 2)
    return poly


def _remainder(data: list[int], divisor: list[int]) -> list[int]:
    rem = [0] * len(divisor)
    for b in data:
        factor = b ^ rem.pop(0)
        rem.append(0)
        rem = [r ^ _mul(d, factor) for r, d in zip(rem, divisor)]
    return rem


def _codewords(raw: bytes, ver: int) -> list[int]:
    capacity = TOTAL[ver] - ECC[ver] * BLOCKS[ver]
    bits = "0100" + format(len(raw), "016b" if ver >= 10 else "08b") + "".join(format(b, "08b") for b in raw)
    bits += "0" * min(4, capacity * 8 - len(bits))
    bits += "0" * (-len(bits) % 8)
    data = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    pads = [0xEC, 0x11]
    while len(data) < capacity:
        data.append(pads[0])
        pads.reverse()
    count, short = BLOCKS[ver], capacity // BLOCKS[ver]
    long_from = count - capacity % count
    blocks, pos, divisor = [], 0, _divisor(ECC[ver])
    for i in range(count):
        size = short + (i >= long_from)
        chunk = data[pos:pos + size]
        pos += size
        blocks.append((chunk, _remainder(chunk, divisor)))
    out = [b[0][i] for i in range(short + 1) for b in blocks if i < len(b[0])]
    return out + [b[1][i] for i in range(ECC[ver]) for b in blocks]


MASKS = [
    lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0, lambda x, y: (x + y) % 3 == 0,
    lambda x, y: (x // 3 + y // 2) % 2 == 0, lambda x, y: x * y % 2 + x * y % 3 == 0,
    lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0, lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0,
]


def terminal(rows: list[str]) -> str:
    """Le même QR code, en caractères : une ligne de texte pour deux lignes de carrés."""
    width = len(rows[0]) + 4
    padded = ["0" * width] * 2 + [f"00{r}00" for r in rows] + ["0" * width] * (2 + len(rows) % 2)
    blocks = {"00": "█", "01": "▀", "10": "▄", "11": " "}      # « 0 » est clair
    return "\n".join("\033[40;97m" + "".join(blocks[a + b] for a, b in zip(top, low)) + "\033[0m"
                     for top, low in zip(padded[::2], padded[1::2]))


def encode(content: str, only: int | None = None) -> list[str]:
    """Renvoie les lignes du QR code sous forme de « 0 » et « 1 ». only : impose un masque (tests)."""
    raw = content.encode()
    for ver in range(1, LAST + 1):
        header = 4 + (16 if ver >= 10 else 8)
        if header + len(raw) * 8 <= (TOTAL[ver] - ECC[ver] * BLOCKS[ver]) * 8:
            break
    else:
        raise ValueError("texte trop long pour un QR code")
    size = ver * 4 + 17
    grid = [[False] * size for _ in range(size)]
    fixed = [[False] * size for _ in range(size)]

    def put(x: int, y: int, dark: bool) -> None:
        grid[y][x], fixed[y][x] = dark, True

    for i in range(size):
        put(6, i, i % 2 == 0)
        put(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                if 0 <= cx + dx < size and 0 <= cy + dy < size:
                    put(cx + dx, cy + dy, max(abs(dx), abs(dy)) not in (2, 4))
    spots = _align(ver)
    for cy in spots:
        for cx in spots:
            if (cx, cy) in ((6, 6), (6, size - 7), (size - 7, 6)):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    put(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)

    def formats(mask: int) -> None:
        data = rem = 0b01 << 3 | mask       # 01 : correction L
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (data << 10 | rem) ^ 0x5412
        bit = [bool(bits >> i & 1) for i in range(15)]
        for i in range(6):
            put(8, i, bit[i])
        put(8, 7, bit[6])
        put(8, 8, bit[7])
        put(7, 8, bit[8])
        for i in range(9, 15):
            put(14 - i, 8, bit[i])
        for i in range(8):
            put(size - 1 - i, 8, bit[i])
        for i in range(8, 15):
            put(8, size - 15 + i, bit[i])
        put(8, size - 8, True)

    formats(0)
    if ver >= 7:
        rem = ver
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        bits = ver << 12 | rem
        for i in range(18):
            a, b = size - 11 + i % 3, i // 3
            put(a, b, bool(bits >> i & 1))
            put(b, a, bool(bits >> i & 1))

    stream = "".join(format(b, "08b") for b in _codewords(raw, ver))
    pos = 0
    for right in range(size - 1, 0, -2):
        if right <= 6:
            right -= 1
        for vert in range(size):
            for x in (right, right - 1):
                y = size - 1 - vert if (right + 1) & 2 == 0 else vert
                if not fixed[y][x] and pos < len(stream):
                    grid[y][x] = stream[pos] == "1"
                    pos += 1

    def penalty(rows: list[list[bool]]) -> int:
        score = 0
        for lines in (rows, list(zip(*rows))):
            for line in lines:
                s = "".join("1" if c else "0" for c in line)
                run = 1
                for i in range(1, size + 1):
                    if i < size and s[i] == s[i - 1]:
                        run += 1
                    else:
                        score += run - 2 if run >= 5 else 0
                        run = 1
                score += 40 * sum(s.startswith(p, i) for i in range(size) for p in ("10111010000", "00001011101"))
        score += 3 * sum(rows[y][x] == rows[y][x + 1] == rows[y + 1][x] == rows[y + 1][x + 1]
                         for y in range(size - 1) for x in range(size - 1))
        dark = sum(map(sum, rows)) * 20
        return score + 10 * (abs(dark - size * size * 10) // (size * size))

    best = None
    for m, rule in enumerate(MASKS):
        if only not in (None, m):
            continue
        formats(m)
        rows = [[grid[y][x] ^ (not fixed[y][x] and rule(x, y)) for x in range(size)] for y in range(size)]
        score = penalty(rows)
        if best is None or score < best[0]:
            best = (score, rows)
    return ["".join("1" if c else "0" for c in row) for row in best[1]]
