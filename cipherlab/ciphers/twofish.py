"""Twofish (Schneier et al., 1998), фіналіст конкурсу AES.

16 раундів мережі Фейстеля зі S-блоками, що залежать від ключа,
MDS-матрицею 4x4 та псевдоперетворенням Адамара (PHT).
Слова в стані зберігаються у порядку little-endian, як у специфікації.
"""

from __future__ import annotations

from typing import Optional

from ..core import BlockCipher, Trace, rol32, ror32

_Q_TABLES = (
    (  # q0
        (0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC, 0xA, 0x4),
        (0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0, 0x9, 0xD),
        (0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4, 0x7, 0x1),
        (0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5, 0xC, 0xA),
    ),
    (  # q1
        (0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA, 0xC, 0x5),
        (0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9, 0x0, 0x8),
        (0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB, 0x3, 0xF),
        (0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0, 0x8, 0xA),
    ),
)


def _ror4(x: int, n: int) -> int:
    return ((x >> n) | (x << (4 - n))) & 0xF


def _make_q(t) -> list[int]:
    out = []
    for x in range(256):
        a, b = x >> 4, x & 0xF
        a, b = a ^ b, (a ^ _ror4(b, 1) ^ (8 * a)) & 0xF
        a, b = t[0][a], t[1][b]
        a, b = a ^ b, (a ^ _ror4(b, 1) ^ (8 * a)) & 0xF
        a, b = t[2][a], t[3][b]
        out.append(16 * b + a)
    return out


Q0, Q1 = _make_q(_Q_TABLES[0]), _make_q(_Q_TABLES[1])


def _gf_mul(a: int, b: int, poly: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return r


MDS = ((0x01, 0xEF, 0x5B, 0x5B),
       (0x5B, 0xEF, 0xEF, 0x01),
       (0xEF, 0x5B, 0x01, 0xEF),
       (0xEF, 0x01, 0xEF, 0x5B))

RS = ((0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E),
      (0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5),
      (0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19),
      (0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03))

# Попередньо пораховані добутки на коефіцієнти MDS (поліном 0x169)
_MDS_MUL = {c: [_gf_mul(x, c, 0x169) for x in range(256)] for c in (0x01, 0x5B, 0xEF)}


def _mds(y: list[int]) -> int:
    z = 0
    for i, row in enumerate(MDS):
        v = 0
        for j in range(4):
            v ^= _MDS_MUL[row[j]][y[j]]
        z |= v << (8 * i)
    return z


def _bytes_le(x: int) -> list[int]:
    return [(x >> (8 * i)) & 0xFF for i in range(4)]


def h(x: int, keys: list[int]) -> int:
    """Функція h зі специфікації; keys = (L0, ..., L(k-1))."""
    y = _bytes_le(x)
    k = len(keys)
    if k == 4:
        l3 = _bytes_le(keys[3])
        y = [Q1[y[0]] ^ l3[0], Q0[y[1]] ^ l3[1], Q0[y[2]] ^ l3[2], Q1[y[3]] ^ l3[3]]
    if k >= 3:
        l2 = _bytes_le(keys[2])
        y = [Q1[y[0]] ^ l2[0], Q1[y[1]] ^ l2[1], Q0[y[2]] ^ l2[2], Q0[y[3]] ^ l2[3]]
    l1, l0 = _bytes_le(keys[1]), _bytes_le(keys[0])
    y = [
        Q1[Q0[Q0[y[0]] ^ l1[0]] ^ l0[0]],
        Q0[Q0[Q1[y[1]] ^ l1[1]] ^ l0[1]],
        Q1[Q1[Q0[y[2]] ^ l1[2]] ^ l0[2]],
        Q0[Q1[Q1[y[3]] ^ l1[3]] ^ l0[3]],
    ]
    return _mds(y)


def _words(b: bytes) -> list[int]:
    return [int.from_bytes(b[4 * i:4 * i + 4], "little") for i in range(len(b) // 4)]


def _pack(words) -> bytes:
    return b"".join(w.to_bytes(4, "little") for w in words)


class Twofish(BlockCipher):
    name = "Twofish"
    block_size = 16
    key_sizes = (16, 24, 32)
    description = "Мережа Фейстеля з ключезалежними S-блоками, фіналіст AES"

    def __init__(self, key: bytes):
        super().__init__(key)
        self.k = len(key) // 8
        self.K, self.S = self._schedule()
        # g(X) = h(X, S); кешуємо побайтові таблиці для швидкості
        self._sbox_tables = self._build_g_tables()

    @property
    def rounds(self) -> int:
        return 16

    def _schedule(self):
        m = self.key
        mw = _words(m)
        me, mo = mw[0::2], mw[1::2]
        s = []
        for i in range(self.k):
            chunk = m[8 * i:8 * i + 8]
            word = 0
            for r, row in enumerate(RS):
                v = 0
                for j in range(8):
                    v ^= _gf_mul(row[j], chunk[j], 0x14D)
                word |= v << (8 * r)
            s.append(word)
        s = s[::-1]  # S = (S(k-1), ..., S0)
        rho = 0x01010101
        keys = []
        for i in range(20):
            a = h(2 * i * rho & 0xFFFFFFFF, me)
            b = rol32(h((2 * i + 1) * rho & 0xFFFFFFFF, mo), 8)
            keys.append((a + b) & 0xFFFFFFFF)
            keys.append(rol32((a + 2 * b) & 0xFFFFFFFF, 9))
        return keys, s

    def _build_g_tables(self):
        # Кожен байт входу g проходить власний ключезалежний S-блок, а MDS
        # лінійна, тому g розкладається на XOR чотирьох таблиць по 256 слів.
        sb = [[0] * 256 for _ in range(4)]
        k = self.k
        L = [_bytes_le(w) for w in self.S]
        for x in range(256):
            y = [x, x, x, x]
            if k == 4:
                y = [Q1[y[0]] ^ L[3][0], Q0[y[1]] ^ L[3][1], Q0[y[2]] ^ L[3][2], Q1[y[3]] ^ L[3][3]]
            if k >= 3:
                y = [Q1[y[0]] ^ L[2][0], Q1[y[1]] ^ L[2][1], Q0[y[2]] ^ L[2][2], Q0[y[3]] ^ L[2][3]]
            y = [
                Q1[Q0[Q0[y[0]] ^ L[1][0]] ^ L[0][0]],
                Q0[Q0[Q1[y[1]] ^ L[1][1]] ^ L[0][1]],
                Q1[Q1[Q0[y[2]] ^ L[1][2]] ^ L[0][2]],
                Q0[Q1[Q1[y[3]] ^ L[1][3]] ^ L[0][3]],
            ]
            for j in range(4):
                v = [0, 0, 0, 0]
                v[j] = y[j]
                sb[j][x] = _mds(v)
        return sb

    def g(self, x: int) -> int:
        t = self._sbox_tables
        return (t[0][x & 0xFF] ^ t[1][(x >> 8) & 0xFF]
                ^ t[2][(x >> 16) & 0xFF] ^ t[3][x >> 24])

    def _f(self, r0: int, r1: int, r: int) -> tuple[int, int]:
        t0 = self.g(r0)
        t1 = self.g(rol32(r1, 8))
        f0 = (t0 + t1 + self.K[2 * r + 8]) & 0xFFFFFFFF
        f1 = (t0 + 2 * t1 + self.K[2 * r + 9]) & 0xFFFFFFFF
        return f0, f1

    def encrypt_block(self, block: bytes, trace: Optional[Trace] = None) -> bytes:
        self._check_block(block)
        K = self.K
        if trace:
            trace.add("Відкритий блок", block, "step", 0)
        r = [w ^ K[i] for i, w in enumerate(_words(block))]
        if trace:
            trace.add("Вхідне відбілювання (K0..K3)", _pack(r), "input", 0)
        for rnd in range(16):
            f0, f1 = self._f(r[0], r[1], rnd)
            if trace:
                trace.add(f"F: (F0, F1)", _pack([f0, f1]), "step", rnd + 1, note="після PHT")
            r = [ror32(r[2] ^ f0, 1), rol32(r[3], 1) ^ f1, r[0], r[1]]
            if trace:
                trace.add(f"Раунд {rnd + 1}", _pack(r), "round", rnd + 1)
        out = _pack([r[(i + 2) % 4] ^ K[i + 4] for i in range(4)])
        if trace:
            trace.add("Шифроблок", out, "output", 16, note="обмін половин і вихідне відбілювання")
        return out

    def decrypt_block(self, block: bytes, trace: Optional[Trace] = None) -> bytes:
        self._check_block(block)
        K = self.K
        if trace:
            trace.add("Шифроблок", block, "step", 0)
        c = _words(block)
        r = [0] * 4
        for i in range(4):
            r[(i + 2) % 4] = c[i] ^ K[i + 4]
        if trace:
            trace.add("Зняття вихідного відбілювання", _pack(r), "input", 0)
        for i, rnd in enumerate(range(15, -1, -1), start=1):
            # обернений крок: r = [r0', r1', r2', r3'] -> попередній стан
            p0, p1 = r[2], r[3]
            f0, f1 = self._f(p0, p1, rnd)
            p2 = rol32(r[0], 1) ^ f0
            p3 = ror32(r[1] ^ f1, 1)
            r = [p0, p1, p2, p3]
            if trace:
                trace.add(f"Раунд {i}", _pack(r), "round", i)
        out = _pack([w ^ K[i] for i, w in enumerate(r)])
        if trace:
            trace.add("Відкритий блок", out, "output", 16)
        return out
