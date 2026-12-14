"""Camellia (Mitsubishi Electric, NTT; RFC 3713).

Мережа Фейстеля на 18 (ключ 128 біт) або 24 раунди (192/256 біт).
Кожні шість раундів вставлено шар FL/FL^-1, який порушує регулярність
структури і ускладнює частину атак.
"""

from __future__ import annotations

from typing import Optional

from ..core import BlockCipher, Trace

M64 = (1 << 64) - 1
M128 = (1 << 128) - 1

SIGMA = (
    0xA09E667F3BCC908B, 0xB67AE8584CAA73B2, 0xC6EF372FE94F82BE,
    0x54FF53A5F1D36F1C, 0x10E527FADE682D1D, 0xB05688C2B3E6C1FD,
)

SBOX1 = bytes((
    112, 130, 44, 236, 179, 39, 192, 229, 228, 133, 87, 53, 234, 12, 174, 65,
    35, 239, 107, 147, 69, 25, 165, 33, 237, 14, 79, 78, 29, 101, 146, 189,
    134, 184, 175, 143, 124, 235, 31, 206, 62, 48, 220, 95, 94, 197, 11, 26,
    166, 225, 57, 202, 213, 71, 93, 61, 217, 1, 90, 214, 81, 86, 108, 77,
    139, 13, 154, 102, 251, 204, 176, 45, 116, 18, 43, 32, 240, 177, 132, 153,
    223, 76, 203, 194, 52, 126, 118, 5, 109, 183, 169, 49, 209, 23, 4, 215,
    20, 88, 58, 97, 222, 27, 17, 28, 50, 15, 156, 22, 83, 24, 242, 34,
    254, 68, 207, 178, 195, 181, 122, 145, 36, 8, 232, 168, 96, 252, 105, 80,
    170, 208, 160, 125, 161, 137, 98, 151, 84, 91, 30, 149, 224, 255, 100, 210,
    16, 196, 0, 72, 163, 247, 117, 219, 138, 3, 230, 218, 9, 63, 221, 148,
    135, 92, 131, 2, 205, 74, 144, 51, 115, 103, 246, 243, 157, 127, 191, 226,
    82, 155, 216, 38, 200, 55, 198, 59, 129, 150, 111, 75, 19, 190, 99, 46,
    233, 121, 167, 140, 159, 110, 188, 142, 41, 245, 249, 182, 47, 253, 180, 89,
    120, 152, 6, 106, 231, 70, 113, 186, 212, 37, 171, 66, 136, 162, 141, 250,
    114, 7, 185, 85, 248, 238, 172, 10, 54, 73, 42, 104, 60, 56, 241, 164,
    64, 40, 211, 123, 187, 201, 67, 193, 21, 227, 173, 244, 119, 199, 128, 158,
))


def _rol8(x: int, n: int) -> int:
    return ((x << n) | (x >> (8 - n))) & 0xFF


SBOX2 = bytes(_rol8(v, 1) for v in SBOX1)
SBOX3 = bytes(_rol8(v, 7) for v in SBOX1)
SBOX4 = bytes(SBOX1[_rol8(x, 1)] for x in range(256))


def _rol32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _rol128(x: int, n: int) -> int:
    n %= 128
    return ((x << n) | (x >> (128 - n))) & M128


def F(x: int, k: int) -> int:
    x ^= k
    t = [(x >> (56 - 8 * i)) & 0xFF for i in range(8)]
    t1, t2, t3, t4 = SBOX1[t[0]], SBOX2[t[1]], SBOX3[t[2]], SBOX4[t[3]]
    t5, t6, t7, t8 = SBOX2[t[4]], SBOX3[t[5]], SBOX4[t[6]], SBOX1[t[7]]
    y = (
        t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8,
        t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8,
        t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8,
        t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7,
        t1 ^ t2 ^ t6 ^ t7 ^ t8,
        t2 ^ t3 ^ t5 ^ t7 ^ t8,
        t3 ^ t4 ^ t5 ^ t6 ^ t8,
        t1 ^ t4 ^ t5 ^ t6 ^ t7,
    )
    out = 0
    for b in y:
        out = (out << 8) | b
    return out


def FL(x: int, k: int) -> int:
    x1, x2 = x >> 32, x & 0xFFFFFFFF
    k1, k2 = k >> 32, k & 0xFFFFFFFF
    x2 ^= _rol32(x1 & k1, 1)
    x1 ^= x2 | k2
    return (x1 << 32) | x2


def FLINV(y: int, k: int) -> int:
    y1, y2 = y >> 32, y & 0xFFFFFFFF
    k1, k2 = k >> 32, k & 0xFFFFFFFF
    y1 ^= y2 | k2
    y2 ^= _rol32(y1 & k1, 1)
    return (y1 << 32) | y2


def _split(x: int, n: int) -> tuple[int, int]:
    r = _rol128(x, n)
    return r >> 64, r & M64


class Camellia(BlockCipher):
    name = "Camellia"
    block_size = 16
    key_sizes = (16, 24, 32)
    description = "Мережа Фейстеля з шарами FL/FL^-1, стандарт ISO/IEC 18033-3 і RFC 3713"

    def __init__(self, key: bytes):
        super().__init__(key)
        self.kw, self.k, self.ke = self._schedule()

    @property
    def rounds(self) -> int:
        return len(self.k)

    def _schedule(self):
        key = int.from_bytes(self.key, "big")
        if len(self.key) == 16:
            kl, kr = key, 0
        elif len(self.key) == 24:
            kl = key >> 64
            r = key & M64
            kr = (r << 64) | (~r & M64)
        else:
            kl, kr = key >> 128, key & M128

        d1 = (kl ^ kr) >> 64
        d2 = (kl ^ kr) & M64
        d2 ^= F(d1, SIGMA[0])
        d1 ^= F(d2, SIGMA[1])
        d1 ^= kl >> 64
        d2 ^= kl & M64
        d2 ^= F(d1, SIGMA[2])
        d1 ^= F(d2, SIGMA[3])
        ka = (d1 << 64) | d2

        if len(self.key) == 16:
            kw = [*_split(kl, 0), *_split(ka, 111)]
            k = [*_split(ka, 0), *_split(kl, 15), *_split(ka, 15),
                 *_split(kl, 45), _split(ka, 45)[0], _split(kl, 60)[1],
                 *_split(ka, 60), *_split(kl, 94), *_split(ka, 94),
                 *_split(kl, 111)]
            ke = [*_split(ka, 30), *_split(kl, 77)]
            return kw, k, ke

        d1 = (ka ^ kr) >> 64
        d2 = (ka ^ kr) & M64
        d2 ^= F(d1, SIGMA[4])
        d1 ^= F(d2, SIGMA[5])
        kb = (d1 << 64) | d2

        kw = [*_split(kl, 0), *_split(kb, 111)]
        k = [*_split(kb, 0), *_split(kr, 15), *_split(ka, 15),
             *_split(kb, 30), *_split(kl, 45), *_split(ka, 45),
             *_split(kr, 60), *_split(kb, 60), *_split(kl, 77),
             *_split(kr, 94), *_split(ka, 94), *_split(kl, 111)]
        ke = [*_split(kr, 30), *_split(kl, 60), *_split(ka, 77)]
        return kw, k, ke

    def _crypt(self, block: bytes, kw, k, ke, trace: Optional[Trace],
               first: str, last: str) -> bytes:
        self._check_block(block)
        m = int.from_bytes(block, "big")
        if trace:
            trace.add(first, block, "step", 0)
        d1 = (m >> 64) ^ kw[0]
        d2 = (m & M64) ^ kw[1]

        def state() -> bytes:
            return ((d1 << 64) | d2).to_bytes(16, "big")

        if trace:
            trace.add("Відбілювання kw1, kw2", state(), "input", 0)
        for i in range(0, len(k), 2):
            rnd = i + 1
            if i and i % 6 == 0:  # шар FL після кожних шести раундів
                j = 2 * (i // 6 - 1)
                d1 = FL(d1, ke[j])
                d2 = FLINV(d2, ke[j + 1])
                if trace:
                    trace.add("FL / FL^-1", state(), "step", rnd)
            d2 ^= F(d1, k[i])
            if trace:
                trace.add(f"Раунд {rnd}", state(), "round", rnd)
            d1 ^= F(d2, k[i + 1])
            if trace:
                trace.add(f"Раунд {rnd + 1}", state(), "round", rnd + 1)
        d2 ^= kw[2]
        d1 ^= kw[3]
        out = ((d2 << 64) | d1).to_bytes(16, "big")
        if trace:
            trace.add(last, out, "output", len(k), note="обмін половин і kw3, kw4")
        return out

    def encrypt_block(self, block: bytes, trace: Optional[Trace] = None) -> bytes:
        return self._crypt(block, self.kw, self.k, self.ke, trace,
                           "Відкритий блок", "Шифроблок")

    def decrypt_block(self, block: bytes, trace: Optional[Trace] = None) -> bytes:
        kw = [self.kw[2], self.kw[3], self.kw[0], self.kw[1]]
        return self._crypt(block, kw, self.k[::-1], self.ke[::-1], trace,
                           "Шифроблок", "Відкритий блок")
