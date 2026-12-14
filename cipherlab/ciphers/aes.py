"""AES (FIPS 197) з ключами 128/192/256 біт.

S-блок не зашитий таблицею, а будується при імпорті: обернений елемент
у GF(2^8) за модулем x^8 + x^4 + x^3 + x + 1 плюс афінне перетворення.
Так менше шансів на помилку в набраній вручну таблиці.
"""

from __future__ import annotations

from typing import Optional

from ..core import BlockCipher, Trace


def _xtime(a: int) -> int:
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def gmul(a: int, b: int) -> int:
    """Множення у полі GF(2^8) з поліномом AES."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _build_sbox() -> tuple[list[int], list[int]]:
    inv = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if gmul(x, y) == 1:
                inv[x] = y
                break
    sbox = [0] * 256
    for x in range(256):
        b = inv[x]
        s = b
        for i in range(1, 5):
            s ^= ((b << i) | (b >> (8 - i))) & 0xFF
        sbox[x] = s ^ 0x63
    inv_sbox = [0] * 256
    for i, v in enumerate(sbox):
        inv_sbox[v] = i
    return sbox, inv_sbox


SBOX, INV_SBOX = _build_sbox()

# Таблиці множення для MixColumns, щоб не рахувати gmul у циклі.
_MUL = {c: [gmul(x, c) for x in range(256)] for c in (2, 3, 9, 11, 13, 14)}

_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _sub_bytes(s: list[int], box: list[int]) -> list[int]:
    return [box[b] for b in s]


# Стан зберігається по стовпцях, як у стандарті: s[r + 4c].
def _shift_rows(s: list[int]) -> list[int]:
    return [s[(r + 4 * (c + r)) % 16] for c in range(4) for r in range(4)]


def _inv_shift_rows(s: list[int]) -> list[int]:
    return [s[(r + 4 * (c - r)) % 16] for c in range(4) for r in range(4)]


def _mix_columns(s: list[int]) -> list[int]:
    m2, m3 = _MUL[2], _MUL[3]
    out = []
    for c in range(4):
        a0, a1, a2, a3 = s[4 * c:4 * c + 4]
        out += [
            m2[a0] ^ m3[a1] ^ a2 ^ a3,
            a0 ^ m2[a1] ^ m3[a2] ^ a3,
            a0 ^ a1 ^ m2[a2] ^ m3[a3],
            m3[a0] ^ a1 ^ a2 ^ m2[a3],
        ]
    return out


def _inv_mix_columns(s: list[int]) -> list[int]:
    m9, m11, m13, m14 = _MUL[9], _MUL[11], _MUL[13], _MUL[14]
    out = []
    for c in range(4):
        a0, a1, a2, a3 = s[4 * c:4 * c + 4]
        out += [
            m14[a0] ^ m11[a1] ^ m13[a2] ^ m9[a3],
            m9[a0] ^ m14[a1] ^ m11[a2] ^ m13[a3],
            m13[a0] ^ m9[a1] ^ m14[a2] ^ m11[a3],
            m11[a0] ^ m13[a1] ^ m9[a2] ^ m14[a3],
        ]
    return out


def _add(s: list[int], k: list[int]) -> list[int]:
    return [a ^ b for a, b in zip(s, k)]


class AES(BlockCipher):
    name = "AES"
    block_size = 16
    key_sizes = (16, 24, 32)
    description = "Rijndael, SP-мережа, стандарт FIPS 197"

    def __init__(self, key: bytes):
        super().__init__(key)
        self.nk = len(key) // 4
        self.nr = self.nk + 6
        self.round_keys = self._expand_key()

    @property
    def rounds(self) -> int:
        return self.nr

    def _expand_key(self) -> list[list[int]]:
        nk, nr = self.nk, self.nr
        w = [list(self.key[4 * i:4 * i + 4]) for i in range(nk)]
        for i in range(nk, 4 * (nr + 1)):
            t = list(w[i - 1])
            if i % nk == 0:
                t = t[1:] + t[:1]
                t = [SBOX[b] for b in t]
                t[0] ^= _RCON[i // nk - 1]
            elif nk > 6 and i % nk == 4:
                t = [SBOX[b] for b in t]
            w.append([a ^ b for a, b in zip(w[i - nk], t)])
        return [sum(w[4 * r:4 * r + 4], []) for r in range(nr + 1)]

    def encrypt_block(self, block: bytes, trace: Optional[Trace] = None) -> bytes:
        self._check_block(block)
        t = trace
        s = _add(list(block), self.round_keys[0])
        if t:
            t.add("Відкритий блок", block, "step", 0)
            t.add("AddRoundKey (k0)", bytes(s), "input", 0)
        for r in range(1, self.nr + 1):
            s = _sub_bytes(s, SBOX)
            if t:
                t.add("SubBytes", bytes(s), "step", r)
            s = _shift_rows(s)
            if t:
                t.add("ShiftRows", bytes(s), "step", r)
            if r != self.nr:
                s = _mix_columns(s)
                if t:
                    t.add("MixColumns", bytes(s), "step", r)
            s = _add(s, self.round_keys[r])
            if t:
                t.add(f"Раунд {r}", bytes(s), "round", r,
                      note=f"після AddRoundKey (k{r})")
        out = bytes(s)
        if t:
            t.add("Шифроблок", out, "output", self.nr)
        return out

    def decrypt_block(self, block: bytes, trace: Optional[Trace] = None) -> bytes:
        self._check_block(block)
        t = trace
        s = _add(list(block), self.round_keys[self.nr])
        if t:
            t.add("Шифроблок", block, "step", 0)
            t.add(f"AddRoundKey (k{self.nr})", bytes(s), "input", 0)
        for i, r in enumerate(range(self.nr - 1, -1, -1), start=1):
            s = _inv_shift_rows(s)
            s = _sub_bytes(s, INV_SBOX)
            if t:
                t.add("InvShiftRows + InvSubBytes", bytes(s), "step", i)
            s = _add(s, self.round_keys[r])
            if r:
                s = _inv_mix_columns(s)
            if t:
                t.add(f"Раунд {i}", bytes(s), "round", i)
        out = bytes(s)
        if t:
            t.add("Відкритий блок", out, "output", self.nr)
        return out
