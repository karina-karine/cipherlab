"""FEAL-N та FEAL-NX (Shimizu, Miyaguchi, 1987-1990).

Додано до набору як історичний шифр для порівняння: функція раунду
f має диференціал з ймовірністю 1, через що FEAL-4 і FEAL-8 ламаються
диференціальним і лінійним криптоаналізом за малої кількості текстів.
Для реального захисту даних шифр не придатний.

Блок 64 біти. Ключ 64 біти (FEAL-N) або 128 біт (FEAL-NX).
Кількість раундів N парна, за замовчуванням 8.
"""

from __future__ import annotations

from typing import Optional

from ..core import BlockCipher, Trace


def _rot2(x: int) -> int:
    return ((x << 2) | (x >> 6)) & 0xFF


def _s0(a: int, b: int) -> int:
    return _rot2((a + b) & 0xFF)


def _s1(a: int, b: int) -> int:
    return _rot2((a + b + 1) & 0xFF)


def f(a: bytes, b: bytes) -> bytes:
    """Функція раунду: 32-бітний вхід a, 16-бітний підключ b."""
    f1 = a[1] ^ b[0] ^ a[0]
    f2 = a[2] ^ b[1] ^ a[3]
    f1 = _s1(f1, f2)
    f2 = _s0(f2, f1)
    f0 = _s0(a[0], f1)
    f3 = _s1(a[3], f2)
    return bytes((f0, f1, f2, f3))


def fk(a: bytes, b: bytes) -> bytes:
    """Функція розгортання ключа."""
    k1 = a[1] ^ a[0]
    k2 = a[2] ^ a[3]
    k1 = _s1(k1, k2 ^ b[0])
    k2 = _s0(k2, k1 ^ b[1])
    k0 = _s0(a[0], k1 ^ b[2])
    k3 = _s1(a[3], k2 ^ b[3])
    return bytes((k0, k1, k2, k3))


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


class FEAL(BlockCipher):
    name = "FEAL"
    block_size = 8
    key_sizes = (8, 16)
    description = "Мережа Фейстеля, 64-бітний блок; навчальний приклад слабкого шифру"

    def __init__(self, key: bytes, n_rounds: int = 8):
        super().__init__(key)
        if n_rounds < 4 or n_rounds % 2:
            raise ValueError("FEAL: кількість раундів має бути парною і не меншою за 4")
        self.n = n_rounds
        self.subkeys = self._schedule()

    @property
    def rounds(self) -> int:
        return self.n

    @property
    def variant(self) -> str:
        return f"FEAL-{self.n}" + ("X" if len(self.key) == 16 else "")

    def _schedule(self) -> list[bytes]:
        kl = self.key[:8]
        kr = self.key[8:] if len(self.key) == 16 else bytes(8)
        kr1, kr2 = kr[:4], kr[4:]
        a, b, d = kl[:4], kl[4:], bytes(4)
        keys: list[bytes] = []
        for r in range(1, self.n // 2 + 5):
            q = (_xor(kr1, kr2), kr1, kr2)[(r - 1) % 3]
            br = fk(a, _xor(_xor(b, d), q))
            keys += [br[:2], br[2:]]
            d, a, b = a, b, br
        return keys  # K0 ... K(N+7), по 16 біт

    def _whitening(self, start: int) -> bytes:
        return b"".join(self.subkeys[start:start + 4])

    def encrypt_block(self, block: bytes, trace: Optional[Trace] = None) -> bytes:
        self._check_block(block)
        t, n, k = trace, self.n, self.subkeys
        if t:
            t.add("Відкритий блок", block, "step", 0)
        x = _xor(block, self._whitening(n))
        left, right = x[:4], _xor(x[4:], x[:4])
        if t:
            t.add("Відбілювання і R0 ^= L0", left + right, "input", 0)
        for r in range(n):
            fr = f(right, k[r])
            if t:
                t.add(f"f(R{r}, K{r})", fr, "step", r + 1)
            left, right = right, _xor(left, fr)
            if t:
                t.add(f"Раунд {r + 1}", left + right, "round", r + 1)
        # Після останнього раунду половини міняються місцями
        out = right + _xor(left, right)
        out = _xor(out, self._whitening(n + 4))
        if t:
            t.add("Шифроблок", out, "output", n)
        return out

    def decrypt_block(self, block: bytes, trace: Optional[Trace] = None) -> bytes:
        self._check_block(block)
        t, n, k = trace, self.n, self.subkeys
        if t:
            t.add("Шифроблок", block, "step", 0)
        x = _xor(block, self._whitening(n + 4))
        right, left = x[:4], _xor(x[4:], x[:4])
        if t:
            t.add("Зняття відбілювання", left + right, "input", 0)
        for i, r in enumerate(range(n - 1, -1, -1), start=1):
            left, right = _xor(right, f(left, k[r])), left
            if t:
                t.add(f"Раунд {i}", left + right, "round", i)
        out = _xor(left + _xor(right, left), self._whitening(n))
        if t:
            t.add("Відкритий блок", out, "output", n)
        return out
