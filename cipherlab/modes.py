"""Режими роботи (ECB, CBC, CTR) і доповнення PKCS#7.

Режими реалізовані поверх encrypt_block/decrypt_block, тому працюють з
будь-яким шифром з реєстру, зокрема з 64-бітним FEAL.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .core import BlockCipher, Trace

MODES = ("ECB", "CBC", "CTR")


def pkcs7_pad(data: bytes, block: int) -> bytes:
    n = block - len(data) % block
    return data + bytes([n]) * n


def pkcs7_unpad(data: bytes, block: int) -> bytes:
    if not data or len(data) % block:
        raise ValueError("Довжина даних не кратна розміру блоку")
    n = data[-1]
    if n < 1 or n > block or data[-n:] != bytes([n]) * n:
        raise ValueError("Некоректне доповнення PKCS#7 (неправильний ключ або IV?)")
    return data[:-n]


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _counter(nonce: bytes, i: int) -> bytes:
    """Лічильник: ціле число nonce + i за модулем 2^(8*len)."""
    size = len(nonce)
    v = (int.from_bytes(nonce, "big") + i) % (1 << (8 * size))
    return v.to_bytes(size, "big")


@dataclass
class ModeResult:
    data: bytes
    traces: dict[int, Trace] = field(default_factory=dict)
    block_inputs: list[bytes] = field(default_factory=list)


def encrypt(cipher: BlockCipher, mode: str, plaintext: bytes,
            iv: Optional[bytes] = None, trace_blocks=(0,), detailed=True) -> ModeResult:
    mode = mode.upper()
    bs = cipher.block_size
    res = ModeResult(b"")
    out = bytearray()

    def run(i: int, block: bytes) -> bytes:
        res.block_inputs.append(block)
        tr = None
        if i in trace_blocks:
            tr = Trace(detailed)
            res.traces[i] = tr
        return cipher.encrypt_block(block, tr)

    if mode == "CTR":
        _need_iv(iv, bs)
        for i in range(0, len(plaintext), bs):
            ks = run(i // bs, _counter(iv, i // bs))
            out += _xor(plaintext[i:i + bs], ks)
    elif mode in ("ECB", "CBC"):
        data = pkcs7_pad(plaintext, bs)
        prev = iv
        if mode == "CBC":
            _need_iv(iv, bs)
        for i in range(0, len(data), bs):
            block = data[i:i + bs]
            if mode == "CBC":
                block = _xor(block, prev)
            prev = run(i // bs, block)
            out += prev
    else:
        raise ValueError(f"Невідомий режим: {mode}")
    res.data = bytes(out)
    return res


def decrypt(cipher: BlockCipher, mode: str, ciphertext: bytes,
            iv: Optional[bytes] = None, trace_blocks=(0,), detailed=True) -> ModeResult:
    mode = mode.upper()
    bs = cipher.block_size
    res = ModeResult(b"")
    out = bytearray()

    def traced(i: int) -> Optional[Trace]:
        if i in trace_blocks:
            res.traces[i] = Trace(detailed)
            return res.traces[i]
        return None

    if mode == "CTR":
        _need_iv(iv, bs)
        for i in range(0, len(ciphertext), bs):
            ctr = _counter(iv, i // bs)
            res.block_inputs.append(ctr)
            ks = cipher.encrypt_block(ctr, traced(i // bs))
            out += _xor(ciphertext[i:i + bs], ks)
        res.data = bytes(out)
        return res

    if len(ciphertext) % bs:
        raise ValueError(f"Довжина шифротексту має бути кратною {bs} байтам")
    if mode == "CBC":
        _need_iv(iv, bs)
    elif mode != "ECB":
        raise ValueError(f"Невідомий режим: {mode}")
    prev = iv
    for i in range(0, len(ciphertext), bs):
        block = ciphertext[i:i + bs]
        res.block_inputs.append(block)
        p = cipher.decrypt_block(block, traced(i // bs))
        if mode == "CBC":
            p = _xor(p, prev)
            prev = block
        out += p
    res.data = pkcs7_unpad(bytes(out), bs)
    return res


def _need_iv(iv: Optional[bytes], bs: int) -> None:
    if iv is None or len(iv) != bs:
        raise ValueError(f"Для цього режиму потрібен IV/nonce довжиною {bs} байт")
