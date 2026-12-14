"""Реєстр шифрів: єдина точка створення об'єктів за ідентифікатором."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Callable

from .ciphers import AES, FEAL, SM4, Camellia, Twofish
from .core import BlockCipher


@dataclass(frozen=True)
class CipherInfo:
    id: str
    title: str
    cls: type
    key_bits: tuple[int, ...]
    block_bits: int
    structure: str
    year: int
    note: str
    options: dict = field(default_factory=dict)

    def create(self, key: bytes, **opts) -> BlockCipher:
        if self.cls is FEAL:
            return FEAL(key, int(opts.get("rounds", 8)))
        return self.cls(key)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "key_bits": list(self.key_bits),
            "block_bits": self.block_bits,
            "structure": self.structure,
            "year": self.year,
            "note": self.note,
            "options": self.options,
        }


CIPHERS: dict[str, CipherInfo] = {
    c.id: c for c in (
        CipherInfo("aes", "AES", AES, (128, 192, 256), 128, "SP-мережа", 1998,
                   "Rijndael, FIPS 197; 10/12/14 раундів"),
        CipherInfo("twofish", "Twofish", Twofish, (128, 192, 256), 128,
                   "Мережа Фейстеля", 1998,
                   "Фіналіст AES; ключезалежні S-блоки, MDS, PHT; 16 раундів"),
        CipherInfo("camellia", "Camellia", Camellia, (128, 192, 256), 128,
                   "Мережа Фейстеля + FL", 2000,
                   "RFC 3713, ISO/IEC 18033-3; 18/24 раунди"),
        CipherInfo("sm4", "SM4", SM4, (128,), 128,
                   "Незбалансована мережа Фейстеля", 2006,
                   "GB/T 32907-2016; 32 раунди"),
        CipherInfo("feal", "FEAL", FEAL, (64, 128), 64, "Мережа Фейстеля", 1987,
                   "Історичний шифр; вразливий до диференціального аналізу",
                   {"rounds": [4, 8, 16, 32]}),
    )
}


def get(cipher_id: str) -> CipherInfo:
    try:
        return CIPHERS[cipher_id.lower()]
    except KeyError:
        raise ValueError(f"Невідомий шифр: {cipher_id}") from None


def key_from_passphrase(passphrase: str, key_bits: int) -> bytes:
    """Ключ із парольної фрази через PBKDF2-HMAC-SHA256.

    Сіль фіксована, щоб одна й та сама фраза давала той самий ключ у
    демонстрації. Для реальної системи сіль має бути випадковою.
    """
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"),
                               b"cipherlab-demo-salt", 100_000, key_bits // 8)
