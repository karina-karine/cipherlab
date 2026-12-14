"""Подання байтів: hex, Base64, двійковий рядок."""

from __future__ import annotations

import base64
import binascii
import re

FORMATS = ("hex", "base64", "bin")


def to_bin(data: bytes, sep: str = " ") -> str:
    return sep.join(f"{b:08b}" for b in data)


def from_bin(text: str) -> bytes:
    bits = re.sub(r"[\s_]", "", text)
    if not bits or set(bits) - {"0", "1"}:
        raise ValueError("Двійковий рядок має містити лише 0 і 1")
    if len(bits) % 8:
        raise ValueError("Кількість бітів має бути кратною 8")
    return int(bits, 2).to_bytes(len(bits) // 8, "big")


def encode(data: bytes, fmt: str) -> str:
    if fmt == "hex":
        return data.hex()
    if fmt == "base64":
        return base64.b64encode(data).decode("ascii")
    if fmt == "bin":
        return to_bin(data)
    raise ValueError(f"Невідомий формат: {fmt}")


def decode(text: str, fmt: str) -> bytes:
    text = text.strip()
    try:
        if fmt == "hex":
            return bytes.fromhex(re.sub(r"\s", "", text))
        if fmt == "base64":
            return base64.b64decode(re.sub(r"\s", "", text), validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError(f"Не вдалося розібрати {fmt}: {exc}") from None
    if fmt == "bin":
        return from_bin(text)
    raise ValueError(f"Невідомий формат: {fmt}")


def all_formats(data: bytes) -> dict[str, str]:
    return {f: encode(data, f) for f in FORMATS}


def hamming(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))
