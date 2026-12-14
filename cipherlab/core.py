"""Базові типи: абстрактний блоковий шифр і журнал проміжних станів."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Optional


@dataclass
class TraceStep:
    """Один запис у журналі шифрування.

    kind:
      * "input"  - вхідний блок (після початкового відбілювання, якщо воно є);
      * "round"  - стан після завершення раунду;
      * "step"   - проміжна операція всередині раунду (SubBytes, FL тощо);
      * "output" - фінальний шифроблок.
    """

    label: str
    state: bytes
    kind: str = "step"
    round: Optional[int] = None
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "label": self.label,
            "kind": self.kind,
            "round": self.round,
            "note": self.note,
            "hex": self.state.hex(),
        }


class Trace:
    """Накопичувач станів. Якщо detailed=False, внутрішні кроки не пишуться."""

    def __init__(self, detailed: bool = True):
        self.detailed = detailed
        self.steps: list[TraceStep] = []

    def add(self, label: str, state: bytes, kind: str = "step",
            round: Optional[int] = None, note: str = "") -> None:
        if kind == "step" and not self.detailed:
            return
        self.steps.append(TraceStep(label, bytes(state), kind, round, note))

    def rounds(self) -> list[TraceStep]:
        """Лише стани після раундів (без внутрішніх кроків)."""
        return [s for s in self.steps if s.kind == "round"]

    def __iter__(self):
        return iter(self.steps)

    def __len__(self):
        return len(self.steps)

    def __bool__(self):
        # Порожній журнал теж має бути «істинним» у перевірках `if trace:`
        return True


class BlockCipher:
    """Спільний інтерфейс для всіх реалізованих шифрів."""

    name: ClassVar[str] = ""
    block_size: ClassVar[int] = 16          # у байтах
    key_sizes: ClassVar[tuple[int, ...]] = (16,)
    description: ClassVar[str] = ""

    def __init__(self, key: bytes):
        if len(key) not in self.key_sizes:
            sizes = ", ".join(str(k * 8) for k in self.key_sizes)
            raise ValueError(f"{self.name}: довжина ключа має бути {sizes} біт")
        self.key = bytes(key)

    @property
    def rounds(self) -> int:
        raise NotImplementedError

    def encrypt_block(self, block: bytes, trace: Optional[Trace] = None) -> bytes:
        raise NotImplementedError

    def decrypt_block(self, block: bytes, trace: Optional[Trace] = None) -> bytes:
        raise NotImplementedError

    def _check_block(self, block: bytes) -> None:
        if len(block) != self.block_size:
            raise ValueError(f"{self.name}: блок має містити {self.block_size} байт")


def rol32(x: int, n: int) -> int:
    n &= 31
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def ror32(x: int, n: int) -> int:
    n &= 31
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF
