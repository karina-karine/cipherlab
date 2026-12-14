"""SM4 (GB/T 32907-2016, ISO/IEC 18033-3:2010/Amd 1:2021).

Незбалансована мережа Фейстеля на чотирьох 32-бітних словах, 32 раунди,
ключ і блок по 128 біт. Розгортання ключа використовує ту саму
нелінійну частину (S-блок), але іншу лінійну функцію.
"""

from __future__ import annotations

from typing import Optional

from ..core import BlockCipher, Trace, rol32

SBOX = bytes.fromhex(
    "d690e9fecce13db716b614c228fb2c05"
    "2b679a762abe04c3aa44132649860699"
    "9c4250f491ef987a33540b43edcfac62"
    "e4b31ca9c908e89580df94fa758f3fa6"
    "4707a7fcf37317ba83593c19e6854fa8"
    "686b81b27164da8bf8eb0f4b70569d35"
    "1e240e5e6358d1a225227c3b01217887"
    "d40046579fd327524c3602e7a0c4c89e"
    "eabf8ad240c738b5a3f7f2cef96115a1"
    "e0ae5da49b341a55ad933230f58cb1e3"
    "1df6e22e8266ca60c02923ab0d534e6f"
    "d5db3745defd8e2f03ff6a726d6c5b51"
    "8d1baf92bbddbc7f11d95c411f105ad8"
    "0ac13188a5cd7bbd2d74d012b8e5b4b0"
    "8969974a0c96777e65b9f109c56ec684"
    "18f07dec3adc4d2079ee5f3ed7cb3948"
)

FK = (0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC)
CK = tuple(
    int.from_bytes(bytes(((4 * i + j) * 7) & 0xFF for j in range(4)), "big")
    for i in range(32)
)


def _tau(x: int) -> int:
    b = x.to_bytes(4, "big")
    return int.from_bytes(bytes(SBOX[v] for v in b), "big")


def _t(x: int) -> int:
    b = _tau(x)
    return b ^ rol32(b, 2) ^ rol32(b, 10) ^ rol32(b, 18) ^ rol32(b, 24)


def _t_key(x: int) -> int:
    b = _tau(x)
    return b ^ rol32(b, 13) ^ rol32(b, 23)


def _pack(words) -> bytes:
    return b"".join(w.to_bytes(4, "big") for w in words)


class SM4(BlockCipher):
    name = "SM4"
    block_size = 16
    key_sizes = (16,)
    description = "Незбалансована мережа Фейстеля, 32 раунди, китайський стандарт"

    def __init__(self, key: bytes):
        super().__init__(key)
        self.rk = self._schedule()

    @property
    def rounds(self) -> int:
        return 32

    def _schedule(self) -> list[int]:
        k = [int.from_bytes(self.key[4 * i:4 * i + 4], "big") ^ FK[i] for i in range(4)]
        rk = []
        for i in range(32):
            nk = k[i] ^ _t_key(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ CK[i])
            k.append(nk)
            rk.append(nk)
        return rk

    def _crypt(self, block: bytes, keys: list[int], trace: Optional[Trace],
               first_label: str, last_label: str) -> bytes:
        self._check_block(block)
        x = [int.from_bytes(block[4 * i:4 * i + 4], "big") for i in range(4)]
        if trace:
            trace.add(first_label, block, "input", 0)
        for i in range(32):
            nx = x[0] ^ _t(x[1] ^ x[2] ^ x[3] ^ keys[i])
            x = x[1:] + [nx]
            if trace:
                trace.add(f"Раунд {i + 1}", _pack(x), "round", i + 1)
        out = _pack(reversed(x))  # реверсне перетворення R
        if trace:
            trace.add(last_label, out, "output", 32, note="після перестановки R")
        return out

    def encrypt_block(self, block: bytes, trace: Optional[Trace] = None) -> bytes:
        return self._crypt(block, self.rk, trace, "Відкритий блок", "Шифроблок")

    def decrypt_block(self, block: bytes, trace: Optional[Trace] = None) -> bytes:
        return self._crypt(block, self.rk[::-1], trace, "Шифроблок", "Відкритий блок")
