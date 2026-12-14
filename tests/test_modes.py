import os

import pytest

from cipherlab import encoding, modes
from cipherlab.ciphers import AES, FEAL, SM4, Camellia, Twofish

ALL = [AES(os.urandom(16)), Twofish(os.urandom(32)), Camellia(os.urandom(24)),
       SM4(os.urandom(16)), FEAL(os.urandom(8))]


@pytest.mark.parametrize("cipher", ALL, ids=lambda c: c.name)
@pytest.mark.parametrize("mode", modes.MODES)
@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 100])
def test_roundtrip(cipher, mode, size):
    data = os.urandom(size)
    iv = os.urandom(cipher.block_size)
    ct = modes.encrypt(cipher, mode, data, iv).data
    assert modes.decrypt(cipher, mode, ct, iv).data == data


def test_ecb_reveals_repeated_blocks():
    c = AES(bytes(16))
    ct = modes.encrypt(c, "ECB", b"A" * 32).data
    assert ct[:16] == ct[16:32]
    ct = modes.encrypt(c, "CBC", b"A" * 32, bytes(16)).data
    assert ct[:16] != ct[16:32]


def test_bad_padding_is_reported():
    c = AES(bytes(16))
    ct = modes.encrypt(c, "ECB", b"hello").data
    with pytest.raises(ValueError):
        modes.decrypt(AES(b"\x01" * 16), "ECB", ct)


def test_utf8_text_roundtrip():
    c = SM4(bytes(16))
    text = "Шифрування тексту, ключ 128 біт ✓".encode()
    iv = bytes(16)
    assert modes.decrypt(c, "CBC", modes.encrypt(c, "CBC", text, iv).data, iv).data == text


@pytest.mark.parametrize("fmt", encoding.FORMATS)
def test_encoding_roundtrip(fmt):
    data = os.urandom(33)
    assert encoding.decode(encoding.encode(data, fmt), fmt) == data


def test_binary_representation():
    assert encoding.to_bin(b"\x05\xff") == "00000101 11111111"
    with pytest.raises(ValueError):
        encoding.from_bin("0101")
