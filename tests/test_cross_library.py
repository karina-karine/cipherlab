"""Порівняння з бібліотекою cryptography (OpenSSL) на випадкових даних."""

import os

import pytest

crypto = pytest.importorskip("cryptography")
import cryptography.exceptions  # noqa: E402,F401
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes as cmodes  # noqa: E402

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import Camellia as CamelliaRef
except ImportError:  # старі версії cryptography
    CamelliaRef = algorithms.Camellia

from cipherlab import modes  # noqa: E402
from cipherlab.ciphers import AES, SM4, Camellia  # noqa: E402

PAIRS = [(AES, algorithms.AES, (16, 24, 32)),
         (Camellia, CamelliaRef, (16, 24, 32)),
         (SM4, algorithms.SM4, (16,))]


@pytest.mark.parametrize("ours,ref,sizes", PAIRS, ids=[p[0].name for p in PAIRS])
def test_random_blocks(ours, ref, sizes):
    for _ in range(100):
        for ks in sizes:
            key, pt = os.urandom(ks), os.urandom(16)
            expected = Cipher(ref(key), cmodes.ECB()).encryptor().update(pt)
            assert ours(key).encrypt_block(pt) == expected


@pytest.mark.parametrize("ours,ref,sizes", PAIRS, ids=[p[0].name for p in PAIRS])
def test_cbc_and_ctr_against_reference(ours, ref, sizes):
    key, iv = os.urandom(16), os.urandom(16)
    data = os.urandom(16 * 7)  # кратно блоку, щоб порівняти CBC без доповнення
    c = ours(key)
    cbc = modes.encrypt(c, "CBC", data, iv, trace_blocks=()).data
    exp = Cipher(ref(key), cmodes.CBC(iv)).encryptor().update(data)
    assert cbc[:len(data)] == exp
    tail = os.urandom(37)
    ctr = modes.encrypt(c, "CTR", tail, iv, trace_blocks=()).data
    try:
        exp = Cipher(ref(key), cmodes.CTR(iv)).encryptor().update(tail)
    except crypto.exceptions.UnsupportedAlgorithm:
        pytest.skip("OpenSSL не підтримує CTR для цього шифру")
    assert ctr == exp
