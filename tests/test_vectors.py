"""Перевірка реалізацій на офіційних тестових векторах."""

import pytest

from cipherlab.ciphers import AES, FEAL, SM4, Camellia, Twofish
from cipherlab.core import Trace

H = bytes.fromhex
K16 = "0123456789abcdeffedcba9876543210"

VECTORS = [
    # FIPS 197, додаток C
    (AES, "000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff",
     "69c4e0d86a7b0430d8cdb78070b4c55a"),
    (AES, "000102030405060708090a0b0c0d0e0f1011121314151617",
     "00112233445566778899aabbccddeeff", "dda97ca4864cdfe06eaf70a0ec0d7191"),
    (AES, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "00112233445566778899aabbccddeeff", "8ea2b7ca516745bfeafc49904b496089"),
    # Twofish, специфікація (1998), розд. B
    (Twofish, "00" * 16, "00" * 16, "9f589f5cf6122c32b6bfec2f2ae8c35a"),
    (Twofish, "0123456789abcdeffedcba98765432100011223344556677",
     "00" * 16, "cfd1d2e5a9be9cdf501f13b892bd2248"),
    (Twofish, "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff",
     "00" * 16, "37527be0052334b89f0cfccae87cfa20"),
    # RFC 3713, додаток A
    (Camellia, K16, K16, "67673138549669730857065648eabe43"),
    (Camellia, K16 + "0011223344556677", K16, "b4993401b3e996f84ee5cee7d79b09b9"),
    (Camellia, K16 + "00112233445566778899aabbccddeeff", K16, "9acc237dff16d76c20ef7c919e3a7509"),
    # GB/T 32907-2016, приклад 1
    (SM4, K16, K16, "681edf34d206965e86b3e94f536e4246"),
    # FEAL-8, приклад зі статті Miyaguchi (1990)
    (FEAL, "0123456789abcdef", "0000000000000000", "ceef2c86f2490752"),
]


@pytest.mark.parametrize("cls,key,pt,ct", VECTORS,
                         ids=[f"{v[0].name}-{len(v[1]) * 4}" for v in VECTORS])
def test_known_answer(cls, key, pt, ct):
    c = cls(H(key))
    assert c.encrypt_block(H(pt)).hex() == ct
    assert c.decrypt_block(H(ct)).hex() == pt


def test_feal_nx_with_zero_right_half_equals_feal_n():
    k = H("0123456789abcdef")
    pt = H("0011223344556677")
    assert FEAL(k).encrypt_block(pt) == FEAL(k + bytes(8)).encrypt_block(pt)


@pytest.mark.parametrize("rounds", [4, 8, 16, 32])
def test_feal_roundtrip(rounds):
    c = FEAL(H("00112233445566778899aabbccddeeff"), rounds)
    pt = H("0102030405060708")
    assert c.decrypt_block(c.encrypt_block(pt)) == pt


@pytest.mark.parametrize("cls,rounds", [(AES, 10), (Twofish, 16), (Camellia, 18), (SM4, 32), (FEAL, 8)])
def test_trace_has_state_after_every_round(cls, rounds):
    c = cls(bytes(cls.key_sizes[0]))
    tr = Trace()
    out = c.encrypt_block(bytes(cls.block_size), tr)
    assert [s.round for s in tr.rounds()] == list(range(1, rounds + 1))
    assert tr.steps[-1].kind == "output" and tr.steps[-1].state == out


def test_aes_last_round_state_equals_ciphertext():
    c = AES(H("000102030405060708090a0b0c0d0e0f"))
    tr = Trace(detailed=False)
    out = c.encrypt_block(H("00112233445566778899aabbccddeeff"), tr)
    assert tr.rounds()[-1].state == out
    # FIPS 197, C.1: стан на початку раунду 2 (= після раунду 1)
    assert tr.rounds()[0].state.hex() == "89d810e8855ace682d1843d8cb128fe4"


def test_wrong_key_length():
    with pytest.raises(ValueError):
        AES(bytes(10))
