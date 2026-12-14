"""Експерименти: лавинний ефект по раундах, диференціали, швидкодія."""

from __future__ import annotations

import os
import random
import statistics
import time
from collections import Counter

from .core import Trace
from .ciphers.feal import f as feal_f
from .encoding import hamming
from .registry import CIPHERS, get


def _round_states(cipher, block: bytes) -> list[bytes]:
    tr = Trace(detailed=False)
    out = cipher.encrypt_block(block, tr)
    states = [s.state for s in tr.rounds()]
    states.append(out)
    return states


def _flip_bit(data: bytes, bit: int) -> bytes:
    b = bytearray(data)
    b[bit // 8] ^= 0x80 >> (bit % 8)
    return bytes(b)


def avalanche(cipher_id: str, key_bits: int | None = None, samples: int = 200,
              target: str = "plaintext", seed: int | None = None, **opts) -> dict:
    """Середня частка змінених бітів стану після кожного раунду.

    target="plaintext": змінюється один біт відкритого тексту;
    target="key": змінюється один біт ключа.
    Ідеальний шифр після кількох раундів має давати близько 0.5.
    """
    info = get(cipher_id)
    key_bits = key_bits or info.key_bits[0]
    rng = random.Random(seed)
    bs = info.block_bits // 8
    per_round: list[list[float]] = []
    for _ in range(samples):
        key = rng.randbytes(key_bits // 8)
        pt = rng.randbytes(bs)
        c1 = info.create(key, **opts)
        s1 = _round_states(c1, pt)
        if target == "key":
            c2 = info.create(_flip_bit(key, rng.randrange(key_bits)), **opts)
            s2 = _round_states(c2, pt)
        else:
            s2 = _round_states(c1, _flip_bit(pt, rng.randrange(info.block_bits)))
        if not per_round:
            per_round = [[] for _ in s1]
        for i, (a, b) in enumerate(zip(s1, s2)):
            per_round[i].append(hamming(a, b) / (8 * len(a)))
    means = [statistics.fmean(v) for v in per_round]
    stdev = [statistics.pstdev(v) for v in per_round]
    # Перший раунд, починаючи з якого середнє тримається в межах 0.5 +- 0.02
    full = next((i + 1 for i in range(len(means) - 1)
                 if all(abs(m - 0.5) <= 0.02 for m in means[i:-1])), None)
    return {
        "cipher": info.title,
        "target": target,
        "key_bits": key_bits,
        "samples": samples,
        "rounds": list(range(1, len(means))),
        "mean": means[:-1],
        "stdev": stdev[:-1],
        "output_mean": means[-1],
        "output_stdev": stdev[-1],
        "full_diffusion_round": full,
    }


def differential_trace(cipher_id: str, delta: bytes | None = None, samples: int = 300,
                       key_bits: int | None = None, seed: int | None = None, **opts) -> dict:
    """Як вхідна різниця delta поширюється раундами при фіксованому ключі.

    Для кожного раунду рахується частка пар, у яких різниця станів збіглася
    з найчастішим значенням. Для стійкого шифру ця частка швидко падає
    до ~1/samples; для FEAL вона лишається 1.0 протягом кількох раундів.
    """
    info = get(cipher_id)
    bs = info.block_bits // 8
    if delta is None:
        delta = bytes.fromhex("8080000080800000") if bs == 8 else bytes.fromhex("80") + bytes(bs - 1)
    if len(delta) != bs:
        raise ValueError(f"Різниця має містити {bs} байт")
    rng = random.Random(seed)
    key_bits = key_bits or info.key_bits[0]
    cipher = info.create(rng.randbytes(key_bits // 8), **opts)
    counters: list[Counter] = []
    hd: list[list[float]] = []
    and_acc: list[int] = []   # біти, що завжди 1 в різниці
    or_acc: list[int] = []    # біти, що хоч раз були 1
    for _ in range(samples):
        p1 = rng.randbytes(bs)
        p2 = bytes(a ^ b for a, b in zip(p1, delta))
        s1, s2 = _round_states(cipher, p1), _round_states(cipher, p2)
        if not counters:
            counters = [Counter() for _ in s1]
            hd = [[] for _ in s1]
            and_acc = [(1 << (8 * bs)) - 1 for _ in s1]
            or_acc = [0 for _ in s1]
        for i, (a, b) in enumerate(zip(s1, s2)):
            d = bytes(x ^ y for x, y in zip(a, b))
            counters[i][d] += 1
            v = int.from_bytes(d, "big")
            and_acc[i] &= v
            or_acc[i] |= v
            hd[i].append(hamming(a, b) / (8 * bs))
    rows = []
    for i, cnt in enumerate(counters):
        diff, n = cnt.most_common(1)[0]
        rows.append({
            "round": i + 1 if i < len(counters) - 1 else "out",
            "top_diff": diff.hex(),
            "probability": n / samples,
            "distinct": len(cnt),
            "mean_hd": statistics.fmean(hd[i]),
            # кількість бітових позицій, різниця в яких однакова для всіх пар
            "fixed_bits": 8 * bs - bin(or_acc[i] & ~and_acc[i]).count("1"),
        })
    return {"cipher": info.title, "delta": delta.hex(), "samples": samples, "rows": rows}


def feal_f_property(samples: int = 10000, seed: int | None = None) -> dict:
    """Перевірка відомої властивості: f(x) ^ f(x ^ 80800000) = 02000000.

    Підключ на диференціал не впливає (він XOR-иться до обох входів),
    тому беремо випадкові x і випадкові підключі.
    """
    rng = random.Random(seed)
    din = bytes.fromhex("80800000")
    hits = Counter()
    for _ in range(samples):
        x = rng.randbytes(4)
        k = rng.randbytes(2)
        y = feal_f(x, k)
        y2 = feal_f(bytes(a ^ b for a, b in zip(x, din)), k)
        hits[bytes(a ^ b for a, b in zip(y, y2)).hex()] += 1
    top, n = hits.most_common(1)[0]
    return {"input_diff": din.hex(), "output_diff": top,
            "probability": n / samples, "samples": samples}


def benchmark(size_kb: int = 16, repeats: int = 3, ids=None) -> list[dict]:
    """Швидкість шифрування блоків (ECB без доповнення) і розгортання ключа."""
    rows = []
    for cid in ids or CIPHERS:
        info = CIPHERS[cid]
        bs = info.block_bits // 8
        data = os.urandom(size_kb * 1024 // bs * bs)
        for kb in info.key_bits:
            key = os.urandom(kb // 8)
            t0 = time.perf_counter()
            for _ in range(20):
                c = info.create(key)
            setup = (time.perf_counter() - t0) / 20
            best = float("inf")
            for _ in range(repeats):
                t0 = time.perf_counter()
                enc = c.encrypt_block
                for i in range(0, len(data), bs):
                    enc(data[i:i + bs])
                best = min(best, time.perf_counter() - t0)
            rows.append({
                "cipher": info.title,
                "key_bits": kb,
                "rounds": c.rounds,
                "block_bits": info.block_bits,
                "kib_per_s": len(data) / 1024 / best,
                "setup_ms": setup * 1000,
            })
    return rows
