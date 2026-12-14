"""Веб-інтерфейс CipherLab (Flask).

Запуск:  python -m web.app   (або  flask --app web.app run)
"""

from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

from flask import Flask, jsonify, render_template, request

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cipherlab import analysis, modes, registry  # noqa: E402
from cipherlab.encoding import all_formats, decode, hamming, to_bin  # noqa: E402

MAX_TEXT = 64 * 1024
MAX_SAMPLES = 2000

app = Flask(__name__)
app.json.ensure_ascii = False


class ApiError(ValueError):
    pass


@app.errorhandler(ValueError)
def _bad_request(exc):
    return jsonify({"error": str(exc)}), 400


def _payload() -> dict:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError("Очікується JSON-об'єкт у тілі запиту")
    return data


def _int(data: dict, name: str, default: int, lo: int, hi: int) -> int:
    try:
        v = int(data.get(name, default))
    except (TypeError, ValueError):
        raise ApiError(f"Параметр {name} має бути цілим числом") from None
    if not lo <= v <= hi:
        raise ApiError(f"Параметр {name} має бути в межах {lo}..{hi}")
    return v


def _build_cipher(data: dict):
    info = registry.get(str(data.get("cipher", "aes")))
    key_bits = _int(data, "key_bits", info.key_bits[0], 64, 256)
    if key_bits not in info.key_bits:
        raise ApiError(f"{info.title} підтримує ключі {info.key_bits} біт")
    if data.get("passphrase"):
        key = registry.key_from_passphrase(str(data["passphrase"]), key_bits)
    elif data.get("key"):
        key = decode(str(data["key"]), "hex")
        if len(key) * 8 != key_bits:
            raise ApiError(f"Ключ має містити {key_bits // 4} шістнадцяткових символів")
    else:
        raise ApiError("Вкажіть ключ (hex) або парольну фразу")
    opts = {}
    if info.id == "feal":
        opts["rounds"] = _int(data, "rounds", 8, 4, 32)
    return info, info.create(key, **opts), key


def _iv(data: dict, mode: str, block: int) -> bytes | None:
    if mode == "ECB":
        return None
    raw = str(data.get("iv") or "").strip()
    return decode(raw, "hex") if raw else None


def _trace_json(trace) -> list[dict]:
    steps = []
    prev_round = None
    for s in trace:
        d = s.to_dict()
        d["bin"] = to_bin(s.state)
        if s.kind in ("round", "output") and prev_round is not None and len(prev_round) == len(s.state):
            d["changed_bits"] = hamming(prev_round, s.state)
            d["changed_mask"] = bytes(a ^ b for a, b in zip(prev_round, s.state)).hex()
        if s.kind in ("input", "round"):
            prev_round = s.state
        steps.append(d)
    return steps


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/ciphers")
def ciphers():
    return jsonify({
        "ciphers": [c.to_dict() for c in registry.CIPHERS.values()],
        "modes": list(modes.MODES),
    })


@app.post("/api/random")
def random_material():
    data = _payload()
    nbytes = _int(data, "bytes", 16, 1, 64)
    return jsonify({"hex": secrets.token_hex(nbytes)})


@app.post("/api/encrypt")
def encrypt():
    data = _payload()
    info, cipher, key = _build_cipher(data)
    mode = str(data.get("mode", "CBC")).upper()
    bs = cipher.block_size
    if data.get("input_format", "text") == "text":
        pt = str(data.get("plaintext", "")).encode("utf-8")
    else:
        pt = decode(str(data.get("plaintext", "")), data["input_format"])
    if len(pt) > MAX_TEXT:
        raise ApiError("Текст завеликий для демонстрації (до 64 КБ)")
    iv = _iv(data, mode, bs)
    if mode != "ECB" and iv is None:
        iv = secrets.token_bytes(bs)
    tb = _int(data, "trace_block", 0, 0, 1 << 20)
    res = modes.encrypt(cipher, mode, pt, iv, trace_blocks=(tb,),
                        detailed=bool(data.get("detailed", True)))
    trace = res.traces.get(tb)
    return jsonify({
        "cipher": info.title,
        "variant": getattr(cipher, "variant", info.title),
        "mode": mode,
        "rounds": cipher.rounds,
        "block_bytes": bs,
        "key": key.hex(),
        "iv": iv.hex() if iv else None,
        "plaintext_bytes": len(pt),
        "blocks": len(res.block_inputs),
        "ciphertext": all_formats(res.data),
        "trace_block": tb,
        "block_input": res.block_inputs[tb].hex() if tb < len(res.block_inputs) else None,
        "trace": _trace_json(trace) if trace else [],
    })


@app.post("/api/decrypt")
def decrypt():
    data = _payload()
    info, cipher, key = _build_cipher(data)
    mode = str(data.get("mode", "CBC")).upper()
    ct = decode(str(data.get("ciphertext", "")), str(data.get("format", "hex")))
    if len(ct) > MAX_TEXT + 64:
        raise ApiError("Шифротекст завеликий для демонстрації")
    iv = _iv(data, mode, cipher.block_size)
    tb = _int(data, "trace_block", 0, 0, 1 << 20)
    res = modes.decrypt(cipher, mode, ct, iv, trace_blocks=(tb,),
                        detailed=bool(data.get("detailed", True)))
    try:
        text = res.data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    trace = res.traces.get(tb)
    return jsonify({
        "cipher": info.title,
        "mode": mode,
        "plaintext": text,
        "plaintext_formats": all_formats(res.data),
        "trace": _trace_json(trace) if trace else [],
    })


@app.post("/api/avalanche")
def avalanche():
    data = _payload()
    samples = _int(data, "samples", 200, 10, MAX_SAMPLES)
    target = "key" if data.get("target") == "key" else "plaintext"
    ids = data.get("ciphers") or list(registry.CIPHERS)
    out = []
    for cid in ids:
        info = registry.get(cid)
        opts = {"rounds": _int(data, "feal_rounds", 8, 4, 32)} if info.id == "feal" else {}
        out.append(analysis.avalanche(info.id, None, samples, target, seed=data.get("seed"), **opts))
    return jsonify({"results": out})


@app.post("/api/differential")
def differential():
    data = _payload()
    info = registry.get(str(data.get("cipher", "feal")))
    samples = _int(data, "samples", 300, 10, MAX_SAMPLES)
    delta = decode(str(data["delta"]), "hex") if data.get("delta") else None
    opts = {"rounds": _int(data, "rounds", 4, 4, 32)} if info.id == "feal" else {}
    res = analysis.differential_trace(info.id, delta, samples, seed=data.get("seed"), **opts)
    res["feal_f"] = analysis.feal_f_property(4000) if info.id == "feal" else None
    return jsonify(res)


@app.post("/api/benchmark")
def benchmark():
    data = _payload()
    size = _int(data, "size_kb", 16, 1, 256)
    return jsonify({"results": analysis.benchmark(size_kb=size)})


def main() -> None:
    port = int(os.environ.get("PORT", 5000))
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=port,
            debug=os.environ.get("FLASK_DEBUG") == "1")


if __name__ == "__main__":
    main()
