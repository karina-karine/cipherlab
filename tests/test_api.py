import pytest

from web.app import app


@pytest.fixture()
def client():
    app.config.update(TESTING=True)
    return app.test_client()


def test_ciphers_list(client):
    r = client.get("/api/ciphers").get_json()
    assert {c["id"] for c in r["ciphers"]} == {"aes", "twofish", "camellia", "sm4", "feal"}


@pytest.mark.parametrize("cid,bits", [("aes", 256), ("twofish", 128), ("camellia", 192),
                                      ("sm4", 128), ("feal", 64)])
def test_encrypt_decrypt_via_api(client, cid, bits):
    body = {"cipher": cid, "key_bits": bits, "key": "ab" * (bits // 8), "mode": "CBC",
            "plaintext": "Привіт, світе!"}
    r = client.post("/api/encrypt", json=body)
    assert r.status_code == 200, r.get_json()
    enc = r.get_json()
    assert set(enc["ciphertext"]) == {"hex", "base64", "bin"}
    assert enc["trace"][-1]["kind"] == "output"
    rounds = [s for s in enc["trace"] if s["kind"] == "round"]
    assert len(rounds) == enc["rounds"]
    dec = client.post("/api/decrypt", json={**body, "iv": enc["iv"],
                                            "ciphertext": enc["ciphertext"]["bin"],
                                            "format": "bin"}).get_json()
    assert dec["plaintext"] == "Привіт, світе!"


def test_wrong_key_length_gives_400(client):
    r = client.post("/api/encrypt", json={"cipher": "aes", "key_bits": 128, "key": "00",
                                          "plaintext": "x"})
    assert r.status_code == 400 and "error" in r.get_json()


def test_passphrase_key(client):
    r = client.post("/api/encrypt", json={"cipher": "aes", "key_bits": 128,
                                          "passphrase": "secret", "mode": "ECB",
                                          "plaintext": "x"}).get_json()
    assert len(r["key"]) == 32


def test_differential_feal(client):
    r = client.post("/api/differential", json={"cipher": "feal", "rounds": 4,
                                               "samples": 100, "seed": 1}).get_json()
    assert r["feal_f"]["probability"] == 1.0
    assert r["rows"][1]["probability"] == 1.0


def test_avalanche_endpoint(client):
    r = client.post("/api/avalanche", json={"samples": 20, "ciphers": ["aes"]}).get_json()
    assert len(r["results"][0]["mean"]) == 10
