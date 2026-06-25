"""
End-to-end tests for the white-box core and the provisioning API.

Run from the server dir:  pytest -q
"""

import os
import tempfile

import pytest

# Point the app at a throwaway DB + fixed master key BEFORE importing app modules.
_TMP = tempfile.mkdtemp()
os.environ["WBC_DB_PATH"] = os.path.join(_TMP, "test.db")
os.environ["WBC_MASTER_KEY"] = "000102030405060708090a0b0c0d0e0f"

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402
from wbc import diversity, wbaes  # noqa: E402

client = TestClient(app)


# ---- white-box core correctness ------------------------------------------- #

def test_whitebox_matches_reference_aes():
    key = bytes(range(16))
    seed = os.urandom(16)
    tables = wbaes.generate_tables(key, seed)
    for _ in range(20):
        pt = os.urandom(16)
        assert wbaes.evaluate(tables, pt) == wbaes.aes_encrypt_block(key, pt)


def test_known_answer_vector():
    # FIPS-197 AES-128 test vector.
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    expected = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    tables = wbaes.generate_tables(key, os.urandom(16))
    assert wbaes.evaluate(tables, pt) == expected


# ---- diversity ------------------------------------------------------------ #

def test_per_device_diversity():
    mk = bytes(range(16))
    # Different devices -> different diversified keys AND different tables.
    k1 = diversity.diversify_key(mk, "deviceA")
    k2 = diversity.diversify_key(mk, "deviceB")
    assert k1 != k2

    t_a, _ = diversity.build_device_tables(mk, "deviceA", diversity.new_device_seed())
    t_b, _ = diversity.build_device_tables(mk, "deviceB", diversity.new_device_seed())
    assert diversity.fingerprint(t_a) != diversity.fingerprint(t_b)


def test_encoding_diversity_same_key():
    # Same device id but two seeds -> equivalent function, different bytes.
    mk = bytes(range(16))
    t1, _ = diversity.build_device_tables(mk, "dev", b"\x01" * 16)
    t2, _ = diversity.build_device_tables(mk, "dev", b"\x02" * 16)
    assert diversity.fingerprint(t1) != diversity.fingerprint(t2)
    pt = os.urandom(16)
    assert wbaes.evaluate(t1, pt) == wbaes.evaluate(t2, pt)


# ---- API round trip ------------------------------------------------------- #

def test_register_challenge_verify_flow():
    r = client.post("/api/v1/devices/register", json={"name": "iPhone test"})
    assert r.status_code == 200
    prov = r.json()
    device_id = prov["device_id"]
    tables = prov["tables"]

    # Issue challenge.
    c = client.post(f"/api/v1/devices/{device_id}/challenge")
    assert c.status_code == 200
    nonce_hex = c.json()["nonce"]

    # Compute the white-box output on the "device" (here, in-process evaluator).
    ct = wbaes.evaluate(tables, bytes.fromhex(nonce_hex)).hex()

    v = client.post(
        f"/api/v1/devices/{device_id}/verify",
        json={"nonce": nonce_hex, "ciphertext": ct},
    )
    assert v.status_code == 200 and v.json()["verified"] is True

    # Replay of the same challenge must fail (one-time use).
    v2 = client.post(
        f"/api/v1/devices/{device_id}/verify",
        json={"nonce": nonce_hex, "ciphertext": ct},
    )
    assert v2.status_code == 400


def test_verify_rejects_wrong_ciphertext():
    prov = client.post("/api/v1/devices/register", json={"name": "bad"}).json()
    device_id = prov["device_id"]
    nonce = client.post(f"/api/v1/devices/{device_id}/challenge").json()["nonce"]
    v = client.post(
        f"/api/v1/devices/{device_id}/verify",
        json={"nonce": nonce, "ciphertext": "00" * 16},
    )
    assert v.json()["verified"] is False


def test_admin_list_and_revoke():
    prov = client.post("/api/v1/devices/register", json={"name": "temp"}).json()
    device_id = prov["device_id"]
    assert any(d["device_id"] == device_id for d in client.get("/api/v1/admin/devices").json())
    assert client.delete(f"/api/v1/admin/devices/{device_id}").json()["revoked"] is True
    assert client.post(f"/api/v1/devices/{device_id}/challenge").status_code == 404
