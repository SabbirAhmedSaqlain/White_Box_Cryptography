"""
WBC provisioning & attestation API.

Flow demonstrated end-to-end:

  1. POST /api/v1/devices/register
        Server diversifies the master key for this device, generates a unique
        white-box AES table set (encoding-diversified by a fresh seed), persists
        only (device_id, seed, key_version, fingerprint), and returns the tables.
        The device stores the tables locally; the key is never sent.

  2. POST /api/v1/devices/{id}/challenge
        Server issues a one-time random 16-byte nonce.

  3. POST /api/v1/devices/{id}/verify
        Device computes  C = whitebox_AES(nonce)  and sends C back.
        Server re-derives the device key and checks  C == AES(device_key, nonce).
        A match proves the device holds a valid white-box without revealing the key.

  Admin:
  - GET    /api/v1/admin/devices         list provisioned devices
  - DELETE /api/v1/admin/devices/{id}    revoke a device
  - POST   /api/v1/admin/rotate          bump key version (new provisionings re-key)
"""

from __future__ import annotations

import os
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException

from wbc import diversity, wbaes

from . import config, store
from .schemas import (
    ChallengeResponse,
    DeviceInfo,
    ProvisionResponse,
    RegisterRequest,
    RotateResponse,
    VerifyRequest,
    VerifyResponse,
)

@asynccontextmanager
async def lifespan(_app: FastAPI):
    store.init_db()
    yield


app = FastAPI(title="White-Box Cryptography Server", version="1.0.0", lifespan=lifespan)

# Runtime key version (rotation bumps this for *new* provisionings).
_state = {"key_version": config.CURRENT_KEY_VERSION}

# Ensure the schema exists even when the app object is imported without the
# lifespan running (e.g. unit tests that call endpoints directly).
store.init_db()


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "cipher": "AES-128-WBENC",
        "key_version": _state["key_version"],
        "wbaes_version": wbaes.WBAES_VERSION,
    }


def _provision(device_id: str, name: str) -> ProvisionResponse:
    """Generate and persist a fresh, diversified white-box instance for a device."""
    seed = diversity.new_device_seed()
    key_version = _state["key_version"]
    tables, _device_key = diversity.build_device_tables(
        config.MASTER_KEY, device_id, seed, key_version
    )
    fp = diversity.fingerprint(tables)
    dev = store.upsert_device(device_id, name, seed.hex(), key_version, fp)
    return ProvisionResponse(
        device_id=dev.device_id,
        name=dev.name,
        cipher=tables["cipher"],
        key_version=key_version,
        fingerprint=fp,
        tables=tables,
    )


@app.post("/api/v1/devices/register", response_model=ProvisionResponse)
def register(req: RegisterRequest) -> ProvisionResponse:
    device_id = req.device_id or f"dev_{uuid.uuid4().hex[:16]}"
    return _provision(device_id, req.name)


@app.post("/api/v1/devices/{device_id}/reprovision", response_model=ProvisionResponse)
def reprovision(device_id: str) -> ProvisionResponse:
    """Re-issue a brand-new white-box (new seed + current key version) for a device."""
    dev = store.get_device(device_id)
    if not dev:
        raise HTTPException(404, "unknown device")
    return _provision(device_id, dev.name)


@app.post("/api/v1/devices/{device_id}/challenge", response_model=ChallengeResponse)
def challenge(device_id: str) -> ChallengeResponse:
    dev = store.get_device(device_id)
    if not dev:
        raise HTTPException(404, "unknown device")
    nonce = os.urandom(16).hex()
    store.save_challenge(device_id, nonce)
    return ChallengeResponse(device_id=device_id, nonce=nonce)


@app.post("/api/v1/devices/{device_id}/verify", response_model=VerifyResponse)
def verify(device_id: str, req: VerifyRequest) -> VerifyResponse:
    dev = store.get_device(device_id)
    if not dev:
        raise HTTPException(404, "unknown device")
    if not store.consume_challenge(device_id, req.nonce):
        raise HTTPException(400, "challenge unknown, expired, or already used")

    try:
        nonce = bytes.fromhex(req.nonce)
        got = bytes.fromhex(req.ciphertext)
    except ValueError:
        raise HTTPException(400, "nonce and ciphertext must be hex")

    device_key = diversity.diversify_key(config.MASTER_KEY, device_id, dev.key_version)
    expected = wbaes.aes_encrypt_block(device_key, nonce)
    ok = (got == expected)
    if ok:
        store.touch_device(device_id)
    return VerifyResponse(
        device_id=device_id,
        verified=ok,
        detail="white-box output matches diversified key" if ok else "mismatch",
    )


@app.get("/api/v1/admin/devices", response_model=list[DeviceInfo])
def admin_list() -> list[DeviceInfo]:
    return [
        DeviceInfo(
            device_id=d.device_id,
            name=d.name,
            key_version=d.key_version,
            fingerprint=d.fingerprint,
            created_at=d.created_at,
            provisioned_at=d.provisioned_at,
            last_seen=d.last_seen,
        )
        for d in store.list_devices()
    ]


@app.delete("/api/v1/admin/devices/{device_id}")
def admin_delete(device_id: str) -> dict:
    if not store.delete_device(device_id):
        raise HTTPException(404, "unknown device")
    return {"device_id": device_id, "revoked": True}


@app.post("/api/v1/admin/rotate", response_model=RotateResponse)
def admin_rotate() -> RotateResponse:
    _state["key_version"] += 1
    return RotateResponse(
        key_version=_state["key_version"],
        detail="new key version active; call reprovision on each device to re-key",
    )
