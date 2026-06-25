"""
Per-device diversification — the part that makes every provisioned device unique.

Two independent layers of diversity are applied so that no two devices ever ship
the same white-box blob, and so that an attacker who fully extracts one device's
key learns nothing usable about any other device:

  1. KEY diversity (functional).  Each device hides a *different* AES key, derived
     from the application master key with an HMAC-SHA256 KDF over the device id and
     a key-version counter.  The master key itself is never placed in any table and
     never leaves the server.  Rotating `key_version` re-diversifies every device.

  2. ENCODING diversity (structural).  Even for the same diversified key, the
     white-box table generator is seeded with a fresh random 16-byte `device_seed`,
     so the internal nibble bijections differ.  The serialized tables of two devices
     are byte-different (different fingerprint) while computing the same function.

The server keeps only (device_id, device_seed, key_version); it can always re-derive
the device key for verification, but never stores a plaintext device key.
"""

from __future__ import annotations

import hashlib
import hmac
import os

from . import wbaes

KDF_LABEL = b"WBC-KDF-v1"


def diversify_key(master_key: bytes, device_id: str, key_version: int = 1) -> bytes:
    """Derive a per-device 16-byte AES key from the master key (HMAC-SHA256 KDF)."""
    assert len(master_key) == 16, "master key must be 16 bytes (AES-128)"
    msg = KDF_LABEL + b"|" + device_id.encode() + b"|" + key_version.to_bytes(4, "big")
    return hmac.new(master_key, msg, hashlib.sha256).digest()[:16]


def new_device_seed() -> bytes:
    """Fresh random seed driving the encoding diversity of one provisioning."""
    return os.urandom(16)


def fingerprint(tables: dict) -> str:
    """Stable short hash of a serialized table set (for identifying a build)."""
    blob = wbaes.serialize(tables).encode()
    return hashlib.sha256(blob).hexdigest()[:16]


def build_device_tables(
    master_key: bytes, device_id: str, device_seed: bytes, key_version: int = 1
) -> tuple[dict, bytes]:
    """
    Produce the white-box table set for one device plus its diversified key.

    Returns (tables, device_key).  `device_key` is returned only so the caller can
    sanity-check or verify; it is never persisted.
    """
    device_key = diversify_key(master_key, device_id, key_version)
    tables = wbaes.generate_tables(device_key, device_seed)
    return tables, device_key
