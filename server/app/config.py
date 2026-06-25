"""
Server configuration and the application master key.

The master key is the single secret from which every device's diversified key is
derived. In a real deployment it lives in an HSM / KMS and never touches disk in
the clear. For this self-contained example it is loaded from the WBC_MASTER_KEY
environment variable (32 hex chars = 16 bytes); if unset, a key is generated once
and cached in `master.key` next to the database so restarts stay consistent.
"""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = Path(os.environ.get("WBC_DB_PATH", BASE_DIR / "wbc.db"))
MASTER_KEY_FILE = BASE_DIR / "master.key"

# Current key generation. Bump (via /api/v1/admin/rotate) to re-diversify everyone.
CURRENT_KEY_VERSION = int(os.environ.get("WBC_KEY_VERSION", "1"))


def _load_master_key() -> bytes:
    env = os.environ.get("WBC_MASTER_KEY")
    if env:
        key = bytes.fromhex(env)
        if len(key) != 16:
            raise ValueError("WBC_MASTER_KEY must be 32 hex chars (16 bytes)")
        return key
    if MASTER_KEY_FILE.exists():
        return bytes.fromhex(MASTER_KEY_FILE.read_text().strip())
    key = os.urandom(16)
    MASTER_KEY_FILE.write_text(key.hex())
    return key


MASTER_KEY = _load_master_key()
