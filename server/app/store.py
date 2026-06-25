"""
SQLite-backed device registry.

One row per provisioned device. We persist only what is needed to re-derive and
verify a device's white-box instance — never a plaintext key and never the tables
themselves (those live on the device after provisioning).
"""

from __future__ import annotations

import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass

from .config import DB_PATH

_SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    device_id     TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    device_seed   TEXT NOT NULL,      -- hex, drives encoding diversity
    key_version   INTEGER NOT NULL,
    fingerprint   TEXT NOT NULL,      -- short hash of the provisioned tables
    created_at    REAL NOT NULL,
    provisioned_at REAL NOT NULL,
    last_seen     REAL
);
CREATE TABLE IF NOT EXISTS challenges (
    device_id  TEXT NOT NULL,
    nonce      TEXT NOT NULL,         -- hex, 16 bytes
    created_at REAL NOT NULL,
    used       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (device_id, nonce)
);
"""


@dataclass
class Device:
    device_id: str
    name: str
    device_seed: str
    key_version: int
    fingerprint: str
    created_at: float
    provisioned_at: float
    last_seen: float | None


@contextmanager
def _conn():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    try:
        yield con
        con.commit()
    finally:
        con.close()


def init_db() -> None:
    with _conn() as con:
        con.executescript(_SCHEMA)


def upsert_device(
    device_id: str, name: str, device_seed: str, key_version: int, fingerprint: str
) -> Device:
    now = time.time()
    with _conn() as con:
        existing = con.execute(
            "SELECT created_at FROM devices WHERE device_id = ?", (device_id,)
        ).fetchone()
        created_at = existing["created_at"] if existing else now
        con.execute(
            """
            INSERT INTO devices
                (device_id, name, device_seed, key_version, fingerprint,
                 created_at, provisioned_at, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
            ON CONFLICT(device_id) DO UPDATE SET
                name=excluded.name,
                device_seed=excluded.device_seed,
                key_version=excluded.key_version,
                fingerprint=excluded.fingerprint,
                provisioned_at=excluded.provisioned_at
            """,
            (device_id, name, device_seed, key_version, fingerprint, created_at, now),
        )
    return get_device(device_id)  # type: ignore[return-value]


def get_device(device_id: str) -> Device | None:
    with _conn() as con:
        row = con.execute(
            "SELECT * FROM devices WHERE device_id = ?", (device_id,)
        ).fetchone()
    return Device(**row) if row else None


def list_devices() -> list[Device]:
    with _conn() as con:
        rows = con.execute(
            "SELECT * FROM devices ORDER BY provisioned_at DESC"
        ).fetchall()
    return [Device(**r) for r in rows]


def delete_device(device_id: str) -> bool:
    with _conn() as con:
        cur = con.execute("DELETE FROM devices WHERE device_id = ?", (device_id,))
        con.execute("DELETE FROM challenges WHERE device_id = ?", (device_id,))
    return cur.rowcount > 0


def touch_device(device_id: str) -> None:
    with _conn() as con:
        con.execute(
            "UPDATE devices SET last_seen = ? WHERE device_id = ?",
            (time.time(), device_id),
        )


def save_challenge(device_id: str, nonce: str) -> None:
    with _conn() as con:
        con.execute(
            "INSERT OR REPLACE INTO challenges (device_id, nonce, created_at, used) "
            "VALUES (?, ?, ?, 0)",
            (device_id, nonce, time.time()),
        )


def consume_challenge(device_id: str, nonce: str, max_age: float = 300.0) -> bool:
    """Return True if the (device_id, nonce) is a fresh, unused, recent challenge."""
    with _conn() as con:
        row = con.execute(
            "SELECT created_at, used FROM challenges WHERE device_id = ? AND nonce = ?",
            (device_id, nonce),
        ).fetchone()
        if not row or row["used"] or (time.time() - row["created_at"]) > max_age:
            return False
        con.execute(
            "UPDATE challenges SET used = 1 WHERE device_id = ? AND nonce = ?",
            (device_id, nonce),
        )
    return True
