# WBC Server — White-Box Cryptography Provisioning API

A self-contained FastAPI service that provisions a **unique white-box AES-128
instance to every device** and attests devices via challenge–response, without
the AES key ever existing in the clear on the device.

## What "white-box" means here

`wbc/wbaes.py` turns an AES-128 key into a network of lookup tables (Chow-style
T-boxes + MixColumns `Ty` tables + Type-IV XOR tables, all hidden behind random
4-bit nibble bijections). The device computes `AES(key, x)` by walking the tables;
the key never appears in memory and cannot be recovered by grepping the blob.

## Dynamic per-device diversity (`wbc/diversity.py`)

Every provisioning is unique on two independent axes:

| Layer | Mechanism | Effect |
|-------|-----------|--------|
| **Key diversity** | `device_key = HMAC-SHA256(master_key, "WBC-KDF-v1\|device_id\|key_version)[:16]` | Each device hides a *different* AES key. Extracting one device's key reveals nothing about others. Master key never leaves the server. |
| **Encoding diversity** | Tables seeded with a fresh random 16-byte `device_seed` | Two devices' blobs are byte-different (different fingerprint) even for the same key. |

Rotating `key_version` (`POST /api/v1/admin/rotate`) re-keys every device on its
next `reprovision`.

## Run

```bash
./run.sh                 # creates .venv, installs deps, serves on :8000
# or
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Tests: `pytest -q`

## API

| Method | Path | Purpose |
|--------|------|---------|
| `GET`  | `/health` | liveness + cipher/version |
| `POST` | `/api/v1/devices/register` | register, get a unique white-box table set |
| `POST` | `/api/v1/devices/{id}/reprovision` | issue a fresh diversified blob |
| `POST` | `/api/v1/devices/{id}/challenge` | get a one-time 16-byte nonce |
| `POST` | `/api/v1/devices/{id}/verify` | prove possession: `hex(whitebox(nonce))` |
| `GET`  | `/api/v1/admin/devices` | list provisioned devices |
| `DELETE` | `/api/v1/admin/devices/{id}` | revoke a device |
| `POST` | `/api/v1/admin/rotate` | bump key version |

### Example

```bash
# 1. register
curl -s localhost:8000/api/v1/devices/register \
  -H 'content-type: application/json' -d '{"name":"My iPhone"}' > prov.json
DID=$(jq -r .device_id prov.json)

# 2. challenge
NONCE=$(curl -s -X POST localhost:8000/api/v1/devices/$DID/challenge | jq -r .nonce)

# 3. device computes hex(whitebox_AES(nonce)) from prov.json's tables, then:
curl -s -X POST localhost:8000/api/v1/devices/$DID/verify \
  -H 'content-type: application/json' \
  -d "{\"nonce\":\"$NONCE\",\"ciphertext\":\"<computed>\"}"
```

## Security note

This is a **credible scaffold for learning**, not a hardened product. Academic
white-box AES (incl. the Chow construction here) is breakable by Differential
Computation Analysis (DCA) and fault attacks. A production deployment must use a
vetted commercial white-box library combined with device binding (Secure Enclave),
server-side velocity controls, and limited-use keys so any single extracted key
has bounded value. The diversity + attestation architecture in this repo is the
right shape; the table math is illustrative.
