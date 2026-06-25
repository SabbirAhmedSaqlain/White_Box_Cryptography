# WBC — White-Box Cryptography, End to End

A complete, working white-box cryptography (WBC) reference: an **iOS app** that
holds a **unique-per-device white-box AES-128 instance**, and a **server** that
provisions those instances and attests devices — all without the AES key ever
existing in the clear on the device.

This document explains *what white-box crypto is*, *how this implementation
works internally*, the *exact data formats* exchanged, the *full HTTP API*, the
*on-device flow*, and the *threat model / limitations*.

---

## Table of contents

1. [The problem white-box crypto solves](#1-the-problem-white-box-crypto-solves)
2. [System architecture](#2-system-architecture)
3. [How white-box AES works (the math)](#3-how-white-box-aes-works-the-math)
4. [Dynamic per-device diversity](#4-dynamic-per-device-diversity)
5. [The table data format](#5-the-table-data-format)
6. [Server: HTTP API reference](#6-server-http-api-reference)
7. [Server: internals](#7-server-internals)
8. [iOS app: internals & flow](#8-ios-app-internals--flow)
9. [End-to-end walkthrough](#9-end-to-end-walkthrough)
10. [Running it](#10-running-it)
11. [Testing](#11-testing)
12. [Threat model & limitations](#12-threat-model--limitations)
13. [File-by-file reference](#13-file-by-file-reference)
14. [Glossary](#14-glossary)

---

## 1. The problem white-box crypto solves

Normal cryptography assumes a **black-box** attacker: they see inputs and outputs
but not the key or the internal state. That assumption holds on a server or
inside a smartcard / Secure Enclave.

It does **not** hold on a general-purpose device an attacker controls — a rooted
phone, an emulator, a debugger. There the attacker has a **white-box**: they can
read all memory, single-step the code, and dump any key the moment it appears in
RAM. A normal `AES(key, data)` call loses the key instantly.

**White-box cryptography** answers: *can we compute `AES(key, data)` such that the
key never appears anywhere — not in memory, not in the binary, not in any
intermediate value?*

The technique: **bake the key into a network of lookup tables** at build time, and
hide every value crossing a table boundary behind secret random encodings. The
program computes the right answer by walking the tables, but the key is
mathematically absorbed and never reconstructed. Grepping the tables for the key
bytes finds nothing; dumping memory during execution finds only encoded nibbles.

This repo implements that for AES-128 encryption, plus the surrounding system you
actually need in production: **per-device diversification** (so every device is
different) and **server attestation** (so the server can verify a device without
ever seeing the key).

---

## 2. System architecture

```
┌───────────────────────────┐                          ┌───────────────────────────────┐
│        wbc_ios (Swift)     │                          │         server (FastAPI)      │
│                            │   1. POST /register      │                               │
│  WBCService ───────────────┼─────────────────────────►│  diversify_key (HMAC-KDF)     │
│                            │                          │  generate_tables (white-box)  │
│                            │◄─────────────────────────┤  store(seed, version, fp)     │
│  WBCStore  (tables on disk)│   unique table blob      │                               │
│                            │                          │                               │
│  WhiteBoxAES               │   2. POST /challenge     │  random 16-byte nonce         │
│   (table walk = AES)       │◄─────────────────────────┤                               │
│                            │                          │                               │
│  WBCClient ────────────────┼──3. POST /verify────────►│  re-derive key, recompute AES │
│   hex(whitebox(nonce))     │◄───── verified: true ────┤  compare → attest             │
│                            │                          │                               │
│  ViewController (demo UI)  │                          │  SQLite registry              │
└───────────────────────────┘                          └───────────────────────────────┘
```

Key property: **the AES key never crosses the wire and never lives on the device.**
The server holds one **master key**; it derives a per-device key, compiles it into
tables, ships the *tables*, and then forgets the device key (it can always
re-derive it). The device holds only tables.

---

## 3. How white-box AES works (the math)

This is the **Chow et al. (2002)** construction. Standard AES-128 encryption is 10
rounds of:

```
AddRoundKey → 9×(SubBytes → ShiftRows → MixColumns → AddRoundKey) → SubBytes → ShiftRows → AddRoundKey
```

The white-box compiler fuses these steps into tables. Four ideas combine:

### 3.1 Fold the key into the S-box (T-boxes)

`AddRoundKey` then `SubBytes` is `SubBytes(state ⊕ roundKey)`. For a fixed round
key byte `k`, define a **T-box**:

```
T_k(x) = SBOX(x ⊕ k)
```

This is a 256-entry table. The key byte `k` is now *inside the table* — it is not
stored separately and cannot be read off. There are 16 T-boxes per round.

### 3.2 Fold MixColumns into tables (Ty tables)

`MixColumns` multiplies each state column by a fixed matrix in GF(2⁸). The
contribution of one input byte `s` at position `p` to the 4 output bytes is a
constant linear map `Ty_p(s)` (a 256→32-bit table). Composing the T-box with `Ty`
gives, per column, four 256→32-bit tables whose XOR is the MixColumns output.

### 3.3 Reduce 32-bit XORs to 4-bit XOR tables (Type-IV tables)

XORing four 32-bit words can't be a single table (2⁶⁴ entries). Instead it's done
nibble-by-nibble with **Type-IV tables**: each is a 256→4-bit table that XORs two
4-bit nibbles. A tree of these combines the four words into one.

### 3.4 Hide everything behind nibble encodings

So far an attacker could still read intermediate bytes. So every value crossing a
table boundary is wrapped in a secret random **bijection on 4 bits** (a "nibble
encoding"). Table `A`'s output encoding is `f`; table `B`'s input is pre-composed
with `f⁻¹`. The two cancel functionally, but in memory you only ever see `f(value)`
— random-looking. Encodings are applied to T-box outputs, every XOR-tree edge, and
the round boundaries.

The **external** input/output encodings are set to the identity here, so:

```
evaluate(tables, plaintext) == AES_encrypt(key, plaintext)     # exactly, bit for bit
```

This is what makes the iOS evaluator's output verifiable against the server's
reference AES. (A production build would use non-identity external encodings to
prevent code-lifting; that's noted in the limitations.)

### 3.5 The evaluation loop

Decoded to its essence (`wbaes.evaluate`, mirrored in `WhiteBoxAES.swift`):

```
state = plaintext (16 bytes)
for round r in 0..8:                       # rounds 1–9 of AES
    for each column c in 0..3:
        for each position p in 0..3:
            v = II[r][c][p][ state[ShiftRows(4c+p)] ]   # T-box ∘ Ty, 8 encoded nibbles
        combine the four v's via the XOR tree XOR[r][c]  # = encoded MixColumns column
    state = recombined nibbles
out[i] = II10[i][ state[ShiftRows(i)] ]    # round 10: SubBytes+ShiftRows+AddRoundKey, no MixColumns
return out (16 bytes ciphertext)
```

`II` holds rounds 1–9 (the T-box/MixColumns stage), `XOR` holds the per-round XOR
trees, and `II10` is the final round (which has no MixColumns). `sr_in` is the
ShiftRows source-index permutation.

---

## 4. Dynamic per-device diversity

"Diversity" means **no two devices ever receive the same white-box blob**, and
**compromising one device yields nothing reusable against another**. This is
enforced on two independent axes (`server/wbc/diversity.py`):

### 4.1 Key diversity (functional)

Each device hides a *different* AES key, derived from the application master key:

```
device_key = HMAC-SHA256( master_key, "WBC-KDF-v1" | device_id | key_version )[:16]
```

- The **master key never leaves the server** and is never placed in any table.
- An attacker who fully extracts one device's `device_key` learns nothing about
  any other device (HMAC is a PRF).
- The server never stores `device_key`; it re-derives it on demand for
  verification. Storage holds only `(device_id, seed, key_version, fingerprint)`.

### 4.2 Encoding diversity (structural)

Even for the *same* key, the table generator is seeded with a fresh random 16-byte
`device_seed`. The seed drives all the internal nibble bijections, so two devices'
serialized tables are **byte-different** (different SHA-256 fingerprint) while
computing the identical function:

```
fingerprint(device_A) != fingerprint(device_B)        # different bytes
evaluate(tables_A, x)  == evaluate(tables_B, x)        # iff same device_key
```

This defeats "extract once, clone everywhere" and lets the server identify exactly
which build a device is running.

### 4.3 Key rotation

`POST /api/v1/admin/rotate` increments the server's `key_version`. New
provisionings use the new version, which changes every `device_key` (KDF input
includes the version). Devices re-key by calling `reprovision`. Old devices keep
verifying against their stored version until they re-provision, so rotation is
non-breaking.

---

## 5. The table data format

`register` / `reprovision` return JSON. The `tables` object is the white-box blob
the device stores and evaluates. Schema:

| Field     | Type                         | Meaning |
|-----------|------------------------------|---------|
| `version` | int                          | Table format version (`1`) |
| `cipher`  | string                       | `"AES-128-WBENC"` |
| `sr_in`   | `[16]` of int 0–15           | ShiftRows source-index permutation |
| `II`      | `[9][4][4][256][8]` nibbles  | `[round][column][position][input byte] → 8 encoded nibbles`. Rounds 1–9 (T-box ∘ Ty) |
| `XOR`     | `[9][4][8][3][256]` nibbles  | `[round][column][nibble][step][index] → nibble`. The 3-step XOR tree combining 4 words |
| `II10`    | `[16][256]` bytes            | `[output byte][input byte] → ciphertext byte`. Final round |

Approximate counts: `II` = 9·4·4·256·8 = **294,912** nibbles, `XOR` =
9·4·8·3·256 = **221,184** nibbles, `II10` = 16·256 = **4,096** bytes. Serialized
JSON is **~1.8 MB** per device (fine for provisioning over the local network; a
production format would pack nibbles into bytes / use binary).

The **fingerprint** is `SHA-256(serialized_tables)[:16]` (32 hex chars) — a stable
identifier for one exact build.

---

## 6. Server: HTTP API reference

Base URL (dev): `http://127.0.0.1:8000`. Interactive docs at `/docs` (Swagger).

### `GET /health`
Liveness + versions.
```json
{ "status": "ok", "cipher": "AES-128-WBENC", "key_version": 1, "wbaes_version": 1 }
```

### `POST /api/v1/devices/register`
Register a device and receive a fresh, unique white-box.

Request:
```json
{ "name": "My iPhone", "device_id": "optional-client-id" }
```
`device_id` is optional; if omitted the server assigns `dev_<16 hex>`.

Response (`ProvisionResponse`):
```json
{
  "device_id": "dev_a9e813f570304d1d",
  "name": "My iPhone",
  "cipher": "AES-128-WBENC",
  "key_version": 1,
  "fingerprint": "e46473f17d2caa21",
  "tables": { "version": 1, "cipher": "AES-128-WBENC", "sr_in": [...], "II": [...], "XOR": [...], "II10": [...] }
}
```

### `POST /api/v1/devices/{device_id}/reprovision`
Issue a brand-new diversified white-box (new seed + current key version) for an
existing device. Same response shape as `register`. `404` if unknown.

### `POST /api/v1/devices/{device_id}/challenge`
Get a one-time random 16-byte challenge.
```json
{ "device_id": "dev_a9e813f570304d1d", "nonce": "1f3c...e2" }
```
The nonce is single-use and expires after **300 s**.

### `POST /api/v1/devices/{device_id}/verify`
Prove possession of the white-box.

Request:
```json
{ "nonce": "1f3c...e2", "ciphertext": "69c4e0d8...c55a" }
```
where `ciphertext = hex(whitebox_AES(nonce))` computed on the device.

Response:
```json
{ "device_id": "dev_...", "verified": true, "detail": "white-box output matches diversified key" }
```
The server re-derives `device_key`, recomputes `AES(device_key, nonce)`, and
compares. Errors: `404` unknown device, `400` if the challenge is unknown,
expired, or already used (replay protection).

### Admin
| Method | Path | Effect |
|--------|------|--------|
| `GET`    | `/api/v1/admin/devices`        | List provisioned devices (metadata only) |
| `DELETE` | `/api/v1/admin/devices/{id}`   | Revoke a device (deletes registry + challenges) |
| `POST`   | `/api/v1/admin/rotate`         | Bump key version for future provisionings |

> The admin routes are open in this demo. In production put them behind
> authentication (mTLS / operator token).

---

## 7. Server: internals

```
server/
  wbc/
    wbaes.py        white-box AES table generator + evaluator (the ground truth)
    diversity.py    diversify_key(), new_device_seed(), build_device_tables(), fingerprint()
  app/
    config.py       master key loading, DB path, key version
    store.py        SQLite registry (devices, challenges) + one-time challenge logic
    schemas.py      Pydantic request/response models
    main.py         FastAPI app: register, reprovision, challenge, verify, admin
  tests/test_wbc.py
  requirements.txt
  run.sh
```

- **Master key** (`config.py`): read from `WBC_MASTER_KEY` (32 hex = 16 bytes). If
  unset, a random key is generated once and cached in `server/master.key` so
  restarts stay consistent. In production this lives in an HSM/KMS.
- **Registry** (`store.py`): SQLite. The `devices` table stores
  `device_id, name, device_seed (hex), key_version, fingerprint, timestamps`. The
  `challenges` table enforces one-time, time-bounded nonces (`consume_challenge`
  marks `used=1` atomically and rejects anything older than 300 s).
- **Verification** uses the reference AES (`wbaes.aes_encrypt_block`) with the
  re-derived `device_key`. Because external encodings are the identity, this equals
  what the device's white-box produces — no need to regenerate the device's tables
  to verify.

---

## 8. iOS app: internals & flow

```
wbc_ios/WBC/WBC/
  WhiteBoxAES.swift   Codable table model + evaluator (port of wbaes.evaluate)
  WBCClient.swift     async/await HTTP client + wire models
  WBCStore.swift      persist meta (UserDefaults) + table blob (Documents, file-protected)
  WBCService.swift    orchestration: provision / encrypt / attest / reset
  ViewController.swift programmatic demo UI
  Info.plist          ATS exception for localhost HTTP
```

- **`WhiteBoxAES`** decodes the `tables` JSON into nested arrays and runs the exact
  evaluation loop from §3.5. Its output matches the server's reference AES
  bit-for-bit (verified against the FIPS-197 vector
  `00112233...eeff → 69c4e0d8...c55a`).
- **`WBCStore`** writes the table blob to the app sandbox with
  `.completeFileProtection`. The blob *is* the device secret post-provisioning; it
  is never re-fetched. (Production: encrypt at rest with a Secure-Enclave key.)
- **`WBCService`** is `@MainActor` and ties it together: `provision(name:)`,
  `reprovision()`, `encrypt(hexBlock:)`, `attest()`, `reset()`. On provision it
  extracts the raw `tables` sub-object from the response so the stored blob is
  exactly what the server emitted.
- **`ViewController`** is a programmatic UI (server URL field, status card, action
  buttons, log) demonstrating: **Provision → Encrypt → Attest → Re-provision /
  Reset**.

The Xcode project uses a filesystem-synchronized group, so every `.swift` file in
`wbc_ios/WBC/WBC/` is compiled automatically — no `.pbxproj` editing.

---

## 9. End-to-end walkthrough

1. **Provision.** App → `POST /register {name}`. Server derives `device_key`,
   builds diversified tables, stores `(seed, version, fingerprint)`, returns
   tables. App saves the blob locally. *Key never sent, never stored.*
2. **Encrypt (local).** App computes `whitebox_AES(0011...eeff)` by walking the
   tables. The key is never reconstructed in RAM.
3. **Attest.** App → `POST /challenge` → nonce. App computes
   `hex(whitebox_AES(nonce))` → `POST /verify`. Server re-derives `device_key`,
   recomputes `AES(device_key, nonce)`, compares → `verified: true`. A match proves
   the device holds a valid white-box **without the key ever being transmitted**.
4. **Rotate / re-provision.** Admin bumps `key_version`; device calls
   `reprovision` to get a fresh, re-keyed, re-encoded blob.

---

## 10. Running it

### Server
```bash
cd server
./run.sh                          # creates .venv, installs deps, serves on :8000
# or manually:
python -m venv .venv && ./.venv/bin/pip install -r requirements.txt
./.venv/bin/uvicorn app.main:app --reload
```
Optional config via env: `WBC_MASTER_KEY` (32 hex), `WBC_DB_PATH`,
`WBC_KEY_VERSION`.

Quick manual check:
```bash
curl -s localhost:8000/health
curl -s localhost:8000/api/v1/devices/register \
  -H 'content-type: application/json' -d '{"name":"My iPhone"}' | python -m json.tool | head
```

### iOS app
Open `wbc_ios/WBC/WBC.xcodeproj` in **Xcode**, pick a simulator, Run. The default
server URL is `http://127.0.0.1:8000` (editable in the UI). Tap **Provision →
Encrypt → Attest**. ATS is preconfigured to allow localhost HTTP.

> The repo was validated with Command Line Tools (the Swift evaluator was compiled
> and cross-checked against Python). Building the `.app` bundle requires full Xcode.

---

## 11. Testing

```bash
cd server && pytest -q       # 7 tests
```
Coverage:
- `test_whitebox_matches_reference_aes` — white-box output == reference AES over random inputs.
- `test_known_answer_vector` — FIPS-197 AES-128 known-answer vector.
- `test_per_device_diversity` — different devices → different keys *and* different fingerprints.
- `test_encoding_diversity_same_key` — same key, two seeds → different bytes, identical function.
- `test_register_challenge_verify_flow` — full API round trip + replay rejection.
- `test_verify_rejects_wrong_ciphertext` — bad ciphertext fails verification.
- `test_admin_list_and_revoke` — listing and revocation.

---

## 12. Threat model & limitations

**This is a credible learning scaffold, not a hardened product.**

What it gives you:
- The key never appears in device memory, storage, or on the wire.
- Static analysis of the blob does not reveal the key.
- Per-device key + encoding diversity; compromise of one device is contained.
- Server attestation without key disclosure; one-time, expiring challenges.

What it does **not** defend against (known weaknesses of academic white-box AES):
- **Differential Computation Analysis (DCA)** — a side-channel-style attack on
  recorded execution traces that extracts Chow-style keys automatically.
- **Differential Fault Analysis (DFA)** — injecting faults to recover the key.
- **Code lifting** — copying the whole table blob and running it as an oracle
  (mitigated by non-identity external encodings, which this demo omits so outputs
  stay verifiable).

For production:
- Use a **vetted commercial white-box** library (DCA/DFA-resistant).
- Add **device binding** (Secure Enclave) so the blob is useless if lifted.
- Use **limited-use keys** + **server-side velocity/anomaly controls** so any
  single extracted key has bounded value.
- Authenticate admin endpoints; encrypt the on-device blob at rest.

The *architecture* here — diversification, provisioning, attestation, rotation —
is the right shape; the table math is illustrative.

---

## 13. File-by-file reference

| Path | Role |
|------|------|
| `server/wbc/wbaes.py` | AES-128 primitives, white-box table generation, evaluation, (de)serialization |
| `server/wbc/diversity.py` | Per-device key KDF, random seed, table fingerprint, `build_device_tables` |
| `server/app/config.py` | Master key load/cache, DB path, current key version |
| `server/app/store.py` | SQLite device + challenge registry; one-time challenge consumption |
| `server/app/schemas.py` | Pydantic models for all requests/responses |
| `server/app/main.py` | FastAPI routes and provisioning/verification logic |
| `server/tests/test_wbc.py` | Correctness, diversity, and API tests |
| `wbc_ios/WBC/WBC/WhiteBoxAES.swift` | Table model + evaluator (matches Python) |
| `wbc_ios/WBC/WBC/WBCClient.swift` | Async HTTP client + wire models |
| `wbc_ios/WBC/WBC/WBCStore.swift` | On-device persistence of meta + table blob |
| `wbc_ios/WBC/WBC/WBCService.swift` | Provision / encrypt / attest orchestration |
| `wbc_ios/WBC/WBC/ViewController.swift` | Demo UI |

---

## 14. Glossary

- **White-box cryptography** — computing a keyed cipher so the key is never
  exposed even to an attacker with full control of the execution environment.
- **Chow construction** — the 2002 table-based white-box AES scheme implemented here.
- **T-box** — a lookup table fusing `AddRoundKey` and `SubBytes` (hides a key byte).
- **Ty table** — encodes one input byte's contribution to a MixColumns column.
- **Type-IV table** — a 4-bit XOR lookup table used to build XOR trees.
- **Nibble encoding** — a secret random bijection on 4 bits hiding intermediate values.
- **Diversification (KDF)** — deriving a unique per-device key from a master key.
- **Fingerprint** — `SHA-256(tables)[:16]`, identifying one exact white-box build.
- **Attestation** — proving a device holds a valid white-box via challenge-response.
- **DCA / DFA** — automated attacks that break academic white-box AES.
```
