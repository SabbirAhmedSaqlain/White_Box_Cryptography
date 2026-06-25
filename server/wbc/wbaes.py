"""
White-Box AES-128 (encryption) — Chow/Muir-style table construction with 4-bit
nibble encodings.

PURPOSE
-------
This module turns a fixed AES-128 key into a set of lookup tables that compute
AES encryption *without the key ever appearing in the clear*. The round keys are
absorbed into the tables, and every intermediate value crossing a table boundary
is hidden behind a random 4-bit "nibble" bijection. Static inspection of the
tables does not reveal the key, and grepping the serialized blob for the key
bytes finds nothing.

This is used in the HCE wallet to protect the per-card Limited-Use Key (LUK):
the server generates these tables for a LUK and ships them to the device; the
device computes  SUK = AES_LUK(diversifier)  using the tables, so the LUK itself
is never materialized in app memory or storage.

SECURITY NOTE (read before shipping)
------------------------------------
This is a *credible scaffold*, not a hardened product. It implements the core
Chow construction (T-boxes + Ty MixColumns tables + Type-IV XOR tables + nibble
encodings) but omits the wide linear "mixing bijections" and other countermeasures.
Academic white-box AES schemes — including the original Chow construction — are
breakable by Differential Computation Analysis (DCA) and fault attacks (DFA).
A production deployment MUST use a vetted commercial white-box library, combine
it with device binding (Secure Enclave), server-side velocity controls, and
limited-use keys so that any single extracted key has bounded value.

The table format here is deliberately simple and language-neutral so the iOS
Swift evaluator (HCEWalletKit) can consume the exact tables this module emits.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import List

# --------------------------------------------------------------------------- #
# AES-128 primitives                                                          #
# --------------------------------------------------------------------------- #

_SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]

_RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]

# ShiftRows source index: out[b] = in[_SR_IN[b]]  (state stored column-major)
_SR_IN = [0,5,10,15,4,9,14,3,8,13,2,7,12,1,6,11]

# MixColumns per-row multiplier for each position p (0..3) within a column.
#   p=0 -> (2,1,1,3), p=1 -> (3,2,1,1), p=2 -> (1,3,2,1), p=3 -> (1,1,3,2)
_MC = [(2, 1, 1, 3), (3, 2, 1, 1), (1, 3, 2, 1), (1, 1, 3, 2)]


def _gmul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8) with the AES reduction polynomial."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def key_expansion(key: bytes) -> List[List[int]]:
    """Expand a 16-byte key into 11 round keys (each a list of 16 ints)."""
    assert len(key) == 16
    words = [list(key[i * 4:i * 4 + 4]) for i in range(4)]
    for i in range(4, 44):
        t = list(words[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]                      # RotWord
            t = [_SBOX[b] for b in t]              # SubWord
            t[0] ^= _RCON[i // 4 - 1]
        words.append([words[i - 4][j] ^ t[j] for j in range(4)])
    return [sum((words[4 * r + c] for c in range(4)), []) for r in range(11)]


def aes_encrypt_block(key: bytes, pt: bytes) -> bytes:
    """Reference AES-128 single-block encryption (used as ground truth)."""
    rk = key_expansion(key)
    s = [pt[i] ^ rk[0][i] for i in range(16)]
    for r in range(1, 10):
        s = [_SBOX[b] for b in s]                  # SubBytes
        s = [s[_SR_IN[i]] for i in range(16)]      # ShiftRows
        ns = [0] * 16                              # MixColumns
        for c in range(4):
            col = s[4 * c:4 * c + 4]
            for row in range(4):
                ns[4 * c + row] = (
                    _gmul(_MC[0][row], col[0]) ^ _gmul(_MC[1][row], col[1])
                    ^ _gmul(_MC[2][row], col[2]) ^ _gmul(_MC[3][row], col[3])
                )
        s = [ns[i] ^ rk[r][i] for i in range(16)]  # AddRoundKey
    s = [_SBOX[b] for b in s]
    s = [s[_SR_IN[i]] for i in range(16)]
    s = [s[i] ^ rk[10][i] for i in range(16)]
    return bytes(s)


# --------------------------------------------------------------------------- #
# Deterministic nibble-encoding generator                                     #
# --------------------------------------------------------------------------- #

class _Rng:
    """Deterministic byte stream from a seed (SHA-256 in counter mode)."""

    def __init__(self, seed: bytes):
        self._seed = seed
        self._buf = b""
        self._ctr = 0

    def byte(self) -> int:
        if not self._buf:
            self._buf = hashlib.sha256(self._seed + self._ctr.to_bytes(8, "big")).digest()
            self._ctr += 1
        b, self._buf = self._buf[0], self._buf[1:]
        return b


def _nibble_perm(rng: _Rng) -> List[int]:
    """Random permutation of 0..15 via Fisher-Yates."""
    p = list(range(16))
    for i in range(15, 0, -1):
        j = rng.byte() % (i + 1)
        p[i], p[j] = p[j], p[i]
    return p


def _inv(p: List[int]) -> List[int]:
    inv = [0] * len(p)
    for i, v in enumerate(p):
        inv[v] = i
    return inv


@dataclass
class _Enc:
    """A byte-wide encoding made of two independent nibble bijections."""
    hi: List[int]
    lo: List[int]

    @property
    def hi_inv(self) -> List[int]:
        return _inv(self.hi)

    @property
    def lo_inv(self) -> List[int]:
        return _inv(self.lo)

    def decode(self, x: int) -> int:
        return (self.hi_inv[x >> 4] << 4) | self.lo_inv[x & 0xF]

    def encode(self, x: int) -> int:
        return (self.hi[x >> 4] << 4) | self.lo[x & 0xF]


def _identity_enc() -> _Enc:
    ident = list(range(16))
    return _Enc(ident[:], ident[:])


# --------------------------------------------------------------------------- #
# White-box table generation                                                  #
# --------------------------------------------------------------------------- #

WBAES_VERSION = 1


def generate_tables(key: bytes, device_seed: bytes) -> dict:
    """
    Build white-box AES-128 encryption tables for `key`, personalized by
    `device_seed` (so two devices get different — though equivalent — tables).

    Returns a JSON-serializable dict consumed by `WBAES.evaluate` (Python) and by
    the Swift `WhiteBoxAES` evaluator. External input/output encodings are the
    identity, so evaluate(tables, pt) == aes_encrypt_block(key, pt) exactly.
    """
    assert len(key) == 16
    rk = key_expansion(key)
    rng = _Rng(b"WBAES\x01" + device_seed)

    # Boundary encodings E[r][byte] between round r and r+1 (E[0] = identity in).
    E: List[List[_Enc]] = [[_identity_enc() for _ in range(16)]]
    for _r in range(1, 9):
        E.append([_Enc(_nibble_perm(rng), _nibble_perm(rng)) for _ in range(16)])

    # ty[p][s] -> the 4 MixColumns output bytes contributed by position p.
    def ty(p: int, s: int) -> List[int]:
        return [_gmul(_MC[p][row], s) for row in range(4)]

    II = []        # II[r-1][c][p] : 256 -> list[8 nibbles]
    XOR = []       # XOR[r-1][c][n][step] : 256 -> nibble
    for r in range(1, 10):
        in_E = E[r - 1]
        out_E = E[r] if r < 9 else None  # r==9 boundary handled below

        # Per-round output-side nibble encodings:
        # A: encodings on each II 32-bit output (4 inputs to the XOR network)
        A = [[[_nibble_perm(rng) for _ in range(8)] for _ in range(4)] for _ in range(4)]
        B1 = [[_nibble_perm(rng) for _ in range(8)] for _ in range(4)]
        B2 = [[_nibble_perm(rng) for _ in range(8)] for _ in range(4)]

        # For r==9 the next consumer is round 10 (II10). It expects boundary E9.
        if r == 9:
            E.append([_Enc(_nibble_perm(rng), _nibble_perm(rng)) for _ in range(16)])
            out_E = E[9]

        round_II = []
        round_XOR = []
        for c in range(4):
            col_II = []
            for p in range(4):
                j = _SR_IN[4 * c + p]
                k = rk[r - 1][j]
                ienc = in_E[j]
                table = []
                for x in range(256):
                    b = ienc.decode(x)
                    s = _SBOX[b ^ k]
                    w = ty(p, s)                       # 4 bytes
                    nibs = []
                    for byte_idx in range(4):
                        nibs.append(w[byte_idx] >> 4)
                        nibs.append(w[byte_idx] & 0xF)
                    enc = [A[c][p][n][nibs[n]] for n in range(8)]
                    table.append(enc)
                col_II.append(table)
            round_II.append(col_II)

            # XOR network: combine p=0..3 for each of 8 nibbles.
            col_XOR = []
            for n in range(8):
                a0, a1, a2, a3 = (A[c][0][n], A[c][1][n], A[c][2][n], A[c][3][n])
                ia0, ia1, ia2, ia3 = _inv(a0), _inv(a1), _inv(a2), _inv(a3)
                b1, b2 = B1[c][n], B2[c][n]
                ib1, ib2 = _inv(b1), _inv(b2)
                # final output encoding = boundary encoding for this byte/nibble
                byte_pos = 4 * c + n // 2
                final = out_E[byte_pos].hi if n % 2 == 0 else out_E[byte_pos].lo

                step0 = [b1[ia0[lo >> 4] ^ ia1[lo & 0xF]] for lo in range(256)]
                step1 = [b2[ib1[lo >> 4] ^ ia2[lo & 0xF]] for lo in range(256)]
                step2 = [final[ib2[lo >> 4] ^ ia3[lo & 0xF]] for lo in range(256)]
                col_XOR.append([step0, step1, step2])
            round_XOR.append(col_XOR)

        II.append(round_II)
        XOR.append(round_XOR)

    # Round 10: II10[i] : 256 -> ciphertext byte (identity external output).
    II10 = []
    for i in range(16):
        j = _SR_IN[i]
        k9 = rk[9][j]
        k10 = rk[10][i]
        ienc = E[9][j]
        table = []
        for x in range(256):
            b = ienc.decode(x)
            table.append((_SBOX[b ^ k9] ^ k10) & 0xFF)
        II10.append(table)

    return {
        "version": WBAES_VERSION,
        "cipher": "AES-128-WBENC",
        "sr_in": _SR_IN,
        "II": II,
        "XOR": XOR,
        "II10": II10,
    }


# --------------------------------------------------------------------------- #
# White-box evaluation (mirror of Swift evaluator)                            #
# --------------------------------------------------------------------------- #

def evaluate(tables: dict, pt: bytes) -> bytes:
    """Run the white-box tables on a 16-byte plaintext, returning 16 bytes."""
    assert len(pt) == 16
    sr = tables["sr_in"]
    II = tables["II"]
    XOR = tables["XOR"]
    II10 = tables["II10"]

    state = list(pt)
    for r in range(9):
        new_state = [0] * 16
        rII, rXOR = II[r], XOR[r]
        for c in range(4):
            outs = [rII[c][p][state[sr[4 * c + p]]] for p in range(4)]
            col = rXOR[c]
            for n in range(8):
                v = outs[0][n]
                v = col[n][0][(v << 4) | outs[1][n]]
                v = col[n][1][(v << 4) | outs[2][n]]
                v = col[n][2][(v << 4) | outs[3][n]]
                byte_pos = 4 * c + n // 2
                if n % 2 == 0:
                    new_state[byte_pos] = (new_state[byte_pos] & 0x0F) | (v << 4)
                else:
                    new_state[byte_pos] = (new_state[byte_pos] & 0xF0) | v
        state = new_state

    out = [II10[i][state[sr[i]]] for i in range(16)]
    return bytes(out)


def serialize(tables: dict) -> str:
    return json.dumps(tables, separators=(",", ":"))


def deserialize(blob: str) -> dict:
    return json.loads(blob)
