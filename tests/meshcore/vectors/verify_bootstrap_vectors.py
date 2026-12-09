#!/usr/bin/env python3
"""
verify_bootstrap_vectors.py

Independent Python re-derivation of every value in
``meshcore_lite_bootstrap_vectors.json``.

For each non-marker vector we recompute the expected outputs from inputs
using ``cryptography`` (pyca) for the standard primitives and a small
hand-rolled implementation of the Ed25519->Curve25519 transposition (the
only meshcore-specific path; libsodium-equivalent semantics).

Counts every individual byte-for-byte assertion and prints a single
PASS / FAIL line at the bottom.  Used as a sanity gate before any C++ is
written.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature


# ---------- helpers ---------------------------------------------------------


def hx(s: str) -> bytes:
    return bytes.fromhex(s)


def h(b: bytes) -> str:
    return b.hex()


# ---------- Encrypt-then-MAC composite (spec §3) ----------------------------


def composite_encrypt(key32: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """Returns (mac2, ciphertext).

    Walks plaintext in 16-byte blocks.  If the plaintext length is not a
    multiple of 16, the final partial block is right-padded with zero
    bytes to 16 and encrypted.  If it IS a multiple of 16, NO extra
    block is added.  The MAC is HMAC-SHA-256(key32, ciphertext)[:2].
    """
    assert len(key32) == 32
    aes_key = key32[:16]
    blocks: list[bytes] = []
    for i in range(0, len(plaintext), 16):
        block = plaintext[i : i + 16]
        if len(block) < 16:
            block = block + b"\x00" * (16 - len(block))
        ctx = Cipher(algorithms.AES(aes_key), modes.ECB()).encryptor()
        blocks.append(ctx.update(block) + ctx.finalize())
    ciphertext = b"".join(blocks)
    mac = hmac.new(key32, ciphertext, hashlib.sha256).digest()[:2]
    return mac, ciphertext


# ---------- Ed25519 -> Curve25519 transposition -----------------------------
#
# This is the single meshcore-specific cryptographic transformation.  It
# matches libsodium's ``crypto_sign_ed25519_pk_to_curve25519`` (public
# key) and ``crypto_sign_ed25519_sk_to_curve25519`` (private/secret
# scalar) functions, which are the canonical specification.
#
# Public key transposition:
#   Given Ed25519 pubkey A (32 bytes), interpreted as a compressed point
#   on the Edwards curve ed25519, recover the y-coordinate (low 255
#   bits, sign bit zeroed) and convert to the Montgomery u-coordinate
#   via the standard map  u = (1 + y) / (1 - y) (mod p).
#
# Private key transposition:
#   Given the Ed25519 32-byte seed, take SHA-512(seed), keep the lower
#   32 bytes, clamp per RFC 7748 (clear bits 0,1,2 of byte 0; clear bit
#   7 of byte 31; set bit 6 of byte 31).  That is the X25519 secret
#   scalar.


P = 2 ** 255 - 19


def _modinv(a: int, m: int = P) -> int:
    return pow(a, -1, m)


def ed25519_pk_to_curve25519(ed_pk: bytes) -> bytes:
    assert len(ed_pk) == 32
    # The Ed25519 compressed-point encoding is little-endian y with the
    # sign bit of x stored in the high bit of the last byte.  For the
    # transposition we only need y.
    y = int.from_bytes(ed_pk, "little") & ((1 << 255) - 1)
    # Map: u = (1 + y) / (1 - y) (mod p).
    u = ((1 + y) * _modinv((1 - y) % P)) % P
    return u.to_bytes(32, "little")


def ed25519_sk_to_curve25519(ed_seed: bytes) -> bytes:
    assert len(ed_seed) == 32
    h_ = hashlib.sha512(ed_seed).digest()
    s = bytearray(h_[:32])
    s[0] &= 248
    s[31] &= 127
    s[31] |= 64
    return bytes(s)


def x25519_raw(scalar: bytes, u_coord: bytes) -> bytes:
    """RFC 7748 X25519, using cryptography's primitive."""
    priv = X25519PrivateKey.from_private_bytes(scalar)
    pub = X25519PublicKey.from_public_bytes(u_coord)
    return priv.exchange(pub)


# ---------- vector handlers --------------------------------------------------


class Counter:
    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []

    def assert_eq(self, label: str, actual: bytes, expected: bytes) -> None:
        if actual == expected:
            self.passed += 1
        else:
            self.failed += 1
            self.failures.append(
                f"  {label}\n    expected: {h(expected)}\n    got:      {h(actual)}"
            )

    def assert_true(self, label: str, condition: bool) -> None:
        if condition:
            self.passed += 1
        else:
            self.failed += 1
            self.failures.append(f"  {label}: condition was False")

    def assert_false(self, label: str, condition: bool) -> None:
        self.assert_true(label, not condition)


def run_hash(c: Counter, v: dict) -> None:
    out = hashlib.sha256(hx(v["input_hex"])).digest()
    c.assert_eq(f"sha256[{v['label']}]", out, hx(v["output_hex"]))


def run_hmac_truncated(c: Counter, v: dict) -> None:
    full = hmac.new(hx(v["key_hex"]), hx(v["input_hex"]), hashlib.sha256).digest()
    c.assert_eq(f"hmac_full[{v['label']}]", full, hx(v["full_hmac_hex"]))
    c.assert_eq(f"hmac_trunc2[{v['label']}]", full[:2], hx(v["truncated_2byte_hex"]))


def run_aes128_block(c: Counter, v: dict) -> None:
    enc = Cipher(algorithms.AES(hx(v["key_hex"])), modes.ECB()).encryptor()
    out = enc.update(hx(v["plaintext_hex"])) + enc.finalize()
    c.assert_eq(f"aes128_ecb[{v['label']}]", out, hx(v["ciphertext_hex"]))


def run_etm(c: Counter, v: dict) -> None:
    mac, ct = composite_encrypt(hx(v["key_hex"]), hx(v["plaintext_hex"]))
    c.assert_eq(f"etm.mac[{v['label']}]", mac, hx(v["mac_hex"]))
    c.assert_eq(f"etm.ct[{v['label']}]", ct, hx(v["ciphertext_hex"]))


def run_ed25519_sign_verify(c: Counter, v: dict) -> None:
    priv = Ed25519PrivateKey.from_private_bytes(hx(v["seed_hex"]))
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    c.assert_eq(f"ed25519.pub[{v['label']}]", pub_bytes, hx(v["pubkey_hex"]))
    sig = priv.sign(hx(v["message_hex"]))
    c.assert_eq(f"ed25519.sig[{v['label']}]", sig, hx(v["signature_hex"]))
    pub = Ed25519PublicKey.from_public_bytes(hx(v["pubkey_hex"]))
    try:
        pub.verify(hx(v["signature_hex"]), hx(v["message_hex"]))
        verified = True
    except InvalidSignature:
        verified = False
    c.assert_true(f"ed25519.verify[{v['label']}]", verified == v["verify_clean"])


def run_ed25519_verify_negative(c: Counter, v: dict) -> None:
    pub = Ed25519PublicKey.from_public_bytes(hx(v["pubkey_hex"]))
    try:
        pub.verify(hx(v["signature_hex"]), hx(v["message_hex"]))
        verified = True
    except InvalidSignature:
        verified = False
    c.assert_false(f"ed25519.verify_negative[{v['label']}]", verified)


def run_x25519_raw(c: Counter, v: dict) -> None:
    out = x25519_raw(hx(v["scalar_hex"]), hx(v["u_coord_hex"]))
    c.assert_eq(f"x25519[{v['label']}]", out, hx(v["shared_hex"]))


def run_ecdh_via_transposition(c: Counter, v: dict) -> None:
    label = v["label"]
    seed_a, seed_b = hx(v["seed_a_hex"]), hx(v["seed_b_hex"])

    # 1. Seeds -> Ed25519 public keys.
    pub_a_ed = (
        Ed25519PrivateKey.from_private_bytes(seed_a)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    pub_b_ed = (
        Ed25519PrivateKey.from_private_bytes(seed_b)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    c.assert_eq(f"ecdh.pubA_ed[{label}]", pub_a_ed, hx(v["pubkey_a_ed25519_hex"]))
    c.assert_eq(f"ecdh.pubB_ed[{label}]", pub_b_ed, hx(v["pubkey_b_ed25519_hex"]))

    # 2. Public keys: Ed25519 -> Curve25519.
    pub_a_curve = ed25519_pk_to_curve25519(pub_a_ed)
    pub_b_curve = ed25519_pk_to_curve25519(pub_b_ed)
    c.assert_eq(f"ecdh.pubA_curve[{label}]", pub_a_curve, hx(v["pubkey_a_curve25519_hex"]))
    c.assert_eq(f"ecdh.pubB_curve[{label}]", pub_b_curve, hx(v["pubkey_b_curve25519_hex"]))

    # 3. Both endpoints derive the same shared secret.
    priv_a_curve = ed25519_sk_to_curve25519(seed_a)
    priv_b_curve = ed25519_sk_to_curve25519(seed_b)
    shared_from_a = x25519_raw(priv_a_curve, pub_b_curve)
    shared_from_b = x25519_raw(priv_b_curve, pub_a_curve)
    expected = hx(v["shared_secret_hex"])
    c.assert_eq(f"ecdh.shared_from_A[{label}]", shared_from_a, expected)
    c.assert_eq(f"ecdh.shared_from_B[{label}]", shared_from_b, expected)


# ---------- driver ----------------------------------------------------------


HANDLERS = {
    "hash": run_hash,
    "hmac_truncated": run_hmac_truncated,
    "aes128_ecb_block": run_aes128_block,
    "encrypt_then_mac": run_etm,
    "ed25519_sign_verify": run_ed25519_sign_verify,
    "ed25519_verify_negative": run_ed25519_verify_negative,
    "x25519_raw": run_x25519_raw,
    "ecdh_via_ed25519_transposition": run_ecdh_via_transposition,
}


def main(path: Path) -> int:
    with path.open() as f:
        doc = json.load(f)

    print(f"format_version: {doc['format_version']}")
    print(f"vector count:   {len(doc['vectors'])}")

    c = Counter()
    section = "<unset>"
    for v in doc["vectors"]:
        kind = v["kind"]
        if kind == "constant":
            section = v["label"]
            print(f"\n--- {section} ---")
            continue
        handler = HANDLERS.get(kind)
        if handler is None:
            print(f"  ! no handler for kind={kind} label={v.get('label')}")
            c.failed += 1
            c.failures.append(f"  no handler for kind={kind}")
            continue
        handler(c, v)
        print(f"  {v['label']}: ok")

    print()
    print(f"assertions passed: {c.passed}")
    print(f"assertions failed: {c.failed}")
    if c.failures:
        print("\nfailures:")
        for f_ in c.failures:
            print(f_)
        return 1
    print("\nAll vectors verified.")
    return 0


if __name__ == "__main__":
    p = Path(sys.argv[1] if len(sys.argv) > 1 else "meshcore_lite_bootstrap_vectors.json")
    sys.exit(main(p))
