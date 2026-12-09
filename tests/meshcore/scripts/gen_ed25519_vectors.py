#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
#
# tests/meshcore/scripts/gen_ed25519_vectors.py
#
# Makes and checks the two Ed25519 packs under tests/meshcore/vectors/ that
# are meshy's own (they are not the specification author's):
#
#   ed25519_rfc8032_vectors.json       the five Ed25519 test vectors of
#                                      RFC 8032, section 7.1, copied out of
#                                      the RFC's text by this script
#   ed25519_differential_vectors.json  key pairs, messages and signatures
#                                      made with OpenSSL (through the Python
#                                      `cryptography` package), and broken
#                                      variants of them that OpenSSL refuses
#
# The packs exist so that a backend with its own Ed25519 code (the mbedTLS
# backend, which uses Monocypher) can be held to the standard and to
# OpenSSL: derive every public key, reproduce every signature (Ed25519 is
# deterministic), accept every genuine one and refuse every broken one.
#
# Usage:
#   gen_ed25519_vectors.py rfc <rfc8032.txt> <out.json>
#       Extract section 7.1 from the RFC's text.  Each vector is checked
#       against OpenSSL before it is written, so a parsing slip cannot
#       produce a pack that looks right.
#   gen_ed25519_vectors.py differential <out.json>
#       Generate the differential pack.  The inputs come from a fixed
#       seed, so the same file is produced every time.
#   gen_ed25519_vectors.py differential --check <committed.json>
#       Regenerate and fail if the committed file differs.
#   gen_ed25519_vectors.py verify <rfc.json> <differential.json>
#       Check both committed packs against OpenSSL: every positive must
#       derive, sign and verify as stated; every negative must be refused.
#
# Needs the Python package `cryptography`.

import hashlib
import json
import re
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

RFC_FORMAT = 'meshy-ed25519-rfc8032-vectors-v1'
DIFF_FORMAT = 'meshy-ed25519-differential-vectors-v1'

# The order of the Ed25519 base point, RFC 8032 section 5.1.
L = 2**252 + 27742317777372353535851937790883648493


def keypair(seed):
    sk = Ed25519PrivateKey.from_private_bytes(seed)
    pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sk, pub


def openssl_verifies(pub, sig, msg):
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------------------------------------------------------------------------
# RFC 8032 section 7.1
# ---------------------------------------------------------------------------

def parse_rfc(text):
    # The section headings start a line; the table of contents indents them.
    start = text.index('\n7.1.  Test Vectors for Ed25519\n')
    end = text.index('\n7.2.  Test Vectors for Ed25519ctx\n', start)
    section = text[start:end]
    # Drop the page furniture the text rendering puts between pages.
    lines = []
    for line in section.split('\n'):
        if '\f' in line or re.match(r'^Josefsson & Liusvaara', line) or re.match(r'^RFC 8032 ', line):
            continue
        lines.append(line)
    section = '\n'.join(lines)
    vectors = []
    for block in section.split('-----TEST ')[1:]:
        name = block.split('\n', 1)[0].strip()
        m = re.search(r'ALGORITHM:\s*(\S+)\s+SECRET KEY:(.*?)PUBLIC KEY:(.*?)MESSAGE \(length (\d+) bytes?\):(.*?)SIGNATURE:(.*)',
                      block, re.S)
        if not m:
            raise SystemExit(f'could not parse TEST {name}')
        algorithm, sk_hex, pk_hex, msg_len, msg_hex, sig_hex = m.groups()
        if algorithm != 'Ed25519':
            raise SystemExit(f'TEST {name}: algorithm {algorithm!r}, expected Ed25519')
        # Each field is the lines of hex that follow its heading.  Anything
        # else there (the "-----" that closes the last vector) is not data.
        def clean(field):
            return ''.join(line.strip() for line in field.split('\n')
                           if re.fullmatch(r'\s*[0-9a-f]+\s*', line))
        seed, pub, msg, sig = (bytes.fromhex(clean(x)) for x in (sk_hex, pk_hex, msg_hex, sig_hex))
        if len(msg) != int(msg_len):
            raise SystemExit(f'TEST {name}: message is {len(msg)} bytes, the RFC says {msg_len}')
        vectors.append(dict(label='rfc8032_7_1_test_' + re.sub(r'[^0-9a-z]+', '_', name.lower()).strip('_'),
                            seed_hex=seed.hex(), pubkey_hex=pub.hex(), message_hex=msg.hex(), signature_hex=sig.hex()))
    return vectors


def check_positive(v):
    seed, pub, msg, sig = (bytes.fromhex(v[k]) for k in ('seed_hex', 'pubkey_hex', 'message_hex', 'signature_hex'))
    if len(seed) != 32 or len(pub) != 32 or len(sig) != 64:
        raise SystemExit(f'{v["label"]}: wrong field length')
    sk, derived = keypair(seed)
    if derived != pub:
        raise SystemExit(f'{v["label"]}: OpenSSL derives a different public key')
    if sk.sign(msg) != sig:
        raise SystemExit(f'{v["label"]}: OpenSSL produces a different signature')
    if not openssl_verifies(pub, sig, msg):
        raise SystemExit(f'{v["label"]}: OpenSSL does not verify the signature')


def cmd_rfc(rfc_path, out_path):
    text = open(rfc_path, encoding='utf-8').read()
    vectors = parse_rfc(text)
    if len(vectors) != 5:
        raise SystemExit(f'expected the five vectors of section 7.1, found {len(vectors)}')
    for v in vectors:
        check_positive(v)
    pack = dict(
        format_version=RFC_FORMAT,
        source='RFC 8032, "Edwards-Curve Digital Signature Algorithm (EdDSA)", section 7.1, test vectors for Ed25519',
        note='Copied out of the RFC text by tests/meshcore/scripts/gen_ed25519_vectors.py, which checks each '
             'against OpenSSL as it does so. SECRET KEY in the RFC is the 32-byte seed. This pack is meshy\'s, '
             'not the MeshCore specification author\'s.',
        rfc_text_sha256=hashlib.sha256(text.encode('utf-8')).hexdigest(),
        vectors=vectors)
    with open(out_path, 'w') as f:
        json.dump(pack, f, indent=1)
        f.write('\n')
    print(f'{len(vectors)} RFC 8032 vectors written to {out_path}')


# ---------------------------------------------------------------------------
# Differential pack
# ---------------------------------------------------------------------------

class Stream:
    """Bytes from SHA-256 in counter mode: the same on every machine."""
    def __init__(self, label):
        self.label = label.encode()
        self.counter = 0

    def take(self, n):
        out = b''
        while len(out) < n:
            out += hashlib.sha256(self.label + self.counter.to_bytes(8, 'big')).digest()
            self.counter += 1
        return out[:n]

    def below(self, n):
        return int.from_bytes(self.take(8), 'big') % n


def flip(data, bit):
    b = bytearray(data)
    b[bit // 8] ^= 1 << (bit % 8)
    return bytes(b)


def make_differential():
    rng = Stream('meshy ed25519 differential pack v1')
    lengths = list(range(0, 120)) + [127, 128, 129, 255, 256, 1023, 1024, 2048]
    positives = []
    for i, n in enumerate(lengths):
        seed, msg = rng.take(32), rng.take(n)
        sk, pub = keypair(seed)
        positives.append(dict(label=f'sign_{i:03d}_len_{n}', seed_hex=seed.hex(), pubkey_hex=pub.hex(),
                              message_hex=msg.hex(), signature_hex=sk.sign(msg).hex()))

    negatives = []

    def add(kind, base, pub, sig, msg, why):
        if openssl_verifies(pub, sig, msg):
            # Would be a finding about the mutation, not about a backend.
            raise SystemExit(f'{kind} of {base["label"]} still verifies under OpenSSL')
        negatives.append(dict(label=f'{kind}_of_{base["label"]}', kind=kind, pubkey_hex=pub.hex(),
                              message_hex=msg.hex(), signature_hex=sig.hex(), why=why))

    for i, p in enumerate(positives):
        pub, msg, sig = (bytes.fromhex(p[k]) for k in ('pubkey_hex', 'message_hex', 'signature_hex'))
        other = positives[(i + 1) % len(positives)]
        # Two kinds per positive, taken in turn, so every kind meets many keys.
        kinds = ['flip_message_bit', 'flip_r_bit', 'flip_s_bit', 'flip_pubkey_bit', 's_plus_l',
                 'truncated_message', 'extended_message', 'other_key', 'zero_signature', 'r_and_s_swapped']
        for kind in (kinds[(2 * i) % len(kinds)], kinds[(2 * i + 1) % len(kinds)]):
            if kind == 'flip_message_bit':
                if not msg:
                    continue
                add(kind, p, pub, sig, flip(msg, rng.below(len(msg) * 8)), 'one bit of the message changed')
            elif kind == 'flip_r_bit':
                add(kind, p, pub, flip(sig, rng.below(256)), msg, 'one bit of R changed')
            elif kind == 'flip_s_bit':
                # The low 252 bits, so the result is still below L often enough
                # to test the equation and not only the range check.
                add(kind, p, pub, flip(sig, 256 + rng.below(252)), msg, 'one bit of S changed')
            elif kind == 'flip_pubkey_bit':
                add(kind, p, flip(pub, rng.below(256)), sig, msg, 'one bit of the public key changed')
            elif kind == 's_plus_l':
                s = int.from_bytes(sig[32:], 'little') + L
                add(kind, p, pub, sig[:32] + s.to_bytes(32, 'little'), msg,
                    'S replaced by S + L: the same value modulo the group order, and not canonical')
            elif kind == 'truncated_message':
                if not msg:
                    continue
                add(kind, p, pub, sig, msg[:-1], 'last byte of the message dropped')
            elif kind == 'extended_message':
                add(kind, p, pub, sig, msg + b'\x00', 'a zero byte added to the message')
            elif kind == 'other_key':
                add(kind, p, bytes.fromhex(other['pubkey_hex']), sig, msg, 'checked against another key')
            elif kind == 'zero_signature':
                add(kind, p, pub, bytes(64), msg, 'all-zero signature')
            elif kind == 'r_and_s_swapped':
                add(kind, p, pub, sig[32:] + sig[:32], msg, 'the two halves of the signature exchanged')
    return dict(
        format_version=DIFF_FORMAT,
        source='Generated by tests/meshcore/scripts/gen_ed25519_vectors.py with OpenSSL, through the Python '
               '`cryptography` package. Inputs come from SHA-256 in counter mode over a fixed label.',
        note='This pack is meshy\'s, not the MeshCore specification author\'s. Positives: OpenSSL derived the '
             'public key and made the signature. Negatives: OpenSSL refuses each one; a backend must too.',
        positives=positives,
        negatives=negatives)


def dump(pack):
    return json.dumps(pack, indent=1) + '\n'


def cmd_differential(args):
    pack = make_differential()
    text = dump(pack)
    if args and args[0] == '--check':
        committed = open(args[1]).read()
        if committed != text:
            raise SystemExit(f'{args[1]} is not what this script generates; regenerate it, do not edit it')
        print(f'{args[1]}: matches ({len(pack["positives"])} positives, {len(pack["negatives"])} negatives)')
        return
    open(args[0], 'w').write(text)
    print(f'{len(pack["positives"])} positives and {len(pack["negatives"])} negatives written to {args[0]}')


def cmd_verify(rfc_path, diff_path):
    rfc = json.load(open(rfc_path))
    if rfc.get('format_version') != RFC_FORMAT or len(rfc['vectors']) != 5:
        raise SystemExit(f'{rfc_path}: not the RFC 8032 pack')
    for v in rfc['vectors']:
        check_positive(v)
    diff = json.load(open(diff_path))
    if diff.get('format_version') != DIFF_FORMAT:
        raise SystemExit(f'{diff_path}: not the differential pack')
    for v in diff['positives']:
        check_positive(v)
    for v in diff['negatives']:
        pub, msg, sig = (bytes.fromhex(v[k]) for k in ('pubkey_hex', 'message_hex', 'signature_hex'))
        if openssl_verifies(pub, sig, msg):
            raise SystemExit(f'{v["label"]}: OpenSSL verifies a negative')
    print(f'ok: {len(rfc["vectors"])} RFC vectors, {len(diff["positives"])} positives and '
          f'{len(diff["negatives"])} negatives agree with OpenSSL')


def main(argv):
    if len(argv) == 4 and argv[1] == 'rfc':
        cmd_rfc(argv[2], argv[3])
    elif len(argv) in (3, 4) and argv[1] == 'differential':
        cmd_differential(argv[2:])
    elif len(argv) == 4 and argv[1] == 'verify':
        cmd_verify(argv[2], argv[3])
    else:
        sys.stderr.write(__doc__ or 'see the comment at the top of this file\n')
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
