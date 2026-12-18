#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
#
# tests/meshcore/scripts/gen_synthetic_fixtures_inc.py
#
# Emit a C++ header with the synthetic pack's *fixtures* (identities,
# pinned pairwise shared secrets) and, for every vector whose payload is
# PAIR-ENC or ANON-ENC, who sent it to whom.  test_envelope_e2e.cpp uses
# this to drive the one-shot encrypt/decrypt entry points from seeds and
# public keys, with no hex typed into the test source.
#
# Sender and recipient are resolved from the vector itself:
#   PAIR-ENC: dest_hash / src_hash are the first pubkey byte, which is
#             unique across the four fixture identities.
#   ANON-ENC: dest_hash for the recipient, sender_pubkey_hex for the
#             sender.
# The script fails loudly if a hash does not resolve to exactly one
# identity, so a future pack that breaks the uniqueness assumption
# cannot silently mis-pair a vector.
#
# Strictness: like the other generators, this one exits non-zero, naming
# the vector and key, on an unknown format_version, an unknown vector
# `kind`, a fixture or envelope object whose keys are not exactly the
# ones it knows, or a value of the wrong type or length.
#
# Usage: gen_synthetic_fixtures_inc.py <input.json> <output.inc>

import json
import os
import re
import sys


def cstr(s):
    return 'R"____v(' + s + ')____v"'


FORMAT_VERSION = 'meshcore-lite-synthetic-vectors-v1.2.1'
FIXTURE_KEYS = {'identities', 'channels', 'shared_secrets', 'constants'}
IDENTITY_KEYS = {'seed_hex', 'pubkey_hex', 'pubkey_first_byte_hex'}
PAIR_ENC_KEYS = {'dest_hash', 'src_hash', 'plaintext'}
ANON_ENC_KEYS = {'dest_hash', 'sender_pubkey_hex', 'plaintext'}
KNOWN_KINDS = {'section_marker'}
HEX_RE = re.compile(r'^(?:[0-9a-f]{2})*$')


class PackError(Exception):
    pass


def need_hex(where, v, nbytes):
    if not isinstance(v, str) or not HEX_RE.match(v) or len(v) != 2 * nbytes:
        raise PackError(f'{where}: expected {nbytes} bytes of lowercase hex, got {v!r}')
    return v


def need_keys(where, d, allowed):
    """`d` must be an object with exactly the keys in `allowed`."""
    if not isinstance(d, dict):
        raise PackError(f'{where}: expected an object, got {type(d).__name__}')
    if set(d) != set(allowed):
        raise PackError(f'{where}: keys {sorted(d)} are not the expected {sorted(allowed)}; '
                        f'teach gen_synthetic_fixtures_inc.py what changed')


def need_hash(where, v):
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 255:
        raise PackError(f'{where}: expected a byte, got {v!r}')
    return v


def parse(doc):
    """Returns (names, idents, pairs, enc).  Raises PackError on anything
    it does not understand, so a changed pack stops the build instead of
    producing a header that silently omits something."""
    if not isinstance(doc, dict) or doc.get('format_version') != FORMAT_VERSION:
        raise PackError(f'format_version is {doc.get("format_version")!r}, '
                        f'this script understands {FORMAT_VERSION!r}')
    fx = doc.get('fixtures')
    need_keys('fixtures', fx, FIXTURE_KEYS)
    if not isinstance(fx['identities'], dict) or not fx['identities']:
        raise PackError('fixtures.identities must be a non-empty object')

    names = list(fx['identities'].keys())
    idents = [fx['identities'][n] for n in names]
    for n, d in zip(names, idents):
        where = f'fixtures.identities.{n}'
        need_keys(where, d, IDENTITY_KEYS)
        need_hex(f'{where}.seed_hex', d['seed_hex'], 32)
        need_hex(f'{where}.pubkey_hex', d['pubkey_hex'], 32)
        if need_hex(f'{where}.pubkey_first_byte_hex', d['pubkey_first_byte_hex'], 1) \
                != d['pubkey_hex'][:2]:
            raise PackError(f'{where}: pubkey_first_byte_hex is not the first byte of pubkey_hex')

    def by_hash(where, h):
        hits = [i for i, d in enumerate(idents)
                if int(d['pubkey_hex'][:2], 16) == h]
        if len(hits) != 1:
            raise PackError(f'{where}: hash 0x{h:02x} resolves to {len(hits)} fixture identities')
        return hits[0]

    def by_pubkey(where, pk):
        hits = [i for i, d in enumerate(idents) if d['pubkey_hex'] == pk]
        if len(hits) != 1:
            raise PackError(f'{where}: pubkey {pk[:16]}... resolves to {len(hits)} '
                            f'fixture identities')
        return hits[0]

    vectors = doc.get('vectors')
    if not isinstance(vectors, list):
        raise PackError('top-level "vectors" must be a list')
    enc = []
    for i, v in enumerate(vectors):
        if not isinstance(v, dict):
            raise PackError(f'vectors[{i}] is not an object')
        where = f'vector {v.get("label")!r}'
        if 'kind' in v:
            if v['kind'] not in KNOWN_KINDS:
                raise PackError(f'{where}: unknown kind {v["kind"]!r}; '
                                f'known kinds: {sorted(KNOWN_KINDS)}')
            continue
        gt = v.get('ground_truth')
        if not isinstance(gt, dict):
            raise PackError(f'{where}: data vector without a ground_truth object')
        if 'pair_enc' in gt and 'anon_enc' in gt:
            raise PackError(f'{where}: both pair_enc and anon_enc')
        if 'pair_enc' in gt:
            pe = gt['pair_enc']
            need_keys(f'{where}.pair_enc', pe, PAIR_ENC_KEYS)
            row = (v, 'false',
                   by_hash(f'{where}.pair_enc.src_hash', need_hash(where, pe['src_hash'])),
                   by_hash(f'{where}.pair_enc.dest_hash', need_hash(where, pe['dest_hash'])))
        elif 'anon_enc' in gt:
            ae = gt['anon_enc']
            need_keys(f'{where}.anon_enc', ae, ANON_ENC_KEYS)
            row = (v, 'true',
                   by_pubkey(f'{where}.anon_enc.sender_pubkey_hex',
                             need_hex(f'{where}.anon_enc.sender_pubkey_hex',
                                      ae['sender_pubkey_hex'], 32)),
                   by_hash(f'{where}.anon_enc.dest_hash', need_hash(where, ae['dest_hash'])))
        else:
            if 'shared_secret_hex' in v:
                raise PackError(f'{where}: shared_secret_hex on a vector that is neither '
                                f'pair_enc nor anon_enc')
            continue
        if 'shared_secret_hex' not in v:
            raise PackError(f'{where}: encrypted vector without shared_secret_hex')
        need_hex(f'{where}.shared_secret_hex', v['shared_secret_hex'], 32)
        if not isinstance(v.get('raw_frame_hex'), str) or not HEX_RE.match(v['raw_frame_hex']):
            raise PackError(f'{where}: raw_frame_hex missing or not lowercase hex')
        enc.append(row)

    if not isinstance(fx['shared_secrets'], dict) or not fx['shared_secrets']:
        raise PackError('fixtures.shared_secrets must be a non-empty object')
    pairs = []
    for key, val in fx['shared_secrets'].items():
        where = f'fixtures.shared_secrets.{key}'
        stem = key[:-4] if key.endswith('_hex') else None
        parts = stem.split('_to_') if stem else []
        if len(parts) != 2 or parts[0] not in names or parts[1] not in names:
            raise PackError(f'{where}: expected "<identity>_to_<identity>_hex" with '
                            f'identities from {names}')
        pairs.append((stem, names.index(parts[0]), names.index(parts[1]),
                      need_hex(where, val, 32)))
    return names, idents, pairs, enc


def main():
    if len(sys.argv) != 3:
        print('usage: gen_synthetic_fixtures_inc.py <input.json> <output.inc>',
              file=sys.stderr)
        return 2
    in_path, out_path = sys.argv[1], sys.argv[2]
    try:
        with open(in_path) as f:
            doc = json.load(f)
        names, idents, pairs, enc = parse(doc)
    except (PackError, OSError, ValueError) as e:
        print(f'gen_synthetic_fixtures_inc.py: {in_path}: {e}', file=sys.stderr)
        return 1

    os.makedirs(os.path.dirname(out_path) or '.', exist_ok=True)
    with open(out_path, 'w') as out:
        w = out.write
        w('// SPDX-License-Identifier: BSD-3-Clause\n//\n')
        w('// tests/synthetic_fixtures.inc\n//\n')
        w('// AUTO-GENERATED by tests/meshcore/scripts/gen_synthetic_fixtures_inc.py\n')
        w('// from tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json.\n')
        w('// Do not edit by hand; regenerate after the JSON changes.\n\n')
        w('#ifndef MESHY_MESHCORE_TESTS_SYNTHETIC_FIXTURES_INC\n')
        w('#define MESHY_MESHCORE_TESTS_SYNTHETIC_FIXTURES_INC\n\n')
        w('#include <cstddef>\n\nnamespace synthetic_fixtures {\n\n')

        w('struct IdentityFx { const char* name; const char* seed_hex; const char* pubkey_hex; };\n')
        w('inline constexpr IdentityFx kIdentities[] = {\n')
        for n, d in zip(names, idents):
            w(f'    {{ {cstr(n)}, {cstr(d["seed_hex"])}, {cstr(d["pubkey_hex"])} }},\n')
        w('};\ninline constexpr std::size_t kIdentities_count = sizeof kIdentities / sizeof kIdentities[0];\n\n')

        w('// Pinned pairwise ECDH outputs: shared(a, b) for identity indices a, b.\n')
        w('struct SharedFx { const char* name; std::size_t a; std::size_t b; const char* secret_hex; };\n')
        w('inline constexpr SharedFx kSharedSecrets[] = {\n')
        for stem, a, b, val in pairs:
            w(f'    {{ {cstr(stem)}, {a}u, {b}u, {cstr(val)} }},\n')
        w('};\ninline constexpr std::size_t kSharedSecrets_count = sizeof kSharedSecrets / sizeof kSharedSecrets[0];\n\n')

        w('// Every PAIR-ENC / ANON-ENC vector, with sender and recipient as\n')
        w('// indices into kIdentities.\n')
        w('struct EncVec {\n    const char* label;\n    const char* raw_frame_hex;\n')
        w('    bool        is_anon;\n    std::size_t sender;\n    std::size_t recipient;\n')
        w('    const char* shared_secret_hex;\n};\n')
        w('inline constexpr EncVec kEncVecs[] = {\n')
        for v, is_anon, snd, rcp in enc:
            w(f'    {{ {cstr(v["label"])}, {cstr(v["raw_frame_hex"])}, {is_anon}, '
              f'{snd}u, {rcp}u, {cstr(v["shared_secret_hex"])} }},\n')
        w('};\ninline constexpr std::size_t kEncVecs_count = sizeof kEncVecs / sizeof kEncVecs[0];\n\n')
        w('}  // namespace synthetic_fixtures\n\n')
        w('#endif  // MESHY_MESHCORE_TESTS_SYNTHETIC_FIXTURES_INC\n')

    print(f'wrote {out_path} from {in_path}: {len(idents)} identities, '
          f'{len(pairs)} shared secrets, {len(enc)} encrypted vectors')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
