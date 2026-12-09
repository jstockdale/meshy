#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
#
# tests/meshcore/scripts/gen_bootstrap_vectors_inc.py
#
# Emit a C++ header containing the bootstrap vectors as compile-time
# data.  The header lets the C++ test suite drive each backend through
# the same fixtures the Python verifier uses, without pulling a JSON
# parser into the codec.
#
# Every vector kind has a schema below: the keys it must have and the
# keys it may have.  The script exits non-zero, naming the vector and
# key, on an unknown `kind`, an unknown or missing key, or a value of
# the wrong type, so a change to the pack cannot be skipped silently.
#
# Some fields cannot be consumed by the C++ suite because the backend
# interface has no matching entry point (it exposes X25519 only as the
# Ed25519-keyed composite, x25519_ecdh_from_ed25519).  Those are not
# dropped quietly: they are listed in KNOWN_UNCONSUMED with the reason,
# emitted as kKnownUnconsumed, and the test asserts and prints the list.
#
# Usage: gen_bootstrap_vectors_inc.py <input.json> <output.inc>
#        gen_bootstrap_vectors_inc.py --self-test <input.json>
#
# --self-test feeds deliberately broken copies of the pack to the parser
# and exits non-zero unless every one is refused (ctest
# gen_bootstrap_vectors_selftest).

import json
import os
import re
import sys
from textwrap import dedent

FORMAT_VERSION = 'meshcore-lite-bootstrap-vectors-v1.0'

COMMON_OPTIONAL = {'note'}

# kind -> (required keys, optional keys); `kind` and `label` are always required.
SCHEMA = {
    'constant':                ({'note'}, set()),
    'hash':                    ({'input_hex', 'output_hex'}, set()),
    'hmac_truncated':          ({'key_hex', 'input_hex', 'full_hmac_hex',
                                 'truncated_2byte_hex'}, set()),
    'aes128_ecb_block':        ({'key_hex', 'plaintext_hex', 'ciphertext_hex'}, set()),
    'encrypt_then_mac':        ({'key_hex', 'plaintext_hex', 'plaintext_len', 'mac_hex',
                                 'ciphertext_hex', 'ciphertext_len'}, set()),
    'ed25519_sign_verify':     ({'seed_hex', 'pubkey_hex', 'message_hex',
                                 'signature_hex', 'verify_clean'}, set()),
    'ed25519_verify_negative': ({'pubkey_hex', 'message_hex', 'signature_hex',
                                 'verify_clean'}, set()),
    'x25519_raw':              ({'scalar_hex', 'u_coord_hex', 'shared_hex'}, set()),
    # The Ed25519 public keys appear as pubkey_a_ed25519_hex in this pack
    # and as pubkey_a_hex in earlier drops; at least one spelling of each
    # is required (checked below) and both must agree if both are present.
    'ecdh_via_ed25519_transposition':
                               ({'seed_a_hex', 'seed_b_hex', 'shared_secret_hex'},
                                {'pubkey_a_ed25519_hex', 'pubkey_a_hex',
                                 'pubkey_b_ed25519_hex', 'pubkey_b_hex',
                                 'pubkey_a_curve25519_hex', 'pubkey_b_curve25519_hex'}),
}

# (kind, field or None for the whole vector, reason).  The test prints
# and counts every entry this produces.
KNOWN_UNCONSUMED = [
    ('x25519_raw', None,
     'the backend has no raw X25519 entry point, only x25519_ecdh_from_ed25519'),
    ('ecdh_via_ed25519_transposition', 'pubkey_a_curve25519_hex',
     'the Ed25519->Curve25519 public-key map is internal to x25519_ecdh_from_ed25519'),
    ('ecdh_via_ed25519_transposition', 'pubkey_b_curve25519_hex',
     'the Ed25519->Curve25519 public-key map is internal to x25519_ecdh_from_ed25519'),
]

HEX_RE = re.compile(r'^(?:[0-9a-fA-F]{2})*$')


class PackError(Exception):
    pass


def cstr(s):
    if ')____v"' in s:
        raise PackError(f'string cannot be embedded in a raw literal: {s!r}')
    return 'R"____v(' + s + ')____v"'


def check_hex(where, v):
    if not isinstance(v, str) or not HEX_RE.match(v):
        raise PackError(f'{where}: expected an even-length hex string, got {v!r}')
    return v.lower()


def check_vector(i, v):
    if not isinstance(v, dict):
        raise PackError(f'vectors[{i}] is not an object')
    kind = v.get('kind')
    label = v.get('label')
    where = f'vectors[{i}] ({label!r})'
    if kind not in SCHEMA:
        raise PackError(f'{where}: unknown kind {kind!r}; known kinds: {sorted(SCHEMA)}')
    if not isinstance(label, str) or not label:
        raise PackError(f'{where}: label must be a non-empty string')
    required, optional = SCHEMA[kind]
    allowed = required | optional | COMMON_OPTIONAL | {'kind', 'label'}
    unknown = set(v) - allowed
    if unknown:
        raise PackError(f'{where}: unknown key(s) {sorted(unknown)} for kind {kind!r}')
    missing = required - set(v)
    if missing:
        raise PackError(f'{where}: missing key(s) {sorted(missing)} for kind {kind!r}')
    for k, val in v.items():
        if k.endswith('_hex'):
            check_hex(f'{where}.{k}', val)
        elif k in ('plaintext_len', 'ciphertext_len'):
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise PackError(f'{where}.{k}: expected a non-negative integer, got {val!r}')
        elif k == 'verify_clean':
            if not isinstance(val, bool):
                raise PackError(f'{where}.{k}: expected true/false, got {val!r}')
        elif k in ('note', 'kind', 'label'):
            if not isinstance(val, str):
                raise PackError(f'{where}.{k}: expected a string, got {val!r}')
    return kind


def ed_pubkey(where, v, side):
    a = v.get(f'pubkey_{side}_ed25519_hex')
    b = v.get(f'pubkey_{side}_hex')
    if a is None and b is None:
        raise PackError(f'{where}: needs pubkey_{side}_ed25519_hex (or pubkey_{side}_hex)')
    if a is not None and b is not None and a.lower() != b.lower():
        raise PackError(f'{where}: pubkey_{side}_ed25519_hex and pubkey_{side}_hex disagree')
    return (a if a is not None else b).lower()


def emit_array(out, struct_name, var_name, rows, fields):
    out.write(f'inline constexpr {struct_name} {var_name}[] = {{\n')
    for r in rows:
        cols = []
        for f, kind in fields:
            v = r[f]
            if kind == 'str':
                cols.append(cstr(v))
            elif kind == 'bool':
                cols.append('true' if v else 'false')
            elif kind == 'size':
                cols.append(f'{v}u')
            else:
                raise PackError(f'unknown field kind: {kind}')
        out.write('    { ' + ', '.join(cols) + ' },\n')
    out.write('};\n')
    out.write(f'inline constexpr std::size_t {var_name}_count = {len(rows)}u;\n\n')


def parse(doc):
    """Validate the whole pack; return (by_kind, ecdh_rows, unconsumed)."""
    if not isinstance(doc, dict) or doc.get('format_version') != FORMAT_VERSION:
        raise PackError(f'format_version is {doc.get("format_version")!r}, '
                        f'this script understands {FORMAT_VERSION!r}')
    if not isinstance(doc.get('vectors'), list):
        raise PackError('top-level "vectors" must be a list')

    by_kind = {k: [] for k in SCHEMA}
    for i, v in enumerate(doc['vectors']):
        by_kind[check_vector(i, v)].append(v)
    labels = [v['label'] for v in doc['vectors']]
    if len(set(labels)) != len(labels):
        raise PackError('duplicate vector labels')
    # C++ has no zero-length arrays, and the test pins every count, so
    # a kind that disappears from the pack is reported here by name.
    for k, rows in by_kind.items():
        if not rows:
            raise PackError(f'no vectors of kind {k!r}; the test expects some')

    ecdh_rows = []
    for v in by_kind['ecdh_via_ed25519_transposition']:
        where = f'vector {v["label"]!r}'
        ecdh_rows.append({
            'label': v['label'],
            'seed_a_hex': v['seed_a_hex'].lower(),
            'seed_b_hex': v['seed_b_hex'].lower(),
            'pubkey_a_hex': ed_pubkey(where, v, 'a'),
            'pubkey_b_hex': ed_pubkey(where, v, 'b'),
            'shared_secret_hex': v['shared_secret_hex'].lower(),
        })

    unconsumed = []
    for kind, field, reason in KNOWN_UNCONSUMED:
        for v in by_kind[kind]:
            if field is None:
                unconsumed.append((v['label'], '(whole vector)', reason))
            elif field in v:
                unconsumed.append((v['label'], field, reason))
    return by_kind, ecdh_rows, unconsumed


def _first(doc, kind):
    for v in doc['vectors']:
        if v.get('kind') == kind:
            return v
    raise PackError(f'self-test: no vector of kind {kind!r}')


# Each case breaks a correct pack in one way that parse() must refuse.
SELF_TEST_CASES = [
    ('unknown format_version',
     lambda d: d.__setitem__('format_version', 'meshcore-lite-bootstrap-vectors-v2.0')),
    ('unknown kind',
     lambda d: _first(d, 'hash').__setitem__('kind', 'sha512')),
    ('missing kind',
     lambda d: _first(d, 'hash').pop('kind')),
    ('unknown key',
     lambda d: _first(d, 'hash').__setitem__('output_len', 32)),
    ('missing key',
     lambda d: _first(d, 'encrypt_then_mac').pop('ciphertext_len')),
    ('length as a string',
     lambda d: _first(d, 'encrypt_then_mac').__setitem__('plaintext_len', '1')),
    ('verify_clean as an integer',
     lambda d: _first(d, 'ed25519_verify_negative').__setitem__('verify_clean', 0)),
    ('odd-length hex',
     lambda d: _first(d, 'aes128_ecb_block').__setitem__('key_hex', '000')),
    ('transposition without an Ed25519 public key',
     lambda d: _first(d, 'ecdh_via_ed25519_transposition').pop('pubkey_a_ed25519_hex')),
    ('transposition public-key spellings disagree',
     lambda d: _first(d, 'ecdh_via_ed25519_transposition').__setitem__('pubkey_b_hex', '00' * 32)),
    ('a kind disappears',
     lambda d: d.__setitem__('vectors', [v for v in d['vectors'] if v.get('kind') != 'x25519_raw'])),
    ('duplicate label',
     lambda d: d['vectors'].append(dict(_first(d, 'hash')))),
]


def self_test(in_path):
    import copy
    with open(in_path) as f:
        doc = json.load(f)
    try:
        parse(copy.deepcopy(doc))
    except PackError as e:
        print(f'FAIL  the unmodified pack is refused: {e}')
        return 1
    failures = 0
    for name, breaker in SELF_TEST_CASES:
        d = copy.deepcopy(doc)
        breaker(d)
        try:
            parse(d)
        except PackError as e:
            print(f'ok    {name}: {e}')
        else:
            print(f'FAIL  {name}: accepted')
            failures += 1
    print(f'{len(SELF_TEST_CASES) - failures}/{len(SELF_TEST_CASES)} broken packs refused')
    return 1 if failures else 0


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--self-test':
        return self_test(sys.argv[2])
    if len(sys.argv) != 3:
        print('usage: gen_bootstrap_vectors_inc.py <input.json> <output.inc>\n'
              '       gen_bootstrap_vectors_inc.py --self-test <input.json>',
              file=sys.stderr)
        return 2

    in_path, out_path = sys.argv[1], sys.argv[2]
    try:
        with open(in_path) as f:
            doc = json.load(f)
        by_kind, ecdh_rows, unconsumed = parse(doc)
    except (PackError, OSError, ValueError) as e:
        print(f'gen_bootstrap_vectors_inc.py: {in_path}: {e}', file=sys.stderr)
        return 1

    os.makedirs(os.path.dirname(out_path) or '.', exist_ok=True)
    tmp = out_path + '.tmp'
    with open(tmp, 'w') as out:
        out.write(dedent('''\
            // SPDX-License-Identifier: BSD-3-Clause
            //
            // tests/bootstrap_vectors.inc
            //
            // AUTO-GENERATED by tests/meshcore/scripts/gen_bootstrap_vectors_inc.py
            // from tests/meshcore/vectors/meshcore_lite_bootstrap_vectors.json.
            // Do not edit by hand; regenerate after the JSON changes.

            #ifndef MESHY_MESHCORE_TESTS_BOOTSTRAP_VECTORS_INC
            #define MESHY_MESHCORE_TESTS_BOOTSTRAP_VECTORS_INC

            #include <cstddef>
            #include <cstdint>

            namespace bootstrap_vectors {

            struct HashVec       { const char* label; const char* input_hex; const char* output_hex; };
            struct HmacVec       { const char* label; const char* key_hex; const char* input_hex;
                                   const char* full_hmac_hex; const char* truncated_2byte_hex; };
            struct AesVec        { const char* label; const char* key_hex;
                                   const char* plaintext_hex; const char* ciphertext_hex; };
            struct EtmVec        { const char* label; const char* key_hex;
                                   const char* plaintext_hex; std::size_t plaintext_len;
                                   const char* mac_hex;
                                   const char* ciphertext_hex; std::size_t ciphertext_len; };
            struct Ed25519SVVec  { const char* label; const char* seed_hex; const char* pubkey_hex;
                                   const char* message_hex; const char* signature_hex;
                                   bool verify_clean; };
            struct Ed25519NegVec { const char* label; const char* pubkey_hex; const char* message_hex;
                                   const char* signature_hex; bool verify_clean; };
            struct X25519RawVec  { const char* label; const char* scalar_hex; const char* u_coord_hex;
                                   const char* shared_hex; };
            struct EcdhVec       { const char* label;
                                   const char* seed_a_hex; const char* seed_b_hex;
                                   const char* pubkey_a_hex; const char* pubkey_b_hex;
                                   const char* shared_secret_hex; };
            // A JSON vector or field the C++ suite deliberately does not
            // consume, with the reason.
            struct Unconsumed    { const char* label; const char* field; const char* reason; };

        '''))

        emit_array(out, 'HashVec', 'kHashVecs', by_kind['hash'],
                   [('label', 'str'), ('input_hex', 'str'), ('output_hex', 'str')])
        emit_array(out, 'HmacVec', 'kHmacVecs', by_kind['hmac_truncated'],
                   [('label', 'str'), ('key_hex', 'str'), ('input_hex', 'str'),
                    ('full_hmac_hex', 'str'), ('truncated_2byte_hex', 'str')])
        emit_array(out, 'AesVec', 'kAesVecs', by_kind['aes128_ecb_block'],
                   [('label', 'str'), ('key_hex', 'str'),
                    ('plaintext_hex', 'str'), ('ciphertext_hex', 'str')])
        emit_array(out, 'EtmVec', 'kEtmVecs', by_kind['encrypt_then_mac'],
                   [('label', 'str'), ('key_hex', 'str'),
                    ('plaintext_hex', 'str'), ('plaintext_len', 'size'),
                    ('mac_hex', 'str'),
                    ('ciphertext_hex', 'str'), ('ciphertext_len', 'size')])
        emit_array(out, 'Ed25519SVVec', 'kEd25519SignVerifyVecs',
                   by_kind['ed25519_sign_verify'],
                   [('label', 'str'), ('seed_hex', 'str'), ('pubkey_hex', 'str'),
                    ('message_hex', 'str'), ('signature_hex', 'str'),
                    ('verify_clean', 'bool')])
        emit_array(out, 'Ed25519NegVec', 'kEd25519VerifyNegativeVecs',
                   by_kind['ed25519_verify_negative'],
                   [('label', 'str'), ('pubkey_hex', 'str'),
                    ('message_hex', 'str'), ('signature_hex', 'str'),
                    ('verify_clean', 'bool')])
        emit_array(out, 'X25519RawVec', 'kX25519RawVecs', by_kind['x25519_raw'],
                   [('label', 'str'), ('scalar_hex', 'str'),
                    ('u_coord_hex', 'str'), ('shared_hex', 'str')])
        emit_array(out, 'EcdhVec', 'kEcdhTranspositionVecs', ecdh_rows,
                   [('label', 'str'), ('seed_a_hex', 'str'), ('seed_b_hex', 'str'),
                    ('pubkey_a_hex', 'str'), ('pubkey_b_hex', 'str'),
                    ('shared_secret_hex', 'str')])
        emit_array(out, 'Unconsumed', 'kKnownUnconsumed',
                   [{'label': l, 'field': f, 'reason': r} for l, f, r in unconsumed],
                   [('label', 'str'), ('field', 'str'), ('reason', 'str')])

        n_vectors = sum(len(rows) for k, rows in by_kind.items() if k != 'constant')
        out.write('// Section markers ("constant") carry no data.\n')
        out.write(f'inline constexpr std::size_t kSectionMarkers_count = '
                  f'{len(by_kind["constant"])}u;\n')
        out.write('// Every non-marker vector in the JSON, consumed or not.\n')
        out.write(f'inline constexpr std::size_t kAllVectors_count = {n_vectors}u;\n\n')
        out.write('}  // namespace bootstrap_vectors\n')
        out.write('\n#endif  // MESHY_MESHCORE_TESTS_BOOTSTRAP_VECTORS_INC\n')
    os.replace(tmp, out_path)

    counts = ', '.join(f'{k}={len(v)}' for k, v in by_kind.items())
    print(f'wrote {out_path} from {in_path}: {counts}; '
          f'{len(unconsumed)} known-unconsumed entries')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
