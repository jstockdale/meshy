#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
#
# tests/meshcore/scripts/gen_keepalive_vectors_inc.py
#
# Emit a C++ header with every vector of
# tests/meshcore/vectors/meshcore_lite_keepalive_vectors.json (format v1.1) for
# test_payload_keepalive.cpp, so that no vector hex is typed into the
# test.  Every field of every vector is carried over; the optional ones
# (plaintext_9_hex, unsynced_count, full_frame_on_wire) come with a
# presence flag.
#
# Fails (non-zero exit, message on stderr) on an unknown format version,
# a vector key it does not know, a missing required field, malformed
# hex, a length field that disagrees with its hex, or a route type name
# it cannot map to §6.2.
#
# Usage: gen_keepalive_vectors_inc.py <keepalive.json> <output.inc>

import json
import os
import sys

KNOWN_FORMAT = 'meshcore-lite-keepalive-vectors-v1.1'

VECTOR_KEYS = {
    'label', 'form', 'timestamp', 'req_type', 'sync_since', 'plaintext_9_hex',
    'expected_ack_crc_hex', 'ack_payload_hex', 'ack_payload_len',
    'unsynced_count', 'full_frame_on_wire', 'notes',
}
FRAME_KEYS = {
    'raw_frame_hex', 'frame_len', 'packet_hash_hex', 'route_type', 'path_hex',
    'hop_count', 'hash_size',
}
FIXTURE_KEYS = {
    'alice_seed_hex', 'alice_pubkey_hex', 'bob_seed_hex', 'bob_pubkey_hex',
    'relay_seed_hex', 'relay_pubkey_hex', 'shared_secret_alice_to_bob_hex',
}
# §6.2 route type names as the pack spells them.
ROUTE_TYPES = {'transport_flood': 0, 'flood': 1, 'direct': 2, 'transport_direct': 3}


def die(msg):
    print(f'gen_keepalive_vectors_inc.py: {msg}', file=sys.stderr)
    raise SystemExit(1)


def cstr(s):
    return 'R"____v(' + s + ')____v"'


def need(d, key, where):
    if key not in d or d[key] is None:
        die(f'{where}: missing "{key}"')
    return d[key]


def hexf(d, key, where, nbytes=None):
    s = need(d, key, where)
    try:
        b = bytes.fromhex(s)
    except ValueError:
        die(f'{where}: {key} is not hex')
    if nbytes is not None and len(b) != nbytes:
        die(f'{where}: {key} is {len(b)} bytes, expected {nbytes}')
    return s


def main():
    if len(sys.argv) != 3:
        print('usage: gen_keepalive_vectors_inc.py <keepalive.json> <output.inc>',
              file=sys.stderr)
        return 2
    in_path, out_path = sys.argv[1], sys.argv[2]
    with open(in_path) as f:
        doc = json.load(f)

    if doc.get('format_version') != KNOWN_FORMAT:
        die(f'format_version {doc.get("format_version")!r} is not {KNOWN_FORMAT!r}')

    fx = need(doc, 'fixtures', 'top level')
    unknown = set(fx) - FIXTURE_KEYS
    if unknown:
        die(f'fixtures: unknown keys {sorted(unknown)}')
    fixtures = {k: hexf(fx, k, 'fixtures', 32) for k in sorted(FIXTURE_KEYS)}

    vecs = []
    for v in need(doc, 'vectors', 'top level'):
        label = need(v, 'label', 'vector')
        unknown = set(v) - VECTOR_KEYS
        if unknown:
            die(f'{label}: unknown keys {sorted(unknown)}')
        rec = dict(label=label,
                   timestamp=need(v, 'timestamp', label),
                   req_type=need(v, 'req_type', label),
                   sync_since=need(v, 'sync_since', label),
                   crc=hexf(v, 'expected_ack_crc_hex', label, 4),
                   payload=hexf(v, 'ack_payload_hex', label),
                   payload_len=need(v, 'ack_payload_len', label))
        if len(rec['payload']) != 2 * rec['payload_len']:
            die(f'{label}: ack_payload_len disagrees with ack_payload_hex')
        rec['has_pt'] = 'plaintext_9_hex' in v
        rec['pt'] = hexf(v, 'plaintext_9_hex', label, 9) if rec['has_pt'] else ''
        rec['has_unsynced'] = 'unsynced_count' in v
        rec['unsynced'] = need(v, 'unsynced_count', label) if rec['has_unsynced'] else 0
        if not 0 <= rec['unsynced'] <= 255:
            die(f'{label}: unsynced_count out of uint8 range')
        rec['has_frame'] = 'full_frame_on_wire' in v
        if rec['has_frame']:
            fr = v['full_frame_on_wire']
            unknown = set(fr) - FRAME_KEYS
            if unknown:
                die(f'{label}: full_frame_on_wire: unknown keys {sorted(unknown)}')
            w = label + '.full_frame_on_wire'
            rec['raw'] = hexf(fr, 'raw_frame_hex', w)
            rec['frame_len'] = need(fr, 'frame_len', w)
            if len(rec['raw']) != 2 * rec['frame_len']:
                die(f'{w}: frame_len disagrees with raw_frame_hex')
            rec['ph'] = hexf(fr, 'packet_hash_hex', w, 8)
            rt = need(fr, 'route_type', w)
            if rt not in ROUTE_TYPES:
                die(f'{w}: route_type {rt!r} not understood')
            rec['rt'] = ROUTE_TYPES[rt]
            rec['path'] = hexf(fr, 'path_hex', w)
            rec['hop_count'] = need(fr, 'hop_count', w)
            rec['hash_size'] = need(fr, 'hash_size', w)
        else:
            rec.update(raw='', frame_len=0, ph='', rt=0, path='', hop_count=0, hash_size=0)
        vecs.append(rec)

    if not vecs:
        die('no vectors')

    os.makedirs(os.path.dirname(out_path) or '.', exist_ok=True)
    with open(out_path, 'w') as out:
        w = out.write
        b = lambda x: 'true' if x else 'false'
        w('// SPDX-License-Identifier: BSD-3-Clause\n//\n')
        w('// tests/keepalive_vectors.inc\n//\n')
        w('// AUTO-GENERATED by tests/meshcore/scripts/gen_keepalive_vectors_inc.py\n')
        w('// from tests/meshcore/vectors/meshcore_lite_keepalive_vectors.json.\n')
        w('// Do not edit by hand; regenerate after the JSON changes.\n\n')
        w('#ifndef MESHY_MESHCORE_TESTS_KEEPALIVE_VECTORS_INC\n')
        w('#define MESHY_MESHCORE_TESTS_KEEPALIVE_VECTORS_INC\n\n')
        w('#include <cstddef>\n#include <cstdint>\n\nnamespace keepalive_vectors {\n\n')
        for k in sorted(FIXTURE_KEYS):
            name = 'k' + ''.join(p.capitalize() for p in k[:-4].split('_')) + 'Hex'
            w(f'inline constexpr const char* {name} = {cstr(fixtures[k])};\n')
        w('\nstruct KeepAliveVec {\n'
          '    const char*   label;\n'
          '    std::uint32_t timestamp;\n    unsigned      req_type;\n    std::uint32_t sync_since;\n'
          '    bool          has_plaintext_9;\n    const char*   plaintext_9_hex;\n'
          '    const char*   expected_ack_crc_hex;\n'
          '    const char*   ack_payload_hex;\n    std::size_t   ack_payload_len;\n'
          '    bool          has_unsynced_count;\n    unsigned      unsynced_count;\n'
          '    bool          has_frame;            // full_frame_on_wire present\n'
          '    const char*   raw_frame_hex;\n    std::size_t   frame_len;\n'
          '    const char*   packet_hash_hex;\n    unsigned      route_type;   // §6.2 value\n'
          '    const char*   path_hex;\n    unsigned      hop_count;\n    unsigned      hash_size;\n'
          '};\n')
        w('inline constexpr KeepAliveVec kVectors[] = {\n')
        for r in vecs:
            w(f'    {{ {cstr(r["label"])}, {r["timestamp"]}u, {r["req_type"]}u, {r["sync_since"]}u, '
              f'{b(r["has_pt"])}, {cstr(r["pt"])}, {cstr(r["crc"])}, {cstr(r["payload"])}, '
              f'{r["payload_len"]}u, {b(r["has_unsynced"])}, {r["unsynced"]}u, '
              f'{b(r["has_frame"])}, {cstr(r["raw"])}, {r["frame_len"]}u, {cstr(r["ph"])}, '
              f'{r["rt"]}u, {cstr(r["path"])}, {r["hop_count"]}u, {r["hash_size"]}u }},\n')
        w('};\ninline constexpr std::size_t kVectors_count = sizeof kVectors / sizeof kVectors[0];\n\n')
        w('}  // namespace keepalive_vectors\n\n')
        w('#endif  // MESHY_MESHCORE_TESTS_KEEPALIVE_VECTORS_INC\n')

    print(f'wrote {out_path} from {in_path}: {len(vecs)} vectors')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
