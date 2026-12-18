#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
#
# tests/meshcore/scripts/gen_crosscheck_inc.py
#
# Emit tests/crosscheck_vectors.inc from
# tests/meshcore/vectors/meshcore_lite_crosscheck_vectors.json, the implementation
# team's cross-check pack generated from the spec author's reference
# (see gen_crosscheck_vectors.py; NOT an authoritative pack).
#
# Strict in the same way as gen_payload_vectors_inc.py: every key must be
# one this script knows how to hand to a test, so a new field fails the
# build instead of going unchecked.  Standard library only, so the include
# can be generated on every backend, NULL included.
#
# Usage: gen_crosscheck_inc.py <crosscheck.json> <output.inc>

import json
import os
import sys


class GenError(Exception):
    pass


def fail(ctx, msg):
    raise GenError(f'{ctx}: {msg}')


def take(obj, ctx, required=(), optional=()):
    if not isinstance(obj, dict):
        fail(ctx, f'expected an object, got {type(obj).__name__}')
    for k in required:
        if k not in obj:
            fail(ctx, f'missing required key {k!r}')
    unknown = set(obj) - set(required) - set(optional)
    if unknown:
        fail(ctx, f'unknown key(s) {sorted(unknown)}; teach gen_crosscheck_inc.py how to assert them')
    return obj


def need_int(v, ctx, lo, hi):
    if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
        fail(ctx, f'expected an integer in [{lo}, {hi}], got {v!r}')
    return v


def need_bool(v, ctx):
    if not isinstance(v, bool):
        fail(ctx, f'expected a bool, got {v!r}')
    return v


def need_str(v, ctx):
    if not isinstance(v, str):
        fail(ctx, f'expected a string, got {v!r}')
    return v


def need_hex(v, ctx, nbytes=None):
    need_str(v, ctx)
    try:
        b = bytes.fromhex(v)
    except ValueError:
        fail(ctx, f'not valid hex: {v!r}')
    if b.hex() != v:
        fail(ctx, f'hex must be lower-case and unspaced: {v!r}')
    if nbytes is not None and len(b) != nbytes:
        fail(ctx, f'expected {nbytes} bytes, got {len(b)}')
    return v


def cstr(s):
    if s is None:
        return 'nullptr'
    if ')____v"' in s:
        raise GenError(f'string cannot be emitted as a raw literal: {s!r}')
    return 'R"____v(' + s + ')____v"'


def cbool(b):
    return 'true' if b else 'false'


HEADER_KEYS = ('format_version', 'status', 'provenance', 'regenerate', 'fixtures',
               'txt_msg', 'txt_attempt_matrix', 'txt_block_filling',
               'synthetic_pack_ack_crcs', 'advert')


def main():
    if len(sys.argv) != 3:
        print('usage: gen_crosscheck_inc.py <crosscheck.json> <output.inc>', file=sys.stderr)
        return 2
    in_path, out_path = sys.argv[1], sys.argv[2]
    with open(in_path) as f:
        doc = json.load(f)

    take(doc, 'top level', required=HEADER_KEYS)
    if doc['format_version'] != 'meshcore-lite-crosscheck-vectors-v1':
        fail('top level', f'unsupported format_version {doc["format_version"]!r}')
    if 'NOT AUTHORITATIVE' not in doc['status']:
        fail('top level', 'status no longer says the pack is not authoritative')

    fx = take(doc['fixtures'], 'fixtures', required=('identities', 'ts_base', 'ts_txt'))
    names = list(fx['identities'])
    idents = []
    for n in names:
        d = take(fx['identities'][n], f'fixtures.{n}', required=('seed_hex', 'pubkey_hex'))
        idents.append((n, need_hex(d['seed_hex'], f'{n}.seed_hex', 32),
                       need_hex(d['pubkey_hex'], f'{n}.pubkey_hex', 32)))

    def idx(name, ctx):
        if name not in names:
            fail(ctx, f'unknown fixture identity {name!r}')
        return names.index(name)

    txt = []
    for i, v in enumerate(doc['txt_msg']):
        ctx = f'txt_msg[{i}]'
        take(v, ctx, required=('label', 'raw_frame_hex', 'sender', 'recipient', 'shared_secret_hex',
                               'plaintext', 'ack_crc_hex', 'ack_crc_pubkey'))
        pt = take(v['plaintext'], ctx + '.plaintext',
                  required=('timestamp', 'txt_type', 'attempt', 'flags_byte', 'text', 'unpadded_hex'),
                  optional=('sender_prefix_hex',))
        if v['ack_crc_pubkey'] not in ('receiver', 'none'):
            fail(ctx, 'ack_crc_pubkey must be "receiver" (SIGNED_PLAIN) or "none" (CLI_DATA)')
        if (v['ack_crc_hex'] is None) != (v['ack_crc_pubkey'] == 'none'):
            fail(ctx, 'ack_crc_hex is null exactly when no ACK is sent')
        signed = pt['txt_type'] == 2
        if signed != ('sender_prefix_hex' in pt):
            fail(ctx, 'sender_prefix_hex must be present exactly for SIGNED_PLAIN')
        if signed != (v['ack_crc_pubkey'] == 'receiver'):
            fail(ctx, '§14: only SIGNED_PLAIN hashes the receiver pubkey')
        txt.append([
            cstr(need_str(v['label'], ctx)), cstr(need_hex(v['raw_frame_hex'], ctx)),
            f"{idx(v['sender'], ctx)}u", f"{idx(v['recipient'], ctx)}u",
            cstr(need_hex(v['shared_secret_hex'], ctx, 32)),
            f"{need_int(pt['timestamp'], ctx, 0, 0xFFFFFFFF)}u",
            str(need_int(pt['txt_type'], ctx, 0, 63)), str(need_int(pt['attempt'], ctx, 0, 255)),
            str(need_int(pt['flags_byte'], ctx, 0, 255)), cstr(need_str(pt['text'], ctx)),
            cstr(need_hex(pt['unpadded_hex'], ctx)),
            cstr(need_hex(pt['sender_prefix_hex'], ctx, 4) if signed else None),
            cstr(need_hex(v['ack_crc_hex'], ctx, 4) if signed else None), cbool(signed),
        ])

    att = []
    for i, v in enumerate(doc['txt_attempt_matrix']):
        ctx = f'txt_attempt_matrix[{i}]'
        take(v, ctx, required=('attempt', 'timestamp', 'txt_type', 'text', 'plaintext_hex'))
        att.append([str(need_int(v['attempt'], ctx, 0, 255)),
                    f"{need_int(v['timestamp'], ctx, 0, 0xFFFFFFFF)}u",
                    str(need_int(v['txt_type'], ctx, 0, 63)), cstr(need_str(v['text'], ctx)),
                    cstr(need_hex(v['plaintext_hex'], ctx))])

    # Texts that fill their last block (specification v1.2 §11.5): the plaintext
    # as sent has no zero byte unless the attempt is in the extended form.
    blk = []
    for i, v in enumerate(doc['txt_block_filling']):
        ctx = f'txt_block_filling[{i}]'
        take(v, ctx, required=('label', 'raw_frame_hex', 'sender', 'recipient', 'shared_secret_hex',
                               'timestamp', 'txt_type', 'attempt', 'flags_byte', 'text', 'sent_hex',
                               'ciphertext_len', 'has_zero_byte', 'ack_crc_hex', 'ack_crc_pubkey'),
             optional=('sender_prefix_hex',))
        if v['ack_crc_pubkey'] not in ('sender', 'receiver'):
            fail(ctx, 'ack_crc_pubkey must be "sender" or "receiver"')
        signed = v['txt_type'] == 2
        if signed != ('sender_prefix_hex' in v):
            fail(ctx, 'sender_prefix_hex must be present exactly for SIGNED_PLAIN')
        if signed != (v['ack_crc_pubkey'] == 'receiver'):
            fail(ctx, '§14: only SIGNED_PLAIN hashes the receiver pubkey')
        if need_bool(v['has_zero_byte'], ctx) != (v['attempt'] > 3):
            fail(ctx, 'a zero byte follows the text exactly when the attempt is 4 or more')
        blk.append([
            cstr(need_str(v['label'], ctx)), cstr(need_hex(v['raw_frame_hex'], ctx)),
            f"{idx(v['sender'], ctx)}u", f"{idx(v['recipient'], ctx)}u",
            cstr(need_hex(v['shared_secret_hex'], ctx, 32)),
            f"{need_int(v['timestamp'], ctx, 0, 0xFFFFFFFF)}u",
            str(need_int(v['txt_type'], ctx, 0, 63)), str(need_int(v['attempt'], ctx, 0, 255)),
            str(need_int(v['flags_byte'], ctx, 0, 255)), cstr(need_str(v['text'], ctx)),
            cstr(need_hex(v['sent_hex'], ctx)),
            f"{need_int(v['ciphertext_len'], ctx, 16, 176)}u", cbool(v['has_zero_byte']),
            cstr(need_hex(v['sender_prefix_hex'], ctx, 4) if signed else None),
            cstr(need_hex(v['ack_crc_hex'], ctx, 4)), cbool(signed),
        ])

    crcs = []
    for i, v in enumerate(doc['synthetic_pack_ack_crcs']):
        ctx = f'synthetic_pack_ack_crcs[{i}]'
        take(v, ctx, required=('label', 'sender', 'ack_crc_hex'))
        crcs.append([cstr(need_str(v['label'], ctx)), f"{idx(v['sender'], ctx)}u",
                     cstr(need_hex(v['ack_crc_hex'], ctx, 4))])

    adv = []
    for i, v in enumerate(doc['advert']):
        ctx = f'advert[{i}]'
        take(v, ctx, required=('label', 'raw_frame_hex', 'signer', 'pubkey_hex', 'timestamp',
                               'app_data_hex', 'app_data', 'signature_valid'))
        a = take(v['app_data'], ctx + '.app_data',
                 required=('flags', 'type', 'has_lat_lon', 'has_feature_1', 'has_feature_2', 'has_name'),
                 optional=('latitude_e6', 'longitude_e6', 'feature_1', 'feature_2', 'name'))
        for flag, keys in (('has_lat_lon', ('latitude_e6', 'longitude_e6')),
                           ('has_feature_1', ('feature_1',)), ('has_feature_2', ('feature_2',)),
                           ('has_name', ('name',))):
            for k in keys:
                if need_bool(a[flag], ctx) != (k in a):
                    fail(ctx, f'{k} presence disagrees with {flag}')
        signer = idx(v['signer'], ctx)
        if need_hex(v['pubkey_hex'], ctx, 32) != idents[signer][2]:
            fail(ctx, 'pubkey_hex is not the signer fixture pubkey')
        adv.append([
            cstr(need_str(v['label'], ctx)), cstr(need_hex(v['raw_frame_hex'], ctx)),
            f'{signer}u', cstr(v['pubkey_hex']), f"{need_int(v['timestamp'], ctx, 0, 0xFFFFFFFF)}u",
            cstr(need_hex(v['app_data_hex'], ctx)),
            str(need_int(a['flags'], ctx, 0, 255)), str(need_int(a['type'], ctx, 0, 15)),
            cbool(a['has_lat_lon']), str(need_int(a.get('latitude_e6', 0), ctx, -2**31, 2**31 - 1)),
            str(need_int(a.get('longitude_e6', 0), ctx, -2**31, 2**31 - 1)),
            cbool(a['has_feature_1']), f"{need_int(a.get('feature_1', 0), ctx, 0, 0xFFFF)}u",
            cbool(a['has_feature_2']), f"{need_int(a.get('feature_2', 0), ctx, 0, 0xFFFF)}u",
            cbool(a['has_name']), cstr(need_str(a['name'], ctx) if a['has_name'] else None),
            cbool(need_bool(v['signature_valid'], ctx)),
        ])

    os.makedirs(os.path.dirname(out_path) or '.', exist_ok=True)
    with open(out_path, 'w') as out:
        w = out.write
        w('// SPDX-License-Identifier: BSD-3-Clause\n//\n// tests/crosscheck_vectors.inc\n//\n')
        w('// AUTO-GENERATED by tests/meshcore/scripts/gen_crosscheck_inc.py from\n')
        w('// tests/meshcore/vectors/meshcore_lite_crosscheck_vectors.json.  Do not edit by hand.\n//\n')
        w('// That pack is the implementation team\'s cross-implementation check\n')
        w('// against the spec author\'s reference (meshcore_synth.py).  It is NOT\n')
        w('// an authoritative vector pack.\n\n')
        w('#ifndef MESHY_MESHCORE_TESTS_CROSSCHECK_VECTORS_INC\n')
        w('#define MESHY_MESHCORE_TESTS_CROSSCHECK_VECTORS_INC\n\n')
        w('#include <cstddef>\n#include <cstdint>\n\nnamespace crosscheck_vectors {\n\n')

        w('struct IdentityFx { const char* name; const char* seed_hex; const char* pubkey_hex; };\n')
        w('inline constexpr IdentityFx kIdentities[] = {\n')
        for n, s, p in idents:
            w(f'    {{ {cstr(n)}, {cstr(s)}, {cstr(p)} }},\n')
        w('};\ninline constexpr std::size_t kIdentities_count = sizeof kIdentities / sizeof kIdentities[0];\n\n')

        w('// SIGNED_PLAIN / CLI_DATA TXT_MSG frames (flood, no path); §14 ACK CRCs for SIGNED_PLAIN.\n')
        w('struct TxtVec {\n    const char* label;\n    const char* raw_frame_hex;\n'
          '    std::size_t sender;\n    std::size_t recipient;\n    const char* shared_secret_hex;\n'
          '    std::uint32_t timestamp;\n    int txt_type;\n    int attempt;\n    int flags_byte;\n'
          '    const char* text;\n    const char* unpadded_plaintext_hex;\n'
          '    const char* sender_prefix_hex;   // SIGNED_PLAIN only\n'
          '    const char* ack_crc_hex;         // null: no ACK is sent (CLI_DATA, §14)\n'
          '    bool ack_crc_uses_receiver_pubkey;\n};\n')
        w('inline constexpr TxtVec kTxtVecs[] = {\n')
        for row in txt:
            w('    { ' + ', '.join(row) + ' },\n')
        w('};\ninline constexpr std::size_t kTxtVecs_count = sizeof kTxtVecs / sizeof kTxtVecs[0];\n\n')

        w('// Reference TXT_MSG plaintext bytes (unpadded) for selected attempt values.\n')
        w('struct AttemptVec { int attempt; std::uint32_t timestamp; int txt_type; '
          'const char* text; const char* plaintext_hex; };\n')
        w('inline constexpr AttemptVec kAttemptVecs[] = {\n')
        for row in att:
            w('    { ' + ', '.join(row) + ' },\n')
        w('};\ninline constexpr std::size_t kAttemptVecs_count = sizeof kAttemptVecs / sizeof kAttemptVecs[0];\n\n')

        w('// TXT_MSG frames (flood, no path) whose text fills its last block.\n')
        w('struct BlockTxtVec {\n    const char* label;\n    const char* raw_frame_hex;\n'
          '    std::size_t sender;\n    std::size_t recipient;\n    const char* shared_secret_hex;\n'
          '    std::uint32_t timestamp;\n    int txt_type;\n    int attempt;\n    int flags_byte;\n'
          '    const char* text;\n    const char* sent_plaintext_hex;\n'
          '    std::size_t ciphertext_len;\n    bool has_zero_byte;\n'
          '    const char* sender_prefix_hex;   // SIGNED_PLAIN only\n'
          '    const char* ack_crc_hex;\n    bool ack_crc_uses_receiver_pubkey;\n};\n')
        w('inline constexpr BlockTxtVec kBlockTxtVecs[] = {\n')
        for row in blk:
            w('    { ' + ', '.join(row) + ' },\n')
        w('};\ninline constexpr std::size_t kBlockTxtVecs_count = sizeof kBlockTxtVecs / sizeof kBlockTxtVecs[0];\n\n')

        w('// §14 ACK CRCs for the synthetic-pack TXT_MSG vectors that state none.\n')
        w('struct PackAckCrc { const char* label; std::size_t sender; const char* ack_crc_hex; };\n')
        w('inline constexpr PackAckCrc kPackAckCrcs[] = {\n')
        for row in crcs:
            w('    { ' + ', '.join(row) + ' },\n')
        w('};\ninline constexpr std::size_t kPackAckCrcs_count = sizeof kPackAckCrcs / sizeof kPackAckCrcs[0];\n\n')

        w('// ADVERT frames (flood, no path) covering §13 app-data flag combinations.\n')
        w('struct AdvertVec {\n    const char* label;\n    const char* raw_frame_hex;\n'
          '    std::size_t signer;\n    const char* pubkey_hex;\n    std::uint32_t timestamp;\n'
          '    const char* app_data_hex;\n    int flags;\n    int type;\n'
          '    bool has_lat_lon;\n    std::int32_t latitude_e6;\n    std::int32_t longitude_e6;\n'
          '    bool has_feature_1;\n    std::uint16_t feature_1;\n'
          '    bool has_feature_2;\n    std::uint16_t feature_2;\n'
          '    bool has_name;\n    const char* name;\n    bool signature_valid;\n};\n')
        w('inline constexpr AdvertVec kAdvertVecs[] = {\n')
        for row in adv:
            w('    { ' + ', '.join(row) + ' },\n')
        w('};\ninline constexpr std::size_t kAdvertVecs_count = sizeof kAdvertVecs / sizeof kAdvertVecs[0];\n\n')

        w('}  // namespace crosscheck_vectors\n\n#endif  // MESHY_MESHCORE_TESTS_CROSSCHECK_VECTORS_INC\n')

    print(f'wrote {out_path} from {in_path}: {len(txt)} txt, {len(att)} attempt, '
          f'{len(blk)} block-filling, {len(crcs)} pack CRCs, {len(adv)} advert')
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (GenError, KeyError, ValueError, TypeError) as e:
        print(f'gen_crosscheck_inc.py: error: {e}', file=sys.stderr)
        raise SystemExit(1)
