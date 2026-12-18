#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
#
# tests/meshcore/scripts/gen_synthetic_envelope_inc.py
#
# Emit a C++ header with everything the JSON packs state about a frame
# *envelope* (§6, §7), for tests/test_wire.cpp.  From the synthetic pack,
# for every vector:
#
#   raw frame bytes and frame_len, packet_hash_hex, route_type,
#   payload_type, payload_version, transport codes (present / absent /
#   unstated, both codes, transport_code_1_hex, scope_name and
#   transport_key_hex), the raw path-length byte, the path bytes,
#   hop_count, hash_size and payload_len.
#
# The pack spells some of these several ways, and every spelling is
# read:
#
#   path-length byte  ground_truth.path_length_byte      ("0x02" or int)
#                     ground_truth.path_length_byte_raw  (TRACE cursor)
#   path bytes        ground_truth.path, .path_hex, .path_field_hex
#
# Two spellings of the same field on one vector must agree.
#
# From the keepalive pack, every `full_frame_on_wire` object: raw frame,
# frame_len, packet_hash_hex, route_type (by its §6.2 name), path_hex,
# hop_count and hash_size.
#
# It also emits the pack's channel PSK fixtures with their base64
# encoding, computed here by Python's standard library (an independent
# implementation), for the base64 / hex round-trip tests.
#
# Strictness: this script refuses, with a non-zero exit and a message
# naming the vector and key, any input it does not understand: an
# unknown format_version, an unknown vector `kind`, an unknown key at
# the vector or ground_truth level or inside transport_codes, or a
# value of the wrong type or range.  A ground_truth key that is about
# the payload rather than the envelope is listed in PAYLOAD_KEYS and
# deliberately not emitted (other tests consume those).  A key in
# neither list stops the build, so a new envelope fact in the pack
# cannot go unasserted by accident.
#
# Usage: gen_synthetic_envelope_inc.py <synthetic.json> <keepalive.json> <output.inc>
#        gen_synthetic_envelope_inc.py --self-test <synthetic.json> <keepalive.json>
#
# --self-test feeds deliberately broken copies of the pack to the parser
# and exits non-zero unless every one is refused (ctest
# gen_synthetic_envelope_selftest).

import base64
import json
import os
import re
import sys
from textwrap import dedent

FORMAT_VERSION = 'meshcore-lite-synthetic-vectors-v1.2.1'

# Vector-level keys.  `kind` is absent on data vectors.
VECTOR_REQUIRED = {'label', 'raw_frame_hex', 'frame_len', 'packet_hash_hex',
                   'ground_truth'}
VECTOR_OPTIONAL = {'notes', 'shared_secret_hex', 'channel_psk_hex',
                   # v1.2.1 pack: the ring key of an ACK inside a MULTIPART (§7.2),
                   # consumed by gen_pipeline_vectors_inc.py
                   'multipart_inner_ack_dedup_hash_hex'}
MARKER_KEYS = {'kind', 'label', 'notes'}
KNOWN_KINDS = {'section_marker'}

# ground_truth keys this script emits.
ENVELOPE_KEYS = {'route_type', 'payload_type', 'payload_version',
                 'transport_codes', 'path_length_byte', 'path_length_byte_raw',
                 'path', 'path_hex', 'path_field_hex', 'hop_count',
                 'hash_size', 'payload_len'}
# ground_truth keys that describe the payload, consumed by the payload
# tests and gen_synthetic_fixtures_inc.py, not by the envelope test.
PAYLOAD_KEYS = {'pair_enc', 'anon_enc', 'chan_enc', 'advert', 'trace',
                'control', 'multipart', 'ack_crc_hex', 'expected_ack_crc_hex',
                'from_pubkey_hex', 'to_pubkey_hex', 'ciphertext_len',
                # v1.2 pack: "no ACK is sent for this text" and the ACK forms
                'expected_ack', 'ack_payload_len', 'ack_reserved_byte_hex',
                'ack_random_byte_hex',
                # v1.2.1 pack: the MULTIPART inner-ACK ring key, the vector it
                # pairs with, and three descriptive strings
                'expected_inner_ack_dedup_hash_hex', 'pair_label', 'formula',
                'note_vs_4byte', 'note_vs_multipart'}
TRANSPORT_KEYS = {'transport_code_1', 'transport_code_2',
                  'transport_code_1_hex', 'scope_name', 'transport_key_hex'}

TRACE = 0x09   # payload_type whose path-length byte is a raw cursor

KEEPALIVE_FORMAT_VERSION = 'meshcore-lite-keepalive-vectors-v1.1'
KEEPALIVE_TOP_KEYS = {'format_version', 'scope', 'fixtures', 'vectors'}
# Keepalive vector keys: all but full_frame_on_wire describe the §14 ACK
# CRC inputs and outputs, consumed by test_payload_keepalive.
KEEPALIVE_VECTOR_KEYS = {'label', 'form', 'timestamp', 'req_type', 'sync_since',
                         'unsynced_count', 'plaintext_9_hex', 'expected_ack_crc_hex',
                         'ack_payload_hex', 'ack_payload_len', 'notes',
                         'full_frame_on_wire'}
FULL_FRAME_REQUIRED = {'raw_frame_hex', 'frame_len', 'packet_hash_hex'}
FULL_FRAME_OPTIONAL = {'route_type', 'path_hex', 'hop_count', 'hash_size'}
# §6.2 route-type names.
ROUTE_NAMES = {'transport_flood': 0, 'flood': 1, 'direct': 2, 'transport_direct': 3}

HEX_RE = re.compile(r'^(?:[0-9a-fA-F]{2})*$')
BYTE_RE = re.compile(r'^0x[0-9a-fA-F]{2}$')
U16_RE = re.compile(r'^0x[0-9a-fA-F]{4}$')


class PackError(Exception):
    pass


def cstr(s):
    if ')____v"' in s:
        raise PackError(f'string cannot be embedded in a raw literal: {s!r}')
    return 'R"____v(' + s + ')____v"'


def need_int(where, v, lo, hi):
    # bool is a subclass of int in Python; a JSON true/false is not a number.
    if isinstance(v, bool) or not isinstance(v, int):
        raise PackError(f'{where}: expected an integer, got {v!r}')
    if not lo <= v <= hi:
        raise PackError(f'{where}: {v} outside {lo}..{hi}')
    return v


def need_hex(where, v, nbytes=None):
    if not isinstance(v, str) or not HEX_RE.match(v):
        raise PackError(f'{where}: expected an even-length hex string, got {v!r}')
    if nbytes is not None and len(v) != 2 * nbytes:
        raise PackError(f'{where}: expected {nbytes} bytes of hex, got {len(v) // 2}')
    return v.lower()


def need_byte(where, v):
    """A byte stated either as an int or as a "0xNN" string."""
    if isinstance(v, str):
        if not BYTE_RE.match(v):
            raise PackError(f'{where}: expected "0xNN", got {v!r}')
        return int(v, 16)
    return need_int(where, v, 0, 255)


def check_keys(where, d, allowed, required=frozenset()):
    if not isinstance(d, dict):
        raise PackError(f'{where}: expected an object, got {type(d).__name__}')
    unknown = set(d) - set(allowed)
    if unknown:
        raise PackError(f'{where}: unknown key(s) {sorted(unknown)}; '
                        f'teach gen_synthetic_envelope_inc.py what they mean')
    missing = set(required) - set(d)
    if missing:
        raise PackError(f'{where}: missing key(s) {sorted(missing)}')


def one_of(where, gt, keys, parse):
    """Read a field that may be spelled under several keys; all present
    spellings must agree.  Returns None if the field is not stated."""
    seen = {}
    for k in keys:
        if k in gt:
            seen[k] = parse(f'{where}.{k}', gt[k])
    values = set(seen.values())
    if len(values) > 1:
        raise PackError(f'{where}: spellings disagree: {seen}')
    return values.pop() if values else None


def envelope_row(v):
    label = v.get('label')
    where = f'vector {label!r}'
    check_keys(where, v, VECTOR_REQUIRED | VECTOR_OPTIONAL, VECTOR_REQUIRED)
    if not isinstance(label, str) or not label:
        raise PackError(f'{where}: label must be a non-empty string')

    raw = need_hex(f'{where}.raw_frame_hex', v['raw_frame_hex'])
    frame_len = need_int(f'{where}.frame_len', v['frame_len'], 0, 1 << 16)
    phash = need_hex(f'{where}.packet_hash_hex', v['packet_hash_hex'], 8)

    gt = v['ground_truth']
    gw = f'{where}.ground_truth'
    check_keys(gw, gt, ENVELOPE_KEYS | PAYLOAD_KEYS, {'route_type', 'payload_type'})

    row = {
        'label': label, 'raw': raw, 'frame_len': frame_len, 'phash': phash,
        'route_type': need_int(f'{gw}.route_type', gt['route_type'], 0, 3),
        'payload_type': need_int(f'{gw}.payload_type', gt['payload_type'], 0, 15),
    }

    pv = gt.get('payload_version')
    row['payload_version'] = None if pv is None else need_int(f'{gw}.payload_version', pv, 0, 3)
    if 'payload_version' in gt and pv is None:
        raise PackError(f'{gw}.payload_version: null is not a version')

    # transport_codes: absent = not stated; null = stated absent; object
    # = stated present.
    if 'transport_codes' not in gt:
        row['tc'] = 'unstated'
    elif gt['transport_codes'] is None:
        row['tc'] = 'absent'
    else:
        tw = f'{gw}.transport_codes'
        tc = gt['transport_codes']
        check_keys(tw, tc, TRANSPORT_KEYS, {'transport_code_1', 'transport_code_2'})
        row['tc'] = 'present'
        row['tc1'] = need_int(f'{tw}.transport_code_1', tc['transport_code_1'], 0, 0xFFFF)
        row['tc2'] = need_int(f'{tw}.transport_code_2', tc['transport_code_2'], 0, 0xFFFF)
        if 'transport_code_1_hex' in tc:
            h = tc['transport_code_1_hex']
            if not isinstance(h, str) or not U16_RE.match(h):
                raise PackError(f'{tw}.transport_code_1_hex: expected "0xNNNN", got {h!r}')
            row['tc1_hex'] = int(h, 16)
        else:
            row['tc1_hex'] = None
        if ('scope_name' in tc) != ('transport_key_hex' in tc):
            raise PackError(f'{tw}: scope_name and transport_key_hex must come together')
        if 'scope_name' in tc:
            if not isinstance(tc['scope_name'], str) or not tc['scope_name']:
                raise PackError(f'{tw}.scope_name: expected a non-empty string')
            row['scope'] = tc['scope_name']
            row['tkey'] = need_hex(f'{tw}.transport_key_hex', tc['transport_key_hex'], 16)
        else:
            row['scope'] = None
            row['tkey'] = None

    row['plb'] = one_of(gw, gt, ('path_length_byte', 'path_length_byte_raw'), need_byte)
    row['path'] = one_of(gw, gt, ('path', 'path_hex', 'path_field_hex'), need_hex)
    row['hop_count'] = (need_int(f'{gw}.hop_count', gt['hop_count'], 0, 63)
                        if 'hop_count' in gt else None)
    row['hash_size'] = (need_int(f'{gw}.hash_size', gt['hash_size'], 1, 3)
                        if 'hash_size' in gt else None)
    row['payload_len'] = (need_int(f'{gw}.payload_len', gt['payload_len'], 0, 1 << 16)
                          if 'payload_len' in gt else None)

    # On TRACE the path-length byte is a raw cursor (§11.12, R1), so a
    # hop_count / hash_size has no envelope meaning there and the test
    # would not know what to compare it with.
    if row['payload_type'] == TRACE and (row['hop_count'] is not None or
                                         row['hash_size'] is not None):
        raise PackError(f'{gw}: hop_count/hash_size on a TRACE vector cannot be '
                        f'interpreted (its path-length byte is a raw cursor)')
    return row


def keepalive_rows(doc):
    """Envelope facts of every keepalive vector's full_frame_on_wire."""
    if not isinstance(doc, dict) or doc.get('format_version') != KEEPALIVE_FORMAT_VERSION:
        raise PackError(f'keepalive format_version is {doc.get("format_version")!r}, '
                        f'this script understands {KEEPALIVE_FORMAT_VERSION!r}')
    check_keys('keepalive pack', doc, KEEPALIVE_TOP_KEYS, {'vectors'})
    if not isinstance(doc['vectors'], list):
        raise PackError('keepalive "vectors" must be a list')
    rows = []
    for i, v in enumerate(doc['vectors']):
        where = f'keepalive vectors[{i}] ({v.get("label") if isinstance(v, dict) else None!r})'
        check_keys(where, v, KEEPALIVE_VECTOR_KEYS, {'label'})
        if 'full_frame_on_wire' not in v:
            continue
        fw = f'{where}.full_frame_on_wire'
        ff = v['full_frame_on_wire']
        check_keys(fw, ff, FULL_FRAME_REQUIRED | FULL_FRAME_OPTIONAL, FULL_FRAME_REQUIRED)
        row = {
            'label': v['label'],
            'raw': need_hex(f'{fw}.raw_frame_hex', ff['raw_frame_hex']),
            'frame_len': need_int(f'{fw}.frame_len', ff['frame_len'], 0, 1 << 16),
            'phash': need_hex(f'{fw}.packet_hash_hex', ff['packet_hash_hex'], 8),
            'route_type': None, 'payload_type': None, 'payload_version': None,
            'tc': 'unstated', 'plb': None, 'payload_len': None,
        }
        if 'route_type' in ff:
            rt = ff['route_type']
            if isinstance(rt, str):
                if rt.lower() not in ROUTE_NAMES:
                    raise PackError(f'{fw}.route_type: unknown name {rt!r}; '
                                    f'known: {sorted(ROUTE_NAMES)}')
                row['route_type'] = ROUTE_NAMES[rt.lower()]
            else:
                row['route_type'] = need_int(f'{fw}.route_type', rt, 0, 3)
        row['path'] = need_hex(f'{fw}.path_hex', ff['path_hex']) if 'path_hex' in ff else None
        row['hop_count'] = (need_int(f'{fw}.hop_count', ff['hop_count'], 0, 63)
                            if 'hop_count' in ff else None)
        row['hash_size'] = (need_int(f'{fw}.hash_size', ff['hash_size'], 1, 3)
                            if 'hash_size' in ff else None)
        rows.append(row)
    if not rows:
        raise PackError('keepalive pack has no full_frame_on_wire')
    return rows


def channel_rows(doc):
    fx = doc.get('fixtures')
    if not isinstance(fx, dict) or not isinstance(fx.get('channels'), dict):
        raise PackError('fixtures.channels missing')
    rows = []
    for name, ch in fx['channels'].items():
        where = f'fixtures.channels.{name}'
        if not isinstance(ch, dict) or 'psk_hex' not in ch or 'psk_len' not in ch:
            raise PackError(f'{where}: needs psk_hex and psk_len')
        psk = need_hex(f'{where}.psk_hex', ch['psk_hex'])
        n = need_int(f'{where}.psk_len', ch['psk_len'], 16, 32)
        if n not in (16, 32) or len(psk) != 2 * n:
            raise PackError(f'{where}: psk_len {n} does not match a 16/32-byte psk_hex')
        b64 = base64.b64encode(bytes.fromhex(psk)).decode('ascii')
        rows.append((name, psk, n, b64))
    if not rows:
        raise PackError('fixtures.channels is empty')
    return rows


def opt_u8(flag_value):
    return ('true', f'0x{flag_value:02x}u') if flag_value is not None else ('false', '0x00u')


def generate(doc, ka_doc):
    if not isinstance(doc, dict) or doc.get('format_version') != FORMAT_VERSION:
        raise PackError(f'format_version is {doc.get("format_version")!r}, '
                        f'this script understands {FORMAT_VERSION!r}')
    vectors = doc.get('vectors')
    if not isinstance(vectors, list):
        raise PackError('top-level "vectors" must be a list')

    rows = []
    markers = 0
    for i, v in enumerate(vectors):
        if not isinstance(v, dict):
            raise PackError(f'vectors[{i}] is not an object')
        if 'kind' in v:
            if v['kind'] not in KNOWN_KINDS:
                raise PackError(f'vectors[{i}] ({v.get("label")!r}): unknown kind '
                                f'{v["kind"]!r}; known kinds: {sorted(KNOWN_KINDS)} '
                                f'(data vectors carry no kind)')
            check_keys(f'section marker {v.get("label")!r}', v, MARKER_KEYS)
            markers += 1
            continue
        rows.append(envelope_row(v))

    labels = [r['label'] for r in rows]
    if len(set(labels)) != len(labels):
        raise PackError('duplicate vector labels')
    return rows, markers, keepalive_rows(ka_doc), channel_rows(doc)


def emit_row(w, r):
    has_rt, rt = opt_u8(r['route_type'])
    has_pt, pt = opt_u8(r['payload_type'])
    has_pv, pv = opt_u8(r['payload_version'])
    has_plb, plb = opt_u8(r['plb'])
    has_hc, hc = opt_u8(r['hop_count'])
    has_hs, hs = opt_u8(r['hash_size'])
    tc = r['tc']
    tc1 = r.get('tc1', 0)
    tc2 = r.get('tc2', 0)
    tc1h = r.get('tc1_hex')
    scope = r.get('scope')
    tkey = r.get('tkey')
    w('    {\n')
    w(f'        {cstr(r["label"])},\n')
    w(f'        {cstr(r["raw"])},\n')
    w(f'        {r["frame_len"]}u,\n')
    w(f'        {cstr(r["phash"])},\n')
    w(f'        {has_rt}, {rt}, {has_pt}, {pt}, {has_pv}, {pv},\n')
    w(f'        Tc::{tc.capitalize()}, 0x{tc1:04x}u, 0x{tc2:04x}u, '
      f'{"true" if tc1h is not None else "false"}, 0x{(tc1h or 0):04x}u,\n')
    w(f'        {cstr(scope) if scope is not None else "nullptr"}, '
      f'{cstr(tkey) if tkey is not None else "nullptr"},\n')
    w(f'        {has_plb}, {plb},\n')
    w(f'        {"true" if r["path"] is not None else "false"}, '
      f'{cstr(r["path"] if r["path"] is not None else "")},\n')
    w(f'        {has_hc}, {hc}, {has_hs}, {hs},\n')
    w(f'        {"true" if r["payload_len"] is not None else "false"}, '
      f'{r["payload_len"] or 0}u,\n')
    w('    },\n')


def emit(out, rows, markers, ka_rows, channels):
    w = out.write
    w(dedent("""\
        // SPDX-License-Identifier: BSD-3-Clause
        //
        // tests/synthetic_envelope.inc
        //
        // AUTO-GENERATED by tests/meshcore/scripts/gen_synthetic_envelope_inc.py
        // from tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json and
        // tests/meshcore/vectors/meshcore_lite_keepalive_vectors.json.
        // Do not edit by hand; regenerate after the JSON changes.

        #ifndef MESHY_MESHCORE_TESTS_SYNTHETIC_ENVELOPE_INC
        #define MESHY_MESHCORE_TESTS_SYNTHETIC_ENVELOPE_INC

        #include <cstddef>
        #include <cstdint>

        namespace synthetic_envelope {

        // What the vector says about transport codes.
        enum class Tc : std::uint8_t {
            Unstated,   // no "transport_codes" key
            Absent,     // "transport_codes": null
            Present,    // "transport_codes": { ... }
        };

        // One row per frame.  Each `has_X` flag says whether the JSON
        // states X for this frame; X is meaningless when it is false.
        struct Vec {
            const char*   label;
            const char*   raw_frame_hex;
            std::size_t   frame_len;
            const char*   packet_hash_hex;

            bool          has_route_type;
            std::uint8_t  route_type;
            bool          has_payload_type;
            std::uint8_t  payload_type;
            bool          has_payload_version;
            std::uint8_t  payload_version;

            Tc            tc;
            std::uint16_t transport_code_1;
            std::uint16_t transport_code_2;
            bool          has_transport_code_1_hex;
            std::uint16_t transport_code_1_hex;
            const char*   scope_name;          // nullptr when not stated
            const char*   transport_key_hex;   // nullptr when not stated

            bool          has_path_length_byte;   // path_length_byte or _raw
            std::uint8_t  path_length_byte;
            bool          has_path;               // path, path_hex or path_field_hex
            const char*   path_hex;
            bool          has_hop_count;
            std::uint8_t  hop_count;
            bool          has_hash_size;
            std::uint8_t  hash_size;
            bool          has_payload_len;
            std::size_t   payload_len;
        };

    """))
    w('// Every data vector of the synthetic pack.\n')
    w('inline constexpr Vec kEnvelopeVecs[] = {\n')
    for r in rows:
        emit_row(w, r)
    w('};\n')
    w('inline constexpr std::size_t kEnvelopeVecs_count = '
      'sizeof kEnvelopeVecs / sizeof kEnvelopeVecs[0];\n')
    w(f'inline constexpr std::size_t kSectionMarkers_count = {markers}u;\n\n')

    w('// Every full_frame_on_wire of the keepalive pack.\n')
    w('inline constexpr Vec kKeepaliveFrames[] = {\n')
    for r in ka_rows:
        emit_row(w, r)
    w('};\n')
    w('inline constexpr std::size_t kKeepaliveFrames_count = '
      'sizeof kKeepaliveFrames / sizeof kKeepaliveFrames[0];\n\n')

    w('// Channel PSK fixtures with their RFC 4648 base64 encoding, as computed\n')
    w('// by Python\'s base64.b64encode at generation time.\n')
    w('struct ChannelPsk { const char* name; const char* psk_hex; '
      'std::size_t psk_len; const char* psk_base64; };\n')
    w('inline constexpr ChannelPsk kChannelPsks[] = {\n')
    for name, psk, n, b64 in channels:
        w(f'    {{ {cstr(name)}, {cstr(psk)}, {n}u, {cstr(b64)} }},\n')
    w('};\n')
    w('inline constexpr std::size_t kChannelPsks_count = '
      'sizeof kChannelPsks / sizeof kChannelPsks[0];\n\n')
    w('}  // namespace synthetic_envelope\n')
    w('\n#endif  // MESHY_MESHCORE_TESTS_SYNTHETIC_ENVELOPE_INC\n')


def _first(doc, pred):
    for v in doc['vectors']:
        if pred(v):
            return v
    raise PackError('self-test: no vector matches')


def _data(doc, label=None):
    return _first(doc, lambda v: 'kind' not in v and (label is None or v['label'] == label))


def _ka_frame(ka):
    return _first(ka, lambda v: 'full_frame_on_wire' in v)['full_frame_on_wire']


# Each case breaks a correct (synthetic, keepalive) pair of packs in one
# way that generate() must refuse.
SELF_TEST_CASES = [
    ('unknown format_version',
     lambda d, ka: d.__setitem__('format_version', 'meshcore-lite-synthetic-vectors-v2.0')),
    ('unknown kind on a section marker',
     lambda d, ka: _first(d, lambda v: 'kind' in v).__setitem__('kind', 'section')),
    ('kind on a data vector',
     lambda d, ka: _data(d).__setitem__('kind', 'vector')),
    ('unknown vector-level key',
     lambda d, ka: _data(d).__setitem__('frame_hex', '00')),
    ('missing raw_frame_hex',
     lambda d, ka: _data(d).pop('raw_frame_hex')),
    ('unknown ground_truth key',
     lambda d, ka: _data(d)['ground_truth'].__setitem__('path_bytes_hex', '')),
    ('route_type out of range',
     lambda d, ka: _data(d)['ground_truth'].__setitem__('route_type', 4)),
    ('route_type as a boolean',
     lambda d, ka: _data(d)['ground_truth'].__setitem__('route_type', True)),
    ('payload_version null',
     lambda d, ka: _data(d)['ground_truth'].__setitem__('payload_version', None)),
    ('path_length_byte not 0xNN',
     lambda d, ka: _data(d, 'txt_msg_direct_alice_to_bob_via_relay')['ground_truth']
                   .__setitem__('path_length_byte', '0x2')),
    ('path_length_byte and _raw disagree',
     lambda d, ka: _data(d, 'txt_msg_direct_alice_to_bob_via_relay')['ground_truth']
                   .__setitem__('path_length_byte_raw', 3)),
    ('path and path_hex disagree',
     lambda d, ka: _data(d, 'txt_msg_direct_alice_to_bob_via_relay')['ground_truth']
                   .__setitem__('path', '7d')),
    ('odd-length path hex',
     lambda d, ka: _data(d, 'txt_msg_direct_alice_to_bob_via_relay')['ground_truth']
                   .__setitem__('path_hex', '687')),
    ('hash_size out of range',
     lambda d, ka: _data(d, 'txt_msg_direct_alice_to_bob_via_relay')['ground_truth']
                   .__setitem__('hash_size', 4)),
    ('hop_count on a TRACE vector',
     lambda d, ka: _data(d, 'trace_inflight_after_1hop')['ground_truth']
                   .__setitem__('hop_count', 1)),
    ('unknown transport_codes key',
     lambda d, ka: _data(d, 'transport_flood_txt_msg_scoped')['ground_truth']
                   ['transport_codes'].__setitem__('transport_code_3', 0)),
    ('transport_code_1_hex malformed',
     lambda d, ka: _data(d, 'transport_flood_txt_msg_scoped')['ground_truth']
                   ['transport_codes'].__setitem__('transport_code_1_hex', '2bf7')),
    ('scope_name without transport_key_hex',
     lambda d, ka: _data(d, 'transport_flood_txt_msg_scoped')['ground_truth']
                   ['transport_codes'].pop('transport_key_hex')),
    ('packet_hash_hex wrong length',
     lambda d, ka: _data(d).__setitem__('packet_hash_hex', '00')),
    ('channel psk_len disagrees with psk_hex',
     lambda d, ka: d['fixtures']['channels']['public'].__setitem__('psk_len', 32)),
    ('keepalive: unknown format_version',
     lambda d, ka: ka.__setitem__('format_version', 'meshcore-lite-keepalive-vectors-v1.0')),
    ('keepalive: unknown vector key',
     lambda d, ka: ka['vectors'][0].__setitem__('raw_frame_hex', '00')),
    ('keepalive: unknown full_frame_on_wire key',
     lambda d, ka: _ka_frame(ka).__setitem__('payload_type', 3)),
    ('keepalive: unknown route_type name',
     lambda d, ka: _ka_frame(ka).__setitem__('route_type', 'zero_hop')),
    ('keepalive: missing packet_hash_hex',
     lambda d, ka: _ka_frame(ka).pop('packet_hash_hex')),
    ('keepalive: no full_frame_on_wire at all',
     lambda d, ka: [v.pop('full_frame_on_wire', None) for v in ka['vectors']]),
]


def self_test(syn_path, ka_path):
    import copy
    with open(syn_path) as f:
        doc = json.load(f)
    with open(ka_path) as f:
        ka = json.load(f)
    try:
        generate(copy.deepcopy(doc), copy.deepcopy(ka))
    except PackError as e:
        print(f'FAIL  the unmodified packs are refused: {e}')
        return 1
    failures = 0
    for name, breaker in SELF_TEST_CASES:
        d, k = copy.deepcopy(doc), copy.deepcopy(ka)
        breaker(d, k)
        try:
            generate(d, k)
        except PackError as e:
            print(f'ok    {name}: {e}')
        else:
            print(f'FAIL  {name}: accepted')
            failures += 1
    print(f'{len(SELF_TEST_CASES) - failures}/{len(SELF_TEST_CASES)} broken packs refused')
    return 1 if failures else 0


def main():
    if len(sys.argv) == 4 and sys.argv[1] == '--self-test':
        return self_test(sys.argv[2], sys.argv[3])
    if len(sys.argv) != 4:
        print('usage: gen_synthetic_envelope_inc.py <synthetic.json> <keepalive.json> <output.inc>\n'
              '       gen_synthetic_envelope_inc.py --self-test <synthetic.json> <keepalive.json>',
              file=sys.stderr)
        return 2
    syn_path, ka_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
    try:
        with open(syn_path) as f:
            doc = json.load(f)
        with open(ka_path) as f:
            ka = json.load(f)
        rows, markers, ka_rows, channels = generate(doc, ka)
    except (PackError, OSError, ValueError) as e:
        print(f'gen_synthetic_envelope_inc.py: {syn_path}, {ka_path}: {e}', file=sys.stderr)
        return 1

    os.makedirs(os.path.dirname(out_path) or '.', exist_ok=True)
    tmp = out_path + '.tmp'
    with open(tmp, 'w') as out:
        emit(out, rows, markers, ka_rows, channels)
    os.replace(tmp, out_path)
    print(f'wrote {out_path}: {len(rows)} synthetic vectors, {markers} section markers, '
          f'{len(ka_rows)} keepalive frames, {len(channels)} channel PSKs')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
