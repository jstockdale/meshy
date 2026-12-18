#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
#
# tests/meshcore/scripts/gen_payload_vectors_inc.py
#
# Emit tests/payload_vectors.inc from the spec author's synthetic pack
# (tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json) for the per-payload
# tests: TXT_MSG, ACK, ADVERT, GRP_TXT / GRP_DATA, ANON_REQ, PATH, TRACE.
# Every expected value those tests compare against comes from here; none
# is typed into the C++.
#
# The script is deliberately strict.  Every key of every vector it
# consumes must be one it knows how to hand to a test, so a pack that
# grows a new field fails the build until someone decides how to assert
# it, instead of the field going silently unchecked.  An optional field
# the JSON does not state is emitted as "not stated" (a has_* flag, a
# null pointer, or -1), never as a guessed default.  CONTROL and MULTIPART
# vectors are consumed by other tests and skipped here; any other payload
# type is an error.
#
# Usage: gen_payload_vectors_inc.py <synthetic.json> <output.inc>

import json
import os
import sys

PT_TXT_MSG, PT_ACK, PT_ADVERT, PT_GRP_TXT, PT_GRP_DATA = 0x02, 0x03, 0x04, 0x05, 0x06
PT_ANON_REQ, PT_PATH, PT_TRACE, PT_MULTIPART, PT_CONTROL = 0x07, 0x08, 0x09, 0x0A, 0x0B
SKIPPED_TYPES = {PT_MULTIPART, PT_CONTROL}   # asserted by test_payload_{multipart,control}


class GenError(Exception):
    pass


def fail(ctx, msg):
    raise GenError(f'{ctx}: {msg}')


def take(obj, ctx, required=(), optional=()):
    """Return `obj` after checking it is a dict whose keys are all known."""
    if not isinstance(obj, dict):
        fail(ctx, f'expected an object, got {type(obj).__name__}')
    for k in required:
        if k not in obj:
            fail(ctx, f'missing required key {k!r}')
    unknown = set(obj) - set(required) - set(optional)
    if unknown:
        fail(ctx, f'unknown key(s) {sorted(unknown)}; teach gen_payload_vectors_inc.py '
                  'how to assert them before using this pack')
    return obj


def need_int(v, ctx, lo=None, hi=None):
    if not isinstance(v, int) or isinstance(v, bool):
        fail(ctx, f'expected an integer, got {v!r}')
    if (lo is not None and v < lo) or (hi is not None and v > hi):
        fail(ctx, f'{v} out of range [{lo}, {hi}]')
    return v


def need_hex(v, ctx, nbytes=None):
    if not isinstance(v, str):
        fail(ctx, f'expected a hex string, got {v!r}')
    try:
        b = bytes.fromhex(v)
    except ValueError:
        fail(ctx, f'not valid hex: {v!r}')
    if b.hex() != v.lower() or v != v.lower():
        fail(ctx, f'hex must be lower-case and unspaced: {v!r}')
    if nbytes is not None and len(b) != nbytes:
        fail(ctx, f'expected {nbytes} bytes, got {len(b)}')
    return v


def byte_str(v, ctx):
    """'0x1f' style byte value."""
    if not isinstance(v, str) or not v.startswith('0x') or len(v) != 4:
        fail(ctx, f'expected a "0xNN" byte string, got {v!r}')
    return int(v, 16)


def cstr(s):
    if s is None:
        return 'nullptr'
    if ')____v"' in s:
        raise GenError(f'string cannot be emitted as a raw literal: {s!r}')
    return 'R"____v(' + s + ')____v"'


def cbool(b):
    return 'true' if b else 'false'


# ---------------------------------------------------------------------------
# Common frame-level ground truth
# ---------------------------------------------------------------------------

FRAME_GT_KEYS = ('route_type', 'payload_type', 'payload_version', 'transport_codes',
                 'path_length_byte', 'path', 'path_hex', 'hop_count', 'hash_size')
TC_KEYS = ('scope_name', 'transport_key_hex', 'transport_code_1',
           'transport_code_1_hex', 'transport_code_2')


def frame_gt(v, gt, ctx):
    raw = need_hex(v['raw_frame_hex'], ctx + '.raw_frame_hex')
    flen = need_int(v['frame_len'], ctx + '.frame_len', 2, 255)
    if len(bytes.fromhex(raw)) != flen:
        fail(ctx, 'frame_len disagrees with raw_frame_hex')
    need_hex(v['packet_hash_hex'], ctx + '.packet_hash_hex', 8)
    f = {
        'label': v['label'], 'raw': raw, 'frame_len': flen, 'packet_hash': v['packet_hash_hex'],
        'route_type': need_int(gt['route_type'], ctx + '.route_type', 0, 3),
        'payload_type': need_int(gt['payload_type'], ctx + '.payload_type', 0, 15),
        'payload_version': -1, 'tc_state': -1, 'tc1': 0, 'tc2': 0, 'tc_scope': None, 'tc_key': None,
        'plb': -1, 'hop_count': -1, 'hash_size': -1, 'path_hex': None,
    }
    if 'payload_version' in gt:
        f['payload_version'] = need_int(gt['payload_version'], ctx + '.payload_version', 0, 3)
    if 'transport_codes' in gt:
        tc = gt['transport_codes']
        if tc is None:
            f['tc_state'] = 0
        else:
            take(tc, ctx + '.transport_codes', required=TC_KEYS)
            f['tc_state'] = 1
            f['tc1'] = need_int(tc['transport_code_1'], ctx + '.tc1', 0, 0xFFFF)
            f['tc2'] = need_int(tc['transport_code_2'], ctx + '.tc2', 0, 0xFFFF)
            if int(tc['transport_code_1_hex'], 16) != f['tc1']:
                fail(ctx, 'transport_code_1_hex disagrees with transport_code_1')
            if not isinstance(tc['scope_name'], str):
                fail(ctx, 'scope_name must be a string')
            f['tc_scope'] = tc['scope_name']
            f['tc_key'] = need_hex(tc['transport_key_hex'], ctx + '.transport_key_hex', 16)
    if 'path_length_byte' in gt:
        f['plb'] = byte_str(gt['path_length_byte'], ctx + '.path_length_byte')
    if 'hop_count' in gt:
        f['hop_count'] = need_int(gt['hop_count'], ctx + '.hop_count', 0, 63)
    if 'hash_size' in gt:
        f['hash_size'] = need_int(gt['hash_size'], ctx + '.hash_size', 1, 3)
    if 'path' in gt and 'path_hex' in gt:
        fail(ctx, 'both path and path_hex stated')
    if 'path' in gt:
        f['path_hex'] = need_hex(gt['path'], ctx + '.path')
    if 'path_hex' in gt:
        f['path_hex'] = need_hex(gt['path_hex'], ctx + '.path_hex')
    return f


def frame_init(f):
    return ('{ ' + ', '.join([
        cstr(f['label']), cstr(f['raw']), f"{f['frame_len']}u", cstr(f['packet_hash']),
        str(f['route_type']), str(f['payload_type']), str(f['payload_version']),
        str(f['tc_state']), f"{f['tc1']}u", f"{f['tc2']}u", cstr(f['tc_scope']), cstr(f['tc_key']),
        str(f['plb']), str(f['hop_count']), str(f['hash_size']), cstr(f['path_hex']),
    ]) + ' }')


# ---------------------------------------------------------------------------
# Per-family parsers
# ---------------------------------------------------------------------------

def parse_txt(v, gt, ctx, ident_by_hash, idents):
    take(v, ctx, required=('label', 'raw_frame_hex', 'frame_len', 'packet_hash_hex',
                           'ground_truth', 'shared_secret_hex'), optional=('notes',))
    take(gt, ctx + '.ground_truth', required=('route_type', 'payload_type', 'pair_enc'),
         optional=FRAME_GT_KEYS + ('expected_ack_crc_hex', 'from_pubkey_hex',
                                   'to_pubkey_hex', 'ciphertext_len', 'expected_ack'))
    pe = take(gt['pair_enc'], ctx + '.pair_enc', required=('dest_hash', 'src_hash', 'plaintext'))
    pt = take(pe['plaintext'], ctx + '.plaintext', required=('timestamp', 'text'),
              optional=('txt_type', 'attempt_low', 'extended_attempt',
                        'plaintext_len', 'txt_type_name'))
    r = {'frame': frame_gt(v, gt, ctx)}
    # v1.2 pack.  plaintext_len: the length of the plaintext as the sender
    # wrote it, before the composite pads it.  expected_ack: present and
    # null where the pack says no ACK is sent for this text (§14: text
    # types 1 and 3); it cannot stand beside a stated checksum.
    r['pt_len'] = need_int(pt['plaintext_len'], ctx + '.plaintext_len', 5, 176) if 'plaintext_len' in pt else -1
    if 'expected_ack' in gt:
        if gt['expected_ack'] is not None:
            fail(ctx, 'expected_ack is only understood as null ("no ACK is sent")')
        if 'expected_ack_crc_hex' in gt:
            fail(ctx, 'expected_ack: null beside an expected_ack_crc_hex')
        r['no_ack'] = True
    else:
        r['no_ack'] = False
    if 'txt_type_name' in pt:
        names = {0: 'TXT_TYPE_PLAIN', 1: 'TXT_TYPE_CLI_DATA', 2: 'TXT_TYPE_SIGNED_PLAIN',
                 3: 'TXT_TYPE_CLI_COMMAND'}
        if 'txt_type' not in pt or names.get(pt['txt_type']) != pt['txt_type_name']:
            fail(ctx, f"txt_type_name {pt['txt_type_name']!r} does not name txt_type {pt.get('txt_type')!r}")
    r['secret'] = need_hex(v['shared_secret_hex'], ctx + '.shared_secret_hex', 32)
    r['dest'] = need_int(pe['dest_hash'], ctx + '.dest_hash', 0, 255)
    r['src'] = need_int(pe['src_hash'], ctx + '.src_hash', 0, 255)
    r['sender'] = ident_by_hash(r['src'], ctx)
    r['recipient'] = ident_by_hash(r['dest'], ctx)
    r['from_pk'] = need_hex(gt['from_pubkey_hex'], ctx + '.from', 32) if 'from_pubkey_hex' in gt else None
    r['to_pk'] = need_hex(gt['to_pubkey_hex'], ctx + '.to', 32) if 'to_pubkey_hex' in gt else None
    if r['from_pk'] is not None and r['from_pk'] != idents[r['sender']]['pubkey_hex']:
        fail(ctx, 'from_pubkey_hex is not the fixture that src_hash names')
    if r['to_pk'] is not None and r['to_pk'] != idents[r['recipient']]['pubkey_hex']:
        fail(ctx, 'to_pubkey_hex is not the fixture that dest_hash names')
    r['ct_len'] = need_int(gt['ciphertext_len'], ctx + '.ciphertext_len', 0, 180) if 'ciphertext_len' in gt else -1
    r['ts'] = need_int(pt['timestamp'], ctx + '.timestamp', 0, 0xFFFFFFFF)
    r['txt_type'] = need_int(pt['txt_type'], ctx + '.txt_type', 0, 63) if 'txt_type' in pt else -1
    r['attempt_low'] = need_int(pt['attempt_low'], ctx + '.attempt_low', 0, 3) if 'attempt_low' in pt else -1
    if 'extended_attempt' not in pt:
        r['ext_state'], r['ext'] = -1, 0
    elif pt['extended_attempt'] is None:
        r['ext_state'], r['ext'] = 0, 0
    else:
        r['ext_state'], r['ext'] = 1, need_int(pt['extended_attempt'], ctx + '.extended_attempt', 4, 255)
    if not isinstance(pt['text'], str):
        fail(ctx, 'text must be a string')
    r['text'] = pt['text']
    r['crc'] = need_hex(gt['expected_ack_crc_hex'], ctx + '.crc', 4) if 'expected_ack_crc_hex' in gt else None
    return r


def parse_ack(v, gt, ctx):
    take(v, ctx, required=('label', 'raw_frame_hex', 'frame_len', 'packet_hash_hex',
                           'ground_truth'), optional=('notes',))
    take(gt, ctx + '.ground_truth', required=('route_type', 'payload_type', 'ack_crc_hex'),
         optional=FRAME_GT_KEYS + ('ack_payload_len', 'ack_reserved_byte_hex', 'ack_random_byte_hex',
                                   'note_vs_multipart'))   # v1.2.1: a descriptive string
    r = {'frame': frame_gt(v, gt, ctx), 'crc': need_hex(gt['ack_crc_hex'], ctx + '.ack_crc_hex', 4)}
    # v1.2 pack, §11.6: the payload is 4, 5 or 6 bytes; the 6-byte form is
    # crc(4) || reserved(1) || random(1), and states both bytes.
    r['plen'] = need_int(gt['ack_payload_len'], ctx + '.ack_payload_len', 4, 6) if 'ack_payload_len' in gt else -1
    six = r['plen'] == 6
    for k in ('ack_reserved_byte_hex', 'ack_random_byte_hex'):
        if (k in gt) != six:
            fail(ctx, f'{k} must be stated exactly for a 6-byte ACK')
    r['reserved'] = int(need_hex(gt['ack_reserved_byte_hex'], ctx + '.reserved', 1), 16) if six else -1
    r['random'] = int(need_hex(gt['ack_random_byte_hex'], ctx + '.random', 1), 16) if six else -1
    return r


def parse_advert(v, gt, ctx, ident_by_pubkey):
    take(v, ctx, required=('label', 'raw_frame_hex', 'frame_len', 'packet_hash_hex',
                           'ground_truth'), optional=('notes',))
    take(gt, ctx + '.ground_truth', required=('route_type', 'payload_type', 'advert'),
         optional=FRAME_GT_KEYS)
    ad = take(gt['advert'], ctx + '.advert',
              required=('pubkey_hex', 'timestamp', 'app_data', 'signature_valid'))
    app = take(ad['app_data'], ctx + '.app_data', required=('type', 'has_lat_lon', 'has_name'),
               optional=('lat', 'lon', 'name'))
    r = {'frame': frame_gt(v, gt, ctx)}
    r['pk'] = need_hex(ad['pubkey_hex'], ctx + '.pubkey_hex', 32)
    r['signer'] = ident_by_pubkey(r['pk'], ctx)
    r['ts'] = need_int(ad['timestamp'], ctx + '.timestamp', 0, 0xFFFFFFFF)
    if not isinstance(ad['signature_valid'], bool):
        fail(ctx, 'signature_valid must be a bool')
    r['sig_valid'] = ad['signature_valid']
    r['type'] = need_int(app['type'], ctx + '.type', 0, 15)
    for k in ('has_lat_lon', 'has_name'):
        if not isinstance(app[k], bool):
            fail(ctx, f'{k} must be a bool')
    r['has_ll'], r['has_name'] = app['has_lat_lon'], app['has_name']
    if r['has_ll'] != ('lat' in app) or r['has_ll'] != ('lon' in app):
        fail(ctx, 'lat/lon presence disagrees with has_lat_lon')
    if r['has_name'] != ('name' in app):
        fail(ctx, 'name presence disagrees with has_name')
    r['lat'] = r['lon'] = 0
    if r['has_ll']:
        # The pack states degrees; the wire holds int32 micro-degrees (§13).
        for k in ('lat', 'lon'):
            e6 = round(app[k] * 1e6)
            if abs(app[k] * 1e6 - e6) > 1e-3:
                fail(ctx, f'{k} {app[k]} is not a whole number of micro-degrees')
            r[k] = int(e6)
    r['name'] = app.get('name')
    return r


def parse_grp(v, gt, ctx):
    take(v, ctx, required=('label', 'raw_frame_hex', 'frame_len', 'packet_hash_hex',
                           'ground_truth', 'channel_psk_hex'), optional=('notes',))
    take(gt, ctx + '.ground_truth', required=('route_type', 'payload_type', 'chan_enc'),
         optional=FRAME_GT_KEYS)
    ce = take(gt['chan_enc'], ctx + '.chan_enc', required=('channel_hash', 'plaintext'),
              optional=('expected_channel_hash_hex',))
    r = {'frame': frame_gt(v, gt, ctx)}
    psk = need_hex(v['channel_psk_hex'], ctx + '.channel_psk_hex')
    if len(psk) not in (32, 64):
        fail(ctx, 'channel PSK must be 16 or 32 bytes')
    r['psk'] = psk
    r['chash'] = need_int(ce['channel_hash'], ctx + '.channel_hash', 0, 255)
    r['chash_hex'] = None
    if 'expected_channel_hash_hex' in ce:
        r['chash_hex'] = need_hex(ce['expected_channel_hash_hex'], ctx + '.expected_channel_hash_hex', 1)
        if int(r['chash_hex'], 16) != r['chash']:
            fail(ctx, 'expected_channel_hash_hex disagrees with channel_hash')
    pt = ce['plaintext']
    r['is_data'] = gt['payload_type'] == PT_GRP_DATA
    r['ts'] = r['txt_type'] = -1
    r['body'] = None
    r['data_type'] = r['data_len'] = 0
    r['data_hex'] = None
    r['pt_len'] = -1
    if r['is_data']:
        take(pt, ctx + '.plaintext', required=('data_type', 'data_len', 'data_hex'))
        r['data_type'] = need_int(pt['data_type'], ctx + '.data_type', 0, 0xFFFF)
        r['data_len'] = need_int(pt['data_len'], ctx + '.data_len', 0, 255)
        r['data_hex'] = need_hex(pt['data_hex'], ctx + '.data_hex')
        if len(r['data_hex']) // 2 != r['data_len']:
            fail(ctx, 'data_len disagrees with data_hex')
    else:
        take(pt, ctx + '.plaintext', required=('body',),
             optional=('timestamp', 'txt_type', 'body_bytes', 'total_plaintext_bytes',
                       'ciphertext_blocks'))
        # v1.2.1 pack (third issue): the block-aligned channel texts state
        # their sizes.  body_bytes is the body's length, the plaintext is 5
        # more, and the ciphertext is that many whole blocks of the frame.
        if 'total_plaintext_bytes' in pt:
            body_len = len(pt['body'].encode('utf-8'))
            if need_int(pt['body_bytes'], ctx + '.body_bytes', 0, 171) != body_len:
                fail(ctx, 'body_bytes disagrees with body')
            r['pt_len'] = need_int(pt['total_plaintext_bytes'], ctx + '.total_plaintext_bytes', 5, 176)
            if r['pt_len'] != 5 + body_len:
                fail(ctx, 'total_plaintext_bytes is not 5 + body_bytes')
            ct_len = len(v['raw_frame_hex']) // 2 - 2 - 3      # flood, no path: header, path byte, CHAN-ENC header
            if need_int(pt['ciphertext_blocks'], ctx + '.ciphertext_blocks', 1, 11) * 16 != ct_len:
                fail(ctx, 'ciphertext_blocks disagrees with the frame')
        elif 'body_bytes' in pt or 'ciphertext_blocks' in pt:
            fail(ctx, 'body_bytes, total_plaintext_bytes and ciphertext_blocks come together')
        if 'timestamp' in pt:
            r['ts'] = need_int(pt['timestamp'], ctx + '.timestamp', 0, 0xFFFFFFFF)
        if 'txt_type' in pt:
            r['txt_type'] = need_int(pt['txt_type'], ctx + '.txt_type', 0, 63)
        if not isinstance(pt['body'], str):
            fail(ctx, 'body must be a string')
        r['body'] = pt['body']
    return r


def parse_anon(v, gt, ctx, ident_by_hash, ident_by_pubkey):
    take(v, ctx, required=('label', 'raw_frame_hex', 'frame_len', 'packet_hash_hex',
                           'ground_truth', 'shared_secret_hex'), optional=('notes',))
    take(gt, ctx + '.ground_truth', required=('route_type', 'payload_type', 'anon_enc'),
         optional=FRAME_GT_KEYS)
    ae = take(gt['anon_enc'], ctx + '.anon_enc', required=('dest_hash', 'sender_pubkey_hex', 'plaintext'))
    # v1.2 pack, §11.10.1: a repeater's sub-type request is not a login.
    # It states a code, its name and the reply path, and no password.
    is_sub = 'subtype_code' in ae['plaintext']
    if is_sub:
        pt = take(ae['plaintext'], ctx + '.plaintext',
                  required=('timestamp', 'subtype_code', 'subtype_name', 'reply_path_byte',
                            'reply_path_hex'))
    else:
        pt = take(ae['plaintext'], ctx + '.plaintext', required=('timestamp', 'password'),
                  optional=('sync_since',))
    r = {'frame': frame_gt(v, gt, ctx), 'is_sub': is_sub}
    r['secret'] = need_hex(v['shared_secret_hex'], ctx + '.shared_secret_hex', 32)
    r['dest'] = need_int(ae['dest_hash'], ctx + '.dest_hash', 0, 255)
    r['recipient'] = ident_by_hash(r['dest'], ctx)
    r['sender_pk'] = need_hex(ae['sender_pubkey_hex'], ctx + '.sender_pubkey_hex', 32)
    r['sender'] = ident_by_pubkey(r['sender_pk'], ctx)
    r['ts'] = need_int(pt['timestamp'], ctx + '.timestamp', 0, 0xFFFFFFFF)
    if is_sub:
        r['code'] = need_int(pt['subtype_code'], ctx + '.subtype_code', 0x01, 0x1F)
        if {1: 'Regions', 2: 'Owner', 3: 'Basic'}.get(r['code']) != pt['subtype_name']:
            fail(ctx, f"subtype_name {pt['subtype_name']!r} does not name code {r['code']}")
        r['name'] = pt['subtype_name']
        r['rp_byte'] = need_int(pt['reply_path_byte'], ctx + '.reply_path_byte', 0, 255)
        r['rp_hex'] = need_hex(pt['reply_path_hex'], ctx + '.reply_path_hex')
        return r
    r['is_room'] = 'sync_since' in pt
    r['sync'] = need_int(pt['sync_since'], ctx + '.sync_since', 0, 0xFFFFFFFF) if r['is_room'] else 0
    if not isinstance(pt['password'], str):
        fail(ctx, 'password must be a string')
    r['password'] = pt['password']
    return r


def parse_path(v, gt, ctx, ident_by_hash):
    take(v, ctx, required=('label', 'raw_frame_hex', 'frame_len', 'packet_hash_hex',
                           'ground_truth', 'shared_secret_hex'), optional=('notes',))
    take(gt, ctx + '.ground_truth', required=('route_type', 'payload_type', 'pair_enc'),
         optional=FRAME_GT_KEYS)
    pe = take(gt['pair_enc'], ctx + '.pair_enc', required=('dest_hash', 'src_hash', 'plaintext'))
    pt = take(pe['plaintext'], ctx + '.plaintext',
              required=('path_length_byte', 'path_hex', 'extra_type', 'extra_data_hex'))
    r = {'frame': frame_gt(v, gt, ctx)}
    r['secret'] = need_hex(v['shared_secret_hex'], ctx + '.shared_secret_hex', 32)
    r['dest'] = need_int(pe['dest_hash'], ctx + '.dest_hash', 0, 255)
    r['src'] = need_int(pe['src_hash'], ctx + '.src_hash', 0, 255)
    r['sender'] = ident_by_hash(r['src'], ctx)
    r['recipient'] = ident_by_hash(r['dest'], ctx)
    r['plb'] = byte_str(pt['path_length_byte'], ctx + '.path_length_byte')
    r['path_hex'] = need_hex(pt['path_hex'], ctx + '.path_hex')
    r['extra_type'] = need_int(pt['extra_type'], ctx + '.extra_type', 0, 255)
    r['extra_hex'] = need_hex(pt['extra_data_hex'], ctx + '.extra_data_hex')
    return r


def parse_trace(v, gt, ctx):
    take(v, ctx, required=('label', 'raw_frame_hex', 'frame_len', 'packet_hash_hex',
                           'ground_truth'), optional=('notes',))
    take(gt, ctx + '.ground_truth',
         required=('route_type', 'payload_type', 'path_length_byte_raw', 'trace'),
         optional=('path_field_hex',))
    tr = take(gt['trace'], ctx + '.trace',
              required=('tag', 'auth_code', 'hash_size_code', 'forward_path_hex'),
              optional=('flags_byte_hex', 'hash_size_bytes', 'snr_log_hex', 'snr_log_db_x4',
                        'snr_log_db', 'hops_processed', 'is_at_destination'))
    raw = need_hex(v['raw_frame_hex'], ctx + '.raw_frame_hex')
    flen = need_int(v['frame_len'], ctx + '.frame_len', 2, 255)
    if len(bytes.fromhex(raw)) != flen:
        fail(ctx, 'frame_len disagrees with raw_frame_hex')
    r = {
        'label': v['label'], 'raw': raw, 'frame_len': flen,
        'packet_hash': need_hex(v['packet_hash_hex'], ctx + '.packet_hash_hex', 8),
        'route_type': need_int(gt['route_type'], ctx + '.route_type', 0, 3),
        'payload_type': need_int(gt['payload_type'], ctx + '.payload_type', 0, 15),
        'cursor': need_int(gt['path_length_byte_raw'], ctx + '.path_length_byte_raw', 0, 255),
        'path_field': need_hex(gt['path_field_hex'], ctx + '.path_field_hex') if 'path_field_hex' in gt else None,
        'tag': need_int(tr['tag'], ctx + '.tag', 0, 0xFFFFFFFF),
        'auth': need_int(tr['auth_code'], ctx + '.auth_code', 0, 0xFFFFFFFF),
        'flags': byte_str(tr['flags_byte_hex'], ctx + '.flags_byte_hex') if 'flags_byte_hex' in tr else -1,
        'code': need_int(tr['hash_size_code'], ctx + '.hash_size_code', 0, 3),
        'hsb': need_int(tr['hash_size_bytes'], ctx + '.hash_size_bytes', 1, 4) if 'hash_size_bytes' in tr else -1,
        'fwd': need_hex(tr['forward_path_hex'], ctx + '.forward_path_hex'),
        'snr_hex': need_hex(tr['snr_log_hex'], ctx + '.snr_log_hex') if 'snr_log_hex' in tr else None,
        'hops': need_int(tr['hops_processed'], ctx + '.hops_processed', 0, 255) if 'hops_processed' in tr else -1,
        'at_dest': -1,
        'snr_x4': None, 'snr_db_x4': None,
    }
    if 'is_at_destination' in tr:
        if not isinstance(tr['is_at_destination'], bool):
            fail(ctx, 'is_at_destination must be a bool')
        r['at_dest'] = 1 if tr['is_at_destination'] else 0
    if 'snr_log_db_x4' in tr:
        if not isinstance(tr['snr_log_db_x4'], list):
            fail(ctx, 'snr_log_db_x4 must be a list')
        r['snr_x4'] = [need_int(x, ctx + '.snr_log_db_x4[]', -128, 127) for x in tr['snr_log_db_x4']]
    if 'snr_log_db' in tr:
        if not isinstance(tr['snr_log_db'], list):
            fail(ctx, 'snr_log_db must be a list')
        conv = []
        for x in tr['snr_log_db']:
            if not isinstance(x, (int, float)) or isinstance(x, bool):
                fail(ctx, f'snr_log_db entry {x!r} is not a number')
            q = x * 4
            if q != int(q) or not -128 <= q <= 127:
                fail(ctx, f'snr_log_db entry {x} times 4 is not an int8')
            conv.append(int(q))
        r['snr_db_x4'] = conv
    return r


# ---------------------------------------------------------------------------

def emit_int_list(w, name, vals):
    if vals is None:
        return 'nullptr', -1
    w(f'inline constexpr int {name}[] = {{ {", ".join(str(x) for x in vals) or "0"} }};\n')
    return name, len(vals)


def main():
    if len(sys.argv) != 3:
        print('usage: gen_payload_vectors_inc.py <synthetic.json> <output.inc>', file=sys.stderr)
        return 2
    in_path, out_path = sys.argv[1], sys.argv[2]
    with open(in_path) as f:
        doc = json.load(f)

    fx = doc['fixtures']['identities']
    names = list(fx)
    idents = [fx[n] for n in names]
    for n, d in zip(names, idents):
        need_hex(d['seed_hex'], f'fixtures.{n}.seed_hex', 32)
        need_hex(d['pubkey_hex'], f'fixtures.{n}.pubkey_hex', 32)

    def ident_by_hash(h, ctx):
        hits = [i for i, d in enumerate(idents) if int(d['pubkey_hex'][:2], 16) == h]
        if len(hits) != 1:
            fail(ctx, f'hash 0x{h:02x} resolves to {len(hits)} fixture identities')
        return hits[0]

    def ident_by_pubkey(pk, ctx):
        hits = [i for i, d in enumerate(idents) if d['pubkey_hex'] == pk]
        if len(hits) != 1:
            fail(ctx, f'pubkey {pk[:16]}... resolves to {len(hits)} fixture identities')
        return hits[0]

    fam = {k: [] for k in ('txt', 'ack', 'advert', 'grp', 'anon', 'anon_sub', 'path', 'trace')}
    for i, v in enumerate(doc['vectors']):
        ctx = f'vectors[{i}] {v.get("label", "?")}'
        if v.get('kind') == 'section_marker':
            take(v, ctx, required=('label', 'kind'), optional=('notes',))
            continue
        gt = v.get('ground_truth')
        if not isinstance(gt, dict) or 'payload_type' not in gt:
            fail(ctx, 'vector without ground_truth.payload_type')
        pt = gt['payload_type']
        if pt == PT_TXT_MSG:
            fam['txt'].append(parse_txt(v, gt, ctx, ident_by_hash, idents))
        elif pt == PT_ACK:
            fam['ack'].append(parse_ack(v, gt, ctx))
        elif pt == PT_ADVERT:
            fam['advert'].append(parse_advert(v, gt, ctx, ident_by_pubkey))
        elif pt in (PT_GRP_TXT, PT_GRP_DATA):
            fam['grp'].append(parse_grp(v, gt, ctx))
        elif pt == PT_ANON_REQ:
            a = parse_anon(v, gt, ctx, ident_by_hash, ident_by_pubkey)
            fam['anon_sub' if a['is_sub'] else 'anon'].append(a)
        elif pt == PT_PATH:
            fam['path'].append(parse_path(v, gt, ctx, ident_by_hash))
        elif pt == PT_TRACE:
            fam['trace'].append(parse_trace(v, gt, ctx))
        elif pt in SKIPPED_TYPES:
            continue
        else:
            fail(ctx, f'payload_type {pt} is not handled by any test')

    os.makedirs(os.path.dirname(out_path) or '.', exist_ok=True)
    with open(out_path, 'w') as out:
        w = out.write
        w('// SPDX-License-Identifier: BSD-3-Clause\n//\n')
        w('// tests/payload_vectors.inc\n//\n')
        w('// AUTO-GENERATED by tests/meshcore/scripts/gen_payload_vectors_inc.py\n')
        w('// from tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json.\n')
        w('// Do not edit by hand; regenerate after the JSON changes.\n//\n')
        w('// Conventions: an int field of -1, a null string, or a negative\n')
        w('// *_state means "the JSON does not state this"; tests skip only those.\n\n')
        w('#ifndef MESHY_MESHCORE_TESTS_PAYLOAD_VECTORS_INC\n')
        w('#define MESHY_MESHCORE_TESTS_PAYLOAD_VECTORS_INC\n\n')
        w('#include <cstddef>\n#include <cstdint>\n\nnamespace payload_vectors {\n\n')

        w('struct IdentityFx { const char* name; const char* seed_hex; const char* pubkey_hex; };\n')
        w('inline constexpr IdentityFx kIdentities[] = {\n')
        for n, d in zip(names, idents):
            w(f'    {{ {cstr(n)}, {cstr(d["seed_hex"])}, {cstr(d["pubkey_hex"])} }},\n')
        w('};\ninline constexpr std::size_t kIdentities_count = sizeof kIdentities / sizeof kIdentities[0];\n\n')

        w('// Frame-level ground truth shared by every family except TRACE.\n')
        w('struct FrameGt {\n'
          '    const char*   label;\n    const char* raw_frame_hex;\n    std::size_t frame_len;\n'
          '    const char*   packet_hash_hex;\n    int route_type;\n    int payload_type;\n'
          '    int           payload_version;   // -1: not stated\n'
          '    int           tc_state;          // -1: not stated, 0: stated null, 1: stated\n'
          '    unsigned      tc1;\n    unsigned tc2;\n'
          '    const char*   tc_scope_name;\n    const char* tc_key_hex;\n'
          '    int           path_length_byte;  // -1: not stated\n'
          '    int           hop_count;         // -1: not stated\n'
          '    int           hash_size;         // -1: not stated\n'
          '    const char*   path_hex;          // null: not stated ("" = stated empty)\n'
          '};\n\n')

        w('struct TxtVec {\n    FrameGt frame;\n    const char* shared_secret_hex;\n'
          '    int dest_hash;\n    int src_hash;\n    std::size_t sender;\n    std::size_t recipient;\n'
          '    const char* from_pubkey_hex;\n    const char* to_pubkey_hex;\n'
          '    int ciphertext_len;\n    std::uint32_t timestamp;\n    int txt_type;\n    int attempt_low;\n'
          '    int extended_state;    // -1: not stated, 0: stated null, 1: stated value\n'
          '    int extended_attempt;\n    const char* text;\n    const char* expected_ack_crc_hex;\n'
          '    int plaintext_len;     // as the sender wrote it; -1: not stated\n'
          '    bool no_ack_expected;  // the pack says no ACK is sent for this text\n};\n')
        w('inline constexpr TxtVec kTxtVecs[] = {\n')
        for r in fam['txt']:
            w('    { ' + ', '.join([
                frame_init(r['frame']), cstr(r['secret']), str(r['dest']), str(r['src']),
                f"{r['sender']}u", f"{r['recipient']}u", cstr(r['from_pk']), cstr(r['to_pk']),
                str(r['ct_len']), f"{r['ts']}u", str(r['txt_type']), str(r['attempt_low']),
                str(r['ext_state']), str(r['ext']), cstr(r['text']), cstr(r['crc']),
                str(r['pt_len']), cbool(r['no_ack'])]) + ' },\n')
        w('};\ninline constexpr std::size_t kTxtVecs_count = sizeof kTxtVecs / sizeof kTxtVecs[0];\n\n')

        w('// payload_len -1: not stated.  reserved_byte / random_byte: the fifth and sixth\n')
        w('// bytes of the 6-byte form (§11.6), -1 for the other forms.\n')
        w('struct AckVec { FrameGt frame; const char* ack_crc_hex; int payload_len; '
          'int reserved_byte; int random_byte; };\n')
        w('inline constexpr AckVec kAckVecs[] = {\n')
        for r in fam['ack']:
            w(f"    {{ {frame_init(r['frame'])}, {cstr(r['crc'])}, {r['plen']}, {r['reserved']}, {r['random']} }},\n")
        w('};\ninline constexpr std::size_t kAckVecs_count = sizeof kAckVecs / sizeof kAckVecs[0];\n\n')

        w('struct AdvertVec {\n    FrameGt frame;\n    const char* pubkey_hex;\n    std::size_t signer;\n'
          '    std::uint32_t timestamp;\n    bool signature_valid;\n    int type;\n'
          '    bool has_lat_lon;\n    std::int32_t latitude_e6;\n    std::int32_t longitude_e6;\n'
          '    bool has_name;\n    const char* name;\n};\n')
        w('inline constexpr AdvertVec kAdvertVecs[] = {\n')
        for r in fam['advert']:
            w('    { ' + ', '.join([
                frame_init(r['frame']), cstr(r['pk']), f"{r['signer']}u", f"{r['ts']}u",
                cbool(r['sig_valid']), str(r['type']), cbool(r['has_ll']), str(r['lat']),
                str(r['lon']), cbool(r['has_name']), cstr(r['name'])]) + ' },\n')
        w('};\ninline constexpr std::size_t kAdvertVecs_count = sizeof kAdvertVecs / sizeof kAdvertVecs[0];\n\n')

        w('struct GrpVec {\n    FrameGt frame;\n    const char* psk_hex;\n    int channel_hash;\n'
          '    const char* expected_channel_hash_hex;\n    bool is_data;\n'
          '    long long timestamp;   // GRP_TXT; -1: not stated\n    int txt_type;   // -1: not stated\n'
          '    const char* body;\n    unsigned data_type;\n    unsigned data_len;\n    const char* data_hex;\n'
          '    int plaintext_len;     // GRP_TXT as the sender wrote it; -1: not stated\n};\n')
        w('inline constexpr GrpVec kGrpVecs[] = {\n')
        for r in fam['grp']:
            w('    { ' + ', '.join([
                frame_init(r['frame']), cstr(r['psk']), str(r['chash']), cstr(r['chash_hex']),
                cbool(r['is_data']), str(r['ts']), str(r['txt_type']), cstr(r['body']),
                f"{r['data_type']}u", f"{r['data_len']}u", cstr(r['data_hex']), str(r['pt_len'])]) + ' },\n')
        w('};\ninline constexpr std::size_t kGrpVecs_count = sizeof kGrpVecs / sizeof kGrpVecs[0];\n\n')

        w('struct AnonVec {\n    FrameGt frame;\n    const char* shared_secret_hex;\n    int dest_hash;\n'
          '    std::size_t recipient;\n    const char* sender_pubkey_hex;\n    std::size_t sender;\n'
          '    bool is_room_login;\n    std::uint32_t timestamp;\n    std::uint32_t sync_since;\n'
          '    const char* password;\n};\n')
        w('inline constexpr AnonVec kAnonVecs[] = {\n')
        for r in fam['anon']:
            w('    { ' + ', '.join([
                frame_init(r['frame']), cstr(r['secret']), str(r['dest']), f"{r['recipient']}u",
                cstr(r['sender_pk']), f"{r['sender']}u", cbool(r['is_room']), f"{r['ts']}u",
                f"{r['sync']}u", cstr(r['password'])]) + ' },\n')
        w('};\ninline constexpr std::size_t kAnonVecs_count = sizeof kAnonVecs / sizeof kAnonVecs[0];\n\n')

        w('// ANON_REQ sub-type requests to a repeater (§11.10.1): not logins.\n')
        w('struct AnonSubVec {\n    FrameGt frame;\n    const char* shared_secret_hex;\n    int dest_hash;\n'
          '    std::size_t recipient;\n    const char* sender_pubkey_hex;\n    std::size_t sender;\n'
          '    std::uint32_t timestamp;\n    int subtype_code;\n    const char* subtype_name;\n'
          '    int reply_path_byte;\n    const char* reply_path_hex;\n};\n')
        w('inline constexpr AnonSubVec kAnonSubVecs[] = {\n')
        for r in fam['anon_sub']:
            w('    { ' + ', '.join([
                frame_init(r['frame']), cstr(r['secret']), str(r['dest']), f"{r['recipient']}u",
                cstr(r['sender_pk']), f"{r['sender']}u", f"{r['ts']}u", str(r['code']),
                cstr(r['name']), str(r['rp_byte']), cstr(r['rp_hex'])]) + ' },\n')
        w('};\ninline constexpr std::size_t kAnonSubVecs_count = sizeof kAnonSubVecs / sizeof kAnonSubVecs[0];\n\n')

        w('struct PathVec {\n    FrameGt frame;\n    const char* shared_secret_hex;\n    int dest_hash;\n'
          '    int src_hash;\n    std::size_t sender;\n    std::size_t recipient;\n'
          '    int path_length_byte;\n    const char* path_hex;\n    int extra_type;\n'
          '    const char* extra_data_hex;\n};\n')
        w('inline constexpr PathVec kPathVecs[] = {\n')
        for r in fam['path']:
            w('    { ' + ', '.join([
                frame_init(r['frame']), cstr(r['secret']), str(r['dest']), str(r['src']),
                f"{r['sender']}u", f"{r['recipient']}u", str(r['plb']), cstr(r['path_hex']),
                str(r['extra_type']), cstr(r['extra_hex'])]) + ' },\n')
        w('};\ninline constexpr std::size_t kPathVecs_count = sizeof kPathVecs / sizeof kPathVecs[0];\n\n')

        w('// TRACE: snr_log_db_x4 is the JSON list as stated; snr_from_db_x4 is\n'
          '// snr_log_db converted by this script (dB * 4, checked to be an int8).\n')
        trace_rows = []
        for i, r in enumerate(fam['trace']):
            a, an = emit_int_list(w, f'kTraceSnrX4_{i}', r['snr_x4'])
            b, bn = emit_int_list(w, f'kTraceSnrDbX4_{i}', r['snr_db_x4'])
            trace_rows.append((r, a, an, b, bn))
        w('struct TraceVec {\n    const char* label;\n    const char* raw_frame_hex;\n'
          '    std::size_t frame_len;\n    const char* packet_hash_hex;\n    int route_type;\n'
          '    int payload_type;\n    int path_length_byte_raw;\n'
          '    const char* path_field_hex;   // null: not stated\n'
          '    std::uint32_t tag;\n    std::uint32_t auth_code;\n'
          '    int flags_byte;               // -1: not stated\n    int hash_size_code;\n'
          '    int hash_size_bytes;          // -1: not stated\n    const char* forward_path_hex;\n'
          '    const char* snr_log_hex;      // null: not stated\n'
          '    const int* snr_log_db_x4;     long snr_log_db_x4_count;    // -1: not stated\n'
          '    const int* snr_from_db_x4;    long snr_from_db_x4_count;   // -1: not stated\n'
          '    int hops_processed;           // -1: not stated\n'
          '    int is_at_destination;        // -1: not stated\n};\n')
        w('inline constexpr TraceVec kTraceVecs[] = {\n')
        for r, a, an, b, bn in trace_rows:
            w('    { ' + ', '.join([
                cstr(r['label']), cstr(r['raw']), f"{r['frame_len']}u", cstr(r['packet_hash']),
                str(r['route_type']), str(r['payload_type']), str(r['cursor']), cstr(r['path_field']),
                f"{r['tag']}u", f"{r['auth']}u", str(r['flags']), str(r['code']), str(r['hsb']),
                cstr(r['fwd']), cstr(r['snr_hex']), a, str(an), b, str(bn), str(r['hops']),
                str(r['at_dest'])]) + ' },\n')
        w('};\ninline constexpr std::size_t kTraceVecs_count = sizeof kTraceVecs / sizeof kTraceVecs[0];\n\n')

        w('}  // namespace payload_vectors\n\n#endif  // MESHY_MESHCORE_TESTS_PAYLOAD_VECTORS_INC\n')

    print(f'wrote {out_path} from {in_path}: ' +
          ', '.join(f'{len(v)} {k}' for k, v in fam.items()))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (GenError, KeyError, ValueError, TypeError) as e:
        print(f'gen_payload_vectors_inc.py: error: {e}', file=sys.stderr)
        raise SystemExit(1)
