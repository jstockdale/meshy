#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
#
# tests/meshcore/scripts/gen_crosscheck_vectors.py
#
# Produce tests/meshcore/vectors/meshcore_lite_crosscheck_vectors.json from the
# spec author's reference implementation, tests/meshcore/vectors/meshcore_synth.py.
#
# The output is a cross-implementation consistency check written by the
# implementation team, NOT an authoritative vector pack.  It covers the
# cases the spec author's synthetic pack does not:
#
#   * TXT_MSG with txt_type SIGNED_PLAIN and CLI_DATA; SIGNED_PLAIN with
#     its §14 ACK CRC, which hashes the RECEIVER's public key (CLI_DATA is
#     not acknowledged, §14 of specification v1.2);
#   * the TXT_MSG plaintext bytes for attempts 0, 1, 3, 4, 5 and 255
#     (inline and extended attempt forms, §11.5 / R2.5a);
#   * the §14 ACK CRC of the three TXT_MSG frames in the synthetic pack
#     that do not state one;
#   * ADVERT frames with the §13 app-data flag combinations the synthetic
#     pack lacks (§23 item 8);
#   * TXT_MSG frames whose text fills its last block exactly, which carry
#     no zero byte at all (specification v1.2 §11.5), in the forms the
#     synthetic pack lacks: a two-block text, a SIGNED_PLAIN text, and the
#     extended-attempt form of such a text (see "The zero byte after the
#     text" below).
#
# Every byte comes out of meshcore_synth.py.  Fixture identities and
# timestamps are read from the synthetic pack, and the script checks that
# the reference derives the same public keys and that its decoders read
# every frame it builds back to the inputs.  Anything unexpected is a hard
# failure; nothing is invented to fill a gap.
#
# Usage:
#   gen_crosscheck_vectors.py <synthetic.json> --out <crosscheck.json>
#   gen_crosscheck_vectors.py <synthetic.json> --check <crosscheck.json>
#
# --check regenerates the pack to a temporary file and exits non-zero,
# with a diff, if it differs from the committed file.  Needs the Python
# packages `cryptography` and `pynacl` (as meshcore_synth.py does).

import argparse
import difflib
import json
import os
import struct
import sys
import tempfile

sys.dont_write_bytecode = True   # never drop a __pycache__ into the source tree
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(_HERE, '..', 'vectors')))

import meshcore_synth as mc  # noqa: E402  (path set up above)


def fail(msg):
    print(f'gen_crosscheck_vectors.py: error: {msg}', file=sys.stderr)
    raise SystemExit(1)


def check(cond, msg):
    if not cond:
        fail(msg)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def load_fixtures(synthetic):
    fx = synthetic.get('fixtures')
    check(isinstance(fx, dict), 'synthetic pack has no fixtures object')
    idents = {}
    for name in ('alice', 'bob', 'carl', 'relay'):
        d = fx['identities'].get(name)
        check(d is not None, f'synthetic pack lacks fixture identity {name!r}')
        ident = mc.Identity.from_seed(bytes.fromhex(d['seed_hex']))
        check(ident.pubkey.hex() == d['pubkey_hex'],
              f'reference derives a different pubkey for {name} than the synthetic pack states')
        idents[name] = ident
    consts = fx.get('constants', {})
    for k in ('ts_base', 'ts_txt'):
        check(isinstance(consts.get(k), int), f'synthetic pack lacks constants.{k}')
    return idents, consts


# ---------------------------------------------------------------------------
# The zero byte after the text
# ---------------------------------------------------------------------------
#
# Specification v1.2 (§11.5, §11.8): for attempt 0..3 a sender writes no zero
# byte after the text, and the plaintext is ts || flags || [prefix] || text;
# for attempt 4..255 it is text || 0x00 || attempt.  A receiver takes the
# text up to the first zero byte, or to the end of the plaintext when there
# is none.
#
# The reference's build_txt_msg_plaintext writes exactly that since v1.2,
# and txt_plaintext() only checks that it does, so that this script cannot
# be run unnoticed against the v1.1 reference, which wrote the byte always.
# Nothing in this pack is derived by a rule of ours: every byte is the
# reference's.  (For a few hours on 2026-12-18 the pack carried two GRP_TXT
# frames built without a zero byte the reference then still wrote; the
# author fixed the reference and put such frames in the synthetic pack, and
# ours were removed.)

def txt_plaintext(ts, attempt, txt_type, text, prefix=None):
    pt = mc.build_txt_msg_plaintext(ts, attempt, txt_type, text, prefix)
    if attempt > 3:
        check(len(pt) >= 2 and pt[-2] == 0 and pt[-1] == attempt,
              'reference extended form does not end in 0x00, attempt')
    else:
        check(pt.endswith(text.encode('utf-8')) and (not text or pt[-1] != 0),
              'reference writes something after the text for attempt 0..3: '
              'is this the v1.2 meshcore_synth.py?')
    return pt


# ---------------------------------------------------------------------------
# TXT_MSG: SIGNED_PLAIN and CLI_DATA frames with ACK CRCs
# ---------------------------------------------------------------------------

# (label, sender, recipient, txt_type, attempt, text)
TXT_CASES = [
    ('txt_msg_signed_plain_alice_to_bob',          'alice', 'bob',   mc.TXT_SIGNED_PLAIN, 0, 'Signed hello'),
    ('txt_msg_signed_plain_alice_to_bob_attempt2', 'alice', 'bob',   mc.TXT_SIGNED_PLAIN, 2, 'Signed retry'),
    ('txt_msg_signed_plain_bob_to_alice_attempt6', 'bob',   'alice', mc.TXT_SIGNED_PLAIN, 6, 'Signed ext'),
    ('txt_msg_cli_data_alice_to_relay_attempt1',   'alice', 'relay', mc.TXT_CLI_DATA,     1, 'get status'),
    ('txt_msg_cli_data_carl_to_alice',             'carl',  'alice', mc.TXT_CLI_DATA,     0, 'clock'),
]


def txt_vectors(idents, consts):
    ts = consts['ts_txt']
    out = []
    for label, s_name, r_name, txt_type, attempt, text in TXT_CASES:
        sender, rcpt = idents[s_name], idents[r_name]
        prefix = sender.pubkey[:4] if txt_type == mc.TXT_SIGNED_PLAIN else None
        frame = mc.make_txt_msg_flood_frame(sender, rcpt.pubkey, ts, text,
                                            attempt=attempt, txt_type=txt_type,
                                            signed_sender_prefix=prefix)
        raw = frame.to_bytes()
        pt = txt_plaintext(ts, attempt, txt_type, text, prefix)
        secret = sender.shared_secret_with(rcpt.pubkey)
        check(secret == rcpt.shared_secret_with(sender.pubkey),
              f'{label}: reference ECDH is not symmetric')

        attempt_low = attempt if attempt <= 3 else 0
        flags = pt[4]
        check(flags == ((txt_type << 2) | attempt_low), f'{label}: unexpected flags byte')
        text_b = text.encode('utf-8')
        if txt_type == mc.TXT_SIGNED_PLAIN:
            # §14: SIGNED_PLAIN hashes the receiver's public key.
            crc = mc.ack_crc_for_signed_plain(ts, attempt_low, prefix, text, rcpt.pubkey)
            check(crc == mc.ack_crc_for_txt_msg(pt[:9 + len(text_b)], rcpt.pubkey),
                  f'{label}: reference SIGNED_PLAIN CRC helpers disagree')
            crc_key = 'receiver'
        else:
            # §14 (v1.2): a CLI_DATA text is not acknowledged.
            check(txt_type == mc.TXT_CLI_DATA, f'{label}: unexpected txt_type {txt_type}')
            crc = None
            crc_key = 'none'

        # The reference reads its own frame back to the inputs.
        f2 = mc.Frame.from_bytes(raw)
        check(f2.payload_type == mc.PT_TXT_MSG and f2.route_type == mc.ROUTE_FLOOD,
              f'{label}: frame header does not read back')
        dec = mc.decode_pair_enc_payload(f2.payload, secret)
        check('plaintext_hex' in dec, f'{label}: reference cannot decrypt its own frame')
        check(dec['dest_hash'] == rcpt.pubkey[0] and dec['src_hash'] == sender.pubkey[0],
              f'{label}: envelope hashes do not read back')
        padded = bytes.fromhex(dec['plaintext_hex'])
        check(padded[:len(pt)] == pt and not any(padded[len(pt):]),
              f'{label}: decrypted plaintext is not the built plaintext plus zero padding')
        rd = mc.decode_txt_msg_plaintext(padded)
        check(rd['timestamp'] == ts and rd['txt_type'] == txt_type and
              rd['attempt_low'] == attempt_low and rd['text'] == text,
              f'{label}: reference decoder does not read its plaintext back')
        if attempt > 3:
            check(rd.get('extended_attempt') == attempt, f'{label}: extended attempt not read back')

        check(len(pt) % 16 != 0, f'{label}: text fills its block; it belongs in BLOCK_TXT_CASES')

        v = {
            'label': label,
            'raw_frame_hex': raw.hex(),
            'sender': s_name,
            'recipient': r_name,
            'shared_secret_hex': secret.hex(),
            'plaintext': {
                'timestamp': ts,
                'txt_type': txt_type,
                'attempt': attempt,
                'flags_byte': flags,
                'text': text,
                'unpadded_hex': pt.hex(),
            },
            'ack_crc_hex': crc.hex() if crc is not None else None,
            'ack_crc_pubkey': crc_key,
        }
        if prefix is not None:
            v['plaintext']['sender_prefix_hex'] = prefix.hex()
        out.append(v)
    return out


# ---------------------------------------------------------------------------
# TXT_MSG attempt matrix: reference plaintext bytes per attempt value
# ---------------------------------------------------------------------------

ATTEMPTS = [0, 1, 3, 4, 5, 255]
ATTEMPT_TEXT = 'Hi'


def attempt_matrix(consts):
    ts = consts['ts_txt']
    out = []
    for a in ATTEMPTS:
        pt = txt_plaintext(ts, a, mc.TXT_PLAIN, ATTEMPT_TEXT)
        rd = mc.decode_txt_msg_plaintext(pt + bytes(16 - len(pt) % 16))
        check(rd['attempt_low'] == (a if a <= 3 else 0), f'attempt {a}: attempt bits do not read back')
        check((rd.get('extended_attempt') == a) == (a > 3), f'attempt {a}: extended form does not read back')
        out.append({
            'attempt': a,
            'timestamp': ts,
            'txt_type': mc.TXT_PLAIN,
            'text': ATTEMPT_TEXT,
            'plaintext_hex': pt.hex(),
        })
    return out


# ---------------------------------------------------------------------------
# Texts that fill their last block: no zero byte anywhere in the plaintext
# ---------------------------------------------------------------------------
#
# With attempt 0..3 and a header plus text of exactly 16 or 32 bytes, the
# plaintext as sent has no zero byte and no padding follows it.  Stock
# devices send this form (docs/VALIDATION.md, 2026-12-16).  The synthetic
# pack has such frames with an 11-character plain text, and channel texts
# of one and two blocks; these add a two-block direct text, SIGNED_PLAIN and
# the extended form.  They are the reference's own frames
# (make_txt_msg_flood_frame), read back with the reference's parser.
#
# The extended-attempt case keeps its zero byte: the same 11-character text
# with attempt 5 is text || 0x00 || 0x05, 18 bytes, two blocks.

# (label, sender, recipient, txt_type, attempt, text)
BLOCK_TXT_CASES = [
    ('txt_msg_plain_fills_one_block',             'alice', 'bob',   mc.TXT_PLAIN,        0, 'abcdefghijk'),
    ('txt_msg_plain_fills_two_blocks_attempt2',   'bob',   'alice', mc.TXT_PLAIN,        2, 'twenty-seven characters now'),
    ('txt_msg_signed_plain_fills_one_block',      'alice', 'bob',   mc.TXT_SIGNED_PLAIN, 0, 'Signed!'),
    ('txt_msg_plain_block_text_extended_attempt', 'alice', 'bob',   mc.TXT_PLAIN,        5, 'abcdefghijk'),
]

def block_filling_txt(idents, consts):
    ts = consts['ts_txt']
    out = []
    for label, s_name, r_name, txt_type, attempt, text in BLOCK_TXT_CASES:
        sender, rcpt = idents[s_name], idents[r_name]
        signed = txt_type == mc.TXT_SIGNED_PLAIN
        prefix = sender.pubkey[:4] if signed else None
        text_b = text.encode('utf-8')
        body_off = 9 if signed else 5
        sent = txt_plaintext(ts, attempt, txt_type, text, prefix)
        extended = attempt > 3
        if extended:
            check(len(sent) == body_off + len(text_b) + 2 and (body_off + len(text_b)) % 16 == 0,
                  f'{label}: not a block-filling text in the extended form')
        else:
            check(len(sent) % 16 == 0 and 0 not in sent[body_off:],
                  f'{label}: plaintext does not fill its block without a zero byte')
        secret = sender.shared_secret_with(rcpt.pubkey)
        payload = mc.build_pair_enc_payload(rcpt.pubkey, sender.pubkey, secret, sent)
        raw = mc.make_txt_msg_flood_frame(sender, rcpt.pubkey, ts, text, attempt=attempt,
                                          txt_type=txt_type, signed_sender_prefix=prefix).to_bytes()

        f2 = mc.Frame.from_bytes(raw)
        check(f2.payload == payload, f'{label}: the reference frame is not the envelope of its plaintext')
        dec = mc.decode_pair_enc_payload(f2.payload, secret)
        check(dec and dec.get('plaintext_hex'), f'{label}: reference cannot decrypt the frame')
        padded = bytes.fromhex(dec['plaintext_hex'])
        check(padded[:len(sent)] == sent and not any(padded[len(sent):]),
              f'{label}: decrypted plaintext is not the plaintext as sent')
        check(extended or len(padded) == len(sent), f'{label}: padding where none was expected')
        rd = mc.decode_txt_msg_plaintext(padded)
        attempt_low = attempt if attempt <= 3 else 0
        check(rd['timestamp'] == ts and rd['txt_type'] == txt_type and
              rd['attempt_low'] == attempt_low and rd['text'] == text and
              rd['text_len'] == len(text_b),
              f'{label}: reference decoder does not read the text back')
        check((rd.get('extended_attempt') == attempt) == extended,
              f'{label}: extended attempt read back wrongly')

        if signed:
            crc = mc.ack_crc_for_signed_plain(ts, attempt_low, prefix, text, rcpt.pubkey)
            check(crc == mc.ack_crc_for_txt_msg(sent[:9 + len(text_b)], rcpt.pubkey),
                  f'{label}: reference SIGNED_PLAIN CRC helpers disagree')
        else:
            crc = mc.ack_crc_for_txt_msg(sent[:5 + len(text_b)], sender.pubkey)
            check(crc == mc.ack_crc_for_plain_txt(ts, attempt_low, text, sender.pubkey),
                  f'{label}: reference PLAIN CRC helpers disagree')
        v = {
            'label': label,
            'raw_frame_hex': raw.hex(),
            'sender': s_name,
            'recipient': r_name,
            'shared_secret_hex': secret.hex(),
            'timestamp': ts,
            'txt_type': txt_type,
            'attempt': attempt,
            'flags_byte': sent[4],
            'text': text,
            'sent_hex': sent.hex(),
            'ciphertext_len': len(payload) - 4,
            'has_zero_byte': extended,
            'ack_crc_hex': crc.hex(),
            'ack_crc_pubkey': 'receiver' if signed else 'sender',
        }
        if signed:
            v['sender_prefix_hex'] = prefix.hex()
        out.append(v)
    return out


# ---------------------------------------------------------------------------
# ACK CRCs of the synthetic pack's TXT_MSG frames
# ---------------------------------------------------------------------------

def main_pack_ack_crcs(synthetic, idents):
    by_hash = {}
    for name, ident in idents.items():
        check(ident.pubkey[0] not in by_hash, 'fixture pubkey first bytes are not unique')
        by_hash[ident.pubkey[0]] = name

    out = []
    stated_checked = 0
    for v in synthetic['vectors']:
        gt = v.get('ground_truth') or {}
        if gt.get('payload_type') != mc.PT_TXT_MSG:
            continue
        pe = gt['pair_enc']
        sender = idents[by_hash[pe['src_hash']]]
        f = mc.Frame.from_bytes(bytes.fromhex(v['raw_frame_hex']))
        dec = mc.decode_pair_enc_payload(f.payload, bytes.fromhex(v['shared_secret_hex']))
        check('plaintext_hex' in dec, f'{v["label"]}: reference cannot decrypt the synthetic frame')
        pt = bytes.fromhex(dec['plaintext_hex'])
        rd = mc.decode_txt_msg_plaintext(pt)
        if 'expected_ack' in gt:
            # The pack says no ACK is sent for this text (§14: types 1 and 3).
            check(gt['expected_ack'] is None and 'expected_ack_crc_hex' not in gt and
                  rd['txt_type'] in (1, 3),
                  f'{v["label"]}: expected_ack is understood only as null, on text types 1 and 3')
            continue
        check(rd['txt_type'] == mc.TXT_PLAIN,
              f'{v["label"]}: unexpected txt_type {rd["txt_type"]} in the synthetic pack')
        crc = mc.ack_crc_for_txt_msg(pt[:5 + rd['text_len']], sender.pubkey)
        if 'expected_ack_crc_hex' in gt:
            # Prove the method on the vectors that do state a CRC.
            check(crc.hex() == gt['expected_ack_crc_hex'],
                  f'{v["label"]}: reference CRC differs from the stated expected_ack_crc_hex')
            stated_checked += 1
            continue
        out.append({
            'label': v['label'],
            'sender': by_hash[pe['src_hash']],
            'ack_crc_hex': crc.hex(),
        })
    check(stated_checked >= 1, 'no synthetic TXT_MSG vector states a CRC to prove the method on')
    return out


# ---------------------------------------------------------------------------
# ADVERT app-data flag combinations (§13, §23 item 8)
# ---------------------------------------------------------------------------

# (label, signer, build_advert_app_data kwargs or None for empty app_data)
ADVERT_CASES = [
    ('advert_latlon_no_name',        'carl',  dict(adv_type=mc.ADV_CHAT,     lat=51.500729, lon=-0.124625)),
    ('advert_feature1_only',         'relay', dict(adv_type=mc.ADV_SENSOR,   feat1=0x1234)),
    ('advert_feature2_only',         'bob',   dict(adv_type=mc.ADV_ROOM,     feat2=0xBEEF)),
    ('advert_both_features',         'relay', dict(adv_type=mc.ADV_REPEATER, feat1=0x0102, feat2=0xA0B0)),
    ('advert_everything',            'alice', dict(adv_type=mc.ADV_CHAT, name='Alice-all',
                                                   lat=-33.856784, lon=151.215297,
                                                   feat1=0x7FFF, feat2=0x8001)),
    ('advert_empty_app_data',        'bob',   None),
    ('advert_flags_only_type_none',  'carl',  dict(adv_type=mc.ADV_NONE)),
    ('advert_name_fills_32_bytes',   'alice', dict(adv_type=mc.ADV_CHAT, name='N' * 31)),
]


def e6(x):
    return int(round(x * 1e6))


def advert_vectors(idents, consts):
    ts = consts['ts_base']
    out = []
    for label, signer, kw in ADVERT_CASES:
        ident = idents[signer]
        app = b'' if kw is None else mc.build_advert_app_data(**kw)
        check(len(app) <= mc.MAX_ADV_APPDATA, f'{label}: app_data longer than 32 bytes')
        frame = mc.make_advert_frame(ident, ts, app)
        raw = frame.to_bytes()

        f2 = mc.Frame.from_bytes(raw)
        check(f2.payload_type == mc.PT_ADVERT, f'{label}: frame header does not read back')
        check(mc.verify_advert(f2.payload), f'{label}: reference rejects its own signature')
        dec = mc.decode_advert_payload(f2.payload)
        check(dec['pubkey_hex'] == ident.pubkey.hex() and dec['timestamp'] == ts and
              dec['app_data_hex'] == app.hex(), f'{label}: ADVERT body does not read back')
        ad = mc.decode_advert_app_data(app)

        kw = kw or {}
        flags = app[0] if app else 0
        fields = {
            'flags': flags,
            'type': ad['type'],
            'has_lat_lon': ad.get('has_lat_lon', False),
            'has_feature_1': ad.get('has_feat1', False),
            'has_feature_2': ad.get('has_feat2', False),
            'has_name': ad.get('has_name', False),
        }
        check(fields['type'] == kw.get('adv_type', 0), f'{label}: type does not read back')
        if fields['has_lat_lon']:
            # The reference stores round(deg * 1e6) and decodes int / 1e6.
            check(e6(ad['lat']) == e6(kw['lat']) and e6(ad['lon']) == e6(kw['lon']),
                  f'{label}: lat/lon do not read back')
            fields['latitude_e6'] = e6(ad['lat'])
            fields['longitude_e6'] = e6(ad['lon'])
        if fields['has_feature_1']:
            check(ad['feat1'] == kw['feat1'], f'{label}: feature_1 does not read back')
            fields['feature_1'] = ad['feat1']
        if fields['has_feature_2']:
            check(ad['feat2'] == kw['feat2'], f'{label}: feature_2 does not read back')
            fields['feature_2'] = ad['feat2']
        if fields['has_name']:
            check(ad['name'] == kw['name'], f'{label}: name does not read back')
            fields['name'] = ad['name']
        check(fields['has_lat_lon'] == ('lat' in kw) and
              fields['has_feature_1'] == ('feat1' in kw) and
              fields['has_feature_2'] == ('feat2' in kw) and
              fields['has_name'] == bool(kw.get('name')),
              f'{label}: flag bits do not match the requested fields')

        out.append({
            'label': label,
            'raw_frame_hex': raw.hex(),
            'signer': signer,
            'pubkey_hex': ident.pubkey.hex(),
            'timestamp': ts,
            'app_data_hex': app.hex(),
            'app_data': fields,
            'signature_valid': True,
        })
    return out


# ---------------------------------------------------------------------------

HEADER = {
    'format_version': 'meshcore-lite-crosscheck-vectors-v1',
    'status': 'NOT AUTHORITATIVE: cross-implementation consistency check',
    'provenance': (
        'Generated by the meshy-meshcore implementation team, not by the spec author. '
        'Every byte was produced by the spec author\'s reference implementation '
        'tests/meshcore/vectors/meshcore_synth.py, driven by tests/meshcore/scripts/gen_crosscheck_vectors.py '
        'with the fixture identities and timestamps of '
        'tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json. '
        'This file is a cross-implementation consistency check between that reference '
        'and the C++ library. It is NOT an authoritative vector pack: where it disagrees '
        'with the spec, the rulings or a spec-author pack, those win. '
        'The spec author has been asked to publish official vectors for these cases '
        '(SIGNED_PLAIN and CLI_DATA TXT_MSG with their ACK CRCs, and ADVERT app-data '
        'flag combinations per spec section 23 item 8). '
        'Nothing in it is derived by a rule of ours: every byte is the reference\'s.'
    ),
    'regenerate': ('python3 tests/meshcore/scripts/gen_crosscheck_vectors.py '
                   'tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json '
                   '--out tests/meshcore/vectors/meshcore_lite_crosscheck_vectors.json'),
}


def build(synthetic_path):
    with open(synthetic_path) as f:
        synthetic = json.load(f)
    idents, consts = load_fixtures(synthetic)
    doc = dict(HEADER)
    doc['fixtures'] = {
        'identities': {n: {'seed_hex': i.seed.hex(), 'pubkey_hex': i.pubkey.hex()}
                       for n, i in idents.items()},
        'ts_base': consts['ts_base'],
        'ts_txt': consts['ts_txt'],
    }
    doc['txt_msg'] = txt_vectors(idents, consts)
    doc['txt_attempt_matrix'] = attempt_matrix(consts)
    doc['txt_block_filling'] = block_filling_txt(idents, consts)
    doc['synthetic_pack_ack_crcs'] = main_pack_ack_crcs(synthetic, idents)
    doc['advert'] = advert_vectors(idents, consts)
    return json.dumps(doc, indent=2) + '\n'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('synthetic', help='tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json')
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument('--out', help='write the cross-check pack here')
    g.add_argument('--check', help='regenerate and compare against this committed pack')
    args = ap.parse_args()

    text = build(args.synthetic)
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
        print(f'wrote {args.out}')
        return 0

    # --check: regenerate to a temporary file, then compare.
    with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as tmp:
        tmp.write(text)
        tmp_path = tmp.name
    try:
        with open(tmp_path) as f:
            regenerated = f.read()
        with open(args.check) as f:
            committed = f.read()
    finally:
        os.unlink(tmp_path)
    if regenerated == committed:
        print(f'{args.check}: matches a fresh regeneration from meshcore_synth.py')
        return 0
    sys.stdout.writelines(difflib.unified_diff(
        committed.splitlines(True), regenerated.splitlines(True),
        fromfile=args.check + ' (committed)', tofile='regenerated'))
    print(f'error: {args.check} differs from a fresh regeneration; '
          'rerun the script with --out and review the diff', file=sys.stderr)
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
