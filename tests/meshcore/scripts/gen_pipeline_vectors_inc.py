#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
#
# tests/meshcore/scripts/gen_pipeline_vectors_inc.py
#
# Emit a C++ header with the parts of the synthetic vector pack that the
# forwarding-pipeline, CONTROL and MULTIPART tests need, so that no
# vector hex is typed into those tests:
#
#   kIdentities      fixture identity names and public keys (the
#                    structural tests run under the NULL backend, where
#                    synthetic_fixtures.inc is not generated)
#   kFrames          every frame vector: label, raw bytes, packet hash,
#                    route/payload type, and the ground-truth path and
#                    ACK CRC where the vector states them
#   kTransport       vectors with transport codes: scope name, key, codes
#   kTraceChains     TRACE vectors grouped by (tag, auth_code,
#                    forward_path): the originator frame, the identities
#                    of the forward-path hops (resolved from the fixture
#                    pubkeys), the per-hop SNR x4 values where the pack
#                    states them, and every later frame of the same trace
#                    as a checkpoint after N hops
#   kDiscoverReqs    CONTROL DISCOVER_REQ ground truth
#   kDiscoverResps   CONTROL DISCOVER_RESP ground truth
#   kMultiparts      MULTIPART ground truth
#
# Fails (non-zero exit, message on stderr) on anything it does not
# understand: an unknown CONTROL sub-type or MULTIPART inner type, a
# forward-path entry that does not resolve to exactly one fixture
# identity, SNR values that are not whole multiples of 0.25 dB or do not
# fit int8, or SNR / frame data that disagree between vectors of the
# same trace.
#
# Usage: gen_pipeline_vectors_inc.py <synthetic.json> <output.inc>

import json
import os
import sys


def die(msg):
    print(f'gen_pipeline_vectors_inc.py: {msg}', file=sys.stderr)
    raise SystemExit(1)


def cstr(s):
    return 'R"____v(' + s + ')____v"'


def need(d, key, where):
    if key not in d:
        die(f'{where}: missing "{key}"')
    return d[key]


def parse_hex_byte(s, where):
    # "0x80" or "80"
    t = s[2:] if s.lower().startswith('0x') else s
    if len(t) != 2:
        die(f'{where}: "{s}" is not a single hex byte')
    return int(t, 16)


def check_hex(s, where):
    if len(s) % 2 != 0:
        die(f'{where}: odd-length hex')
    try:
        bytes.fromhex(s)
    except ValueError:
        die(f'{where}: not hex: {s!r}')
    return s


def snr_db_to_x4(v, where):
    x4 = v * 4
    if x4 != int(x4):
        die(f'{where}: SNR {v} dB is not a whole multiple of 0.25 dB')
    x4 = int(x4)
    if not -128 <= x4 <= 127:
        die(f'{where}: SNR x4 {x4} does not fit int8')
    return x4


def main():
    if len(sys.argv) != 3:
        print('usage: gen_pipeline_vectors_inc.py <synthetic.json> <output.inc>',
              file=sys.stderr)
        return 2
    in_path, out_path = sys.argv[1], sys.argv[2]
    with open(in_path) as f:
        doc = json.load(f)

    idents = need(need(doc, 'fixtures', 'top level'), 'identities', 'fixtures')
    if not idents:
        die('fixtures.identities is empty')
    for n, d in idents.items():
        pk = check_hex(need(d, 'pubkey_hex', f'identity {n}'), f'identity {n}')
        if len(pk) != 64:
            die(f'identity {n}: pubkey_hex is not 32 bytes')

    frames = []
    transport = []
    trace_vecs = []
    dreqs = []
    dresps = []
    mparts = []

    for v in need(doc, 'vectors', 'top level'):
        label = need(v, 'label', 'vector')
        if v.get('kind') == 'section_marker':
            continue
        raw = check_hex(need(v, 'raw_frame_hex', label), label)
        ph = check_hex(need(v, 'packet_hash_hex', label), label)
        if len(ph) != 16:
            die(f'{label}: packet_hash_hex is not 8 bytes')
        if need(v, 'frame_len', label) * 2 != len(raw):
            die(f'{label}: frame_len disagrees with raw_frame_hex')
        gt = need(v, 'ground_truth', label)
        rt = need(gt, 'route_type', label)
        pt = need(gt, 'payload_type', label)
        if not (0 <= rt <= 3 and 0 <= pt <= 15):
            die(f'{label}: route_type/payload_type out of range')
        path_hex = check_hex(gt.get('path_hex', ''), label)
        has_path_gt = 'hop_count' in gt
        hop_count = gt.get('hop_count', 0)
        hash_size = gt.get('hash_size', 0)
        if has_path_gt:
            need(gt, 'hash_size', label)
            # A zero-hop vector states hop_count 0 and omits the (empty) path.
            if 'path_hex' not in gt and hop_count != 0:
                die(f'{label}: hop_count {hop_count} without path_hex')
        ack_crc = check_hex(gt.get('ack_crc_hex', ''), label)
        if ack_crc and len(ack_crc) != 8:
            die(f'{label}: ack_crc_hex is not 4 bytes')
        frames.append(dict(label=label, raw=raw, ph=ph, rt=rt, pt=pt,
                           has_path_gt=has_path_gt, path_hex=path_hex,
                           hop_count=hop_count, hash_size=hash_size,
                           ack_crc=ack_crc))

        # Some vectors state "transport_codes": null for an unscoped frame.
        if gt.get('transport_codes') is not None:
            tc = gt['transport_codes']
            key = check_hex(need(tc, 'transport_key_hex', label), label)
            if len(key) != 32:
                die(f'{label}: transport_key_hex is not 16 bytes')
            transport.append(dict(label=label, raw=raw,
                                  scope=need(tc, 'scope_name', label),
                                  key=key,
                                  code1=need(tc, 'transport_code_1', label),
                                  code2=need(tc, 'transport_code_2', label)))

        if pt == 9:
            trace_vecs.append((v, gt))

        if gt.get('control') is not None:
            c = gt['control']
            st = need(c, 'sub_type', label)
            fb = parse_hex_byte(need(c, 'first_byte_hex', label), label)
            plen = need(gt, 'payload_len', label)
            if st == 8:
                since = need(c, 'since', label)
                dreqs.append(dict(label=label, raw=raw, plen=plen, st=st, fb=fb,
                                  prefix_only=bool(need(c, 'prefix_only', label)),
                                  type_filter=need(c, 'type_filter', label),
                                  tag=need(c, 'tag', label),
                                  has_since=since is not None,
                                  since=since if since is not None else 0))
            elif st == 9:
                is_prefix = bool(need(c, 'is_prefix', label))
                pk = need(c, 'pubkey_prefix_hex' if is_prefix else 'pubkey_full_hex', label)
                check_hex(pk, label)
                if len(pk) != (16 if is_prefix else 64):
                    die(f'{label}: pubkey length disagrees with is_prefix')
                dresps.append(dict(label=label, raw=raw, plen=plen, st=st, fb=fb,
                                   node_type=need(c, 'node_type', label),
                                   snr_x4=need(c, 'snr_x4', label),
                                   tag=need(c, 'tag', label),
                                   is_prefix=is_prefix, pk=pk))
            else:
                die(f'{label}: CONTROL sub_type {st} not understood')

        if gt.get('multipart') is not None:
            m = gt['multipart']
            inner = need(m, 'inner_payload_type', label)
            if inner != 3:
                die(f'{label}: MULTIPART inner type {inner} not understood')
            ip = need(m, 'inner_payload', label)
            crc = check_hex(need(ip, 'ack_crc_hex', label), label)
            if len(crc) != 8:
                die(f'{label}: inner ack_crc_hex is not 4 bytes')
            # v1.2.1 pack.  The inner ACK is 4 bytes, or the 6-byte form of
            # §11.6 when the vector states its reserved and random bytes.
            unknown = set(ip) - {'ack_crc_hex', 'reserved_byte_hex', 'random_byte_hex', 'inner_form'}
            if unknown:
                die(f'{label}: inner_payload key(s) {sorted(unknown)} not understood')
            if ('reserved_byte_hex' in ip) != ('random_byte_hex' in ip):
                die(f'{label}: reserved_byte_hex and random_byte_hex come together')
            tail = ''
            if 'reserved_byte_hex' in ip:
                tail = check_hex(ip['reserved_byte_hex'], label) + check_hex(ip['random_byte_hex'], label)
                if len(tail) != 4:
                    die(f'{label}: the 6-byte inner form has one reserved and one random byte')
            # The ring key of the inner ACK (§7.2): stated on the vector and,
            # by the newer vectors, in the ground truth too; they must agree.
            key = check_hex(need(v, 'multipart_inner_ack_dedup_hash_hex', label), label)
            if len(key) != 16:
                die(f'{label}: multipart_inner_ack_dedup_hash_hex is not 8 bytes')
            if gt.get('expected_inner_ack_dedup_hash_hex', key) != key:
                die(f'{label}: the two statements of the inner-ACK ring key disagree')
            pair = gt.get('pair_label')
            if pair is not None and not isinstance(pair, str):
                die(f'{label}: pair_label must be a label')
            mparts.append(dict(label=label, raw=raw, path_hex=path_hex,
                               sub=parse_hex_byte(need(m, 'sub_header_hex', label), label),
                               remaining=need(m, 'remaining', label),
                               inner=inner, crc=crc, inner_hex=crc + tail, key=key, pair=pair))

    # ---- TRACE chains ---------------------------------------------------
    groups = {}
    for v, gt in trace_vecs:
        label = v['label']
        t = need(gt, 'trace', label)
        key = (need(t, 'tag', label), need(t, 'auth_code', label),
               check_hex(need(t, 'forward_path_hex', label), label))
        groups.setdefault(key, []).append((v, gt, t))

    chains = []
    for (tag, auth, fp), members in groups.items():
        origins = [m for m in members if need(m[1], 'path_length_byte_raw', m[0]['label']) == 0]
        if len(origins) != 1:
            die(f'trace group tag={tag:#x} fp={fp}: {len(origins)} originator vectors')
        ov, ogt, ot = origins[0]
        olabel = ov['label']
        code = need(ot, 'hash_size_code', olabel)
        bpe = need(ot, 'hash_size_bytes', olabel)
        flags = parse_hex_byte(need(ot, 'flags_byte_hex', olabel), olabel)
        if len(fp) % (2 * bpe) != 0:
            die(f'{olabel}: forward path is not a whole number of {bpe}-byte entries')
        entries = [fp[i:i + 2 * bpe] for i in range(0, len(fp), 2 * bpe)]
        hops = []
        for e in entries:
            hits = [n for n, d in idents.items() if d['pubkey_hex'][:2 * bpe] == e]
            if len(hits) != 1:
                die(f'{olabel}: forward-path entry {e} resolves to {len(hits)} identities')
            hops.append((hits[0], idents[hits[0]]['pubkey_hex']))

        # SNR x4 per hop: every vector that states SNRs must agree on the
        # common prefix; the longest list wins.
        snr = []
        for v, gt, t in members:
            lab = v['label']
            if need(t, 'hash_size_code', lab) != code:
                die(f'{lab}: hash_size_code disagrees with its originator')
            got = None
            if 'snr_log_db' in t:
                got = [snr_db_to_x4(x, lab) for x in t['snr_log_db']]
            if 'snr_log_db_x4' in t:
                alt = t['snr_log_db_x4']
                for x in alt:
                    if not isinstance(x, int) or not -128 <= x <= 127:
                        die(f'{lab}: snr_log_db_x4 value {x!r} is not an int8')
                if got is not None and got != alt:
                    die(f'{lab}: snr_log_db and snr_log_db_x4 disagree')
                got = alt
            if got is None:
                continue
            n = min(len(got), len(snr))
            if got[:n] != snr[:n]:
                die(f'{lab}: SNR log disagrees with another vector of the same trace')
            if len(got) > len(snr):
                snr = got
        if len(snr) > len(hops):
            die(f'{olabel}: more SNR values than forward-path hops')

        cps = []
        for v, gt, t in members:
            if v is ov:
                continue
            lab = v['label']
            k = need(gt, 'path_length_byte_raw', lab)
            hp = t.get('hops_processed', k)
            if hp != k:
                die(f'{lab}: hops_processed disagrees with path_length_byte_raw')
            if k > len(snr):
                die(f'{lab}: checkpoint after {k} hops but only {len(snr)} SNR values stated')
            if k > len(hops):
                die(f'{lab}: checkpoint after {k} hops but forward path has {len(hops)}')
            at_dest = t.get('is_at_destination')
            cps.append(dict(label=lab, hops=k, raw=v['raw_frame_hex'],
                            at_dest=-1 if at_dest is None else (1 if at_dest else 0)))
        cps.sort(key=lambda c: c['hops'])
        chains.append(dict(olabel=olabel, oraw=ov['raw_frame_hex'], tag=tag, auth=auth,
                           flags=flags, code=code, bpe=bpe, fp=fp, hops=hops,
                           snr=snr, cps=cps))

    for name, lst in (('frame', frames), ('TRACE chain', chains),
                      ('DISCOVER_REQ', dreqs), ('DISCOVER_RESP', dresps),
                      ('MULTIPART', mparts), ('transport', transport)):
        if not lst:
            die(f'no {name} vectors found')

    os.makedirs(os.path.dirname(out_path) or '.', exist_ok=True)
    with open(out_path, 'w') as out:
        w = out.write
        b = lambda x: 'true' if x else 'false'
        w('// SPDX-License-Identifier: BSD-3-Clause\n//\n')
        w('// tests/pipeline_vectors.inc\n//\n')
        w('// AUTO-GENERATED by tests/meshcore/scripts/gen_pipeline_vectors_inc.py\n')
        w('// from tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json.\n')
        w('// Do not edit by hand; regenerate after the JSON changes.\n\n')
        w('#ifndef MESHY_MESHCORE_TESTS_PIPELINE_VECTORS_INC\n')
        w('#define MESHY_MESHCORE_TESTS_PIPELINE_VECTORS_INC\n\n')
        w('#include <cstddef>\n#include <cstdint>\n\nnamespace pipeline_vectors {\n\n')

        w('struct IdentityVec { const char* name; const char* pubkey_hex; };\n')
        w('inline constexpr IdentityVec kIdentities[] = {\n')
        for n, d in idents.items():
            w(f'    {{ {cstr(n)}, {cstr(d["pubkey_hex"])} }},\n')
        w('};\ninline constexpr std::size_t kIdentities_count = sizeof kIdentities / sizeof kIdentities[0];\n\n')

        w('struct FrameVec {\n'
          '    const char*  label;\n    const char*  raw_frame_hex;\n'
          '    const char*  packet_hash_hex;\n'
          '    unsigned     route_type;\n    unsigned     payload_type;\n'
          '    bool         has_path_gt;      // hop_count / hash_size / path_hex stated\n'
          '    const char*  path_hex;\n    unsigned     hop_count;\n    unsigned     hash_size;\n'
          '    const char*  ack_crc_hex;      // "" when not stated\n};\n')
        w('inline constexpr FrameVec kFrames[] = {\n')
        for f in frames:
            w(f'    {{ {cstr(f["label"])}, {cstr(f["raw"])}, {cstr(f["ph"])}, '
              f'{f["rt"]}u, {f["pt"]}u, {b(f["has_path_gt"])}, {cstr(f["path_hex"])}, '
              f'{f["hop_count"]}u, {f["hash_size"]}u, {cstr(f["ack_crc"])} }},\n')
        w('};\ninline constexpr std::size_t kFrames_count = sizeof kFrames / sizeof kFrames[0];\n\n')

        w('struct TransportVec {\n    const char* label;\n    const char* raw_frame_hex;\n'
          '    const char* scope_name;\n    const char* transport_key_hex;\n'
          '    unsigned    transport_code_1;\n    unsigned    transport_code_2;\n};\n')
        w('inline constexpr TransportVec kTransport[] = {\n')
        for t in transport:
            w(f'    {{ {cstr(t["label"])}, {cstr(t["raw"])}, {cstr(t["scope"])}, '
              f'{cstr(t["key"])}, {t["code1"]}u, {t["code2"]}u }},\n')
        w('};\ninline constexpr std::size_t kTransport_count = sizeof kTransport / sizeof kTransport[0];\n\n')

        w('struct TraceHop { const char* identity; const char* pubkey_hex; };\n')
        w('// at_destination: 1 / 0 as the JSON states it, -1 when it does not.\n')
        w('struct TraceCheckpoint { const char* label; unsigned hops; '
          'const char* raw_frame_hex; int at_destination; };\n')
        for i, c in enumerate(chains):
            w(f'inline constexpr TraceHop kChain{i}_hops[] = {{\n')
            for n, pk in c['hops']:
                w(f'    {{ {cstr(n)}, {cstr(pk)} }},\n')
            w('};\n')
            if c['snr']:
                w(f'inline constexpr int kChain{i}_snr_x4[] = {{ '
                  + ', '.join(str(x) for x in c['snr']) + ' };\n')
            if c['cps']:
                w(f'inline constexpr TraceCheckpoint kChain{i}_checkpoints[] = {{\n')
                for cp in c['cps']:
                    w(f'    {{ {cstr(cp["label"])}, {cp["hops"]}u, {cstr(cp["raw"])}, '
                      f'{cp["at_dest"]} }},\n')
                w('};\n')
        w('\nstruct TraceChain {\n'
          '    const char*            origin_label;\n    const char*            origin_raw_frame_hex;\n'
          '    std::uint32_t          tag;\n    std::uint32_t          auth_code;\n'
          '    unsigned               flags;\n    unsigned               hash_size_code;\n'
          '    unsigned               hash_size_bytes;\n    const char*            forward_path_hex;\n'
          '    std::size_t            hop_count;\n    const TraceHop*        hops;\n'
          '    std::size_t            snr_count;        // hops whose SNR the pack states\n'
          '    const int*             snr_x4;           // nullptr when snr_count == 0\n'
          '    std::size_t            checkpoint_count;\n'
          '    const TraceCheckpoint* checkpoints;      // nullptr when checkpoint_count == 0\n};\n')
        w('inline constexpr TraceChain kTraceChains[] = {\n')
        for i, c in enumerate(chains):
            snr_ptr = f'kChain{i}_snr_x4' if c['snr'] else 'nullptr'
            cp_ptr = f'kChain{i}_checkpoints' if c['cps'] else 'nullptr'
            w(f'    {{ {cstr(c["olabel"])}, {cstr(c["oraw"])}, {c["tag"]}u, {c["auth"]}u, '
              f'{c["flags"]}u, {c["code"]}u, {c["bpe"]}u, {cstr(c["fp"])}, '
              f'{len(c["hops"])}u, kChain{i}_hops, {len(c["snr"])}u, {snr_ptr}, '
              f'{len(c["cps"])}u, {cp_ptr} }},\n')
        w('};\ninline constexpr std::size_t kTraceChains_count = sizeof kTraceChains / sizeof kTraceChains[0];\n\n')

        w('struct DiscoverReqVec {\n    const char* label;\n    const char* raw_frame_hex;\n'
          '    std::size_t payload_len;\n    unsigned    sub_type;\n    unsigned    first_byte;\n'
          '    bool        prefix_only;\n    unsigned    type_filter;\n    std::uint32_t tag;\n'
          '    bool        has_since;\n    std::uint32_t since;\n};\n')
        w('inline constexpr DiscoverReqVec kDiscoverReqs[] = {\n')
        for d in dreqs:
            w(f'    {{ {cstr(d["label"])}, {cstr(d["raw"])}, {d["plen"]}u, {d["st"]}u, '
              f'0x{d["fb"]:02x}u, {b(d["prefix_only"])}, {d["type_filter"]}u, {d["tag"]}u, '
              f'{b(d["has_since"])}, {d["since"]}u }},\n')
        w('};\ninline constexpr std::size_t kDiscoverReqs_count = sizeof kDiscoverReqs / sizeof kDiscoverReqs[0];\n\n')

        w('struct DiscoverRespVec {\n    const char* label;\n    const char* raw_frame_hex;\n'
          '    std::size_t payload_len;\n    unsigned    sub_type;\n    unsigned    first_byte;\n'
          '    unsigned    node_type;\n    int         snr_x4;\n    std::uint32_t tag;\n'
          '    bool        is_prefix;\n    const char* pubkey_hex;  // 8-byte prefix or full key\n};\n')
        w('inline constexpr DiscoverRespVec kDiscoverResps[] = {\n')
        for d in dresps:
            w(f'    {{ {cstr(d["label"])}, {cstr(d["raw"])}, {d["plen"]}u, {d["st"]}u, '
              f'0x{d["fb"]:02x}u, {d["node_type"]}u, {d["snr_x4"]}, {d["tag"]}u, '
              f'{b(d["is_prefix"])}, {cstr(d["pk"])} }},\n')
        w('};\ninline constexpr std::size_t kDiscoverResps_count = sizeof kDiscoverResps / sizeof kDiscoverResps[0];\n\n')

        w('struct MultipartVec {\n    const char* label;\n    const char* raw_frame_hex;\n'
          '    const char* path_hex;\n    unsigned    sub_header;\n    unsigned    remaining;\n'
          '    unsigned    inner_payload_type;\n    const char* inner_ack_crc_hex;\n'
          '    const char* inner_payload_hex;      // the inner ACK: 4 bytes, or the 6-byte form\n'
          '    const char* inner_ack_ring_key_hex; // §7.2: sha256(0x0A || payload[1..])[0..8]\n'
          '    const char* pair_label;             // a vector stated to share that key, or null\n};\n')
        w('inline constexpr MultipartVec kMultiparts[] = {\n')
        for m in mparts:
            w(f'    {{ {cstr(m["label"])}, {cstr(m["raw"])}, {cstr(m["path_hex"])}, '
              f'0x{m["sub"]:02x}u, {m["remaining"]}u, {m["inner"]}u, {cstr(m["crc"])}, '
              f'{cstr(m["inner_hex"])}, {cstr(m["key"])}, {cstr(m["pair"]) if m["pair"] else "nullptr"} }},\n')
        w('};\ninline constexpr std::size_t kMultiparts_count = sizeof kMultiparts / sizeof kMultiparts[0];\n\n')

        w('}  // namespace pipeline_vectors\n\n')
        w('#endif  // MESHY_MESHCORE_TESTS_PIPELINE_VECTORS_INC\n')

    print(f'wrote {out_path} from {in_path}: {len(idents)} identities, {len(frames)} frames, {len(transport)} transport, '
          f'{len(chains)} TRACE chains, {len(dreqs)} DISCOVER_REQ, {len(dresps)} DISCOVER_RESP, '
          f'{len(mparts)} MULTIPART')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
