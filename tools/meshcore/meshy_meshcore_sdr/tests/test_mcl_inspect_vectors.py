# SPDX-License-Identifier: BSD-3-Clause
"""mc-inspect against the vector packs: an independent consumer of the packs
through the library's public API.

Every ground-truth leaf the pack states is compared with mc-inspect's JSON
through an explicit mapping (FIELD_MAP below).  A ground-truth field with no
mapping fails the test, so nothing can pass by being skipped.  All expected
values come from the JSON packs; the only computed value is the transport
key derived from the pack's scope name (to check the pack's own
transport_key_hex, since mc-inspect never prints keys).
"""
import hashlib
import json

import pytest

from meshy_meshcore_sdr.inspect_client import McInspect
from meshy_meshcore_sdr.keys import KeySet

EXPECTED_SYNTH_FRAMES = 45     # the specification author's v1.2.1 pack (third issue)


def _frames(pack):
    return [v for v in pack["vectors"] if "raw_frame_hex" in v]


def _keys(pack):
    fx = pack["fixtures"]
    ks = KeySet()
    for name, c in fx["channels"].items():
        ks.channels.append((name, bytes.fromhex(c["psk_hex"])))
    for name, i in fx["identities"].items():
        ks.identities.append((name, bytes.fromhex(i["seed_hex"]), None))
    for v in _frames(pack):
        tc = v["ground_truth"].get("transport_codes")
        if tc and "scope_name" in tc:
            ks.scopes.append(("pack-scope", "name", tc["scope_name"].encode()))
    return ks


def _pubkey_of(pack, name):
    return pack["fixtures"]["identities"][name]["pubkey_hex"]


def _get(d, *path):
    for p in path:
        if not isinstance(d, dict) or p not in d:
            return KeyError(".".join(path))
        d = d[p]
    return d


def check(gt_path, gt_val, rec, pack, conf):
    """Compare one ground-truth leaf; returns (ok, got) or raises KeyError
    for an unmapped field."""
    env = rec.get("envelope") or {}
    pay = rec.get("payload") or {}
    pt = pay.get("plaintext") if isinstance(pay.get("plaintext"), dict) else {}
    p = ".".join(gt_path)
    hexb = lambda s: int(s, 16)

    simple_env = {"route_type", "payload_type", "payload_version", "hop_count", "hash_size",
                  "path_hex"}
    if p in simple_env:
        return env.get(p) == gt_val, env.get(p)
    if p == "path":
        return env["path_hex"] == gt_val, env["path_hex"]
    if p == "path_length_byte":
        return env["path_length_byte"] == hexb(gt_val), env["path_length_byte"]
    if p == "path_length_byte_raw":
        return env["path_length_byte"] == gt_val, env["path_length_byte"]
    if p == "path_field_hex":
        return env["path_hex"] == gt_val, env["path_hex"]
    if p == "payload_len":
        return env["payload_len"] == gt_val, env["payload_len"]
    if p == "transport_codes":                      # null in the pack
        return (gt_val is None) == (not env["has_transport_codes"]), env["has_transport_codes"]
    if p.startswith("transport_codes."):
        k = gt_path[1]
        if k == "transport_code_1":
            return env["transport_code_1"] == gt_val, env["transport_code_1"]
        if k == "transport_code_1_hex":
            return env["transport_code_1"] == hexb(gt_val), env["transport_code_1"]
        if k == "transport_code_2":
            return env["transport_code_2"] == gt_val, env["transport_code_2"]
        if k == "scope_name":   # mc-inspect was given this name: it must match the code
            got = (env.get("transport_scope") or {}).get("match")
            return got == "pack-scope", got
        if k == "transport_key_hex":   # pack self-consistency (see module docstring)
            tc = rec["_gt"]["transport_codes"]
            derived = hashlib.sha256(tc["scope_name"].encode()).digest()[:16].hex()
            return derived == gt_val, derived
    if p == "ciphertext_len":
        return pay.get("ciphertext_len") == gt_val, pay.get("ciphertext_len")
    if p == "ack_crc_hex":
        return pay.get("ack_crc_hex") == gt_val, pay.get("ack_crc_hex")
    # v1.2 pack, section 11.6: the ACK payload is 4, 5 or 6 bytes; the 6-byte
    # form is crc(4) || reserved(1) || random(1).  mc-inspect has no fields
    # for the last two, so they are read off the payload bytes it reports.
    if p == "ack_payload_len":
        return env["payload_len"] == gt_val, env["payload_len"]
    if p == "ack_reserved_byte_hex":
        got = env["payload_hex"][8:10]
        return env["payload_len"] == 6 and got == gt_val, got
    if p == "ack_random_byte_hex":
        got = env["payload_hex"][10:12]
        return env["payload_len"] == 6 and got == gt_val, got
    # v1.2 pack, section 14: present and null where no ACK is sent for the
    # text (types 1 and 3).  mc-inspect does not decide that; the type does.
    if p == "expected_ack":
        return gt_val is None and pt.get("txt_type") in (1, 3), pt.get("txt_type")
    # v1.2.1 pack, section 7.2: the ring key of an ACK inside a MULTIPART is
    # sha256(0x0A || payload without its first byte)[0..8].  mc-inspect does
    # not compute it, so it is worked here from the payload bytes it reports.
    if p == "expected_inner_ack_dedup_hash_hex":
        payload = bytes.fromhex(env["payload_hex"])
        got = hashlib.sha256(bytes([0x0A]) + payload[1:]).digest()[:8].hex()
        return env["payload_type"] == 0x0A and got == gt_val, got
    # v1.2.1 pack: prose and cross-references, not facts about the frame.
    if p in ("pair_label", "formula", "note_vs_4byte", "note_vs_multipart"):
        return isinstance(gt_val, str) and bool(gt_val), "descriptive"
    if p == "expected_ack_crc_hex":
        return pt.get("expected_ack_crc_hex") == gt_val, pt.get("expected_ack_crc_hex")
    if p == "from_pubkey_hex":
        got = _pubkey_of(pack, pay.get("peer")) if pay.get("peer") else None
        return got == gt_val, got
    if p == "to_pubkey_hex":
        got = _pubkey_of(pack, pay.get("identity")) if pay.get("identity") else None
        return got == gt_val, got

    # ADVERT
    if gt_path[0] == "advert":
        k = gt_path[1]
        if k in ("pubkey_hex", "timestamp", "signature_valid"):
            return pay.get(k) == gt_val, pay.get(k)
        if k == "app_data":
            ad = pay.get("app_data") or {}
            kk = gt_path[2]
            if kk in ("type", "has_lat_lon", "has_name", "name"):
                return ad.get(kk) == gt_val, ad.get(kk)
            if kk in ("lat", "lon"):
                return abs(float(ad.get(kk)) - gt_val) < 5e-7, ad.get(kk)

    # PAIR-ENC (TXT_MSG, PATH)
    if gt_path[0] == "pair_enc":
        k = gt_path[1]
        if k in ("dest_hash", "src_hash"):
            return pay.get(k) == gt_val, pay.get(k)
        if k == "plaintext":
            kk = gt_path[2]
            if not pay.get("decrypted"):
                return False, "not decrypted"
            if kk == "timestamp" or kk == "txt_type":
                return pt.get(kk) == gt_val, pt.get(kk)
            if kk == "text":
                return pt.get("body") == gt_val, pt.get("body")
            if kk == "txt_type_name":
                names = {0: "TXT_TYPE_PLAIN", 1: "TXT_TYPE_CLI_DATA", 2: "TXT_TYPE_SIGNED_PLAIN",
                         3: "TXT_TYPE_CLI_COMMAND"}
                return names.get(pt.get("txt_type")) == gt_val, pt.get("txt_type")
            if kk == "plaintext_len":
                # As the sender wrote it (v1.2 section 11.5): header, text, and
                # for the extended form a zero byte and the attempt.  The
                # pack's texts are not SIGNED_PLAIN.
                got = 5 + len(pt["body_hex"]) // 2 + (2 if pt.get("extended_attempt") else 0)
                return got == gt_val, got
            if kk == "attempt_low":
                got = int(pt["flags_hex"], 16) & 3
                return got == gt_val, got
            if kk == "extended_attempt":
                if gt_val is None:
                    return pt.get("extended_attempt") is False, pt.get("extended_attempt")
                return (pt.get("extended_attempt") is True and pt.get("attempt") == gt_val,
                        (pt.get("extended_attempt"), pt.get("attempt")))
            if kk == "path_length_byte":
                return pt.get(kk) == hexb(gt_val), pt.get(kk)
            if kk in ("path_hex", "extra_type", "extra_data_hex"):
                return pt.get(kk) == gt_val, pt.get(kk)

    # CHAN-ENC (GRP_TXT, GRP_DATA)
    if gt_path[0] == "chan_enc":
        k = gt_path[1]
        if k == "channel_hash":
            return pay.get(k) == gt_val, pay.get(k)
        if k == "expected_channel_hash_hex":
            got = conf["channel_hashes"].get(pay.get("channel"))
            return got == gt_val, got
        if k == "plaintext":
            kk = gt_path[2]
            if not pay.get("decrypted"):
                return False, "not decrypted"
            if kk in ("timestamp", "txt_type", "body", "data_type", "data_len", "data_hex"):
                return pt.get(kk) == gt_val, pt.get(kk)
            # v1.2.1 pack: the block-aligned channel texts state their sizes
            # (section 11.8: no zero byte after the body).
            if kk == "body_bytes":
                got = len(pt["body_hex"]) // 2
                return got == gt_val, got
            if kk == "total_plaintext_bytes":
                got = 5 + len(pt["body_hex"]) // 2
                return got == gt_val and got == pay.get("ciphertext_len"), got
            if kk == "ciphertext_blocks":
                got = pay.get("ciphertext_len")
                return got == 16 * gt_val, got

    # ANON-ENC
    if gt_path[0] == "anon_enc":
        k = gt_path[1]
        if k in ("dest_hash", "sender_pubkey_hex"):
            return pay.get(k) == gt_val, pay.get(k)
        if k == "plaintext" and "subtype_code" in rec["_gt"]["anon_enc"]["plaintext"]:
            # v1.2 pack, section 11.10.1: a sub-type request to a repeater.
            # mc-inspect has no decoder for it (it shows the two login
            # readings), so the stated layout is read off the plaintext it
            # decrypted: timestamp(4 LE) | code(1) | reply-path byte(1) | path.
            if not pay.get("decrypted"):
                return False, "not decrypted"
            raw = bytes.fromhex(pay["plaintext_padded_hex"])
            kk = gt_path[2]
            if kk == "timestamp":
                got = int.from_bytes(raw[:4], "little")
                return got == gt_val, got
            if kk == "subtype_code":
                return raw[4] == gt_val and 0x01 <= raw[4] <= 0x1F, raw[4]
            if kk == "subtype_name":
                got = {1: "Regions", 2: "Owner", 3: "Basic"}.get(raw[4])
                return got == gt_val, got
            if kk == "reply_path_byte":
                return raw[5] == gt_val, raw[5]
            if kk == "reply_path_hex":
                n = (raw[5] & 0x3F) * ((raw[5] >> 6) + 1)
                got = raw[6:6 + n].hex()
                return got == gt_val and not any(raw[6 + n:]), got
        if k == "plaintext":
            form = "room_login" if "sync_since" in rec["_gt"]["anon_enc"]["plaintext"] else "repeater_login"
            sub = pay.get(form) or {}
            kk = gt_path[2]
            if kk in ("timestamp", "sync_since", "password"):
                return sub.get(kk) == gt_val, sub.get(kk)

    # CONTROL
    if gt_path[0] == "control":
        k = gt_path[1]
        if k == "first_byte_hex":
            return pay.get(k) == gt_val[2:], pay.get(k)
        if k in ("sub_type", "prefix_only", "type_filter", "tag", "since", "node_type",
                 "snr_x4", "is_prefix"):
            return pay.get(k) == gt_val, pay.get(k)
        if k in ("pubkey_prefix_hex", "pubkey_full_hex"):
            return pay.get("pubkey_hex") == gt_val, pay.get("pubkey_hex")

    # TRACE
    if gt_path[0] == "trace":
        k = gt_path[1]
        if k in ("tag", "auth_code", "hash_size_code", "hash_size_bytes", "forward_path_hex",
                 "snr_log_hex"):
            return pay.get(k) == gt_val, pay.get(k)
        if k == "flags_byte_hex":
            return pay.get("flags_hex") == gt_val[2:], pay.get("flags_hex")
        if k == "snr_log_db_x4":
            got = [b - 256 if b > 127 else b for b in bytes.fromhex(pay["snr_log_hex"])]
            return got == gt_val, got
        if k == "snr_log_db":
            return pay.get("snr_log_db") == gt_val, pay.get("snr_log_db")
        if k == "hops_processed":
            return pay.get("cursor") == gt_val, pay.get("cursor")
        if k == "is_at_destination":
            return pay.get("at_destination") == gt_val, pay.get("at_destination")

    # MULTIPART
    if gt_path[0] == "multipart":
        k = gt_path[1]
        if k == "sub_header_hex":
            got = pay.get("remaining", 0) << 4 | pay.get("inner_payload_type", 0)
            return got == hexb(gt_val), got
        if k == "remaining" or k == "inner_payload_type":
            return pay.get(k) == gt_val, pay.get(k)
        if k == "inner_payload" and gt_path[2] == "ack_crc_hex":
            return pay.get("ack_crc_hex") == gt_val, pay.get("ack_crc_hex")
        # v1.2.1 pack: the inner ACK may be the 6-byte form of section 11.6.
        # The sub-header is byte 0, the checksum bytes 1..4, then reserved
        # and random; read off the payload bytes mc-inspect reports.
        if k == "inner_payload" and gt_path[2] == "reserved_byte_hex":
            got = env["payload_hex"][10:12]
            return env["payload_len"] == 7 and got == gt_val, got
        if k == "inner_payload" and gt_path[2] == "random_byte_hex":
            got = env["payload_hex"][12:14]
            return env["payload_len"] == 7 and got == gt_val, got
        if k == "inner_payload" and gt_path[2] == "inner_form":
            return isinstance(gt_val, str) and bool(gt_val), "descriptive"

    raise KeyError(f"unmapped ground-truth field {p!r}")


def _leaves(d, path=()):
    if isinstance(d, dict) and d and path[:1] != ("transport_codes",) or (
            isinstance(d, dict) and path == ("transport_codes",)):
        for k, v in d.items():
            yield from _leaves(v, path + (k,))
    else:
        yield path, d


@pytest.fixture(scope="module")
def decoded(synth_pack, mc_inspect_bin):
    ks = _keys(synth_pack)
    with McInspect(mc_inspect_bin, ks) as ins:
        conf = {"channel_hashes": ins.channel_hashes(), "ed25519": ins.version["ed25519_available"]}
        recs = []
        for v in _frames(synth_pack):
            ins.reset()     # each vector judged on its own (no dedup / monotonicity carry-over)
            r = ins.frame("v", bytes.fromhex(v["raw_frame_hex"]))
            r["_gt"] = v["ground_truth"]
            recs.append((v, r))
    return recs, conf


def test_vector_count(decoded):
    recs, _ = decoded
    assert len(recs) == EXPECTED_SYNTH_FRAMES


def test_every_ground_truth_field(decoded, synth_pack):
    recs, conf = decoded
    checked = 0
    failures = []
    for v, rec in recs:
        assert rec.get("decoded"), (v["label"], rec.get("decode_status"))
        assert rec["packet_hash_hex"] == v["packet_hash_hex"], v["label"]
        assert rec["frame_len"] == v["frame_len"], v["label"]
        checked += 3
        for path, gt_val in _leaves(v["ground_truth"]):
            if path and path[-1] == "signature_valid" and not conf["ed25519"]:
                assert rec["payload"]["signature_valid"] is None
                continue
            ok, got = check(path, gt_val, rec, synth_pack, conf)
            checked += 1
            if not ok:
                failures.append(f"{v['label']}: {'.'.join(path)} pack={gt_val!r} tool={got!r}")
    assert not failures, "\n".join(failures)
    # Guard against a mapping that silently checks nothing.
    assert checked > 300, checked


def test_unmapped_field_is_an_error(decoded, synth_pack):
    _, rec = decoded[0][0]
    with pytest.raises(KeyError):
        check(("no_such_field",), 1, rec, synth_pack, {})


def test_wrong_expectation_is_detected(decoded, synth_pack):
    """The comparison can fail: alter one pack value and it must disagree."""
    v, rec = decoded[0][3]       # txt_msg_flood_alice_to_bob_short
    ok, _ = check(("pair_enc", "plaintext", "text"),
                  v["ground_truth"]["pair_enc"]["plaintext"]["text"] + "x", rec, synth_pack, {})
    assert not ok


def test_channel_public_is_the_packs_public_channel(synth_pack, mc_inspect_bin):
    """`channel_public` registers a key that is built into the tool.  It must be
    the public channel of the specification's pack and nothing else: the same
    hash byte, and the same reading of every frame in the pack as a tool that
    was given that key in the ordinary way.  The expected values are the
    pack's; none is typed here."""
    pub = synth_pack["fixtures"]["channels"]["public"]
    mine = [v for v in _frames(synth_pack) if v.get("channel_psk_hex") == pub["psk_hex"]]
    other = [v for v in _frames(synth_pack) if v.get("channel_psk_hex") not in (None, pub["psk_hex"])]
    # Four on the public channel since the v1.2.1 pack: a text, a data frame and
    # the two texts whose body fills its block.
    assert len(mine) == 4 and other, "the pack no longer has frames on both a public and another channel"

    given = KeySet()
    given.channels.append(("pub", bytes.fromhex(pub["psk_hex"])))
    with McInspect(mc_inspect_bin, given) as a, McInspect(mc_inspect_bin) as b:
        r = b._request("channel_public pub")
        assert r["type"] == "config" and r["ok"] is True
        assert r["channel_hash"] == pub["channel_hash_hex"] == a.channel_hashes()["pub"]
        assert r["psk_len"] == pub["psk_len"]
        assert pub["psk_hex"] not in json.dumps(r).lower()          # a key is never echoed
        for v in _frames(synth_pack):
            a.reset()
            b.reset()
            raw = bytes.fromhex(v["raw_frame_hex"])
            ra, rb = a.frame("v", raw), b.frame("v", raw)
            assert ra == rb, v["label"]
            if v in mine:
                assert rb["payload"]["decrypted"] is True and rb["payload"]["channel"] == "pub", v["label"]
            if v in other:
                assert rb["payload"]["decrypted"] is False, v["label"]
        text = [v for v in mine if "body" in v["ground_truth"]["chan_enc"]["plaintext"]]
        assert text, "the pack no longer has a text message on the public channel"
        for v in text:
            b.reset()
            got = b.frame("v", bytes.fromhex(v["raw_frame_hex"]))["payload"]["plaintext"]
            want = v["ground_truth"]["chan_enc"]["plaintext"]
            assert (got["body"], got["timestamp"], got["txt_type"]) == \
                   (want["body"], want["timestamp"], want["txt_type"]), v["label"]

    with McInspect(mc_inspect_bin) as c:
        assert c._request("channel_public")["name"] == "#Public"     # the default name
        assert c._request("channel_public a b")["type"] == "error"
        assert c._request("channel_public bad/name")["type"] == "error"


def test_a_frame_opens_from_its_senders_side(synth_pack, mc_inspect_bin):
    """ECDH gives the same secret from either end, so a frame one of our
    identities SENT must open with that identity's seed and the addressee's
    public key alone.  The tool is given one identity and every other pack
    identity as a contact, in turn; each frame it opens that way must carry
    the same plaintext as the decode that held every seed, name the same two
    ends, and say which side opened it.  Found on 2026-12-16, when eight
    frames a test identity sent to a device whose seed nobody held stayed
    closed.  Nothing expected is typed here: the comparison is with the
    full-key decode of the pack's own frames."""
    idents = synth_pack["fixtures"]["identities"]
    full = _keys(synth_pack)
    opened_as_sender = 0
    kinds = set()
    for me in idents:
        ks = KeySet()
        ks.identities.append((me, bytes.fromhex(idents[me]["seed_hex"]), None))
        for other in idents:
            if other != me:
                ks.contacts.append((other, bytes.fromhex(idents[other]["pubkey_hex"])))
        with McInspect(mc_inspect_bin, full) as a, McInspect(mc_inspect_bin, ks) as b:
            for v in _frames(synth_pack):
                a.reset()
                b.reset()
                raw = bytes.fromhex(v["raw_frame_hex"])
                ra, rb = a.frame("v", raw), b.frame("v", raw)
                pa, pb = ra.get("payload") or {}, rb.get("payload") or {}
                if pb.get("opened_as") != "sender":
                    continue
                opened_as_sender += 1
                kinds.add(pb["kind"])
                assert pa.get("decrypted") is True and pa.get("opened_as") == "addressee", v["label"]
                assert pb["plaintext_padded_hex"] == pa["plaintext_padded_hex"], v["label"]
                assert pb["identity"] == pa["identity"] != me, v["label"]
                assert pb.get("peer") == me, v["label"]
                if pb["kind"] != "ANON_REQ":
                    assert pb["peer"] == pa["peer"] and pb.get("plaintext") == pa.get("plaintext"), v["label"]
                else:
                    assert pb.get("repeater_login") == pa.get("repeater_login"), v["label"]
                    assert pb.get("room_login") == pa.get("room_login"), v["label"]
                    assert "contact_learned" not in pb, v["label"]       # our own key is not a new contact
    assert opened_as_sender > 0
    assert {"TXT_MSG", "ANON_REQ"} <= kinds, kinds


def test_keepalive_on_air_frame(keepalive_pack, mc_inspect_bin):
    vecs = [v for v in keepalive_pack["vectors"] if "full_frame_on_wire" in v]
    assert len(vecs) == 1
    v = vecs[0]
    w = v["full_frame_on_wire"]
    with McInspect(mc_inspect_bin) as ins:
        rec = ins.frame("k", bytes.fromhex(w["raw_frame_hex"]))
    assert rec["decoded"] and rec["frame_len"] == w["frame_len"]
    assert rec["packet_hash_hex"] == w["packet_hash_hex"]
    assert rec["envelope"]["route_type_name"].lower() == w["route_type"]
    assert rec["envelope"]["path_hex"] == w["path_hex"]
    assert rec["envelope"]["hop_count"] == w["hop_count"]
    assert rec["envelope"]["hash_size"] == w["hash_size"]
    assert rec["payload"]["ack_crc_hex"] == v["expected_ack_crc_hex"]
    assert rec["payload"]["unsynced_count"] == v["unsynced_count"]
    assert rec["envelope"]["payload_hex"] == v["ack_payload_hex"]
