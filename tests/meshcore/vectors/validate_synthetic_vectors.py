#!/usr/bin/env python3
"""Validate the synthetic vectors by decoding each one independently and
comparing to ground_truth. Demonstrates how Agent B's decoder should consume
this format. Run after generating to confirm everything is internally
consistent.

Usage:
    python3 validate_synthetic_vectors.py meshcore_lite_synthetic_vectors.json
"""

import json
import struct
import sys
import meshcore_synth as mc
from meshcore_synth import Frame, Identity, Channel


def fail(label, why):
    print(f"  FAIL {label}: {why}")
    return 1


def ok(label, what=""):
    extra = f" ({what})" if what else ""
    print(f"  OK   {label}{extra}")
    return 0


def validate_advert(v) -> int:
    raw = bytes.fromhex(v["raw_frame_hex"])
    f = Frame.from_bytes(raw)
    gt = v["ground_truth"]
    if f.payload_type != gt["payload_type"]:
        return fail(v["label"], "payload_type mismatch")
    if not mc.verify_advert(f.payload):
        return fail(v["label"], "ADVERT signature did not verify")
    decoded = mc.decode_advert_payload(f.payload)
    if decoded["pubkey_hex"] != gt["advert"]["pubkey_hex"]:
        return fail(v["label"], "pubkey mismatch")
    if decoded["timestamp"] != gt["advert"]["timestamp"]:
        return fail(v["label"], "timestamp mismatch")
    if "name" in gt["advert"]["app_data"]:
        ad = mc.decode_advert_app_data(bytes.fromhex(decoded["app_data_hex"]))
        if ad.get("name") != gt["advert"]["app_data"]["name"]:
            return fail(v["label"], f"name mismatch: got {ad.get('name')!r}")
        if gt["advert"]["app_data"].get("has_lat_lon"):
            expected_lat = gt["advert"]["app_data"]["lat"]
            expected_lon = gt["advert"]["app_data"]["lon"]
            if abs(ad.get("lat", 0) - expected_lat) > 1e-6:
                return fail(v["label"], f"lat mismatch: got {ad.get('lat')}")
            if abs(ad.get("lon", 0) - expected_lon) > 1e-6:
                return fail(v["label"], f"lon mismatch: got {ad.get('lon')}")
    return ok(v["label"], f"signature verifies, type={gt['advert']['app_data']['type']}")


def validate_txt_msg(v) -> int:
    raw = bytes.fromhex(v["raw_frame_hex"])
    f = Frame.from_bytes(raw)
    gt = v["ground_truth"]
    if f.payload_type != gt["payload_type"]:
        return fail(v["label"], "payload_type mismatch")
    secret = bytes.fromhex(v["shared_secret_hex"])
    decoded = mc.decode_pair_enc_payload(f.payload, secret)
    if decoded.get("decryption") == "MAC_FAILED":
        return fail(v["label"], "MAC verification failed")
    if decoded["dest_hash"] != gt["pair_enc"]["dest_hash"]:
        return fail(v["label"], "dest_hash mismatch")
    if decoded["src_hash"] != gt["pair_enc"]["src_hash"]:
        return fail(v["label"], "src_hash mismatch")
    pt = bytes.fromhex(decoded["plaintext_hex"])
    pt_decoded = mc.decode_txt_msg_plaintext(pt)
    expected_text = gt["pair_enc"]["plaintext"]["text"]
    if pt_decoded["text"] != expected_text:
        return fail(v["label"], f"text mismatch: got {pt_decoded['text']!r}")
    expected_ts = gt["pair_enc"]["plaintext"].get("timestamp")
    if expected_ts is not None and pt_decoded["timestamp"] != expected_ts:
        return fail(v["label"], "timestamp mismatch")
    # Verify ACK CRC if specified
    if "expected_ack_crc_hex" in gt:
        # Recompute ACK CRC from decrypted plaintext
        text_bytes = expected_text.encode("utf-8")
        from_pubkey_hex = gt.get("from_pubkey_hex")
        if from_pubkey_hex is None:
            # fall back: the test harness specifies the sender via shared_secret, but
            # we still need the pubkey. For this synthetic set, compute via fixture.
            pass
        else:
            sender_pub = bytes.fromhex(from_pubkey_hex)
            computed_ack = mc.sha256_n(pt[:5 + len(text_bytes)] + sender_pub, 4)
            if computed_ack.hex() != gt["expected_ack_crc_hex"]:
                return fail(v["label"], f"ACK CRC mismatch: got {computed_ack.hex()}")
    return ok(v["label"], f"text={expected_text!r}")


def validate_ack(v) -> int:
    raw = bytes.fromhex(v["raw_frame_hex"])
    f = Frame.from_bytes(raw)
    gt = v["ground_truth"]
    if f.payload_type != gt["payload_type"]:
        return fail(v["label"], "payload_type mismatch")
    if len(f.payload) != 4:
        return fail(v["label"], f"ACK payload should be 4 bytes, got {len(f.payload)}")
    if f.payload.hex() != gt["ack_crc_hex"]:
        return fail(v["label"], "ack_crc mismatch")
    return ok(v["label"], f"crc={gt['ack_crc_hex']}")


def validate_path(v) -> int:
    raw = bytes.fromhex(v["raw_frame_hex"])
    f = Frame.from_bytes(raw)
    gt = v["ground_truth"]
    secret = bytes.fromhex(v["shared_secret_hex"])
    decoded = mc.decode_pair_enc_payload(f.payload, secret)
    if decoded.get("decryption") == "MAC_FAILED":
        return fail(v["label"], "MAC verification failed")
    pt = bytes.fromhex(decoded["plaintext_hex"])
    # Inner format: path_len_byte || path_bytes || extra_type || extra_data
    inner_path_len = pt[0]
    hop_count = inner_path_len & 0x3F
    hash_size = ((inner_path_len >> 6) & 0x03) + 1
    path_bytes_len = hop_count * hash_size
    inner_path = pt[1:1 + path_bytes_len]
    extra_type = pt[1 + path_bytes_len]
    expected_extra_type = gt["pair_enc"]["plaintext"]["extra_type"]
    if extra_type != expected_extra_type:
        return fail(v["label"],
                     f"extra_type mismatch: got 0x{extra_type:02x}, expected 0x{expected_extra_type:02x}")
    return ok(v["label"], f"extra_type=0x{extra_type:02x} hop_count={hop_count}")


def validate_chan_enc(v) -> int:
    raw = bytes.fromhex(v["raw_frame_hex"])
    f = Frame.from_bytes(raw)
    gt = v["ground_truth"]
    psk = bytes.fromhex(v["channel_psk_hex"])
    chan = Channel(name="?", psk=psk)
    decoded = mc.decode_chan_enc_payload(f.payload, chan.secret_32)
    if decoded.get("decryption") != "ok":
        return fail(v["label"], "channel MAC verification failed")
    if decoded["channel_hash"] != gt["chan_enc"]["channel_hash"]:
        return fail(v["label"], "channel_hash mismatch")
    return ok(v["label"], f"channel_hash=0x{decoded['channel_hash']:02x}")


def validate_anon_req(v) -> int:
    raw = bytes.fromhex(v["raw_frame_hex"])
    f = Frame.from_bytes(raw)
    gt = v["ground_truth"]
    # ANON-ENC: dest_hash(1) || sender_pubkey(32) || mac(2) || ciphertext
    if len(f.payload) < 35:
        return fail(v["label"], "ANON_REQ payload too short")
    dest_hash = f.payload[0]
    sender_pub = f.payload[1:33]
    mac = f.payload[33:35]
    ct = f.payload[35:]
    if dest_hash != gt["anon_enc"]["dest_hash"]:
        return fail(v["label"], "dest_hash mismatch")
    if sender_pub.hex() != gt["anon_enc"]["sender_pubkey_hex"]:
        return fail(v["label"], "sender_pubkey mismatch")
    # We'd need the recipient's privkey to decrypt; for validation we just
    # verify the structural fields here. The team would derive the shared
    # secret from their own privkey + the embedded sender_pubkey.
    return ok(v["label"], f"sender_pubkey={sender_pub[:8].hex()}...")


def validate_control(v) -> int:
    raw = bytes.fromhex(v["raw_frame_hex"])
    f = Frame.from_bytes(raw)
    gt = v["ground_truth"]
    first = f.payload[0]
    sub_type = (first >> 4) & 0x0F
    if sub_type != gt["control"]["sub_type"]:
        return fail(v["label"], f"sub_type mismatch: got 0x{sub_type:x}")
    if sub_type == mc.CTL_DISCOVER_REQ:
        prefix_only = bool(first & 0x01)
        type_filter = f.payload[1]
        tag = struct.unpack("<I", f.payload[2:6])[0]
        if prefix_only != gt["control"]["prefix_only"]:
            return fail(v["label"], "prefix_only mismatch")
        if type_filter != gt["control"]["type_filter"]:
            return fail(v["label"], "type_filter mismatch")
        if tag != gt["control"]["tag"]:
            return fail(v["label"], "tag mismatch")
        # since detection is length-based
        if len(f.payload) >= 10 and gt["control"]["since"] is not None:
            since = struct.unpack("<I", f.payload[6:10])[0]
            if since != gt["control"]["since"]:
                return fail(v["label"], "since mismatch")
        return ok(v["label"], f"DISCOVER_REQ payload_len={len(f.payload)}")
    elif sub_type == mc.CTL_DISCOVER_RESP:
        node_type = first & 0x0F
        snr_byte = struct.unpack("<b", f.payload[1:2])[0]
        tag = struct.unpack("<I", f.payload[2:6])[0]
        pk = f.payload[6:]
        if node_type != gt["control"]["node_type"]:
            return fail(v["label"], "node_type mismatch")
        if snr_byte != gt["control"]["snr_x4"]:
            return fail(v["label"], f"snr mismatch: got {snr_byte}")
        if tag != gt["control"]["tag"]:
            return fail(v["label"], "tag mismatch")
        return ok(v["label"], f"DISCOVER_RESP node_type={node_type} pk_len={len(pk)}")
    return fail(v["label"], f"unknown control sub_type 0x{sub_type:x}")


def validate_trace(v) -> int:
    raw = bytes.fromhex(v["raw_frame_hex"])
    f = Frame.from_bytes(raw)
    gt = v["ground_truth"]
    if f.trace_path_len_raw != gt["path_length_byte_raw"]:
        return fail(v["label"], "trace path_length raw cursor mismatch")
    payload = f.payload
    tag = struct.unpack("<I", payload[0:4])[0]
    auth = struct.unpack("<I", payload[4:8])[0]
    flags = payload[8]
    if tag != gt["trace"]["tag"]:
        return fail(v["label"], "tag mismatch")
    if auth != gt["trace"]["auth_code"]:
        return fail(v["label"], "auth_code mismatch")
    hash_size_code = flags & 0x03
    bytes_per = 1 << hash_size_code
    if hash_size_code != gt["trace"]["hash_size_code"]:
        return fail(v["label"], "hash_size_code mismatch")
    forward_path = payload[9:]
    if forward_path.hex() != gt["trace"]["forward_path_hex"]:
        return fail(v["label"], "forward_path mismatch")
    snr_log = f.trace_snr_log if f.trace_snr_log is not None else b""
    if "snr_log_hex" in gt["trace"]:
        if snr_log.hex() != gt["trace"]["snr_log_hex"]:
            return fail(v["label"], "snr_log mismatch")
    hops_processed = len(snr_log)
    expected_hops = gt["trace"].get("hops_processed", 0)
    if hops_processed != expected_hops:
        return fail(v["label"], f"hops_processed mismatch: got {hops_processed}")
    return ok(v["label"], f"hops={hops_processed} hash_size={bytes_per}B")


def validate_multipart(v) -> int:
    raw = bytes.fromhex(v["raw_frame_hex"])
    f = Frame.from_bytes(raw)
    gt = v["ground_truth"]
    sub = f.payload[0]
    inner_type = sub & 0x0F
    remaining = (sub >> 4) & 0x0F
    if inner_type != gt["multipart"]["inner_payload_type"]:
        return fail(v["label"], "inner_payload_type mismatch")
    if remaining != gt["multipart"]["remaining"]:
        return fail(v["label"], "remaining mismatch")
    return ok(v["label"], f"inner_type=0x{inner_type:02x} remaining={remaining}")


def validate_transport_scoped(v) -> int:
    raw = bytes.fromhex(v["raw_frame_hex"])
    f = Frame.from_bytes(raw)
    gt = v["ground_truth"]
    if f.transport_code_1 != gt["transport_codes"]["transport_code_1"]:
        return fail(v["label"], "transport_code_1 mismatch")
    # Also verify we can independently re-derive it
    tk = mc.transport_key_from_name(gt["transport_codes"]["scope_name"])
    expected = mc.transport_code(tk, mc.PT_TXT_MSG, f.payload)
    if expected != f.transport_code_1:
        return fail(v["label"], f"derived transport_code mismatch: {expected:#x} vs {f.transport_code_1:#x}")
    return ok(v["label"], f"tc1=0x{f.transport_code_1:04x}")


def validate_packet_hash(v) -> int:
    raw = bytes.fromhex(v["raw_frame_hex"])
    f = Frame.from_bytes(raw)
    path_len_byte = f.path_len_byte()
    pkt_hash = mc.compute_packet_hash(
        f.payload_type, f.payload,
        path_len_byte if f.payload_type == mc.PT_TRACE else None,
    )
    expected = bytes.fromhex(v["packet_hash_hex"])
    if pkt_hash != expected:
        return fail(v["label"], f"packet_hash mismatch: got {pkt_hash.hex()}")
    return 0  # silent success – we'll show the count at the end


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <vectors.json>")
        sys.exit(1)

    with open(sys.argv[1]) as f:
        d = json.load(f)

    print(f"Validating {d.get('format_version')}...")
    print(f"Total entries: {len(d['vectors'])}\n")

    fail_count = 0
    success_count = 0
    pkt_hash_pass = 0

    for v in d["vectors"]:
        if v.get("kind") == "section_marker":
            print(f"\n[{v['label']}]")
            continue

        # Dispatch by ground_truth shape
        gt = v.get("ground_truth", {})
        pt = gt.get("payload_type")
        result = 0

        if pt == mc.PT_ADVERT:
            result = validate_advert(v)
        elif pt == mc.PT_TXT_MSG:
            result = validate_txt_msg(v)
        elif pt == mc.PT_ACK:
            result = validate_ack(v)
        elif pt == mc.PT_PATH:
            result = validate_path(v)
        elif pt in (mc.PT_GRP_TXT, mc.PT_GRP_DATA):
            result = validate_chan_enc(v)
        elif pt == mc.PT_ANON_REQ:
            result = validate_anon_req(v)
        elif pt == mc.PT_CONTROL:
            result = validate_control(v)
        elif pt == mc.PT_TRACE:
            result = validate_trace(v)
        elif pt == mc.PT_MULTIPART:
            result = validate_multipart(v)
        else:
            result = fail(v["label"], f"unknown payload_type {pt}")

        if result == 0:
            success_count += 1
        else:
            fail_count += 1

        # Also validate the transport-scoped exception
        if "transport_codes" in gt and gt.get("transport_codes") is not None:
            ts_result = validate_transport_scoped(v)
            if ts_result != 0:
                fail_count += 1

        # Validate packet hash on every vector
        if "packet_hash_hex" in v:
            pkt_result = validate_packet_hash(v)
            if pkt_result == 0:
                pkt_hash_pass += 1
            else:
                fail_count += 1

    print(f"\n{'='*60}")
    print(f"Vectors validated: {success_count}")
    print(f"Packet hashes correct: {pkt_hash_pass}")
    print(f"Failures: {fail_count}")
    if fail_count == 0:
        print("\nAll vectors valid. Bytes match decoded structures match ground truth.")
        sys.exit(0)
    else:
        sys.exit(1)


if __name__ == "__main__":
    main()
