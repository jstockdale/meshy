#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Mutation check: prove the vectors still catch the bugs they were written for.

tests/tamper_sweep.py asks "does the runner check what the vectors say?".
This script asks the other half: "do the vectors notice when the library is
wrong?". For each entry in MUTATIONS it copies include/ to a temporary
directory, puts one known bug back into the copy, builds the conformance
runner against it, and requires the run to fail. A bug that can be put back
without any vector failing means that fix is no longer locked.

Each mutation is a literal find-and-replace on one header. If the text it
looks for is gone (the code was refactored), the check fails with
"pattern not found" rather than passing quietly. Update the pattern to match
the new code; do not delete the entry unless the behavior it guards has been
deliberately removed.

Usage:
    tests/mutation_check.py [--root .] [--cxx g++] [--only TEXT ...] [--keep]

Exit status: 0 if every mutation is caught, 1 otherwise, 2 on a setup error.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

# (label, header, text to find, replacement)
# `find`/`replace` may be lists to change several places in one mutation.
MUTATIONS = [
    # ---- AUD-01: auto-ACK hop budget -------------------------------------
    ("AUD-01 ACK always sent with hop budget 0", "meshy_radio.h",
     "uint8_t ack_hops = meshAckHopBudget(result.packet.hop_start,\n"
     "                                            result.packet.hop_limit);",
     "uint8_t ack_hops = 0;"),
    ("AUD-01 directly-heard packet ACKed with MESH_HOP_RELIABLE", "meshy_radio.h",
     "return (taken > MESH_HOP_MAX) ? MESH_HOP_MAX : taken;",
     "return (taken == 0) ? MESH_HOP_RELIABLE : taken;"),

    # ---- AUD-02: relay does not depend on decryption ----------------------
    ("AUD-02 processRx returns false for an undecryptable frame", "meshy_radio.h",
     "if (!result->decrypted) return true;",
     "if (!result->decrypted) return false;"),
    ("AUD-02 should_rebroadcast cleared when decryption fails", "meshy_radio.h",
     "if (!result->decrypted) return true;",
     "if (!result->decrypted) { result->should_rebroadcast = false; return true; }"),

    # ---- AUD-03: trust on first use ---------------------------------------
    ("AUD-03 a conflicting key overwrites the pinned one", "meshy_pki.h",
     "if (std::memcmp(entries[idx].public_key, pubkey, 32) != 0) return MESH_KEY_PIN_CONFLICT;",
     "if (std::memcmp(entries[idx].public_key, pubkey, 32) != 0) {\n"
     "                std::memcpy(entries[idx].public_key, pubkey, 32);\n"
     "                return MESH_KEY_PIN_STORED;\n"
     "            }"),

    # ---- AUD-04: relay_node stamping --------------------------------------
    ("AUD-04 relay frame leaves relay_node as received", "meshy_radio.h",
     "/*stamp_relay_node=*/true,", "/*stamp_relay_node=*/false,"),

    # ---- AUD-05: duplicates -----------------------------------------------
    ("AUD-05 a repeated want_ack packet is not ACKed again", "meshy_radio.h",
     "         && !result->packet.via_mqtt) {\n            buildAckFrame(*result);",
     "         && !result->packet.via_mqtt && !seen) {\n            buildAckFrame(*result);"),
    ("AUD-05 is_duplicate is never set", "meshy_radio.h",
     "result->is_duplicate = seen;", "result->is_duplicate = false;"),

    # ---- AUD-06: ROUTER_LATE timing ---------------------------------------
    ("AUD-06 ROUTER_LATE uses the CLIENT window", "meshy_radio.h",
     "if (role == ROLE_ROUTER_LATE) base_slots += (1u << MESH_CW_MAX);", ""),
    ("AUD-06 ROUTER_LATE offset lands inside the CLIENT window", "meshy_radio.h",
     "if (role == ROLE_ROUTER_LATE) base_slots += (1u << MESH_CW_MAX);",
     "if (role == ROLE_ROUTER_LATE) base_slots += MESH_CW_MAX + 1u;"),

    # ---- AUD-07: frame size limits ----------------------------------------
    ("AUD-07 meshBuildPacket accepts an oversized payload", "meshy_packet.h",
     "if (payload_len > MESH_MAX_FRAME_PAYLOAD) return 0;", ""),
    # The PKI size limit is enforced in three places (the DM builder's Data
    # cap, meshPkiEncrypt, and the shared encrypt core). Removing any one of
    # them changes nothing observable because the others still hold, so they
    # are removed together here.
    ("AUD-07 PKI plaintext size limit removed", "meshy_pki.h",
     ["if (plain_len > MESH_PKI_MAX_PLAINTEXT) return 0;        // [AUD-07]",
      "    if (plain_len > MESH_PKI_MAX_PLAINTEXT) return 0;\n"
      "    return meshy_detail::pkiEncryptWithExtraNonce("],
     ["",
      "    return meshy_detail::pkiEncryptWithExtraNonce("]),

    # ---- AUD-08: strict bytes fields --------------------------------------
    ("AUD-08 Data.payload is truncated instead of rejected", "meshy_pb.h",
     "if (!c.readBytesStrict(out->payload, sizeof(out->payload), &out->payload_len)) return false;",
     "if (!c.readBytes(out->payload, sizeof(out->payload), &out->payload_len)) return false;"),
    ("AUD-08 User.public_key is truncated instead of rejected", "meshy_pb.h",
     "if (!c.readBytesStrict(out->public_key, sizeof(out->public_key), &n)) return false;",
     "if (!c.readBytes(out->public_key, sizeof(out->public_key), &n)) return false;"),

    # ---- AUD-09: secondary channel PSK ------------------------------------
    ("AUD-09 PSK {0x00} on a secondary inherits the primary key", "meshy_channel.h",
     "ch.inherits_primary = (!primary && ch.psk_raw_len == 0);",
     "ch.inherits_primary = (!primary && ch.key.length <= 0);"),
    ("AUD-09 a secondary added before the primary never inherits", "meshy_channel.h",
     "            if (!ch.inherits_primary) continue;",
     "            if (!ch.inherits_primary || static_cast<int>(i) != static_cast<int>(count) - 1) continue;"),

    # ---- AUD-10: key length validation ------------------------------------
    ("AUD-10 a bad key length falls back to AES-128 or plaintext", "meshy_crypto.h",
     "if (!meshKeyLengthValid(key->length)) return false;\n    if (key->length == 0) return true;",
     "if (key->length <= 0) return true;"),
    ("AUD-10 channel hash reads past the key buffer", "meshy_channel.h",
     "if (n > sizeof(key->bytes)) n = sizeof(key->bytes);", ""),

    # ---- AUD-11: no error sentinel in the extra nonce ----------------------
    ("AUD-11 an extra nonce of 0 is treated as an RNG failure", "meshy_pki.h",
     "    uint8_t nonce[16];\n"
     "    meshBuildPkiNonce(nonce, from_node, packet_id, extra_nonce);\n\n"
     "    uint8_t* cipher_dst = out;",
     "    if (extra_nonce == 0) return 0;\n"
     "    uint8_t nonce[16];\n"
     "    meshBuildPkiNonce(nonce, from_node, packet_id, extra_nonce);\n\n"
     "    uint8_t* cipher_dst = out;"),

    # ---- VAL-2: Position.precision_bits is field 23 ------------------------
    ("VAL-2 precision_bits read from field 12 again", "meshy_pb.h",
     "            case 23: {  // precision_bits (uint32 varint)  [VAL-2]",
     "            case 12: {  // precision_bits (uint32 varint)  [VAL-2]"),

    # ---- VAL-3: random source ---------------------------------------------
    ("VAL-3 packet id base from std::rand again", "meshy_radio.h",
     "void init() { reseed(meshy_detail::randomU32()); }",
     "void init() { reseed(static_cast<uint32_t>(std::rand())); }"),
    ("VAL-3 relay backoff from std::rand again", "meshy_radio.h",
     "uint32_t r = meshy_detail::randomU32() % max_slots;   // [VAL-3]",
     "uint32_t r = static_cast<uint32_t>(std::rand()) % max_slots;"),
    ("VAL-3 tx backoff from std::rand again", "meshy_radio.h",
     "uint32_t r = meshy_detail::randomU32() % (max_slots == 0 ? 1u : max_slots);   // [VAL-3]",
     "uint32_t r = static_cast<uint32_t>(std::rand()) % (max_slots == 0 ? 1u : max_slots);"),

    # ---- VAL-4: our own packets heard back ---------------------------------
    ("VAL-4 channel TX builder does not record its packet", "meshy_radio.h",
     "                                   data_buf, data_len);\n"
     "        if (n > 0) noteOutboundPacket(pkt_id, hop);",
     "                                   data_buf, data_len);"),
    ("VAL-4 DM builder does not record its packet", "meshy_radio.h",
     "                                   enc_buf, enc_len);\n"
     "        if (n > 0) noteOutboundPacket(pkt_id, hop);",
     "                                   enc_buf, enc_len);"),
    ("VAL-4 any repeated frame with our address counts as an echo", "meshy_radio.h",
     "                           && packet_history.isOutbound(result->packet.from, result->packet.id);",
     "                           ;"),

    # ---- VAL-5: key store under a flood ------------------------------------
    ("VAL-5 eviction ignores the verified flag", "meshy_pki.h",
     "if (!entries[i].verified) { victim = i; break; }",
     "{ victim = i; break; }"),
    ("VAL-5 authenticated PKI packet does not mark the key verified", "meshy_radio.h",
     "if (pn > 0) node_keys.markVerified(result->packet.from);", ""),
    ("VAL-5 key learned from NODEINFO is stored as verified", "meshy_pki.h",
     "MeshKeyPinResult r = store->learnKey(p->from, u.public_key);",
     "MeshKeyPinResult r = store->pinKey(p->from, u.public_key);"),
    ("VAL-5 NODEINFO with our own address is learned", "meshy_radio.h",
     "        if (result->packet.from != node_num) {\n"
     "            meshLearnNodeKey(",
     "        {\n"
     "            meshLearnNodeKey("),

    # ---- VAL-6: channel PSK that cannot be stored ---------------------------
    ("VAL-6 oversized PSK accepted as no PSK", "meshy_channel.h",
     ["if (psk_len > sizeof(channels[0].psk_raw)) return -1;",
      "        if (psk_len > 0) {\n            std::memcpy(ch.psk_raw, psk, psk_len);"],
     ["",
      "        if (psk_len > 0 && psk_len <= sizeof(ch.psk_raw)) {\n            std::memcpy(ch.psk_raw, psk, psk_len);"]),
    ("VAL-6 null PSK with a length accepted as no PSK", "meshy_channel.h",
     ["if (psk == nullptr && psk_len > 0) return -1;",
      "        if (psk_len > 0) {\n            std::memcpy(ch.psk_raw, psk, psk_len);"],
     ["",
      "        if (psk != nullptr && psk_len > 0) {\n            std::memcpy(ch.psk_raw, psk, psk_len);"]),

    # ---- VAL-7: frames longer than a LoRa frame -----------------------------
    ("VAL-7 oversize frame truncated instead of rejected", "meshy_packet.h",
     ["    if (len > MESH_MAX_PAYLOAD) return false;\n",
      "    size_t payload_len = len - MESH_HEADER_LEN;   // at most MESH_RX_PAYLOAD_CAPACITY, by the check above"],
     ["",
      "    size_t payload_len = len - MESH_HEADER_LEN;\n"
      "    if (payload_len > MESH_RX_PAYLOAD_CAPACITY) payload_len = MESH_RX_PAYLOAD_CAPACITY;"]),

    # VAL-8 (DRBG seeding failure) has no entry: the fix frees a context on
    # the failure path, and putting the leak back changes nothing a vector
    # can observe on a desktop. Its vector locks the contract instead.

    # ---- VAL-1: length checks that wrap -----------------------------------
    ("VAL-1 skipField length check can wrap", "meshy_pb.h",
     "                if (!readVarint(&l)) return false;\n"
     "                if (l > remaining()) return false;\n"
     "                pos += (size_t)l;",
     "                if (!readVarint(&l)) return false;\n"
     "                if (pos + l > len) return false;\n"
     "                pos += (size_t)l;"),
    ("VAL-1 readBytes length check can wrap", "meshy_pb.h",
     "        if (l > remaining()) return false;\n"
     "        size_t copy = (l <= max_len) ? (size_t)l : max_len;",
     "        if (pos + l > len) return false;\n"
     "        size_t copy = (l <= max_len) ? (size_t)l : max_len;"),
    ("VAL-1 readString length check can wrap", "meshy_pb.h",
     "        if (l > remaining()) return false;\n"
     "        // Reserve one byte for the NUL terminator.",
     "        if (pos + l > len) return false;\n"
     "        // Reserve one byte for the NUL terminator."),
    ("VAL-1 readLengthDelimited length check can wrap", "meshy_pb.h",
     "        if (l > remaining()) return false;\n"
     "        sub->buf = buf + pos;",
     "        if (pos + l > len) return false;\n"
     "        sub->buf = buf + pos;"),
]

RUN_TIMEOUT_S = 180


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", default=".", help="repository root")
    ap.add_argument("--cxx", default=os.environ.get("CXX", "g++"))
    ap.add_argument("--only", nargs="*", default=[], help="run only mutations whose label contains this text")
    ap.add_argument("--keep", action="store_true", help="keep the temporary build directory")
    args = ap.parse_args()

    root = os.path.abspath(args.root)
    inc = os.path.join(root, "include")
    runner_src = os.path.join(root, "tests", "run_vectors.cpp")
    vectors = os.path.join(root, "tests", "test_vectors")
    for path in (inc, runner_src, vectors):
        if not os.path.exists(path):
            print(f"not found: {path}", file=sys.stderr)
            return 2

    work = tempfile.mkdtemp(prefix="meshy-mutation-")
    results = []
    try:
        for label, header, find, replace in MUTATIONS:
            if args.only and not any(o in label for o in args.only):
                continue
            case = os.path.join(work, "case")
            shutil.rmtree(case, ignore_errors=True)
            shutil.copytree(inc, os.path.join(case, "include"))
            path = os.path.join(case, "include", "meshy", header)
            with open(path, encoding="utf-8") as f:
                src = f.read()
            finds = find if isinstance(find, list) else [find]
            repls = replace if isinstance(replace, list) else [replace]
            missing = [t for t in finds if src.count(t) != 1]
            if missing:
                results.append((label, "PATTERN", f"expected exactly one match in {header} for: "
                                                  f"{missing[0].strip().splitlines()[0][:60]!r}"))
                continue
            for old, new in zip(finds, repls):
                src = src.replace(old, new)
            with open(path, "w", encoding="utf-8") as f:
                f.write(src)

            exe = os.path.join(case, "run_vectors")
            build = subprocess.run(
                [args.cxx, "-std=c++17", "-O0", "-w", "-I", os.path.join(case, "include"),
                 runner_src, "-o", exe, "-lmbedtls", "-lmbedcrypto", "-lmbedx509"],
                capture_output=True, text=True)
            if build.returncode != 0:
                first = build.stderr.strip().splitlines()[0][:100] if build.stderr.strip() else ""
                results.append((label, "BUILD", f"mutated header does not compile: {first}"))
                continue
            try:
                run = subprocess.run([exe, vectors], capture_output=True, text=True, timeout=RUN_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                results.append((label, "CAUGHT", "runner hung (timeout)"))
                continue
            if run.returncode == 0:
                results.append((label, "MISSED", "every vector still passes"))
            elif run.returncode < 0:
                results.append((label, "CAUGHT", f"runner killed by signal {-run.returncode}"))
            else:
                failed = [line.split()[1].split(":", 1)[-1]
                          for line in run.stdout.splitlines() if line.startswith("FAIL")]
                shown = ", ".join(failed[:3]) + (" ..." if len(failed) > 3 else "")
                results.append((label, "CAUGHT", f"{len(failed)} vector(s): {shown}"))
    finally:
        if args.keep:
            print(f"kept {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)

    if not results:
        print("no mutations selected", file=sys.stderr)
        return 2
    width = max(len(label) for label, _, _ in results)
    for label, status, detail in results:
        print(f"{status:<8} {label:<{width}}  {detail}")
    bad = [r for r in results if r[1] != "CAUGHT"]
    print(f"\n{len(results)} mutations, {len(results) - len(bad)} caught, {len(bad)} not caught")
    if bad:
        print("\nMISSED: a known bug was put back and no vector failed. Add or fix a vector.\n"
              "PATTERN/BUILD: the mutation no longer applies to the code. Update it in\n"
              "tests/mutation_check.py to match; do not drop it.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
