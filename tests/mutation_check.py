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
     "         && !answers_a_request) {\n            buildAckFrame(*result);",
     "         && !answers_a_request && !result->is_duplicate) {\n            buildAckFrame(*result);"),
    ("AUD-05 is_duplicate is never set", "meshy_radio.h",
     ["result->is_duplicate = heard || own;", "result->is_duplicate = read_before || own;"],
     ["result->is_duplicate = false;", "result->is_duplicate = false;"]),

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
     "            if (!meshy_detail::strongRandomU32(&w[i])) strong = false;",
     "            w[i] = static_cast<uint32_t>(std::rand());"),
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
     "        bool own = result->packet.from == node_num\n"
     "                && outbound_history.contains(result->packet.id);",
     "        bool own = result->packet.from == node_num;"),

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
    # ======================================================================
    # Security review, SEC-01 to SEC-16
    # ======================================================================

    # ---- SEC-01: keys of small order ---------------------------------------
    # No entry for the two checks inside meshX25519DH: mbedtls 3.x refuses
    # these points itself, so taking ours out changes nothing a test can
    # observe there. They are exercised by the same vectors on mbedtls 2.28.
    ("SEC-01 key store accepts a key of small order", "meshy_pki.h",
     "        return !meshy_detail::x25519IsLowOrder(pubkey);",
     "        return true;"),
    ("SEC-01 small-order test does not ignore the top bit", "meshy_pki.h",
     "uint8_t b = (j == 31) ? static_cast<uint8_t>(pub[j] & 0x7F) : pub[j];",
     "uint8_t b = pub[j];"),
    ("SEC-01 small-order table is missing p - 1", "meshy_pki.h",
     "        { 0xec,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,",
     "        { 0xeb,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,"),

    # ---- SEC-02: the key store cannot be locked from outside ---------------
    ("SEC-02 proven keys are permanent again", "meshy_pki.h",
     "                    if (entries[i].pinned) continue;",
     "                    continue;"),
    ("SEC-02 proven keys go in insertion order, not least recently proven", "meshy_pki.h",
     "                    if (victim == MESH_MAX_NODE_KEYS\n"
     "                     || entries[i].last_used < entries[victim].last_used) victim = i;",
     "                    if (victim == MESH_MAX_NODE_KEYS) victim = i;"),
    ("SEC-02 proving a key again does not refresh it", "meshy_pki.h",
     "        entries[idx].verified  = true;\n"
     "        entries[idx].last_used = ++use_seq;\n"
     "        return true;\n"
     "    }\n\n"
     "    bool isVerified",
     "        entries[idx].verified  = true;\n"
     "        return true;\n"
     "    }\n\n"
     "    bool isVerified"),
    ("SEC-02 a key the application stores is not pinned", "meshy_pki.h",
     "        entries[count].pinned    = pinned;",
     "        entries[count].pinned    = false;"),
    ("SEC-02 pinning a key that was already learned does not pin it", "meshy_pki.h",
     "                entries[idx].verified = true;\n"
     "                entries[idx].pinned   = true;",
     "                entries[idx].verified = true;"),
    ("SEC-02 broadcast address accepted as a node number", "meshy_pki.h",
     "        if (node_num == MESH_ADDR_BROADCAST) return false;\n", ""),

    # ---- SEC-03: ids and histories -----------------------------------------
    ("SEC-03 ids from init() count up again", "meshy_radio.h",
     "        permuted = strong;", "        permuted = false;"),
    ("SEC-03 id permutation runs seven rounds", "meshy_radio.h",
     "for (uint8_t round = 0; round < 8; ++round) {", "for (uint8_t round = 0; round < 7; ++round) {"),
    ("SEC-03 id permutation round function ignores the round number", "meshy_radio.h",
     "uint8_t in[16] = { 'i', 'd', round,", "uint8_t in[16] = { 'i', 'd', 0,"),
    ("SEC-03 id generator returns 0", "meshy_radio.h",
     "        } while (id == 0);\n        return id;\n    }\n};\n\n// ---------- Packet history",
     "        } while (false);\n        return id;\n    }\n};\n\n// ---------- Packet history"),
    ("SEC-03 a readable packet is a duplicate if its header was heard", "meshy_radio.h",
     "result->is_duplicate = read_before || own;",
     "result->is_duplicate = heard || read_before || own;"),
    ("SEC-03 one history for heard and read frames", "meshy_radio.h",
     "bool read_before = rx_history.wasSeenRecently(",
     "bool read_before = packet_history.wasSeenRecently("),
    ("SEC-03 our own packets tracked in the shared history", "meshy_radio.h",
     "                && outbound_history.contains(result->packet.id);",
     "                && packet_history.isOutbound(result->packet.from, result->packet.id);"),
    ("SEC-03 a duplicate that fell out of the relay history is relayed again", "meshy_radio.h",
     "        if (result->is_duplicate) result->should_rebroadcast = false;\n", ""),

    # ---- SEC-05: no id source, no transmission -----------------------------
    ("SEC-05 TX builder ignores an unseeded id generator", "meshy_radio.h",
     "        if (channel_idx >= channels.count || out == nullptr) return 0;\n"
     "        if (!id_gen.ready) return 0;                                  // [SEC-05]\n",
     "        if (channel_idx >= channels.count || out == nullptr) return 0;\n"),
    ("SEC-05 auto-ACK ignores an unseeded id generator", "meshy_radio.h",
     "        if (!id_gen.ready) return false;                              // [SEC-05]\n", ""),
    ("SEC-05 reseed() leaves the generator not ready", "meshy_radio.h",
     "        permuted    = false;\n        ready       = true;",
     "        permuted    = false;\n        ready       = false;"),

    # ---- SEC-06: inheriting channel with no primary ------------------------
    ("SEC-06 pending channel transmits in the clear", "meshy_radio.h",
     "        if (ch.key_pending) return 0;\n", ""),
    ("SEC-06 pending channel matches received frames", "meshy_channel.h",
     "            if (channels[i].key_pending) continue;              // [SEC-06]\n", ""),
    ("SEC-06 key_pending is never set", "meshy_channel.h",
     "                ch.key_pending = true;", "                ch.key_pending = false;"),
    ("SEC-06 key_pending is never cleared", "meshy_channel.h",
     "                ch.key = prim->key;\n                ch.key_pending = false;",
     "                ch.key = prim->key;"),

    # ---- SEC-07: a channel message from a peer who could use PKI -----------
    ("SEC-07 pki_downgraded is never set", "meshy_radio.h",
     "        result->pki_downgraded = !result->is_pki\n",
     "        result->pki_downgraded = false && !result->is_pki\n"),
    ("SEC-07 pki_downgraded raised for a key that was only heard", "meshy_radio.h",
     "                              && node_keys.isVerified(result->packet.from);",
     "                              && node_keys.hasKey(result->packet.from);"),
    ("SEC-07 pki_downgraded raised for broadcasts", "meshy_radio.h",
     "                              && result->packet.to == node_num\n", ""),
    ("SEC-07 a PKI candidate is not tried against the channels", "meshy_radio.h",
     "        if (!result->decrypted) {\n            int ch_idx = channels.tryDecrypt(",
     "        if (!result->decrypted && !meshIsPkiCandidate(&result->packet, node_num)) {\n"
     "            int ch_idx = channels.tryDecrypt("),

    # ---- SEC-08 / SEC-15: what is never ACKed ------------------------------
    ("SEC-08 packet id 0 is ACKed", "meshy_radio.h",
     "         && result->packet.id       != 0\n", ""),
    ("SEC-15 a frame from our own address is ACKed", "meshy_radio.h",
     "         && result->packet.from     != node_num\n", ""),
    ("SEC-15 an ACK is ACKed", "meshy_radio.h",
     "         && !answers_a_request) {", "         ) {"),
    ("SEC-15 no routing packet is ever ACKed", "meshy_radio.h",
     "        bool answers_a_request = result->data.portnum == PORT_ROUTING\n"
     "                              && result->data.request_id != 0;",
     "        bool answers_a_request = result->data.portnum == PORT_ROUTING;"),

    # ---- SEC-10: nothing left behind ---------------------------------------
    # The wipes of stack buffers and the one in meshPkiDecrypt have no entry:
    # the first is not observable from outside, and mbedtls clears the output
    # of a failed CCM decrypt itself.
    ("SEC-10 channel probe miss leaves the payload in the output", "meshy_channel.h",
     "        meshy_detail::secureZero(out_plaintext, payload_len);\n        return -1;",
     "        return -1;"),

    # ---- SEC-11: DM builder with its own nonce -----------------------------
    ("SEC-11 DM builder without rand_fn uses a fixed nonce", "meshy_radio.h",
     "        if (!meshy_detail::pkiRandomU32(&extra_nonce)) return 0;\n"
     "        return buildDmWithNonce(",
     "        return buildDmWithNonce("),

    # ---- SEC-12: protobuf strictness ---------------------------------------
    ("SEC-12 field number 0 is skipped", "meshy_pb.h",
     "        if ((tag >> 3) == 0) return false;\n", ""),
    ("SEC-12 a tag wider than 32 bits is cut down", "meshy_pb.h",
     "        if (tag > 0xFFFFFFFFull) return false;\n", ""),
    ("SEC-12 port number masked to 16 bits", "meshy_pb.h",
     "                if (v > 0xFFFFu) return false;\n                out->portnum = (MeshPortNum)v;",
     "                out->portnum = (MeshPortNum)(v & 0xFFFFu);"),
    ("SEC-12 routing error cut to 8 bits", "meshy_pb.h",
     "                if (v > 0xFFu) return false;\n                out->error     = (MeshRoutingError)(uint8_t)v;",
     "                out->error     = (MeshRoutingError)(uint8_t)v;"),
    ("SEC-12 user role wraps", "meshy_pb.h",
     "out->role = (v > 0xFFu) ? (uint8_t)0xFFu : (uint8_t)v;", "out->role = (uint8_t)v;"),
    ("SEC-12 hw_model wraps", "meshy_pb.h",
     "out->hw_model = (v > 0xFFFFu) ? (uint16_t)0xFFFFu : (uint16_t)v;", "out->hw_model = (uint16_t)v;"),
    ("SEC-12 tenth varint byte may carry more than bit 63", "meshy_pb.h",
     "            if (shift == 63 && (b & 0xFE) != 0) return false;\n", ""),

    # ---- SEC-13: null arguments --------------------------------------------
    ("SEC-13 decoder accepts a null buffer with a length", "meshy_pb.h",
     "    out->error     = MESH_ROUTING_NONE;\n    if (buf == nullptr && len > 0) return false;   // [SEC-13]\n",
     "    out->error     = MESH_ROUTING_NONE;\n"),
    ("SEC-13 channel probe copies from a null payload", "meshy_channel.h",
     "        if (payload == nullptr && payload_len > 0) return -1;   // [SEC-13]\n", ""),
    ("SEC-13 x25519 dereferences a null key", "meshy_pki.h",
     "    if (our_priv == nullptr || their_pub == nullptr\n     || meshy_detail::x25519IsLowOrder(their_pub)) {",
     "    if (meshy_detail::x25519IsLowOrder(their_pub)) {"),
    ("SEC-13 identity load copies from a null key", "meshy_pki.h",
     "        if (pub == nullptr || priv == nullptr) {\n            wipe();\n            return false;\n        }\n", ""),

    # ---- SEC-14: numbers that are not numbers ------------------------------
    # No entry for memmove in the relay builder: memcpy over the same buffer
    # is undefined but gives the same bytes on every platform we can run.
    ("SEC-14 NaN SNR reaches the integer conversion", "meshy_radio.h",
     "    if (!(clamped <= 10.0f)) clamped =  10.0f;   // also catches NaN",
     "    if (clamped > 10.0f) clamped = 10.0f;"),
    ("SEC-14 NaN utilisation reaches the integer conversion", "meshy_radio.h",
     "    if (!(channel_util_pct <= 100.0f)) channel_util_pct = 100.0f;",
     "    if (channel_util_pct > 100.0f) channel_util_pct = 100.0f;"),
    ("SEC-14 backwards band converted to a channel count", "meshy_radio.h",
     "    if (!(bw_mhz > 0.0f) || !(region->freq_end > region->freq_start)) return out;\n", ""),
    ("SEC-14 airtime of an impossible length overflows", "meshy_radio.h",
     "    if (total_bytes > MESH_MAX_PAYLOAD) total_bytes = MESH_MAX_PAYLOAD;\n", ""),

    # ---- SEC-16 -------------------------------------------------------------
    ("SEC-16 hop limit cut to three bits", "meshy_radio.h",
     "        return (hops > MESH_HOP_MAX) ? MESH_HOP_MAX : hops;",
     "        return static_cast<uint8_t>(hops & MESH_FLAGS_HOP_LIMIT_MASK);"),
    ("SEC-16 reused packet struct keeps the last payload", "meshy_packet.h",
     "    std::memset(pkt, 0, sizeof(*pkt));\n", ""),
    # ======================================================================
    # Protocol identification (include/meshy/identify.h, protocol.h)
    # ======================================================================
    ("ID sync word is ignored", "identify.h",
     "    out.protocol_ = protocol_for_sync_word(sync_word);\n", ""),
    ("ID basis not set from the sync word", "identify.h",
     "    out.basis_    = (out.protocol_ == Protocol::Unknown) ? Basis::None : Basis::SyncWord;\n", ""),
    ("ID structure names Meshtastic whenever it fits, even if MeshCore fits too", "identify.h",
     "    if (count == 1) {",
     "    if (count >= 1) {"),
    ("ID structure names the wrong protocol", "identify.h",
     "        out.protocol_ = out.fits_meshtastic_ ? Protocol::Meshtastic\n"
     "                      : out.fits_meshcore_   ? Protocol::MeshCore\n"
     "                      :                        Protocol::Kestrel;",
     "        out.protocol_ = out.fits_meshtastic_ ? Protocol::MeshCore\n"
     "                      : out.fits_meshcore_   ? Protocol::Meshtastic\n"
     "                      :                        Protocol::Kestrel;"),
    ("ID nothing ever fits MeshCore", "identify.h",
     "    out.fits_meshcore_   = detail::fitsMeshCore(raw, len);",
     "    out.fits_meshcore_   = false;"),
    ("ID everything fits Meshtastic", "identify.h",
     "    out.fits_meshtastic_ = detail::fitsMeshtastic(raw, len);",
     "    out.fits_meshtastic_ = true;"),
    ("ID ambiguous() true whenever both fit, sync word or not", "identify.h",
     "        return basis_ == Basis::None && count > 1;",
     "        return count > 1;"),
    ("ID well_formed() ignores the bytes", "identify.h",
     "        return protocol_ == Protocol::Meshtastic ? fits_meshtastic_\n"
     "             : protocol_ == Protocol::MeshCore   ? fits_meshcore_\n"
     "             : protocol_ == Protocol::Kestrel    ? fits_kestrel_\n"
     "             :                                     false;",
     "        return protocol_ != Protocol::Unknown;"),
    ("ID MeshCore view handed out for a Meshtastic frame", "identify.h",
     "        return protocol_ == Protocol::MeshCore ? &meshcore_ : nullptr;",
     "        return protocol_ != Protocol::Unknown ? &meshcore_ : nullptr;"),
    ("ID Meshtastic view withheld unless the frame is well formed", "identify.h",
     "        return protocol_ == Protocol::Meshtastic ? &meshtastic_ : nullptr;",
     "        return (protocol_ == Protocol::Meshtastic && fits_meshtastic_) ? &meshtastic_ : nullptr;"),
    ("ID dispatch sends MeshCore frames to the unknown handler", "identify.h",
     "    } else if (const MeshCoreBytes* c = frame.meshcore()) {\n"
     "        on_meshcore(*c);\n"
     "    } else {\n"
     "        on_unknown(frame);\n",
     "    } else if (const MeshCoreBytes* c = frame.meshcore()) {\n"
     "        (void)c; on_unknown(frame);\n"
     "    } else {\n"
     "        on_unknown(frame);\n"),
    # No entry for the sync word constants themselves: a static_assert on
    # each side (meshy_packet.h, meshcore/detail/radio.h) stops the build if
    # either differs from that protocol's own constant.
    ("ID sync words map to the wrong protocols", "protocol.h",
     "    return sync_word == kSyncWordMeshtastic ? Protocol::Meshtastic\n"
     "         : sync_word == kSyncWordMeshCore   ? Protocol::MeshCore\n",
     "    return sync_word == kSyncWordMeshtastic ? Protocol::MeshCore\n"
     "         : sync_word == kSyncWordMeshCore   ? Protocol::Meshtastic\n"),
    ("ID tagged Meshtastic parse looks at one byte too few", "meshy_packet.h",
     "    return meshParsePacket(frame.data(), frame.size(), pkt);",
     "    return meshParsePacket(frame.data(), frame.size() - (frame.size() ? 1 : 0), pkt);"),
    ("ID tagged view drops the length", "protocol.h",
     "        : data_(data), size_(data == nullptr ? 0 : size) {}",
     "        : data_(data), size_(0) {}"),
    ("ID tagged MeshCore decode looks at one byte too few", "meshcore/detail/radio.h",
     "    return decode_frame(const_byte_span{ input.data(), input.size() }, out);",
     "    return decode_frame(const_byte_span{ input.data(), input.size() - (input.size() ? 1 : 0) }, out);"),
]

RUN_TIMEOUT_S = 180


# ---- The OpenSSL backend of the Meshtastic-compatible side -----------------
#
# Run with --backend openssl. The mutations above are compiled against
# mbedtls, where the code below is not built at all, so the OpenSSL branches
# have a list of their own. Not every line there can be shown to matter by a
# vector: OpenSSL refuses low-order X25519 points and wipes the output of a
# failed CCM decrypt itself, so removing meshy's own check of either changes
# nothing a test can see (the same holds for mbedtls 3.x; see "Known test
# gaps" in CLAUDE.md).
_CCM_ENC = ("           && EVP_EncryptInit_ex(ctx, EVP_aes_256_ccm(), nullptr, nullptr, nullptr) == 1\n"
            "           && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, MESH_PKI_NONCE_LEN, nullptr) == 1\n")
_CCM_DEC = ("           && EVP_DecryptInit_ex(ctx, EVP_aes_256_ccm(), nullptr, nullptr, nullptr) == 1\n"
            "           && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, MESH_PKI_NONCE_LEN, nullptr) == 1\n")
OPENSSL_MUTATIONS = [
    ("OSSL AES block result never copied out", "meshy_crypto.h",
     "        if (ok) std::memcpy(out, block, 16);\n        OPENSSL_cleanse(block, sizeof(block));",
     "        OPENSSL_cleanse(block, sizeof(block));"),
    ("OSSL AES-256 channel keys run as AES-128", "meshy_crypto.h",
     "const EVP_CIPHER* cipher = (key_bits == 256) ? EVP_aes_256_ecb()",
     "const EVP_CIPHER* cipher = (key_bits == 256) ? EVP_aes_128_ecb()"),
    ("OSSL CTR keystream never produced", "meshy_crypto.h",
     "        if (!aes.encryptBlock(nonce, keystream)) {\n            ok = false;\n            break;\n        }",
     "        std::memset(keystream, 0, sizeof(keystream));"),
    ("OSSL CCM encrypt with a 12-byte nonce", "meshy_pki.h",
     _CCM_ENC, _CCM_ENC.replace("MESH_PKI_NONCE_LEN", "12")),
    ("OSSL CCM decrypt with a 12-byte nonce", "meshy_pki.h",
     _CCM_DEC, _CCM_DEC.replace("MESH_PKI_NONCE_LEN", "12")),
    ("OSSL CCM encrypt under AES-128", "meshy_pki.h",
     _CCM_ENC, _CCM_ENC.replace("EVP_aes_256_ccm", "EVP_aes_128_ccm")),
    ("OSSL CCM decrypt under AES-128", "meshy_pki.h",
     _CCM_DEC, _CCM_DEC.replace("EVP_aes_256_ccm", "EVP_aes_128_ccm")),
    ("OSSL CCM encrypt returns without the tag", "meshy_pki.h",
     "    if (ok) {\n        std::memcpy(auth_out, tag, MESH_PKI_TAG_SIZE);\n    } else {",
     "    if (ok) {\n    } else {"),
    ("OSSL CCM decrypt accepts a wrong tag", "meshy_pki.h",
     "           && EVP_DecryptUpdate(ctx, out, &n, in, static_cast<int>(cipher_len)) == 1\n"
     "           && static_cast<size_t>(n) == cipher_len;",
     "           && (EVP_DecryptUpdate(ctx, out, &n, in, static_cast<int>(cipher_len)), true);"),
    ("OSSL CCM decrypt checks a tag of zeros", "meshy_pki.h",
     "    std::memcpy(tag, auth_tag, MESH_PKI_TAG_SIZE);\n    int n = 0;",
     "    std::memset(tag, 0, MESH_PKI_TAG_SIZE);\n    int n = 0;"),
    ("OSSL public key derivation returns the private key", "meshy_pki.h",
     "    if (ok) std::memcpy(public_key, pub, 32);\n    else    ERR_clear_error();",
     "    if (ok) std::memcpy(public_key, clamped, 32);\n    else    ERR_clear_error();"),
    ("OSSL X25519 against our own key instead of the peer's", "meshy_pki.h",
     "           && EVP_PKEY_derive_set_peer(ctx, pk) == 1\n",
     "           && EVP_PKEY_derive_set_peer(ctx, sk) == 1\n"),
    ("OSSL SHA-256 reports success without hashing", "meshy_pki.h",
     "      if (EVP_Q_digest(nullptr, \"SHA256\", nullptr, in, ilen, out, &n) == 1 && n == 32) return 0;",
     "      (void)in; (void)ilen; (void)out; (void)n; return 0;"),
]

# ---- Kestrel v1 security & protocol mutations (--backend kestrel) ----------
KESTREL_MUTATIONS = [
    ("KS-01 small-order Ed25519 pubkey check bypassed", "kestrel/detail/crypto_backend.h",
     "    if (!is_canonical_ed25519_y(pubkey) || is_small_order_ed25519_pubkey(pubkey) ||\n        !is_canonical_ed25519_y(sig) || is_small_order_ed25519_pubkey(sig)) {\n        return Status::InvalidSignature;\n    }\n",
     ""),
    ("KS-02 gateway allows NativeKestrelVerified on InboundFromExternal", "kestrel/detail/gateway.h",
     "         env.dir == GatewayDir::InboundFromExternal ||\n",
     ""),
    ("KS-03 gateway allows family 0 on InboundFromExternal", "kestrel/detail/gateway.h",
     "    if (env.dir == GatewayDir::InboundFromExternal &&\n        env.src_net_family == net_family::kKestrel) {\n        return Status::GatewayInvalidField;\n    }\n",
     ""),
    ("KS-04 Mode B encrypt allows repeated (epoch, seq)", "kestrel/detail/group.h",
     "            if (!strictly_newer) {\n                return Status::ReplayOrMissingKey;\n            }",
     "            if (!strictly_newer) {\n            }"),
    ("KS-05 Mode B decrypt accepts replayed frames", "kestrel/detail/group.h",
     "            if (is_sym_replay(parsed.header.src_id, parsed.header.epoch, parsed.header.seq)) {\n                return Status::ReplayOrMissingKey;\n            }\n",
     ""),
    ("KS-06 ACK receipt build allows repeated (epoch, seq)", "kestrel/detail/noise_ik.h",
     "        if (has_last_ack_tx_) {\n            const bool strictly_newer =\n                (epoch > last_ack_epoch_) ||\n                (epoch == last_ack_epoch_ && seq > last_ack_seq_);\n            if (!strictly_newer) {\n                return Status::ReplayOrMissingKey;\n            }\n        }\n",
     ""),
    ("KS-07 crossing DH ratchet attempt disabled", "kestrel/detail/noise_ik.h",
     "        const int  max_attempts  = (peer_stepping && has_prev_dh_) ? 2 : 1;",
     "        const int  max_attempts  = 1;"),
    ("KS-08 lost DH-carrying frame repeat disabled", "kestrel/detail/noise_ik.h",
     "            const bool repeat_dh =\n                (!dh_send_acked_ && has_stepped_dh_) &&",
     "            const bool repeat_dh =\n                false && (!dh_send_acked_ && has_stepped_dh_) &&"),
    ("KS-09 ACK replay window commit removed", "kestrel/detail/noise_ik.h",
     "        commit_ack_replay(parsed.header.epoch, parsed.header.seq);\n",
     ""),
    ("KS-10 link-probe freshness check bypassed", "kestrel/detail/beacon.h",
     "    if (!fresher) {\n        return Status::ReplayOrMissingKey;\n    }\n",
     ""),
    ("KS-11 handshake write_msg1 phase guard removed", "kestrel/detail/noise_ik.h",
     "        if (!initialized_ || !initiator_ || phase_ != Phase::Ready) {\n",
     "        if (!initialized_ || !initiator_) {\n"),
    ("KS-12 handshake read_msg2 candidate-state isolation removed", "kestrel/detail/noise_ik.h",
     "        // Stage into a candidate SymmetricState so forged Msg2 packets cannot corrupt\n"
     "        // the in-flight handshake state for the genuine peer's Msg2.\n"
     "        detail::SymmetricState cand_ss = ss_;\n",
     "        // Stage into a candidate SymmetricState so forged Msg2 packets cannot corrupt\n"
     "        // the in-flight handshake state for the genuine peer's Msg2.\n"
     "        detail::SymmetricState& cand_ss = ss_;\n"),
    ("KS-13 send-step 0xFFFF exhaustion guard bypassed", "kestrel/detail/noise_ik.h",
     "            if (cand_send_step == 0xFFFFu) {\n                zero_cands();\n                return Status::InvalidHandshakeState;\n            }\n",
     ""),
    ("KS-14 canonical Ed25519 y check bypassed in KeyStore", "kestrel/detail/beacon.h",
     "        if (!is_canonical_ed25519_y(ed_pub) || is_small_order_ed25519_pubkey(ed_pub)) {\n",
     "        if (is_small_order_ed25519_pubkey(ed_pub)) {\n"),
    ("KS-15 gateway envelope enum range check removed", "kestrel/detail/gateway.h",
     "    if (dir_u8 > 2u || kind_u8 > 3u) {\n        return Status::GatewayInvalidField;\n    }\n",
     ""),
    ("KS-16 group forbidden admin/SKD/Mode-B-gateway port check bypassed", "kestrel/detail/group.h",
     "    if (port == kAppPortAdmin ||\n"
     "        port == kAppPortSenderKeyDist ||\n"
     "        port == kAppPortGatewayControl ||\n"
     "        (mode == GroupMode::SymmetricGroup && port == kAppPortGatewayEnvelope)) {\n"
     "        return Status::DmOnlyPortForbidden;\n"
     "    }\n",
     ""),
    ("KS-17 build_relay VIA_BRIDGE consent check removed", "kestrel/detail/wire.h",
     "    if ((add_transit_flags & kTransitViaBridge) != 0u && !hdr.ok_to_bridge) {\n        return Status::InvalidFieldCombination;\n    }\n",
     ""),
    ("KS-18 BLE START chunk min header length check removed", "kestrel/detail/piconet.h",
     "            if (val < kHeaderLen || val > kMaxBleFrameLen || payload.size > val ||",
     "            if (val == 0u || val > kMaxBleFrameLen || payload.size > val ||"),
    ("KS-19 NoiseCipherState UINT64_MAX nonce exhaustion guard bypassed", "kestrel/detail/noise_ik.h",
     "        if (n_ == 0xFFFFFFFFFFFFFFFFull) {\n            return Status::InvalidHandshakeState;\n        }\n        std::uint8_t nonce[12] = {};\n        write_le64(nonce + 4, n_);\n        const Status st = aead_encrypt_detached",
     "        std::uint8_t nonce[12] = {};\n        write_le64(nonce + 4, n_);\n        const Status st = aead_encrypt_detached"),
    ("KS-20 Noise_IK immutable-header binding removed in read_msg1_inner", "kestrel/detail/noise_ik.h",
     "        // and remote static-key equality succeed.\n"
     "        detail::SymmetricState cand_ss = ss_;\n"
     "        if (imm_hdr_20 != nullptr) {\n"
     "            cand_ss.mix_hash(const_byte_span{ imm_hdr_20, kImmutableHeaderLen });\n"
     "        }\n"
     "        cand_ss.mix_hash(const_byte_span{ re, 32 });\n",
     "        // and remote static-key equality succeed.\n"
     "        detail::SymmetricState cand_ss = ss_;\n"
     "        cand_ss.mix_hash(const_byte_span{ re, 32 });\n"),
    ("KS-21 Mode A allowlist gate bypassed in decrypt_group", "kestrel/detail/group.h",
     "            if (require_allowlist_ && !is_member_allowed(parsed.header.src_id)) {\n"
     "                return Status::UnauthorizedMember;\n"
     "            }\n",
     ""),
    ("KS-22 Mode A one-way epoch root advancement skipped on reboot", "kestrel/detail/group.h",
     "                } else if (parsed.header.epoch > slot->sender_epoch) {\n",
     "                } else if (false && parsed.header.epoch > slot->sender_epoch) {\n"),
]

BACKENDS = {
    "mbedtls": ([], ["-lmbedtls", "-lmbedcrypto", "-lmbedx509"]),
    "openssl": (["-DMESH_CRYPTO_USE_OPENSSL=1"], ["-lcrypto"]),
    "kestrel": (["-DMESHY_KESTREL_CRYPTO_USE_MONOCYPHER=1", "-DMESHY_KESTREL_TEST_EXPECT_CRYPTO=1"], []),
}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", default=".", help="repository root")
    ap.add_argument("--cxx", default=os.environ.get("CXX", "g++"))
    ap.add_argument("--only", nargs="*", default=[], help="run only mutations whose label contains this text")
    ap.add_argument("--keep", action="store_true", help="keep the temporary build directory")
    ap.add_argument("--backend", choices=sorted(BACKENDS), default="mbedtls",
                    help="crypto library to build the runner against; 'openssl' runs the "
                         "mutations of the OpenSSL branches instead of the main list")
    args = ap.parse_args()
    defines, libs = BACKENDS[args.backend]
    if args.backend == "openssl":
        mutations = OPENSSL_MUTATIONS
    elif args.backend == "kestrel":
        mutations = KESTREL_MUTATIONS
    else:
        mutations = MUTATIONS

    root = os.path.abspath(args.root)
    inc = os.path.join(root, "include")
    if args.backend == "kestrel":
        runner_src = os.path.join(root, "tests", "kestrel", "test_kestrel.cpp")
        vectors = os.path.join(root, "tests", "kestrel", "vectors")
    else:
        runner_src = os.path.join(root, "tests", "run_vectors.cpp")
        vectors = os.path.join(root, "tests", "test_vectors")
    for path in (inc, runner_src, vectors):
        if not os.path.exists(path):
            print(f"not found: {path}", file=sys.stderr)
            return 2

    work = tempfile.mkdtemp(prefix="meshy-mutation-")
    results = []
    try:
        for label, header, find, replace in mutations:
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
            if args.backend == "kestrel":
                k_srcs = [
                    runner_src,
                    os.path.join(root, "src", "kestrel_impl.cpp"),
                    os.path.join(root, "src", "kestrel_monocypher_core.cpp"),
                    os.path.join(root, "src", "kestrel_monocypher.cpp"),
                ]
                cmd = [
                    args.cxx, "-std=c++17", "-O0", "-w", *defines,
                    f'-DMESHY_KESTREL_VECTORS_DIR="{vectors}"',
                    "-I", os.path.join(case, "include"),
                    "-I", os.path.join(root, "src"),
                    *k_srcs, "-o", exe, *libs,
                ]
                run_cmd = [exe]
            else:
                cmd = [args.cxx, "-std=c++17", "-O0", "-w", *defines, "-I", os.path.join(case, "include"),
                       runner_src, "-o", exe, *libs]
                run_cmd = [exe, vectors]
            build = subprocess.run(cmd, capture_output=True, text=True)
            if build.returncode != 0:
                first = build.stderr.strip().splitlines()[0][:100] if build.stderr.strip() else ""
                results.append((label, "BUILD", f"mutated header does not compile: {first}"))
                continue
            try:
                run = subprocess.run(run_cmd, capture_output=True, text=True, timeout=RUN_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                results.append((label, "CAUGHT", "runner hung (timeout)"))
                continue
            if run.returncode == 0:
                results.append((label, "MISSED", "every vector still passes"))
            elif run.returncode < 0:
                results.append((label, "CAUGHT", f"runner killed by signal {-run.returncode}"))
            else:
                out_lines = (run.stdout + "\n" + run.stderr).splitlines()
                failed = [line.split()[1].split(":", 1)[-1]
                          for line in out_lines if line.startswith("FAIL")]
                shown = ", ".join(failed[:3]) + (" ..." if len(failed) > 3 else "")
                results.append((label, "CAUGHT", f"{len(failed)} check(s): {shown}"))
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
