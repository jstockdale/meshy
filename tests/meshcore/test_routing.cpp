// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_routing.cpp
//
// The parts of routing that need SHA-256 / HMAC-SHA-256:
//
//   - §10 transport keys and codes, the §10.2 reserved-value
//     substitution, the oversize-payload guard, and the §18 step 6
//     scope filter;
//   - §7 packet hashes as dedup keys across forwarding: flood and
//     direct forwarding leave the packet hash unchanged, a TRACE relay
//     step changes it (the cursor is hashed), and the ACK-CRC ring
//     catches what the packet hash cannot (4- and 5-byte forms of one
//     ACK).
//
// The structural forwarding tests (rings, roles, rules, mutators, the
// TRACE chain byte-for-byte) are in test_pipeline.cpp, which also runs
// under the NULL backend.
//
// Vectors come from tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json
// through tests/meshcore/scripts/gen_pipeline_vectors_inc.py; nothing is typed
// in.  Runs on OPENSSL and MBEDTLS.

#include "test_main.h"
#include "meshy/meshcore/meshcore.h"
#include "pipeline_vectors.inc"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using namespace meshy::meshcore;
namespace pv = pipeline_vectors;

struct Buf { std::uint8_t data[300]; std::size_t size = 0; };

Buf hex(const char* h) {
    Buf b;
    const std::size_t hlen = std::strlen(h);
    if (hlen > 2 * sizeof b.data) { std::fprintf(stderr, "hex too long\n"); std::abort(); }
    const Status s = hex_decode(
        const_byte_span{ reinterpret_cast<const std::uint8_t*>(h), hlen },
        byte_span      { b.data, sizeof b.data }, &b.size);
    if (s != Status::Ok) { std::fprintf(stderr, "hex_decode fail: %s\n", h); std::abort(); }
    return b;
}

const pv::FrameVec& frame_vec(const char* label) {
    for (std::size_t i = 0; i < pv::kFrames_count; ++i) {
        if (std::strcmp(pv::kFrames[i].label, label) == 0) return pv::kFrames[i];
    }
    std::fprintf(stderr, "vector %s not in pipeline_vectors.inc\n", label);
    std::abort();
}

Buf pk_of(const char* name) {
    for (std::size_t i = 0; i < pv::kIdentities_count; ++i) {
        if (std::strcmp(pv::kIdentities[i].name, name) == 0) return hex(pv::kIdentities[i].pubkey_hex);
    }
    std::fprintf(stderr, "identity %s not in pipeline_vectors.inc\n", name);
    std::abort();
}

Frame decode_ok(const std::uint8_t* p, std::size_t n) {
    Frame f;
    if (decode_frame(const_byte_span{ p, n }, f) != Status::Ok) {
        std::fprintf(stderr, "decode_frame failed\n");
        std::abort();
    }
    return f;
}

void key_from(const char* scope, std::uint8_t key[16]) {
    MCT_CHECK_STATUS(transport_key_from_name(
        const_byte_span{ reinterpret_cast<const std::uint8_t*>(scope), std::strlen(scope) }, key),
        Status::Ok);
}

}  // namespace

int main() {
    MCT_CHECK_EQ(pv::kTransport_count, std::size_t{1});
    MCT_CHECK_EQ(pv::kFrames_count,    std::size_t{45});

    const pv::TransportVec& tv = pv::kTransport[0];
    const Buf tv_raw = hex(tv.raw_frame_hex);
    const Frame tf = decode_ok(tv_raw.data, tv_raw.size);
    const Buf right_key = hex(tv.transport_key_hex);

    // ---- §10.1 key from scope name, §10.2 code, §6.3 layout ------------
    {
        std::printf("[xport] %s\n", tv.label);
        std::uint8_t key[16];
        key_from(tv.scope_name, key);
        MCT_CHECK_BYTES_EQ(key, 16, right_key.data, right_key.size);

        MCT_CHECK(tf.has_transport_codes);
        MCT_CHECK_EQ(unsigned{tf.transport_code_1}, tv.transport_code_1);
        MCT_CHECK_EQ(unsigned{tf.transport_code_2}, tv.transport_code_2);
        MCT_CHECK_EQ(unsigned{compute_transport_code(right_key.data, tf.payload_type, tf.payload)},
                     tv.transport_code_1);
    }

    // ---- §18 step 6: matches_any_transport_scope -----------------------
    {
        std::uint8_t wrong_key[16];
        key_from("#some-other-region", wrong_key);   // test-chosen scope
        MCT_CHECK(std::memcmp(wrong_key, right_key.data, 16) != 0);

        MCT_CHECK( matches_any_transport_scope(tf, right_key.data, 1));
        MCT_CHECK(!matches_any_transport_scope(tf, wrong_key, 1));
        std::uint8_t two[32];
        std::memcpy(two,      wrong_key,      16);
        std::memcpy(two + 16, right_key.data, 16);
        MCT_CHECK( matches_any_transport_scope(tf, two, 2));
        MCT_CHECK(!matches_any_transport_scope(tf, two, 1));       // only the wrong one
        MCT_CHECK(!matches_any_transport_scope(tf, right_key.data, 0));
        MCT_CHECK(!matches_any_transport_scope(tf, nullptr, 3));

        // The payload is covered: one flipped payload bit, no match.
        Buf flipped = tv_raw;
        flipped.data[flipped.size - 1] ^= 0x01u;
        MCT_CHECK(!matches_any_transport_scope(decode_ok(flipped.data, flipped.size), right_key.data, 1));

        // Unscoped frames are never filtered, even with no keys.
        const Buf af = hex(frame_vec("ack_flood_4byte").raw_frame_hex);
        MCT_CHECK(matches_any_transport_scope(decode_ok(af.data, af.size), nullptr, 0));
        const Buf ad = hex(frame_vec("ack_direct_via_relay_to_alice").raw_frame_hex);
        MCT_CHECK(matches_any_transport_scope(decode_ok(ad.data, ad.size), nullptr, 0));
    }

    // ---- oversize payload: compute_transport_code returns 0x0000 -------
    {
        std::uint8_t big[185];
        for (std::size_t i = 0; i < sizeof big; ++i) big[i] = static_cast<std::uint8_t>(i);
        MCT_CHECK_EQ(unsigned{compute_transport_code(right_key.data, 2, const_byte_span{ big, 185 })}, 0u);
        MCT_CHECK(compute_transport_code(right_key.data, 2, const_byte_span{ big, 184 }) != 0u);

        // A hand-built scoped Frame with that payload matches nothing, in
        // particular not when its transport_code_1 is the 0x0000 the
        // guard returns.
        Frame f = tf;
        f.payload = const_byte_span{ big, 185 };
        f.transport_code_1 = 0x0000;
        MCT_CHECK(!matches_any_transport_scope(f, right_key.data, 1));
        f.transport_code_1 = 0x0001;
        MCT_CHECK(!matches_any_transport_scope(f, right_key.data, 1));
    }

    // ---- §10.2 reserved-value substitution -----------------------------
    //
    // Search, over a counter-derived payload, for an input whose raw
    // HMAC-SHA-256 (computed directly through the backend) begins 00 00,
    // and one whose begins ff ff.  About one input in 65,536 hits each;
    // the search is capped and fails if it finds nothing.  Then
    // compute_transport_code must return 0x0001 and 0xFFFE for them, and
    // for any other input exactly the raw little-endian value.
    {
        const auto* be = detail::current_backend();
        constexpr std::uint8_t kType = 0x02;
        constexpr std::uint32_t kCap = 1u << 21;
        std::uint8_t in[1 + 4];
        in[0] = kType;
        bool found_low = false, found_high = false;
        std::uint8_t low_payload[4] = {}, high_payload[4] = {};
        std::uint32_t tries = 0, plain_checked = 0;
        for (std::uint32_t ctr = 0; ctr < kCap && !(found_low && found_high); ++ctr) {
            ++tries;
            store_le_u32(in + 1, ctr);
            std::uint8_t mac[32];
            be->hmac_sha256(right_key.data, 16, in, sizeof in, mac);
            if (mac[0] == 0x00 && mac[1] == 0x00 && !found_low) {
                found_low = true;
                std::memcpy(low_payload, in + 1, 4);
            } else if (mac[0] == 0xFF && mac[1] == 0xFF && !found_high) {
                found_high = true;
                std::memcpy(high_payload, in + 1, 4);
            } else if (plain_checked < 64) {
                // An ordinary input: the code is the raw first two bytes, LE.
                ++plain_checked;
                const std::uint16_t want = static_cast<std::uint16_t>(mac[0] | (mac[1] << 8));
                MCT_CHECK_EQ(compute_transport_code(right_key.data, kType, const_byte_span{ in + 1, 4 }),
                             want);
            }
        }
        std::printf("[xport] reserved-value search: %u inputs tried\n", tries);
        MCT_CHECK(found_low);
        MCT_CHECK(found_high);
        MCT_CHECK_EQ(plain_checked, 64u);
        if (found_low) {
            MCT_CHECK_EQ(unsigned{compute_transport_code(right_key.data, kType,
                                                        const_byte_span{ low_payload, 4 })}, 0x0001u);
        }
        if (found_high) {
            MCT_CHECK_EQ(unsigned{compute_transport_code(right_key.data, kType,
                                                        const_byte_span{ high_payload, 4 })}, 0xFFFEu);
        }
    }

    // ---- §7: packet hashes of every vector ------------------------------
    for (std::size_t i = 0; i < pv::kFrames_count; ++i) {
        const pv::FrameVec& v = pv::kFrames[i];
        const Buf r = hex(v.raw_frame_hex);
        std::uint8_t h[8];
        MCT_CHECK_STATUS(packet_hash(decode_ok(r.data, r.size), h), Status::Ok);
        const Buf want = hex(v.packet_hash_hex);
        MCT_CHECK_BYTES_EQ(h, 8, want.data, want.size);
    }

    // ---- forwarding keeps the packet hash (non-TRACE) -------------------
    //
    // The packet hash covers payload_type and payload only (§7), so a
    // relay's own forwarded copy, and every later relay's, dedups against
    // the original.  Flood: every flood vector the helper forwards.
    // Direct: the direct vectors with a path.
    {
        const Buf self = pk_of("relay");
        std::size_t checked = 0;
        for (std::size_t i = 0; i < pv::kFrames_count; ++i) {
            const pv::FrameVec& v = pv::kFrames[i];
            Buf r = hex(v.raw_frame_hex);
            const Buf want = hex(v.packet_hash_hex);
            std::size_t len = r.size;
            Status s;
            if (v.route_type <= 1) {
                s = prepare_flood_forward(byte_span{ r.data, sizeof r.data }, &len, self.data);
            } else if (v.payload_type != 0x09 && v.hop_count > 0) {
                s = prepare_direct_forward(byte_span{ r.data, sizeof r.data }, &len);
            } else {
                continue;
            }
            MCT_CHECK_STATUS(s, Status::Ok);
            if (s != Status::Ok) continue;
            ++checked;
            MCT_CHECK(len != r.size);
            std::uint8_t h[8];
            MCT_CHECK_STATUS(packet_hash(decode_ok(r.data, len), h), Status::Ok);
            MCT_CHECK_BYTES_EQ(h, 8, want.data, want.size);
        }
        // 23 flood vectors (no TRACE or RAW_CUSTOM among them) and the 10
        // direct vectors that state a path with a hop in it (pack v1.2.1).
        MCT_CHECK_EQ(checked, std::size_t{33});
    }

    // ---- TRACE: each relay step changes the packet hash (§7 step 3) ----
    //
    // Replay the 1-byte TRACE chain with the pack's SNRs and check each
    // produced frame's packet hash against the pack's, so that a relay
    // which marked the frame at one cursor still forwards it at the next.
    {
        const pv::TraceChain& ch = pv::kTraceChains[0];
        Buf r = hex(ch.origin_raw_frame_hex);
        std::size_t len = r.size;
        PacketHashDedup seen;
        AckCrcDedup     acks;
        std::uint8_t h0[8];
        MCT_CHECK_STATUS(packet_hash(decode_ok(r.data, len), h0), Status::Ok);
        MCT_CHECK(!mark_seen(decode_ok(r.data, len), h0, seen, acks));
        std::size_t matched = 0;
        MCT_CHECK_EQ(ch.snr_count, ch.hop_count);
        for (std::size_t hop = 0; hop < ch.hop_count && hop < ch.snr_count; ++hop) {
            const Buf me = hex(ch.hops[hop].pubkey_hex);
            MCT_CHECK_STATUS(prepare_trace_forward(byte_span{ r.data, sizeof r.data }, &len, me.data,
                                                   static_cast<std::int8_t>(ch.snr_x4[hop])),
                             Status::Ok);
            const Frame g = decode_ok(r.data, len);
            std::uint8_t h[8];
            MCT_CHECK_STATUS(packet_hash(g, h), Status::Ok);
            MCT_CHECK(!already_seen(g, h, seen, acks));
            MCT_CHECK(!mark_seen(g, h, seen, acks));
            for (std::size_t k = 0; k < ch.checkpoint_count; ++k) {
                if (ch.checkpoints[k].hops != hop + 1) continue;
                ++matched;
                const Buf want = hex(frame_vec(ch.checkpoints[k].label).packet_hash_hex);
                MCT_CHECK_BYTES_EQ(h, 8, want.data, want.size);
            }
        }
        MCT_CHECK_EQ(matched, ch.checkpoint_count);
        MCT_CHECK_EQ(seen.size(), ch.hop_count + 1);
    }

    // ---- ACK: two forms, two packet hashes, one dedup key --------------
    {
        const Buf a4 = hex(frame_vec("ack_flood_4byte").raw_frame_hex);
        Buf a5 = a4;
        a5.data[a5.size++] = 0x07;        // 5-byte form: unsynced_count 7 appended
        const Frame f4 = decode_ok(a4.data, a4.size);
        const Frame f5 = decode_ok(a5.data, a5.size);
        std::uint8_t h4[8], h5[8];
        MCT_CHECK_STATUS(packet_hash(f4, h4), Status::Ok);
        MCT_CHECK_STATUS(packet_hash(f5, h5), Status::Ok);
        MCT_CHECK(std::memcmp(h4, h5, 8) != 0);        // a packet-hash ring would miss it

        PacketHashDedup seen;
        AckCrcDedup     acks;
        MCT_CHECK( should_forward_flood(f4, true, h4, seen, acks));
        MCT_CHECK(!mark_seen(f4, h4, seen, acks));
        MCT_CHECK(!should_forward_flood(f5, true, h5, seen, acks));
        MCT_CHECK( mark_seen(f5, h5, seen, acks));
        MCT_CHECK_EQ(seen.size(), std::size_t{0});
        MCT_CHECK_EQ(acks.size(), std::size_t{1});
    }

    return mctest::report();
}
