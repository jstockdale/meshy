// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_wire.cpp
//
// Stage 5: §6 frame envelope + §7 packet hash.  For each of the 29
// synthetic vectors:
//
//   1. Decode raw_frame_hex via decode_frame().
//   2. Assert route_type, payload_type, payload_version, transport
//      codes, and path_length_byte against the JSON ground truth.
//   3. Re-encode the decoded Frame and assert byte-for-byte equality
//      against the original raw_frame_hex.
//   4. Compute packet_hash() and assert it matches packet_hash_hex.
//
// Plus negative-path assertions on header/path-length helpers, and on
// decode_frame's rejection of malformed inputs.
//
// The packet_hash check needs a real SHA-256, so this test is only
// built when the backend is OPENSSL or MBEDTLS (NULL would panic on
// the SHA-256 vtable call).  The structural checks would all work
// under NULL too, but it's not worth a separate test target.

#include "test_main.h"
#include "meshcore/meshcore.h"
#include "synthetic_envelope.inc"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using meshcore_lite::byte_span;
using meshcore_lite::const_byte_span;
using meshcore_lite::Status;

struct Buf { std::uint8_t data[256]; std::size_t size = 0; };

Buf hex(const char* h) {
    Buf b;
    const std::size_t hlen = std::strlen(h);
    if (hlen > 2 * sizeof b.data) {
        std::fprintf(stderr, "hex string too long: %zu chars\n", hlen);
        std::abort();
    }
    Status s = meshcore_lite::hex_decode(
        const_byte_span{ reinterpret_cast<const std::uint8_t*>(h), hlen },
        byte_span      { b.data, sizeof b.data },
        &b.size);
    if (s != Status::Ok) {
        std::fprintf(stderr, "hex_decode failed for: %s\n", h);
        std::abort();
    }
    return b;
}

}  // namespace

int main() {
    using meshcore_lite::Frame;
    using meshcore_lite::decode_frame;
    using meshcore_lite::encode_frame;
    using meshcore_lite::packet_hash;
    using meshcore_lite::PayloadType;
    using meshcore_lite::RouteType;
    using meshcore_lite::pack_header;
    using meshcore_lite::pack_path_length_byte;
    using meshcore_lite::header_route_type;
    using meshcore_lite::header_payload_type;
    using meshcore_lite::header_payload_version;
    using meshcore_lite::hop_count_from_path_byte;
    using meshcore_lite::size_code_from_path_byte;
    using meshcore_lite::hash_size_for_code;
    using meshcore_lite::is_flood;
    using meshcore_lite::is_direct;
    using meshcore_lite::has_transport_codes;

    // ---- header byte helpers -----------------------------------------------
    {
        // Round-trip the 4 × 16 × 4 = 256 valid header tuples.
        for (int rt = 0; rt < 4; ++rt) {
            for (int pt = 0; pt < 16; ++pt) {
                const std::uint8_t b = pack_header(
                    static_cast<std::uint8_t>(rt),
                    static_cast<std::uint8_t>(pt),
                    0u);
                MCT_CHECK_EQ(static_cast<int>(header_route_type(b)),      rt);
                MCT_CHECK_EQ(static_cast<int>(header_payload_type(b)),    pt);
                MCT_CHECK_EQ(static_cast<int>(header_payload_version(b)), 0);
            }
        }
        // Worked example from spec §6.1: route=2, payload=8 (PATH),
        // version=0 -> 0b00_1000_10 = 0x22.
        MCT_CHECK_EQ(static_cast<int>(pack_header(2, 8, 0)), 0x22);
    }

    // ---- route_type predicates --------------------------------------------
    {
        MCT_CHECK( is_flood (RouteType::TransportFlood));
        MCT_CHECK( is_flood (RouteType::Flood));
        MCT_CHECK(!is_flood (RouteType::Direct));
        MCT_CHECK(!is_flood (RouteType::TransportDirect));

        MCT_CHECK(!is_direct(RouteType::TransportFlood));
        MCT_CHECK(!is_direct(RouteType::Flood));
        MCT_CHECK( is_direct(RouteType::Direct));
        MCT_CHECK( is_direct(RouteType::TransportDirect));

        MCT_CHECK( has_transport_codes(RouteType::TransportFlood));
        MCT_CHECK(!has_transport_codes(RouteType::Flood));
        MCT_CHECK(!has_transport_codes(RouteType::Direct));
        MCT_CHECK( has_transport_codes(RouteType::TransportDirect));
    }

    // ---- path-length byte helpers -----------------------------------------
    {
        // size code 0 -> 1-byte hashes
        const std::uint8_t b1 = pack_path_length_byte(5, 0);
        MCT_CHECK_EQ(static_cast<int>(b1), 0x05);
        MCT_CHECK_EQ(static_cast<int>(hop_count_from_path_byte(b1)), 5);
        MCT_CHECK_EQ(static_cast<int>(size_code_from_path_byte(b1)), 0);
        MCT_CHECK_EQ(static_cast<int>(hash_size_for_code(0)), 1);

        // size code 1 -> 2-byte hashes
        const std::uint8_t b2 = pack_path_length_byte(3, 1);
        MCT_CHECK_EQ(static_cast<int>(b2), 0x43);
        MCT_CHECK_EQ(static_cast<int>(hop_count_from_path_byte(b2)), 3);
        MCT_CHECK_EQ(static_cast<int>(size_code_from_path_byte(b2)), 1);
        MCT_CHECK_EQ(static_cast<int>(hash_size_for_code(1)), 2);

        // size code 2 -> 3-byte hashes
        MCT_CHECK_EQ(static_cast<int>(hash_size_for_code(2)), 3);

        // size code 3 -> reserved (0)
        MCT_CHECK_EQ(static_cast<int>(hash_size_for_code(3)), 0);

        // hop_count is 6 bits -> 63 max, stored unaltered
        const std::uint8_t bmax = pack_path_length_byte(63, 0);
        MCT_CHECK_EQ(static_cast<int>(bmax), 0x3F);
        MCT_CHECK_EQ(static_cast<int>(hop_count_from_path_byte(bmax)), 63);
    }

    // ---- §9 path manipulation ---------------------------------------------
    {
        using meshcore_lite::path_append;
        using meshcore_lite::path_pop_first;
        using meshcore_lite::path_match_first;

        // ---- match_first ---------------------------------------------------
        {
            // 1-byte hashes, hop_count=2
            std::uint8_t plb = pack_path_length_byte(2, 0);
            const std::uint8_t path[2] = { 0x68, 0xe7 };  // relay, alice
            const std::uint8_t pk_relay[32] = { 0x68 };
            const std::uint8_t pk_alice[32] = { 0xe7 };
            const std::uint8_t pk_bob  [32] = { 0x7d };

            MCT_CHECK( path_match_first(path, plb, pk_relay));
            MCT_CHECK(!path_match_first(path, plb, pk_alice));   // matches second, not first
            MCT_CHECK(!path_match_first(path, plb, pk_bob));

            // Empty path -> never matches.
            std::uint8_t plb_empty = pack_path_length_byte(0, 0);
            MCT_CHECK(!path_match_first(path, plb_empty, pk_relay));

            // Reserved size code -> never matches (returns false).
            std::uint8_t plb_reserved = pack_path_length_byte(1, 3);
            MCT_CHECK(!path_match_first(path, plb_reserved, pk_relay));

            // 2-byte hashes -> compare first 2 bytes.
            std::uint8_t plb_2b = pack_path_length_byte(1, 1);
            const std::uint8_t path_2b[2] = { 0x68, 0x46 };
            const std::uint8_t pk_relay_full[32] = { 0x68, 0x46, 0x0e, 0xbe };
            MCT_CHECK( path_match_first(path_2b, plb_2b, pk_relay_full));

            // Wrong second byte fails 2-byte match.
            const std::uint8_t pk_relay_wrong[32] = { 0x68, 0xff };
            MCT_CHECK(!path_match_first(path_2b, plb_2b, pk_relay_wrong));
        }

        // ---- append --------------------------------------------------------
        {
            // Start empty, append two relays at 1-byte size.
            std::uint8_t buf[64] = {};
            std::uint8_t plb = 0x00;     // hop=0, size=0 (1-byte hashes)
            const std::uint8_t pk1[32] = { 0x68 };
            const std::uint8_t pk2[32] = { 0xe7 };

            MCT_CHECK(path_append(buf, sizeof buf, plb, pk1) == Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(plb), 0x01);
            MCT_CHECK_EQ(static_cast<int>(buf[0]), 0x68);

            MCT_CHECK(path_append(buf, sizeof buf, plb, pk2) == Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(plb), 0x02);
            MCT_CHECK_EQ(static_cast<int>(buf[1]), 0xe7);

            // 2-byte hashes: relay's pubkey starts 0x68 0x46, bob's 0x7d 0x59.
            std::uint8_t buf2[64] = {};
            std::uint8_t plb2 = pack_path_length_byte(0, 1);   // size_code=1
            const std::uint8_t pk_relay[32] = { 0x68, 0x46, 0x0e, 0xbe };
            const std::uint8_t pk_bob  [32] = { 0x7d, 0x59, 0xc5, 0x62 };
            MCT_CHECK(path_append(buf2, sizeof buf2, plb2, pk_relay) == Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(buf2[0]), 0x68);
            MCT_CHECK_EQ(static_cast<int>(buf2[1]), 0x46);
            MCT_CHECK(path_append(buf2, sizeof buf2, plb2, pk_bob) == Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(buf2[2]), 0x7d);
            MCT_CHECK_EQ(static_cast<int>(buf2[3]), 0x59);

            // Boundary: hop_count=63 -> any further append yields HopCountOverflow.
            std::uint8_t plb_full = pack_path_length_byte(63, 0);  // size 1, 63 hops
            std::uint8_t buf_full[64] = {};
            MCT_CHECK(path_append(buf_full, sizeof buf_full, plb_full, pk1)
                      == Status::HopCountOverflow);

            // Boundary: 32 hops × 2 bytes = 64 bytes; one more would be 66 -> PathTooLong.
            std::uint8_t plb_64 = pack_path_length_byte(32, 1);
            std::uint8_t buf_64[64] = {};
            MCT_CHECK(path_append(buf_64, sizeof buf_64, plb_64, pk1)
                      == Status::PathTooLong);

            // Reserved size code -> ReservedSizeCode.
            std::uint8_t plb_reserved = pack_path_length_byte(0, 3);
            std::uint8_t buf_r[64] = {};
            MCT_CHECK(path_append(buf_r, sizeof buf_r, plb_reserved, pk1)
                      == Status::ReservedSizeCode);
        }

        // ---- pop_first -----------------------------------------------------
        {
            std::uint8_t buf[64];
            buf[0] = 0x68;
            buf[1] = 0xe7;
            buf[2] = 0xca;
            std::uint8_t plb = pack_path_length_byte(3, 0);

            // Pop -> 2 hops left, head=0xe7
            MCT_CHECK(path_pop_first(buf, plb) == Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(plb), 0x02);
            MCT_CHECK_EQ(static_cast<int>(buf[0]), 0xe7);
            MCT_CHECK_EQ(static_cast<int>(buf[1]), 0xca);

            // Pop -> 1 hop, head=0xca
            MCT_CHECK(path_pop_first(buf, plb) == Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(plb), 0x01);
            MCT_CHECK_EQ(static_cast<int>(buf[0]), 0xca);

            // Pop -> 0 hops
            MCT_CHECK(path_pop_first(buf, plb) == Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(plb), 0x00);

            // Pop on empty path -> MalformedFrame
            MCT_CHECK(path_pop_first(buf, plb) == Status::MalformedFrame);
        }

        // ---- append/pop round-trip preserves path -------------------------
        {
            std::uint8_t buf1[64] = {};
            std::uint8_t plb = 0x00;
            const std::uint8_t pk_a[32] = { 0xaa };
            const std::uint8_t pk_b[32] = { 0xbb };
            const std::uint8_t pk_c[32] = { 0xcc };

            MCT_CHECK(path_append(buf1, sizeof buf1, plb, pk_a) == Status::Ok);
            MCT_CHECK(path_append(buf1, sizeof buf1, plb, pk_b) == Status::Ok);
            MCT_CHECK(path_append(buf1, sizeof buf1, plb, pk_c) == Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(plb), 0x03);

            // pop the head three times; we should consume aa, then bb, then cc.
            MCT_CHECK(path_match_first(buf1, plb, pk_a));
            MCT_CHECK(path_pop_first(buf1, plb) == Status::Ok);
            MCT_CHECK(path_match_first(buf1, plb, pk_b));
            MCT_CHECK(path_pop_first(buf1, plb) == Status::Ok);
            MCT_CHECK(path_match_first(buf1, plb, pk_c));
            MCT_CHECK(path_pop_first(buf1, plb) == Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(plb), 0x00);
        }
    }

    // ---- decode_frame negative paths --------------------------------------
    {
        // Truncated: too short (less than header + path-length byte).
        std::uint8_t one_byte[1] = { 0x00 };
        Frame f;
        Status s = decode_frame(const_byte_span{ one_byte, 1 }, f);
        MCT_CHECK(s == Status::BufferTooSmall);

        // Unsupported version.
        std::uint8_t bad_ver[2] = { 0x40 /* version=1 */, 0x00 };
        s = decode_frame(const_byte_span{ bad_ver, 2 }, f);
        MCT_CHECK(s == Status::UnsupportedVersion);

        // Reserved size code on a non-TRACE frame.
        // header: route=1 (Flood), payload=2 (TxtMsg), version=0 -> 0x09
        // path-length byte: size_code=3 (reserved), hop=0 -> 0xC0
        std::uint8_t bad_size[2] = { 0x09, 0xC0 };
        s = decode_frame(const_byte_span{ bad_size, 2 }, f);
        MCT_CHECK(s == Status::ReservedSizeCode);

        // Path field length exceeds 64.  hop=63, size=2 -> 63*3 = 189.
        // header: route=1, payload=2 -> 0x09
        // path-length byte: size_code=2, hop=63 -> 0xBF
        // (Need 1 + 1 + 189 = 191 bytes for the path; we'll build a buffer
        //  of exactly 2 header bytes; decoder should reject before even
        //  trying to read the path).
        // Actually decode walks: header(ok) -> plb(ok) -> compute path_bytes
        // -> 189 > 64 -> PathTooLong before checking the buffer.
        std::uint8_t too_long_path[2] = { 0x09, 0xBF };
        s = decode_frame(const_byte_span{ too_long_path, 2 }, f);
        MCT_CHECK(s == Status::PathTooLong);

        // Frame longer than radio MTU (kMaxFrameSize = 255).
        std::uint8_t huge[256] = {};
        s = decode_frame(const_byte_span{ huge, sizeof huge }, f);
        MCT_CHECK(s == Status::MalformedFrame);
    }

    // ---- synthetic vectors: decode + envelope check + round-trip + hash ---
    for (std::size_t i = 0; i < synthetic_envelope::kEnvelopeVecs_count; ++i) {
        const auto& v = synthetic_envelope::kEnvelopeVecs[i];
        std::printf("[wire]  %s\n", v.label);

        // Decode raw frame.
        Buf raw = hex(v.raw_frame_hex);
        MCT_CHECK_EQ(raw.size, v.frame_len);

        Frame f;
        const Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);

        // Envelope assertions.
        MCT_CHECK_EQ(static_cast<int>(f.route_type),      static_cast<int>(v.route_type));
        MCT_CHECK_EQ(static_cast<int>(f.payload_type),    static_cast<int>(v.payload_type));
        MCT_CHECK_EQ(static_cast<int>(f.payload_version), static_cast<int>(v.payload_version));

        if (v.has_transport_codes) {
            MCT_CHECK(f.has_transport_codes);
            MCT_CHECK_EQ(static_cast<int>(f.transport_code_1), static_cast<int>(v.transport_code_1));
            MCT_CHECK_EQ(static_cast<int>(f.transport_code_2), static_cast<int>(v.transport_code_2));
        } else {
            MCT_CHECK(!f.has_transport_codes);
        }

        if (v.has_path_length_byte) {
            MCT_CHECK_EQ(static_cast<int>(f.path_length_byte),
                         static_cast<int>(v.path_length_byte));
        }

        // Path + payload spans must point inside the input buffer.
        MCT_CHECK(f.path.data    >= raw.data && f.path.data    <= raw.data + raw.size);
        MCT_CHECK(f.payload.data >= raw.data && f.payload.data <= raw.data + raw.size);
        MCT_CHECK(f.path.data + f.path.size <= raw.data + raw.size);
        MCT_CHECK(f.payload.data + f.payload.size <= raw.data + raw.size);

        // Re-encode and confirm byte-for-byte equality with the raw input.
        std::uint8_t out[256];
        std::size_t  out_len = 0;
        const Status es = encode_frame(f, byte_span{ out, sizeof out }, &out_len);
        MCT_CHECK(es == Status::Ok);
        MCT_CHECK_EQ(out_len, raw.size);
        MCT_CHECK_BYTES_EQ(out, out_len, raw.data, raw.size);

        // Packet hash.
        if (std::strlen(v.packet_hash_hex) > 0) {
            std::uint8_t got_hash[8];
            packet_hash(f, got_hash);
            Buf exp_hash = hex(v.packet_hash_hex);
            MCT_CHECK_EQ(exp_hash.size, std::size_t{8});
            MCT_CHECK_BYTES_EQ(got_hash, 8, exp_hash.data, 8);
        }
    }

    return mctest::report();
}
