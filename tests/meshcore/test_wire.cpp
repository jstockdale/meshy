// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_wire.cpp
//
// §6 frame envelope, §7 packet hash and §9 path helpers.
//
// Part 1, JSON-described frames.  For each of the 45 vectors in
// meshcore_lite_synthetic_vectors.json, and the one full_frame_on_wire
// in meshcore_lite_keepalive_vectors.json (through
// tests/meshcore/scripts/gen_synthetic_envelope_inc.py; no hex typed here):
//
//   1. decode raw_frame_hex with decode_frame();
//   2. assert every envelope field the JSON states for that frame:
//      route/payload type, payload_version, transport codes (present or
//      absent, both values, the _hex spelling, and the scope-name ->
//      key -> code derivation), the raw path-length byte, the path
//      bytes, hop_count, hash_size and payload_len;
//   3. re-encode and compare byte for byte with the input;
//   4. compute packet_hash() and compare with packet_hash_hex.
//
// The number of vectors, and the number stating each field, are pinned
// so that a generator that silently drops a field or a vector fails
// here instead of passing on an empty loop.
//
// Part 2, hand-built micro-vectors for what the packs do not cover:
// encode_frame's validation (one case per rejection in its header
// comment), packet_hash's refusals, decode boundaries (payload 184/185,
// path at and over 64 for each size code and for TRACE, the 0xFF
// sentinel header, truncation, the 254-byte largest frame), encode ->
// decode identity at each boundary, decode_frame fully overwriting a
// reused Frame, and the path helpers' bounds and null handling.  Each
// micro-vector is built from the §6 layout in the code next to it.
//
// The packet_hash and transport-code checks need SHA-256 / HMAC, so the
// test is only built for OPENSSL and MBEDTLS.

#include "test_main.h"
#include "meshy/meshcore/meshcore.h"
#include "synthetic_envelope.inc"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>

namespace {

using meshy::meshcore::byte_span;
using meshy::meshcore::const_byte_span;
using meshy::meshcore::Frame;
using meshy::meshcore::Status;

struct Buf { std::uint8_t data[256]; std::size_t size = 0; };

Buf hex(const char* h) {
    Buf b;
    const std::size_t hlen = std::strlen(h);
    if (hlen > 2 * sizeof b.data) {
        std::fprintf(stderr, "hex string too long: %zu chars\n", hlen);
        std::abort();
    }
    Status s = meshy::meshcore::hex_decode(
        const_byte_span{ reinterpret_cast<const std::uint8_t*>(h), hlen },
        byte_span      { b.data, sizeof b.data },
        &b.size);
    if (s != Status::Ok) {
        std::fprintf(stderr, "hex_decode failed for: %s\n", h);
        std::abort();
    }
    return b;
}

// Byte-span equality that never hands memcmp a null pointer.
bool same_bytes(const_byte_span a, const_byte_span b) {
    if (a.size != b.size) return false;
    if (a.size == 0) return true;
    return std::memcmp(a.data, b.data, a.size) == 0;
}

bool same_frame(const Frame& a, const Frame& b) {
    return a.route_type          == b.route_type
        && a.payload_type        == b.payload_type
        && a.payload_version     == b.payload_version
        && a.has_transport_codes == b.has_transport_codes
        && a.transport_code_1    == b.transport_code_1
        && a.transport_code_2    == b.transport_code_2
        && a.path_length_byte    == b.path_length_byte
        && same_bytes(a.path,    b.path)
        && same_bytes(a.payload, b.payload);
}

// A frame assembled byte by byte, following the §6 layout.
struct Wire {
    std::uint8_t data[300];
    std::size_t  size = 0;
    Wire& put(std::uint8_t b) { data[size++] = b; return *this; }
    Wire& fill(std::uint8_t b, std::size_t n) {
        for (std::size_t i = 0; i < n; ++i) data[size++] = static_cast<std::uint8_t>(b + i);
        return *this;
    }
    const_byte_span span() const { return const_byte_span{ data, size }; }
};

// Hand-build a Frame, encode it, decode the bytes, and check the decoded
// Frame equals the original field for field and that the encoded length
// is the §6 sum of its parts.
void check_encode_decode_identity(const char* what, const Frame& in) {
    std::printf("[ident] %s\n", what);
    std::uint8_t out[256];
    std::size_t  n = 0;
    MCT_CHECK_STATUS(meshy::meshcore::encode_frame(in, byte_span{ out, sizeof out }, &n),
                     Status::Ok);
    const bool tc = meshy::meshcore::has_transport_codes(
        static_cast<meshy::meshcore::RouteType>(in.route_type));
    MCT_CHECK_EQ(n, std::size_t{1} + (tc ? 4u : 0u) + 1u + in.path.size + in.payload.size);
    Frame back;
    MCT_CHECK_STATUS(meshy::meshcore::decode_frame(const_byte_span{ out, n }, back), Status::Ok);
    {
        // The braced call form.  The overload for a tagged frame (radio.h)
        // must not make it ambiguous: it has always meant the span.
        Frame braced;
        MCT_CHECK_STATUS(meshy::meshcore::decode_frame({ out, n }, braced), Status::Ok);
        MCT_CHECK_EQ(braced.payload.size, back.payload.size);
    }
    Frame want = in;
    want.has_transport_codes = tc;   // an output of decode_frame
    if (!tc) { want.transport_code_1 = 0; want.transport_code_2 = 0; }
    MCT_CHECK(same_frame(back, want));
}

// Decode `w`, expect Ok, and check that re-encoding reproduces it.
void check_decode_roundtrip(const char* what, const Wire& w) {
    std::printf("[bound] %s (%zu bytes)\n", what, w.size);
    Frame f;
    MCT_CHECK_STATUS(meshy::meshcore::decode_frame(w.span(), f), Status::Ok);
    std::uint8_t out[256];
    std::size_t  n = 0;
    MCT_CHECK_STATUS(meshy::meshcore::encode_frame(f, byte_span{ out, sizeof out }, &n),
                     Status::Ok);
    MCT_CHECK_BYTES_EQ(out, n, w.data, w.size);
    check_encode_decode_identity(what, f);
}

// How many frames stated each field; compared with the pack's counts.
struct Counts {
    std::size_t frames = 0, route_type = 0, payload_type = 0, pv = 0;
    std::size_t tc_absent = 0, tc_present = 0, tc1_hex = 0, scope = 0;
    std::size_t plb = 0, path = 0, hop = 0, hash = 0, plen = 0, hash_ok = 0;
};

// Decode one JSON-described frame and assert every envelope field the
// JSON states for it (see the file comment).
void check_vector(const synthetic_envelope::Vec& v, Counts& c) {
    using namespace meshy::meshcore;
    std::printf("[wire]  %s\n", v.label);
    ++c.frames;

    Buf raw = hex(v.raw_frame_hex);
    MCT_CHECK_EQ(raw.size, v.frame_len);

    Frame f;
    const Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
    MCT_CHECK_STATUS(s, Status::Ok);
    if (s != Status::Ok) return;

    // Header: route and payload type from the JSON; when both are
    // stated, the header byte they pack to is the first byte on the wire.
    if (v.has_route_type) {
        ++c.route_type;
        MCT_CHECK_EQ(static_cast<int>(f.route_type), static_cast<int>(v.route_type));
    }
    if (v.has_payload_type) {
        ++c.payload_type;
        MCT_CHECK_EQ(static_cast<int>(f.payload_type), static_cast<int>(v.payload_type));
    }
    if (v.has_route_type && v.has_payload_type) {
        MCT_CHECK_EQ(static_cast<int>(raw.data[0]),
                     static_cast<int>(pack_header(v.route_type, v.payload_type, 0)));
    }
    MCT_CHECK_EQ(static_cast<int>(f.payload_version), 0);
    if (v.has_payload_version) {
        ++c.pv;
        MCT_CHECK_EQ(static_cast<int>(f.payload_version), static_cast<int>(v.payload_version));
    }

    // Transport codes.
    if (v.tc == synthetic_envelope::Tc::Absent) {
        ++c.tc_absent;
        MCT_CHECK(!f.has_transport_codes);
    } else if (v.tc == synthetic_envelope::Tc::Present) {
        ++c.tc_present;
        MCT_CHECK(f.has_transport_codes);
        MCT_CHECK_EQ(static_cast<int>(f.transport_code_1), static_cast<int>(v.transport_code_1));
        MCT_CHECK_EQ(static_cast<int>(f.transport_code_2), static_cast<int>(v.transport_code_2));
        if (v.has_transport_code_1_hex) {
            ++c.tc1_hex;
            MCT_CHECK_EQ(static_cast<int>(f.transport_code_1),
                         static_cast<int>(v.transport_code_1_hex));
        }
        if (v.scope_name != nullptr) {
            // §10.1 key from the scope name, §10.2 code from the key
            // and this frame's payload.
            ++c.scope;
            const Buf want_key = hex(v.transport_key_hex);
            MCT_CHECK_EQ(want_key.size, meshy::meshcore::kTransportKeySize);
            std::uint8_t key[meshy::meshcore::kTransportKeySize];
            MCT_CHECK_STATUS(meshy::meshcore::transport_key_from_name(
                const_byte_span{ reinterpret_cast<const std::uint8_t*>(v.scope_name),
                                 std::strlen(v.scope_name) },
                key), Status::Ok);
            MCT_CHECK_BYTES_EQ(key, sizeof key, want_key.data, want_key.size);
            MCT_CHECK_EQ(static_cast<int>(meshy::meshcore::compute_transport_code(
                             want_key.data, f.payload_type, f.payload)),
                         static_cast<int>(v.transport_code_1));
        }
    }

    // Path-length byte, path bytes, hop count, hash size.
    if (v.has_path_length_byte) {
        ++c.plb;
        MCT_CHECK_EQ(static_cast<int>(f.path_length_byte), static_cast<int>(v.path_length_byte));
    }
    if (v.has_path) {
        ++c.path;
        const Buf want = hex(v.path_hex);
        MCT_CHECK_EQ(f.path.size, want.size);
        MCT_CHECK(same_bytes(f.path, const_byte_span{ want.data, want.size }));
    }
    if (v.has_hop_count) {
        ++c.hop;
        MCT_CHECK_EQ(static_cast<int>(hop_count_from_path_byte(f.path_length_byte)),
                     static_cast<int>(v.hop_count));
    }
    if (v.has_hash_size) {
        ++c.hash;
        MCT_CHECK_EQ(static_cast<int>(hash_size_for_code(size_code_from_path_byte(f.path_length_byte))),
                     static_cast<int>(v.hash_size));
    }
    if (v.has_hop_count && v.has_hash_size) {
        MCT_CHECK_EQ(f.path.size, static_cast<std::size_t>(v.hop_count) *
                                  static_cast<std::size_t>(v.hash_size));
    }
    if (v.has_payload_len) {
        ++c.plen;
        MCT_CHECK_EQ(f.payload.size, v.payload_len);
    }

    // Path + payload spans lie inside the input, in order, and with
    // the header, codes and path-length byte account for every byte.
    MCT_CHECK(f.path.data    >= raw.data && f.path.data    <= raw.data + raw.size);
    MCT_CHECK(f.payload.data >= raw.data && f.payload.data <= raw.data + raw.size);
    MCT_CHECK(f.path.data + f.path.size == f.payload.data);
    MCT_CHECK(f.payload.data + f.payload.size == raw.data + raw.size);
    MCT_CHECK_EQ((f.has_transport_codes ? 6u : 2u) + f.path.size + f.payload.size, raw.size);

    // Re-encode and confirm byte-for-byte equality with the raw input.
    std::uint8_t out[256];
    std::size_t  out_len = 0;
    MCT_CHECK_STATUS(encode_frame(f, byte_span{ out, sizeof out }, &out_len), Status::Ok);
    MCT_CHECK_BYTES_EQ(out, out_len, raw.data, raw.size);

    // Packet hash: every vector states one.
    std::uint8_t got_hash[8];
    MCT_CHECK_STATUS(packet_hash(f, got_hash), Status::Ok);
    Buf exp_hash = hex(v.packet_hash_hex);
    MCT_CHECK_EQ(exp_hash.size, std::size_t{8});
    MCT_CHECK_BYTES_EQ(got_hash, 8, exp_hash.data, exp_hash.size);
    ++c.hash_ok;
}

}  // namespace

int main() {
    using meshy::meshcore::decode_frame;
    using meshy::meshcore::encode_frame;
    using meshy::meshcore::packet_hash;
    using meshy::meshcore::PayloadType;
    using meshy::meshcore::RouteType;
    using meshy::meshcore::pack_header;
    using meshy::meshcore::pack_path_length_byte;
    using meshy::meshcore::header_route_type;
    using meshy::meshcore::header_payload_type;
    using meshy::meshcore::header_payload_version;
    using meshy::meshcore::hop_count_from_path_byte;
    using meshy::meshcore::size_code_from_path_byte;
    using meshy::meshcore::hash_size_for_code;
    using meshy::meshcore::is_flood;
    using meshy::meshcore::is_direct;
    using meshy::meshcore::has_transport_codes;
    using meshy::meshcore::kMaxPath;
    using meshy::meshcore::kMaxPacketPayload;
    using meshy::meshcore::kMaxFrameSize;

    const std::uint8_t kTrace = static_cast<std::uint8_t>(PayloadType::Trace);
    const std::uint8_t kTxt   = static_cast<std::uint8_t>(PayloadType::TxtMsg);

    // ---- header byte helpers -----------------------------------------------
    {
        // Round-trip the 4 × 16 route/payload combinations at version 0.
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
        // The 0xFF sentinel (§6.1, R3.Q5) decomposes to version 3.
        MCT_CHECK_EQ(static_cast<int>(header_payload_version(0xFF)), 3);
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
        using meshy::meshcore::path_append;
        using meshy::meshcore::path_pop_first;
        using meshy::meshcore::path_match_first;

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

            // 3-byte hashes: the third byte decides.
            const std::uint8_t path_3b[3] = { 0x68, 0x46, 0x0e };
            const std::uint8_t pk_3b_wrong[32] = { 0x68, 0x46, 0x0f };
            MCT_CHECK( path_match_first(path_3b, pack_path_length_byte(1, 2), pk_relay_full));
            MCT_CHECK(!path_match_first(path_3b, pack_path_length_byte(1, 2), pk_3b_wrong));

            // A path-length byte decode_frame would refuse never matches,
            // even when the first entry would: 22 hops × 3 = 66 > 64,
            // 33 hops × 2 = 66 > 64.
            std::uint8_t big[kMaxPath];
            std::memcpy(big, pk_relay_full, 3);
            MCT_CHECK( path_match_first(big, pack_path_length_byte(21, 2), pk_relay_full));
            MCT_CHECK(!path_match_first(big, pack_path_length_byte(22, 2), pk_relay_full));
            MCT_CHECK( path_match_first(big, pack_path_length_byte(32, 1), pk_relay_full));
            MCT_CHECK(!path_match_first(big, pack_path_length_byte(33, 1), pk_relay_full));

            // Null pointers: false, nothing read.
            MCT_CHECK(!path_match_first(nullptr, plb, pk_relay));
            MCT_CHECK(!path_match_first(path, plb, nullptr));
        }

        // ---- append --------------------------------------------------------
        {
            // Start empty, append two relays at 1-byte size.
            std::uint8_t buf[64] = {};
            std::uint8_t plb = 0x00;     // hop=0, size=0 (1-byte hashes)
            const std::uint8_t pk1[32] = { 0x68 };
            const std::uint8_t pk2[32] = { 0xe7 };

            MCT_CHECK_STATUS(path_append(buf, sizeof buf, plb, pk1), Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(plb), 0x01);
            MCT_CHECK_EQ(static_cast<int>(buf[0]), 0x68);

            MCT_CHECK_STATUS(path_append(buf, sizeof buf, plb, pk2), Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(plb), 0x02);
            MCT_CHECK_EQ(static_cast<int>(buf[1]), 0xe7);

            // 2-byte hashes: relay's pubkey starts 0x68 0x46, bob's 0x7d 0x59.
            std::uint8_t buf2[64] = {};
            std::uint8_t plb2 = pack_path_length_byte(0, 1);   // size_code=1
            const std::uint8_t pk_relay[32] = { 0x68, 0x46, 0x0e, 0xbe };
            const std::uint8_t pk_bob  [32] = { 0x7d, 0x59, 0xc5, 0x62 };
            MCT_CHECK_STATUS(path_append(buf2, sizeof buf2, plb2, pk_relay), Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(buf2[0]), 0x68);
            MCT_CHECK_EQ(static_cast<int>(buf2[1]), 0x46);
            MCT_CHECK_STATUS(path_append(buf2, sizeof buf2, plb2, pk_bob), Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(buf2[2]), 0x7d);
            MCT_CHECK_EQ(static_cast<int>(buf2[3]), 0x59);
            MCT_CHECK_EQ(static_cast<int>(plb2), 0x42);

            // 3-byte hashes write exactly three bytes after the old path.
            std::uint8_t buf3[64];
            std::memset(buf3, 0xEE, sizeof buf3);
            std::uint8_t plb3 = pack_path_length_byte(1, 2);
            MCT_CHECK_STATUS(path_append(buf3, sizeof buf3, plb3, pk_relay), Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(plb3), 0x82);
            MCT_CHECK_EQ(static_cast<int>(buf3[0]), 0xEE);   // old hop untouched
            MCT_CHECK_EQ(static_cast<int>(buf3[3]), 0x68);
            MCT_CHECK_EQ(static_cast<int>(buf3[5]), 0x0e);
            MCT_CHECK_EQ(static_cast<int>(buf3[6]), 0xEE);   // nothing past the new hop

            // Exactly 64 bytes is allowed: 31 × 2 -> 32 × 2.
            std::uint8_t buf64[64] = {};
            std::uint8_t plb_31 = pack_path_length_byte(31, 1);
            MCT_CHECK_STATUS(path_append(buf64, sizeof buf64, plb_31, pk_relay), Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(plb_31), static_cast<int>(pack_path_length_byte(32, 1)));
            MCT_CHECK_EQ(static_cast<int>(buf64[62]), 0x68);
            MCT_CHECK_EQ(static_cast<int>(buf64[63]), 0x46);

            // Every refusal leaves the buffer and the byte unchanged.
            struct Refusal { const char* what; std::uint8_t plb; std::size_t cap; Status want; };
            const Refusal refusals[] = {
                { "63 hops: 6-bit field full",      pack_path_length_byte(63, 0), 64, Status::HopCountOverflow },
                { "32 x 2 = 64: one more is 66",    pack_path_length_byte(32, 1), 64, Status::PathTooLong },
                { "21 x 3 = 63: one more is 66",    pack_path_length_byte(21, 2), 64, Status::PathTooLong },
                { "reserved size code",             pack_path_length_byte(0, 3),  64, Status::ReservedSizeCode },
                { "capacity 2, need 3",             pack_path_length_byte(2, 0),  2,  Status::BufferTooSmall },
                { "capacity 0",                     pack_path_length_byte(0, 0),  0,  Status::BufferTooSmall },
            };
            for (const Refusal& r : refusals) {
                std::printf("[append!] %s\n", r.what);
                std::uint8_t b[64];
                std::memset(b, 0xEE, sizeof b);
                std::uint8_t p = r.plb;
                MCT_CHECK_STATUS(path_append(b, r.cap, p, pk1), r.want);
                MCT_CHECK_EQ(static_cast<int>(p), static_cast<int>(r.plb));
                bool untouched = true;
                for (std::uint8_t x : b) untouched = untouched && x == 0xEE;
                MCT_CHECK(untouched);
            }

            // Null pointers.
            std::uint8_t p = 0x00;
            MCT_CHECK_STATUS(path_append(nullptr, 64, p, pk1), Status::InvalidArgument);
            MCT_CHECK_STATUS(path_append(buf, sizeof buf, p, nullptr), Status::InvalidArgument);
            MCT_CHECK_EQ(static_cast<int>(p), 0x00);
        }

        // ---- pop_first -----------------------------------------------------
        {
            std::uint8_t buf[64];
            buf[0] = 0x68;
            buf[1] = 0xe7;
            buf[2] = 0xca;
            std::uint8_t plb = pack_path_length_byte(3, 0);

            // Pop -> 2 hops left, head=0xe7
            MCT_CHECK_STATUS(path_pop_first(buf, plb), Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(plb), 0x02);
            MCT_CHECK_EQ(static_cast<int>(buf[0]), 0xe7);
            MCT_CHECK_EQ(static_cast<int>(buf[1]), 0xca);

            // Pop -> 1 hop, head=0xca
            MCT_CHECK_STATUS(path_pop_first(buf, plb), Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(plb), 0x01);
            MCT_CHECK_EQ(static_cast<int>(buf[0]), 0xca);

            // Pop -> 0 hops
            MCT_CHECK_STATUS(path_pop_first(buf, plb), Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(plb), 0x00);

            // Pop on empty path -> MalformedFrame
            MCT_CHECK_STATUS(path_pop_first(buf, plb), Status::MalformedFrame);

            // Largest legal paths pop cleanly: 32 × 2 = 64 and 21 × 3 = 63.
            std::uint8_t full[64];
            for (std::size_t i = 0; i < sizeof full; ++i) full[i] = static_cast<std::uint8_t>(i);
            std::uint8_t plb64 = pack_path_length_byte(32, 1);
            MCT_CHECK_STATUS(path_pop_first(full, plb64), Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(plb64), static_cast<int>(pack_path_length_byte(31, 1)));
            MCT_CHECK_EQ(static_cast<int>(full[0]),  2);
            MCT_CHECK_EQ(static_cast<int>(full[61]), 63);
            std::uint8_t plb63 = pack_path_length_byte(21, 2);
            MCT_CHECK_STATUS(path_pop_first(full, plb63), Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(full[0]), 5);

            // Over-long path-length bytes are refused before any byte is
            // read (reviewer case pop_overlong: 63 × 3 = 189 from a 64-byte
            // buffer).  The buffer is an exact 64-byte heap allocation so
            // the sanitizer build flags any read past it.
            struct Over { const char* what; std::uint8_t plb; };
            const Over overs[] = {
                { "63 x 3 = 189", pack_path_length_byte(63, 2) },
                { "22 x 3 = 66",  pack_path_length_byte(22, 2) },
                { "33 x 2 = 66",  pack_path_length_byte(33, 1) },
                { "63 x 2 = 126", pack_path_length_byte(63, 1) },
            };
            std::uint8_t* heap = new std::uint8_t[kMaxPath];
            for (const Over& o : overs) {
                std::printf("[pop!]  %s\n", o.what);
                for (std::size_t i = 0; i < kMaxPath; ++i) heap[i] = static_cast<std::uint8_t>(i);
                std::uint8_t p = o.plb;
                MCT_CHECK_STATUS(path_pop_first(heap, p), Status::PathTooLong);
                MCT_CHECK_EQ(static_cast<int>(p), static_cast<int>(o.plb));
                bool untouched = true;
                for (std::size_t i = 0; i < kMaxPath; ++i) {
                    untouched = untouched && heap[i] == static_cast<std::uint8_t>(i);
                }
                MCT_CHECK(untouched);
            }
            delete[] heap;

            std::uint8_t p = pack_path_length_byte(1, 3);
            MCT_CHECK_STATUS(path_pop_first(buf, p), Status::ReservedSizeCode);
            p = pack_path_length_byte(1, 0);
            MCT_CHECK_STATUS(path_pop_first(nullptr, p), Status::InvalidArgument);
            MCT_CHECK_EQ(static_cast<int>(p), 0x01);
        }

        // ---- append/pop round-trip preserves path -------------------------
        {
            std::uint8_t buf1[64] = {};
            std::uint8_t plb = 0x00;
            const std::uint8_t pk_a[32] = { 0xaa };
            const std::uint8_t pk_b[32] = { 0xbb };
            const std::uint8_t pk_c[32] = { 0xcc };

            MCT_CHECK_STATUS(path_append(buf1, sizeof buf1, plb, pk_a), Status::Ok);
            MCT_CHECK_STATUS(path_append(buf1, sizeof buf1, plb, pk_b), Status::Ok);
            MCT_CHECK_STATUS(path_append(buf1, sizeof buf1, plb, pk_c), Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(plb), 0x03);

            // pop the head three times; we should consume aa, then bb, then cc.
            MCT_CHECK(path_match_first(buf1, plb, pk_a));
            MCT_CHECK_STATUS(path_pop_first(buf1, plb), Status::Ok);
            MCT_CHECK(path_match_first(buf1, plb, pk_b));
            MCT_CHECK_STATUS(path_pop_first(buf1, plb), Status::Ok);
            MCT_CHECK(path_match_first(buf1, plb, pk_c));
            MCT_CHECK_STATUS(path_pop_first(buf1, plb), Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(plb), 0x00);
        }
    }

    // ---- decode_frame negative paths --------------------------------------
    {
        Frame f;

        // Empty input, null pointer: too short, nothing dereferenced.
        MCT_CHECK_STATUS(decode_frame(const_byte_span{}, f), Status::BufferTooSmall);

        // Truncated: too short (less than header + path-length byte).
        std::uint8_t one_byte[1] = { 0x00 };
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ one_byte, 1 }, f), Status::BufferTooSmall);

        // Unsupported version.
        std::uint8_t bad_ver[2] = { 0x40 /* version=1 */, 0x00 };
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ bad_ver, 2 }, f), Status::UnsupportedVersion);

        // The literal 0xFF header: an in-memory "do not retransmit"
        // marker that must never be accepted off the air (§6.1, §21,
        // R3.Q5).  Followed by a well-formed path-length byte and payload
        // so that nothing but the header can be the reason.
        std::uint8_t sentinel[8] = { 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02 };
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ sentinel, 2 }, f), Status::UnsupportedVersion);
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ sentinel, sizeof sentinel }, f),
                         Status::UnsupportedVersion);

        // Reserved size code on a non-TRACE frame.
        // header: route=1 (Flood), payload=2 (TxtMsg), version=0 -> 0x09
        // path-length byte: size_code=3 (reserved), hop=0 -> 0xC0
        std::uint8_t bad_size[2] = { 0x09, 0xC0 };
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ bad_size, 2 }, f), Status::ReservedSizeCode);

        // Frame longer than radio MTU (kMaxFrameSize = 255).
        std::uint8_t huge[256] = {};
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ huge, sizeof huge }, f),
                         Status::MalformedFrame);

        // Transport codes cut short: a TRANSPORT_FLOOD / TRANSPORT_DIRECT
        // header followed by 1..4 bytes.  With 4 the codes are complete
        // but the path-length byte is missing.
        for (std::uint8_t rt : { std::uint8_t{0}, std::uint8_t{3} }) {
            for (std::size_t len = 2; len <= 5; ++len) {
                std::uint8_t t[5] = { pack_header(rt, kTxt), 0x11, 0x22, 0x33, 0x44 };
                MCT_CHECK_STATUS(decode_frame(const_byte_span{ t, len }, f),
                                 Status::MalformedFrame);
            }
        }

        // Path cut short: two 1-byte hops claimed, one present.
        std::uint8_t short_path[3] = { pack_header(2, kTxt), 0x02, 0x68 };
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ short_path, 3 }, f), Status::MalformedFrame);
    }

    // ---- decode boundaries (§6, §18 step 1) -------------------------------
    {
        Frame f;

        // Smallest frame: header + path-length byte, nothing else.
        check_decode_roundtrip("2-byte minimum frame",
                               Wire{}.put(pack_header(1, kTxt)).put(0x00));

        // Payload 184 accepted, 185 rejected.
        check_decode_roundtrip("payload 184",
            Wire{}.put(pack_header(1, kTxt)).put(0x00).fill(0x10, kMaxPacketPayload));
        {
            Wire w = Wire{}.put(pack_header(1, kTxt)).put(0x00).fill(0x10, kMaxPacketPayload + 1);
            MCT_CHECK_STATUS(decode_frame(w.span(), f), Status::PayloadTooLong);
        }

        // Path at the cap for each size code, and one hop over it.  Size
        // code 0 cannot exceed 64: its largest hop count, 63, gives 63
        // bytes.  Each rejected frame carries its full path so only the
        // length rule can reject it.
        struct PathCase { const char* what; std::uint8_t plb; std::size_t bytes; bool ok; };
        const PathCase cases[] = {
            { "size 1 B, 63 hops = 63 B", pack_path_length_byte(63, 0), 63, true  },
            { "size 2 B, 32 hops = 64 B", pack_path_length_byte(32, 1), 64, true  },
            { "size 2 B, 33 hops = 66 B", pack_path_length_byte(33, 1), 66, false },
            { "size 3 B, 21 hops = 63 B", pack_path_length_byte(21, 2), 63, true  },
            { "size 3 B, 22 hops = 66 B", pack_path_length_byte(22, 2), 66, false },
            { "size 3 B, 63 hops = 189 B", pack_path_length_byte(63, 2), 189, false },
        };
        for (const PathCase& c : cases) {
            Wire w = Wire{}.put(pack_header(2, kTxt)).put(c.plb).fill(0x80, c.bytes).put(0x55);
            if (c.ok) {
                check_decode_roundtrip(c.what, w);
                MCT_CHECK_STATUS(decode_frame(w.span(), f), Status::Ok);
                MCT_CHECK_EQ(f.path.size, c.bytes);
                MCT_CHECK_EQ(f.payload.size, std::size_t{1});
            } else {
                std::printf("[bound] %s rejected\n", c.what);
                MCT_CHECK_STATUS(decode_frame(w.span(), f), Status::PathTooLong);
            }
        }

        // TRACE: the path-length byte is a raw count of SNR bytes
        // (§11.12, R1); 64 accepted, 65 and 0xFF rejected even though
        // 0xFF's top bits would read as the reserved size code.
        check_decode_roundtrip("TRACE cursor 64",
            Wire{}.put(pack_header(2, kTrace)).put(64).fill(0x20, 64).fill(0x01, 10));
        {
            Wire w65 = Wire{}.put(pack_header(2, kTrace)).put(65).fill(0x20, 65).fill(0x01, 10);
            MCT_CHECK_STATUS(decode_frame(w65.span(), f), Status::PathTooLong);
            Wire wff = Wire{}.put(pack_header(2, kTrace)).put(0xFF).fill(0x20, 64);
            MCT_CHECK_STATUS(decode_frame(wff.span(), f), Status::PathTooLong);
        }

        // The largest legal frame: 1 + 4 + 1 + 64 + 184 = 254 bytes, both
        // as a 32 × 2-byte path and as a TRACE with cursor 64.  Adding one
        // payload byte (255, still within the MTU) breaks the payload cap;
        // 256 breaks the MTU.
        {
            Wire w = Wire{}.put(pack_header(0, kTxt)).put(0xF7).put(0x2B).put(0xFF).put(0xFF)
                           .put(pack_path_length_byte(32, 1)).fill(0x80, 64)
                           .fill(0x10, kMaxPacketPayload);
            MCT_CHECK_EQ(w.size, std::size_t{254});
            check_decode_roundtrip("largest frame, 32 x 2-byte path", w);
            MCT_CHECK_STATUS(decode_frame(w.span(), f), Status::Ok);
            MCT_CHECK(f.has_transport_codes);
            MCT_CHECK_EQ(static_cast<int>(f.transport_code_1), 0x2BF7);
            MCT_CHECK_EQ(static_cast<int>(f.transport_code_2), 0xFFFF);

            Wire t = Wire{}.put(pack_header(3, kTrace)).put(0x01).put(0x00).put(0x02).put(0x00)
                           .put(64).fill(0x20, 64).fill(0x10, kMaxPacketPayload);
            MCT_CHECK_EQ(t.size, std::size_t{254});
            check_decode_roundtrip("largest frame, TRACE cursor 64", t);

            w.put(0x99);
            MCT_CHECK_EQ(w.size, kMaxFrameSize);
            MCT_CHECK_STATUS(decode_frame(w.span(), f), Status::PayloadTooLong);
            w.put(0x99);
            MCT_CHECK_STATUS(decode_frame(w.span(), f), Status::MalformedFrame);
        }

        // Every route type and every 4-bit payload type round-trips,
        // including the reserved 0x0C..0x0E (§11 only defines them as
        // reserved; the envelope carries them unchanged).
        for (std::uint8_t rt = 0; rt < 4; ++rt) {
            for (std::uint8_t pt = 0; pt < 16; ++pt) {
                Wire w = Wire{}.put(pack_header(rt, pt));
                if (rt == 0 || rt == 3) w.put(0x34).put(0x12).put(0x00).put(0x00);
                w.put(0x00).put(0xAB);
                Frame g;
                MCT_CHECK_STATUS(decode_frame(w.span(), g), Status::Ok);
                std::uint8_t out[16];
                std::size_t  n = 0;
                MCT_CHECK_STATUS(encode_frame(g, byte_span{ out, sizeof out }, &n), Status::Ok);
                MCT_CHECK_BYTES_EQ(out, n, w.data, w.size);
            }
        }
    }

    // ---- decode_frame overwrites every field of a reused Frame -------------
    {
        // First a TRANSPORT_DIRECT frame with codes, a 2-hop path and a
        // payload, then a FLOOD frame with none of those, into the same
        // Frame.  The result must equal a decode into a fresh Frame.
        const std::uint8_t with_tc[] = {
            pack_header(3, kTxt), 0x34, 0x12, 0x78, 0x56,
            pack_path_length_byte(2, 0), 0x68, 0xe7, 0xAA, 0xBB, 0xCC };
        const std::uint8_t without_tc[] = { pack_header(1, 0x03), 0x00, 0x49, 0xf6, 0xcf, 0x60 };

        Frame reused;
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ with_tc, sizeof with_tc }, reused), Status::Ok);
        MCT_CHECK(reused.has_transport_codes);
        MCT_CHECK_EQ(static_cast<int>(reused.transport_code_1), 0x1234);
        MCT_CHECK_EQ(static_cast<int>(reused.transport_code_2), 0x5678);
        MCT_CHECK_EQ(reused.path.size, std::size_t{2});

        MCT_CHECK_STATUS(decode_frame(const_byte_span{ without_tc, sizeof without_tc }, reused),
                         Status::Ok);
        Frame fresh;
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ without_tc, sizeof without_tc }, fresh),
                         Status::Ok);
        MCT_CHECK(same_frame(reused, fresh));
        MCT_CHECK(!reused.has_transport_codes);
        MCT_CHECK_EQ(static_cast<int>(reused.transport_code_1), 0);
        MCT_CHECK_EQ(static_cast<int>(reused.transport_code_2), 0);
        MCT_CHECK_EQ(static_cast<int>(reused.route_type), 1);
        MCT_CHECK_EQ(static_cast<int>(reused.payload_type), 3);
        MCT_CHECK_EQ(static_cast<int>(reused.path_length_byte), 0);
        MCT_CHECK_EQ(reused.path.size, std::size_t{0});
        MCT_CHECK(reused.path.data == without_tc + 2);
        MCT_CHECK(reused.payload.data == without_tc + 2);
        MCT_CHECK_EQ(reused.payload.size, std::size_t{4});

        // Same again starting from a Frame with every field set to junk.
        Frame junk;
        junk.route_type = 0xEE; junk.payload_type = 0xEE; junk.payload_version = 0xEE;
        junk.has_transport_codes = true;
        junk.transport_code_1 = 0xEEEE; junk.transport_code_2 = 0xEEEE;
        junk.path_length_byte = 0xEE;
        junk.path    = const_byte_span{ with_tc, 7 };
        junk.payload = const_byte_span{ with_tc, 9 };
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ without_tc, sizeof without_tc }, junk),
                         Status::Ok);
        MCT_CHECK(same_frame(junk, fresh));
        MCT_CHECK(junk.path.data == without_tc + 2);
    }

    // ---- encode_frame validation: one case per rejection in wire.h -------
    {
        const std::uint8_t path3[3]  = { 1, 2, 3 };
        const std::uint8_t big[200]  = {};
        const std::uint8_t pl[4]     = { 9, 9, 9, 9 };

        // A valid base frame; each case breaks exactly one thing.
        Frame base;
        base.route_type = 1;
        base.payload_type = kTxt;
        base.path_length_byte = pack_path_length_byte(3, 0);
        base.path    = const_byte_span{ path3, 3 };
        base.payload = const_byte_span{ pl, 4 };

        struct Case { const char* what; Frame f; Status want; std::size_t out_size; };
        Case cases[16];
        std::size_t nc = 0;
        auto add = [&](const char* what, Status want, std::size_t out_size = 256) -> Frame& {
            if (nc == sizeof cases / sizeof cases[0]) std::abort();
            cases[nc].what = what; cases[nc].f = base; cases[nc].want = want;
            cases[nc].out_size = out_size;
            return cases[nc++].f;
        };

        add("route_type 4", Status::InvalidArgument).route_type = 4;
        add("route_type 0xFF", Status::InvalidArgument).route_type = 0xFF;
        add("payload_type 16", Status::InvalidArgument).payload_type = 16;
        add("payload_type 0x12", Status::InvalidArgument).payload_type = 0x12;
        {
            Frame& f = add("plb says 1 hop, path holds 3 bytes", Status::InvalidArgument);
            f.path_length_byte = pack_path_length_byte(1, 0);
        }
        {
            Frame& f = add("plb says 1 x 2-byte hop, path holds 3 bytes", Status::InvalidArgument);
            f.path_length_byte = pack_path_length_byte(1, 1);
        }
        {
            Frame& f = add("TRACE cursor 2, path holds 3 bytes", Status::InvalidArgument);
            f.payload_type = kTrace;
            f.path_length_byte = 2;
        }
        add("payload_version 1", Status::UnsupportedVersion).payload_version = 1;
        add("payload_version 3", Status::UnsupportedVersion).payload_version = 3;
        add("size code 0b11", Status::ReservedSizeCode).path_length_byte = pack_path_length_byte(1, 3);
        {
            Frame& f = add("path 65 bytes", Status::PathTooLong);
            f.path = const_byte_span{ big, 65 };
            f.path_length_byte = 65;
            f.payload_type = kTrace;
        }
        {
            Frame& f = add("plb 63 x 3 = 189, path 63 bytes", Status::PathTooLong);
            f.path = const_byte_span{ big, 63 };
            f.path_length_byte = pack_path_length_byte(63, 2);
        }
        {
            Frame& f = add("TRACE cursor 65, path 64 bytes", Status::PathTooLong);
            f.payload_type = kTrace;
            f.path = const_byte_span{ big, 64 };
            f.path_length_byte = 65;
        }
        add("payload 185 bytes", Status::PayloadTooLong).payload = const_byte_span{ big, 185 };
        add("output one byte short", Status::BufferTooSmall, 1 + 1 + 3 + 4 - 1);
        add("output empty", Status::BufferTooSmall, 0);

        for (std::size_t i = 0; i < nc; ++i) {
            const Case& c = cases[i];
            std::printf("[encode!] %s\n", c.what);
            std::uint8_t out[256];
            std::memset(out, 0xEE, sizeof out);
            std::size_t n = 12345;
            MCT_CHECK_STATUS(encode_frame(c.f, byte_span{ out, c.out_size }, &n), c.want);
            MCT_CHECK_EQ(n, std::size_t{12345});   // length not reported on error
            bool untouched = true;
            for (std::uint8_t x : out) untouched = untouched && x == 0xEE;
            MCT_CHECK(untouched);                  // nothing written on error
        }
        MCT_CHECK_EQ(nc, std::size_t{16});

        // The base frame itself is fine, and needs exactly 9 bytes.
        std::uint8_t out[9];
        std::size_t  n = 0;
        MCT_CHECK_STATUS(encode_frame(base, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{9});
        const std::uint8_t want[9] = { 0x09, 0x03, 1, 2, 3, 9, 9, 9, 9 };
        MCT_CHECK_BYTES_EQ(out, n, want, sizeof want);

        // has_transport_codes is ignored: route_type decides.
        Frame lie = base;
        lie.has_transport_codes = true;
        lie.transport_code_1 = 0x1234;
        MCT_CHECK_STATUS(encode_frame(lie, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_BYTES_EQ(out, n, want, sizeof want);
    }

    // ---- encode -> decode identity at each boundary -----------------------
    {
        const std::uint8_t big[200] = {};
        Frame f;
        f.route_type = 2; f.payload_type = kTxt;
        check_encode_decode_identity("empty path, empty payload", f);

        f.payload = const_byte_span{ big, kMaxPacketPayload };
        check_encode_decode_identity("payload 184", f);

        f.path_length_byte = pack_path_length_byte(63, 0); f.path = const_byte_span{ big, 63 };
        check_encode_decode_identity("63 x 1-byte hops", f);
        f.path_length_byte = pack_path_length_byte(32, 1); f.path = const_byte_span{ big, 64 };
        check_encode_decode_identity("32 x 2-byte hops", f);
        f.path_length_byte = pack_path_length_byte(21, 2); f.path = const_byte_span{ big, 63 };
        check_encode_decode_identity("21 x 3-byte hops", f);

        f.route_type = 0; f.transport_code_1 = 0xFFFF; f.transport_code_2 = 0x0000;
        f.path_length_byte = pack_path_length_byte(32, 1); f.path = const_byte_span{ big, 64 };
        check_encode_decode_identity("254-byte frame, transport codes", f);

        f.route_type = 3; f.payload_type = kTrace; f.path_length_byte = 64;
        check_encode_decode_identity("254-byte TRACE frame, cursor 64", f);
    }

    // ---- packet_hash refusals and the TRACE rule (§7) ---------------------
    {
        const auto* be = meshy::meshcore::detail::current_backend();
        std::uint8_t big[200];
        for (std::size_t i = 0; i < sizeof big; ++i) big[i] = static_cast<std::uint8_t>(i);

        Frame f;
        f.payload_type = kTxt;
        std::uint8_t h[8];

        f.payload = const_byte_span{ big, kMaxPacketPayload + 1 };
        std::memset(h, 0xAA, sizeof h);
        MCT_CHECK_STATUS(packet_hash(f, h), Status::PayloadTooLong);
        for (std::uint8_t x : h) MCT_CHECK_EQ(static_cast<int>(x), 0);

        f.payload = const_byte_span{ big, 4 };
        f.payload_type = 0x12;
        std::memset(h, 0xAA, sizeof h);
        MCT_CHECK_STATUS(packet_hash(f, h), Status::InvalidArgument);
        for (std::uint8_t x : h) MCT_CHECK_EQ(static_cast<int>(x), 0);

        // 184 bytes is accepted: compare with SHA-256 over the §7 input
        // assembled here, first 8 bytes.
        std::uint8_t input[1 + 1 + kMaxPacketPayload];
        std::uint8_t digest[32];
        f.payload_type = kTxt;
        f.path_length_byte = 0x05;   // not hashed for non-TRACE
        f.payload = const_byte_span{ big, kMaxPacketPayload };
        input[0] = kTxt;
        std::memcpy(input + 1, big, kMaxPacketPayload);
        be->sha256(input, 1 + kMaxPacketPayload, digest);
        MCT_CHECK_STATUS(packet_hash(f, h), Status::Ok);
        MCT_CHECK_BYTES_EQ(h, 8, digest, 8);

        // TRACE hashes the raw path-length byte too, so two cursors give
        // two hashes.
        f.payload_type = kTrace;
        f.path_length_byte = 0x03;
        input[0] = kTrace;
        input[1] = 0x03;
        std::memcpy(input + 2, big, kMaxPacketPayload);
        be->sha256(input, 2 + kMaxPacketPayload, digest);
        MCT_CHECK_STATUS(packet_hash(f, h), Status::Ok);
        MCT_CHECK_BYTES_EQ(h, 8, digest, 8);
        std::uint8_t h2[8];
        f.path_length_byte = 0x04;
        MCT_CHECK_STATUS(packet_hash(f, h2), Status::Ok);
        MCT_CHECK(std::memcmp(h, h2, 8) != 0);
    }

    // ---- A failed decode leaves an empty Frame, never a partial one ------
    {
        using namespace meshy::meshcore;
        const auto is_empty = [](const Frame& f) {
            return f.route_type == 0 && f.payload_type == 0 && f.payload_version == 0 &&
                   !f.has_transport_codes && f.transport_code_1 == 0 &&
                   f.transport_code_2 == 0 && f.path_length_byte == 0 &&
                   f.path.data == nullptr && f.path.size == 0 &&
                   f.payload.data == nullptr && f.payload.size == 0;
        };
        // A good frame first, so every field of `f` starts non-trivial:
        // transport-flood (route 0) TXT_MSG, codes 0x1234/0x5678, one
        // 1-byte hop, 2 payload bytes.
        const std::uint8_t good[] = { pack_header(0, 0x02, 0), 0x34, 0x12, 0x78, 0x56,
                                      0x01, 0xAA, 0xBB, 0xCC };
        // Each of these fails at a different depth of the parse.
        const std::uint8_t short_codes[] = { pack_header(0, 0x02, 0), 0x34, 0x12 };
        const std::uint8_t bad_version[] = { static_cast<std::uint8_t>(pack_header(1, 0x02, 0) | 0x40u),
                                             0x00, 0x00 };
        const std::uint8_t reserved[]    = { pack_header(1, 0x02, 0), 0xC1, 0x00 };
        const std::uint8_t short_path[]  = { pack_header(0, 0x02, 0), 0x34, 0x12, 0x78, 0x56,
                                             0x05, 0xAA };
        std::uint8_t too_long[1 + 1 + 185] = {};
        too_long[0] = pack_header(1, 0x02, 0);
        const struct { const char* what; const std::uint8_t* p; std::size_t n; Status want; } bad[] = {
            { "one byte",                 good,        1,                  Status::BufferTooSmall },
            { "truncated transport codes", short_codes, sizeof short_codes, Status::MalformedFrame },
            { "payload_version 1",        bad_version, sizeof bad_version, Status::UnsupportedVersion },
            { "reserved size code",       reserved,    sizeof reserved,    Status::ReservedSizeCode },
            { "path runs past the end",   short_path,  sizeof short_path,  Status::MalformedFrame },
            { "payload of 185 bytes",     too_long,    sizeof too_long,    Status::PayloadTooLong },
            { "null data, non-zero size", nullptr,     9,                  Status::InvalidArgument },
        };
        for (const auto& c : bad) {
            std::printf("[empty] %s\n", c.what);
            Frame f;
            MCT_CHECK_STATUS(decode_frame(const_byte_span{ good, sizeof good }, f), Status::Ok);
            MCT_CHECK(!is_empty(f));
            MCT_CHECK_STATUS(decode_frame(const_byte_span{ c.p, c.n }, f), c.want);
            MCT_CHECK(is_empty(f));
        }

        // Hand-built Frames with a null span of non-zero size are refused
        // by the encoder and by packet_hash before anything is read.
        Frame f;
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ good, sizeof good }, f), Status::Ok);
        std::uint8_t out[32];
        std::memset(out, 0xEE, sizeof out);
        std::size_t out_len = 77;
        Frame null_payload = f;
        null_payload.payload = const_byte_span{ nullptr, 2 };
        MCT_CHECK_STATUS(encode_frame(null_payload, byte_span{ out, sizeof out }, &out_len),
                         Status::InvalidArgument);
        Frame null_path = f;
        null_path.path = const_byte_span{ nullptr, 1 };
        MCT_CHECK_STATUS(encode_frame(null_path, byte_span{ out, sizeof out }, &out_len),
                         Status::InvalidArgument);
        MCT_CHECK_STATUS(encode_frame(f, byte_span{ nullptr, 32 }, &out_len),
                         Status::InvalidArgument);
        MCT_CHECK_EQ(out_len, std::size_t{77});
        for (std::size_t i = 0; i < sizeof out; ++i) MCT_CHECK_EQ(static_cast<int>(out[i]), 0xEE);

        std::uint8_t h[8];
        std::memset(h, 0xEE, sizeof h);
        MCT_CHECK_STATUS(packet_hash(null_payload, h), Status::InvalidArgument);
        for (std::size_t i = 0; i < sizeof h; ++i) MCT_CHECK_EQ(static_cast<int>(h[i]), 0);
        MCT_CHECK_STATUS(packet_hash(f, nullptr), Status::InvalidArgument);
    }

    // ---- JSON-described frames: every stated envelope field ---------------
    //
    // Expected counts, from the synthetic pack (v1.2.1): 45 data vectors and
    // 11 section markers, all stating route_type, payload_type and a packet
    // hash; the path-length byte is stated by 9 vectors (5 as
    // path_length_byte, 4 TRACE as path_length_byte_raw), path bytes by
    // 16 (path / path_hex / path_field_hex), hop_count and hash_size by 14,
    // payload_len by 4, payload_version by 2, transport codes by 3 (two
    // absent, one present with _hex spelling, scope name and key).
    MCT_CHECK_EQ(synthetic_envelope::kEnvelopeVecs_count,   std::size_t{45});
    MCT_CHECK_EQ(synthetic_envelope::kSectionMarkers_count, std::size_t{11});
    {
        Counts c;
        for (std::size_t i = 0; i < synthetic_envelope::kEnvelopeVecs_count; ++i) {
            check_vector(synthetic_envelope::kEnvelopeVecs[i], c);
        }
        MCT_CHECK_EQ(c.frames,       std::size_t{45});
        MCT_CHECK_EQ(c.hash_ok,      std::size_t{45});
        MCT_CHECK_EQ(c.route_type,   std::size_t{45});
        MCT_CHECK_EQ(c.payload_type, std::size_t{45});
        MCT_CHECK_EQ(c.plb,          std::size_t{9});
        MCT_CHECK_EQ(c.path,         std::size_t{16});
        MCT_CHECK_EQ(c.hop,          std::size_t{14});
        MCT_CHECK_EQ(c.hash,         std::size_t{14});
        MCT_CHECK_EQ(c.plen,         std::size_t{4});
        MCT_CHECK_EQ(c.pv,           std::size_t{2});
        MCT_CHECK_EQ(c.tc_absent,    std::size_t{2});
        MCT_CHECK_EQ(c.tc_present,   std::size_t{1});
        MCT_CHECK_EQ(c.tc1_hex,      std::size_t{1});
        MCT_CHECK_EQ(c.scope,        std::size_t{1});
    }

    // The keepalive pack states one full frame on the wire: route type
    // (by name), path bytes, hop_count, hash_size and packet hash.
    MCT_CHECK_EQ(synthetic_envelope::kKeepaliveFrames_count, std::size_t{1});
    {
        Counts c;
        for (std::size_t i = 0; i < synthetic_envelope::kKeepaliveFrames_count; ++i) {
            check_vector(synthetic_envelope::kKeepaliveFrames[i], c);
        }
        MCT_CHECK_EQ(c.frames,       std::size_t{1});
        MCT_CHECK_EQ(c.hash_ok,      std::size_t{1});
        MCT_CHECK_EQ(c.route_type,   std::size_t{1});
        MCT_CHECK_EQ(c.payload_type, std::size_t{0});
        MCT_CHECK_EQ(c.path,         std::size_t{1});
        MCT_CHECK_EQ(c.hop,          std::size_t{1});
        MCT_CHECK_EQ(c.hash,         std::size_t{1});
    }

    return mctest::report();
}
