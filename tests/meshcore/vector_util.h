// SPDX-License-Identifier: BSD-3-Clause
//
// tests/vector_util.h
//
// Helpers shared by the generator-driven payload tests: decode a hex
// string from a generated .inc into a byte buffer, and check a decoded
// frame against the frame-level ground truth (FrameGt) that
// gen_payload_vectors_inc.py emits.  Nothing here holds an expected value
// of its own; every expected value reaches the tests from the JSON packs.

#ifndef MESHY_MESHCORE_TESTS_VECTOR_UTIL_H
#define MESHY_MESHCORE_TESTS_VECTOR_UTIL_H

#include "test_main.h"
#include "meshy/meshcore/meshcore.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace vu {

struct Buf {
    std::uint8_t data[256] = {};
    std::size_t  size = 0;
    meshy::meshcore::const_byte_span span() const noexcept { return { data, size }; }
};

// Decode a generated hex string.  A malformed string is a generator bug,
// not a test outcome, so it aborts with a message instead of counting as
// a failed check.
inline Buf hex(const char* h) {
    Buf b;
    if (h == nullptr) { std::fprintf(stderr, "vu::hex: null string\n"); std::abort(); }
    const std::size_t hlen = std::strlen(h);
    if (hlen > 2 * sizeof b.data) { std::fprintf(stderr, "vu::hex: too long\n"); std::abort(); }
    const meshy::meshcore::Status s = meshy::meshcore::hex_decode(
        meshy::meshcore::const_byte_span{ reinterpret_cast<const std::uint8_t*>(h), hlen },
        meshy::meshcore::byte_span      { b.data, sizeof b.data }, &b.size);
    if (s != meshy::meshcore::Status::Ok) {
        std::fprintf(stderr, "vu::hex: cannot decode \"%s\"\n", h);
        std::abort();
    }
    return b;
}

inline const std::uint8_t* u8(const char* s) noexcept {
    return reinterpret_cast<const std::uint8_t*>(s);
}

// Check a decoded frame against FrameGt.  `with_crypto` adds the checks
// that need SHA-256 / HMAC (packet hash, transport key and code); pass
// false under the NULL backend.  Fields the JSON does not state (-1 /
// null) are skipped; everything else is compared.
template <class FrameGtT>
inline void check_frame(const FrameGtT& g, const Buf& raw,
                        const meshy::meshcore::Frame& f, bool with_crypto) {
    using namespace meshy::meshcore;
    MCT_CHECK_EQ(raw.size, g.frame_len);
    MCT_CHECK_EQ(static_cast<int>(f.route_type),   g.route_type);
    MCT_CHECK_EQ(static_cast<int>(f.payload_type), g.payload_type);
    if (g.payload_version >= 0) {
        MCT_CHECK_EQ(static_cast<int>(f.payload_version), g.payload_version);
    }
    if (g.tc_state == 0) {
        MCT_CHECK(!f.has_transport_codes);
    } else if (g.tc_state == 1) {
        MCT_CHECK(f.has_transport_codes);
        MCT_CHECK_EQ(static_cast<unsigned>(f.transport_code_1), g.tc1);
        MCT_CHECK_EQ(static_cast<unsigned>(f.transport_code_2), g.tc2);
        if (with_crypto) {
            // §10.1 key from the scope name, §10.2 code over the payload.
            std::uint8_t key[kTransportKeySize];
            MCT_CHECK_STATUS(transport_key_from_name(
                const_byte_span{ u8(g.tc_scope_name), std::strlen(g.tc_scope_name) }, key),
                Status::Ok);
            const Buf want_key = hex(g.tc_key_hex);
            MCT_CHECK_BYTES_EQ(key, sizeof key, want_key.data, want_key.size);
            MCT_CHECK_EQ(static_cast<unsigned>(
                             compute_transport_code(key, f.payload_type, f.payload)),
                         g.tc1);
        }
    }
    if (g.path_length_byte >= 0) {
        MCT_CHECK_EQ(static_cast<int>(f.path_length_byte), g.path_length_byte);
    }
    if (g.hop_count >= 0) {
        MCT_CHECK_EQ(static_cast<int>(hop_count_from_path_byte(f.path_length_byte)), g.hop_count);
    }
    if (g.hash_size >= 0) {
        MCT_CHECK_EQ(static_cast<int>(hash_size_for_code(size_code_from_path_byte(f.path_length_byte))),
                     g.hash_size);
    }
    if (g.path_hex != nullptr) {
        const Buf want = hex(g.path_hex);
        MCT_CHECK_EQ(f.path.size, want.size);
        if (f.path.size == want.size && want.size > 0) {
            MCT_CHECK_BYTES_EQ(f.path.data, f.path.size, want.data, want.size);
        }
    }
    if (with_crypto) {
        std::uint8_t h[8];
        MCT_CHECK_STATUS(packet_hash(f, h), Status::Ok);
        const Buf want = hex(g.packet_hash_hex);
        MCT_CHECK_BYTES_EQ(h, sizeof h, want.data, want.size);
    }
    // The frame re-encodes to the exact on-air bytes.
    std::uint8_t out[kMaxFrameSize];
    std::size_t  n = 0;
    MCT_CHECK_STATUS(encode_frame(f, byte_span{ out, sizeof out }, &n), Status::Ok);
    MCT_CHECK_BYTES_EQ(out, n, raw.data, raw.size);
}

}  // namespace vu

#endif  // MESHY_MESHCORE_TESTS_VECTOR_UTIL_H
