// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_control.cpp
//
// §11.14 CONTROL codecs.
//
// Every CONTROL vector of the synthetic pack (two DISCOVER_REQ, two
// DISCOVER_RESP) comes from tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json
// through tests/meshcore/scripts/gen_pipeline_vectors_inc.py.  For each, every
// field the JSON states is asserted directly against the decoded value
// (including `sub_type` and `first_byte_hex`), and the payload is
// re-encoded to the exact bytes.  The remaining cases are hand-built
// micro-vectors; each says how it was derived.
//
// Purely structural; runs under every backend including NULL.

#include "test_main.h"
#include "meshy/meshcore/meshcore.h"
#include "pipeline_vectors.inc"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using namespace meshy::meshcore;
namespace pv = pipeline_vectors;

struct Buf { std::uint8_t data[256]; std::size_t size = 0; };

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

}  // namespace

int main() {
    MCT_CHECK_EQ(pv::kDiscoverReqs_count,  std::size_t{2});
    MCT_CHECK_EQ(pv::kDiscoverResps_count, std::size_t{2});

    // ---- first-byte helpers (arithmetic micro-tests) -------------------
    {
        MCT_CHECK_EQ(static_cast<int>(pack_control_first_byte(8, 1)), 0x81);
        MCT_CHECK_EQ(static_cast<int>(control_sub_type(0x81)),         8);
        MCT_CHECK_EQ(static_cast<int>(control_flags_low_nibble(0x81)), 1);
        MCT_CHECK_EQ(static_cast<int>(pack_control_first_byte(9, 2)), 0x92);
        MCT_CHECK_EQ(static_cast<int>(control_sub_type(0x92)),         9);
        MCT_CHECK_EQ(static_cast<int>(control_flags_low_nibble(0x92)), 2);
    }

    // ---- §11.14 zero-hop-only predicate --------------------------------
    {
        // Exactly the first bytes with bit 7 set (sub_type 8..15).
        int zero_hop = 0;
        for (unsigned b = 0; b < 256; ++b) {
            const bool z = control_is_zero_hop_only(static_cast<std::uint8_t>(b));
            MCT_CHECK(z == (b >= 0x80u));
            if (z) ++zero_hop;
        }
        MCT_CHECK_EQ(zero_hop, 128);
        static_assert(control_is_zero_hop_only(0x80), "constexpr");
        static_assert(!control_is_zero_hop_only(0x7F), "constexpr");
    }

    // ---- DISCOVER_REQ vectors ------------------------------------------
    for (std::size_t i = 0; i < pv::kDiscoverReqs_count; ++i) {
        const pv::DiscoverReqVec& v = pv::kDiscoverReqs[i];
        std::printf("[ctrl]  %s\n", v.label);
        const Buf raw = hex(v.raw_frame_hex);
        Frame f;
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ raw.data, raw.size }, f), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type), static_cast<int>(PayloadType::Control));
        MCT_CHECK_EQ(f.payload.size, v.payload_len);

        // sub_type and first byte straight from the JSON.
        MCT_CHECK_EQ(unsigned{f.payload.data[0]}, v.first_byte);
        MCT_CHECK_EQ(unsigned{control_sub_type(f.payload.data[0])}, v.sub_type);
        MCT_CHECK(control_is_zero_hop_only(f.payload.data[0]));

        DiscoverReq req;
        MCT_CHECK_STATUS(decode_discover_req(f.payload, req), Status::Ok);
        MCT_CHECK(req.prefix_only == v.prefix_only);
        MCT_CHECK_EQ(unsigned{req.type_filter}, v.type_filter);
        MCT_CHECK_EQ(req.tag, v.tag);
        MCT_CHECK(req.has_since == v.has_since);
        MCT_CHECK_EQ(req.since, v.since);

        std::uint8_t out[16];
        std::size_t  out_len = 0;
        MCT_CHECK_STATUS(encode_discover_req(req, byte_span{ out, sizeof out }, &out_len), Status::Ok);
        MCT_CHECK_EQ(out_len, v.payload_len);
        MCT_CHECK_BYTES_EQ(out, out_len, f.payload.data, f.payload.size);
    }

    // ---- DISCOVER_RESP vectors -----------------------------------------
    for (std::size_t i = 0; i < pv::kDiscoverResps_count; ++i) {
        const pv::DiscoverRespVec& v = pv::kDiscoverResps[i];
        std::printf("[ctrl]  %s\n", v.label);
        const Buf raw = hex(v.raw_frame_hex);
        Frame f;
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ raw.data, raw.size }, f), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type), static_cast<int>(PayloadType::Control));
        MCT_CHECK_EQ(f.payload.size, v.payload_len);
        MCT_CHECK_EQ(unsigned{f.payload.data[0]}, v.first_byte);
        MCT_CHECK_EQ(unsigned{control_sub_type(f.payload.data[0])}, v.sub_type);

        DiscoverResp resp;
        MCT_CHECK_STATUS(decode_discover_resp(f.payload, resp), Status::Ok);
        MCT_CHECK_EQ(unsigned{resp.node_type}, v.node_type);
        MCT_CHECK_EQ(int{resp.snr_x4}, v.snr_x4);
        MCT_CHECK_EQ(resp.tag, v.tag);
        MCT_CHECK(resp.is_prefix == v.is_prefix);
        const Buf pk = hex(v.pubkey_hex);
        MCT_CHECK_BYTES_EQ(resp.pubkey.data, resp.pubkey.size, pk.data, pk.size);

        std::uint8_t out[64];
        std::size_t  out_len = 0;
        MCT_CHECK_STATUS(encode_discover_resp(resp, byte_span{ out, sizeof out }, &out_len), Status::Ok);
        MCT_CHECK_EQ(out_len, v.payload_len);
        MCT_CHECK_BYTES_EQ(out, out_len, f.payload.data, f.payload.size);
    }

    // ---- DISCOVER_REQ: malformed lengths and sub-type ------------------
    {
        // The 10-byte vector's payload, cut or extended.  Only 6 and 10
        // are accepted (§11.14 "Other payload lengths: malformed").
        const Buf raw = hex(pv::kDiscoverReqs[1].raw_frame_hex);
        Frame f;
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ raw.data, raw.size }, f), Status::Ok);
        std::uint8_t p[16] = {};
        std::memcpy(p, f.payload.data, f.payload.size);
        for (std::size_t n = 0; n <= sizeof p; ++n) {
            DiscoverReq req;
            const Status s = decode_discover_req(const_byte_span{ p, n }, req);
            if (n == 6 || n == 10) MCT_CHECK_STATUS(s, Status::Ok);
            else                   MCT_CHECK_STATUS(s, Status::MalformedFrame);
        }
        // Wrong sub-type in the first byte (0x70: sub_type 7).
        std::uint8_t wrong[6];
        std::memcpy(wrong, p, 6);
        wrong[0] = 0x70;
        DiscoverReq req;
        MCT_CHECK_STATUS(decode_discover_req(const_byte_span{ wrong, 6 }, req), Status::MalformedFrame);
        // DISCOVER_RESP sub-type 9 is not a request.
        wrong[0] = 0x91;
        MCT_CHECK_STATUS(decode_discover_req(const_byte_span{ wrong, 6 }, req), Status::MalformedFrame);
    }

    // ---- DISCOVER_REQ: output reset, reserved flag bits ----------------
    {
        const Buf raw = hex(pv::kDiscoverReqs[1].raw_frame_hex);   // has since, prefix_only
        Frame f;
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ raw.data, raw.size }, f), Status::Ok);
        DiscoverReq req;
        MCT_CHECK_STATUS(decode_discover_req(f.payload, req), Status::Ok);
        MCT_CHECK(req.has_since);
        // A failed decode leaves nothing from the previous one.
        MCT_CHECK_STATUS(decode_discover_req(const_byte_span{ f.payload.data, 7 }, req),
                         Status::MalformedFrame);
        MCT_CHECK(!req.prefix_only);
        MCT_CHECK(!req.has_since);
        MCT_CHECK_EQ(req.since, std::uint32_t{0});
        MCT_CHECK_EQ(req.tag, std::uint32_t{0});
        // A 6-byte decode after a 10-byte one: since back to absent/0.
        MCT_CHECK_STATUS(decode_discover_req(f.payload, req), Status::Ok);
        MCT_CHECK_STATUS(decode_discover_req(const_byte_span{ f.payload.data, 6 }, req), Status::Ok);
        MCT_CHECK(!req.has_since);
        MCT_CHECK_EQ(req.since, std::uint32_t{0});

        // Reserved flag bits (first byte 0x8F: prefix_only plus bits 1..3)
        // decode, and only prefix_only survives re-encoding: 0x81.
        std::uint8_t p[6];
        std::memcpy(p, f.payload.data, 6);
        p[0] = 0x8F;
        MCT_CHECK_STATUS(decode_discover_req(const_byte_span{ p, 6 }, req), Status::Ok);
        MCT_CHECK(req.prefix_only);
        std::uint8_t out[16];
        std::size_t  out_len = 0;
        MCT_CHECK_STATUS(encode_discover_req(req, byte_span{ out, sizeof out }, &out_len), Status::Ok);
        MCT_CHECK_EQ(out[0], std::uint8_t{0x81});
        MCT_CHECK_BYTES_EQ(out + 1, out_len - 1, p + 1, 5);
        // 0x8E (reserved bits, prefix_only clear) -> 0x80.
        p[0] = 0x8E;
        MCT_CHECK_STATUS(decode_discover_req(const_byte_span{ p, 6 }, req), Status::Ok);
        MCT_CHECK(!req.prefix_only);
        MCT_CHECK_STATUS(encode_discover_req(req, byte_span{ out, sizeof out }, &out_len), Status::Ok);
        MCT_CHECK_EQ(out[0], std::uint8_t{0x80});
    }

    // ---- DISCOVER_REQ encoder refusals ---------------------------------
    {
        DiscoverReq req;
        req.tag = 0x01020304u;
        std::uint8_t out[16];
        std::size_t  out_len = 99;
        // `since` without has_since would be dropped on the wire.
        req.since = 5;
        MCT_CHECK_STATUS(encode_discover_req(req, byte_span{ out, sizeof out }, &out_len),
                         Status::InvalidArgument);
        MCT_CHECK_EQ(out_len, std::size_t{99});
        req.has_since = true;
        MCT_CHECK_STATUS(encode_discover_req(req, byte_span{ out, 9 }, &out_len), Status::BufferTooSmall);
        MCT_CHECK_STATUS(encode_discover_req(req, byte_span{ out, 10 }, &out_len), Status::Ok);
        MCT_CHECK_EQ(out_len, std::size_t{10});
        MCT_CHECK_STATUS(encode_discover_req(req, byte_span{ nullptr, 10 }, &out_len),
                         Status::InvalidArgument);
    }

    // ---- DISCOVER_RESP: malformed and encoder refusals -----------------
    {
        const Buf raw = hex(pv::kDiscoverResps[1].raw_frame_hex);   // full 32-byte key
        Frame f;
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ raw.data, raw.size }, f), Status::Ok);
        for (std::size_t n = 0; n <= f.payload.size; ++n) {
            DiscoverResp resp;
            const Status s = decode_discover_resp(const_byte_span{ f.payload.data, n }, resp);
            if (n == 14 || n == 38) MCT_CHECK_STATUS(s, Status::Ok);
            else                    MCT_CHECK_STATUS(s, Status::MalformedFrame);
            if (s != Status::Ok) MCT_CHECK(resp.pubkey.data == nullptr && resp.pubkey.size == 0);
        }
        std::uint8_t p[38];
        std::memcpy(p, f.payload.data, 38);
        p[0] = 0x82;   // DISCOVER_REQ sub-type
        DiscoverResp resp;
        MCT_CHECK_STATUS(decode_discover_resp(const_byte_span{ p, 38 }, resp), Status::MalformedFrame);

        MCT_CHECK_STATUS(decode_discover_resp(f.payload, resp), Status::Ok);
        std::uint8_t out[64];
        std::size_t  out_len = 0;
        DiscoverResp bad = resp;
        bad.pubkey.size = 16;
        MCT_CHECK_STATUS(encode_discover_resp(bad, byte_span{ out, sizeof out }, &out_len),
                         Status::InvalidArgument);
        bad = resp;
        bad.is_prefix = true;           // disagrees with the 32-byte key
        MCT_CHECK_STATUS(encode_discover_resp(bad, byte_span{ out, sizeof out }, &out_len),
                         Status::InvalidArgument);
        bad = resp;
        bad.node_type = 0x12;           // would be masked to 2 on the wire
        MCT_CHECK_STATUS(encode_discover_resp(bad, byte_span{ out, sizeof out }, &out_len),
                         Status::InvalidArgument);
        bad = resp;
        bad.pubkey.data = nullptr;
        MCT_CHECK_STATUS(encode_discover_resp(bad, byte_span{ out, sizeof out }, &out_len),
                         Status::InvalidArgument);
        MCT_CHECK_STATUS(encode_discover_resp(resp, byte_span{ out, 37 }, &out_len),
                         Status::BufferTooSmall);
        MCT_CHECK_STATUS(encode_discover_resp(resp, byte_span{ out, 38 }, &out_len), Status::Ok);
    }

    return mctest::report();
}
