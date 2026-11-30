// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_control.cpp
//
// Stage 7: §11.14 CONTROL codecs.
//
// Vectors:
//
//   control_discover_req_no_since           tag=0xCAFEBABE, type_filter=0xFF, since absent
//   control_discover_req_with_since_prefix_only
//                                           tag=0xCAFEBABE, type_filter=0x06,
//                                           prefix_only=1, since=1730000000
//   control_discover_resp_prefix_chat_node  alice (8-byte pubkey prefix, type 1, snr_x4=24)
//   control_discover_resp_full_repeater     relay (32-byte pubkey, type 2, snr_x4=-20)
//
// All four are envelope-only (route_type=2 direct, payload_type=11),
// no encryption.  Tests run on every backend including NULL.

#include "test_main.h"
#include "meshcore/meshcore.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using meshcore_lite::byte_span;
using meshcore_lite::const_byte_span;
using meshcore_lite::control_flags_low_nibble;
using meshcore_lite::control_sub_type;
using meshcore_lite::decode_discover_req;
using meshcore_lite::decode_discover_resp;
using meshcore_lite::decode_frame;
using meshcore_lite::DiscoverReq;
using meshcore_lite::DiscoverResp;
using meshcore_lite::encode_discover_req;
using meshcore_lite::encode_discover_resp;
using meshcore_lite::Frame;
using meshcore_lite::pack_control_first_byte;
using meshcore_lite::PayloadType;
using meshcore_lite::Status;

struct Buf { std::uint8_t data[256]; std::size_t size = 0; };

Buf hex(const char* h) {
    Buf b;
    const std::size_t hlen = std::strlen(h);
    if (hlen > 2 * sizeof b.data) { std::abort(); }
    Status s = meshcore_lite::hex_decode(
        const_byte_span{ reinterpret_cast<const std::uint8_t*>(h), hlen },
        byte_span      { b.data, sizeof b.data }, &b.size);
    if (s != Status::Ok) { std::abort(); }
    return b;
}

}  // namespace

int main() {
    // ---- first-byte helpers ------------------------------------------------
    {
        // sub_type=8, flags=1 -> 0x81
        MCT_CHECK_EQ(static_cast<int>(pack_control_first_byte(8, 1)), 0x81);
        MCT_CHECK_EQ(static_cast<int>(control_sub_type(0x81)),         8);
        MCT_CHECK_EQ(static_cast<int>(control_flags_low_nibble(0x81)), 1);

        MCT_CHECK_EQ(static_cast<int>(pack_control_first_byte(9, 2)), 0x92);
        MCT_CHECK_EQ(static_cast<int>(control_sub_type(0x92)),         9);
        MCT_CHECK_EQ(static_cast<int>(control_flags_low_nibble(0x92)), 2);
    }

    // ---- DISCOVER_REQ no-since vector -------------------------------------
    {
        std::printf("[ctrl]  control_discover_req_no_since\n");
        Buf raw = hex("2e0080ffbebafeca");
        MCT_CHECK_EQ(raw.size, std::size_t{8});

        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type),
                     static_cast<int>(PayloadType::Control));
        MCT_CHECK_EQ(f.payload.size, std::size_t{6});

        DiscoverReq req;
        s = decode_discover_req(f.payload, req);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK(!req.prefix_only);
        MCT_CHECK_EQ(static_cast<int>(req.type_filter), 0xFF);
        MCT_CHECK_EQ(req.tag, std::uint32_t{0xCAFEBABEu});
        MCT_CHECK(!req.has_since);
        MCT_CHECK_EQ(req.since, std::uint32_t{0u});

        // Re-encode: must produce 6 bytes matching the original payload.
        std::uint8_t out[16];
        std::size_t  out_len = 0;
        s = encode_discover_req(req, byte_span{ out, sizeof out }, &out_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(out_len, std::size_t{6});
        MCT_CHECK_BYTES_EQ(out, out_len, f.payload.data, f.payload.size);
    }

    // ---- DISCOVER_REQ with-since prefix-only vector -----------------------
    {
        std::printf("[ctrl]  control_discover_req_with_since_prefix_only\n");
        Buf raw = hex("2e008106bebafeca80b41d67");
        MCT_CHECK_EQ(raw.size, std::size_t{12});

        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(f.payload.size, std::size_t{10});

        DiscoverReq req;
        s = decode_discover_req(f.payload, req);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK(req.prefix_only);
        MCT_CHECK_EQ(static_cast<int>(req.type_filter), 0x06);
        MCT_CHECK_EQ(req.tag,   std::uint32_t{0xCAFEBABEu});
        MCT_CHECK(req.has_since);
        MCT_CHECK_EQ(req.since, std::uint32_t{1730000000u});

        std::uint8_t out[16];
        std::size_t  out_len = 0;
        s = encode_discover_req(req, byte_span{ out, sizeof out }, &out_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(out_len, std::size_t{10});
        MCT_CHECK_BYTES_EQ(out, out_len, f.payload.data, f.payload.size);
    }

    // ---- malformed payload lengths ----------------------------------------
    {
        // 5-byte payload: not 6 or 10 -> MalformedFrame
        std::uint8_t bad5[5] = { 0x80, 0xff, 0xbe, 0xba, 0xfe };
        DiscoverReq req;
        Status s = decode_discover_req(const_byte_span{ bad5, 5 }, req);
        MCT_CHECK(s == Status::MalformedFrame);

        // 7-byte payload: not 6 or 10 -> MalformedFrame
        std::uint8_t bad7[7] = { 0x80, 0xff, 0xbe, 0xba, 0xfe, 0xca, 0x12 };
        s = decode_discover_req(const_byte_span{ bad7, 7 }, req);
        MCT_CHECK(s == Status::MalformedFrame);

        // Wrong sub-type
        std::uint8_t wrong_sub[6] = { 0x70, 0xff, 0xbe, 0xba, 0xfe, 0xca };
        s = decode_discover_req(const_byte_span{ wrong_sub, 6 }, req);
        MCT_CHECK(s == Status::MalformedFrame);
    }

    // ---- DISCOVER_RESP prefix vector --------------------------------------
    {
        std::printf("[ctrl]  control_discover_resp_prefix_chat_node\n");
        Buf raw = hex("2e009118bebafecae734ea6c2b6257de");
        MCT_CHECK_EQ(raw.size, std::size_t{16});

        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(f.payload.size, std::size_t{14});

        DiscoverResp resp;
        s = decode_discover_resp(f.payload, resp);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(resp.node_type), 1);   // chat
        MCT_CHECK_EQ(static_cast<int>(resp.snr_x4),    24);
        MCT_CHECK_EQ(resp.tag, std::uint32_t{0xCAFEBABEu});
        MCT_CHECK(resp.is_prefix);
        MCT_CHECK_EQ(resp.pubkey.size, std::size_t{8});
        // pubkey prefix should be alice's first 8 bytes.
        Buf exp_prefix = hex("e734ea6c2b6257de");
        MCT_CHECK_BYTES_EQ(resp.pubkey.data, 8, exp_prefix.data, 8);

        // Re-encode.
        std::uint8_t out[64];
        std::size_t  out_len = 0;
        s = encode_discover_resp(resp, byte_span{ out, sizeof out }, &out_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(out_len, std::size_t{14});
        MCT_CHECK_BYTES_EQ(out, out_len, f.payload.data, f.payload.size);
    }

    // ---- DISCOVER_RESP full vector ----------------------------------------
    {
        std::printf("[ctrl]  control_discover_resp_full_repeater\n");
        Buf raw = hex("2e0092ecbebafeca68460ebef3b138164ec7fd8610e95800df7598f70f2f2ea7db5172ac74ebc144");
        MCT_CHECK_EQ(raw.size, std::size_t{40});

        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(f.payload.size, std::size_t{38});

        DiscoverResp resp;
        s = decode_discover_resp(f.payload, resp);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(resp.node_type), 2);     // repeater
        MCT_CHECK_EQ(static_cast<int>(resp.snr_x4),    -20);
        MCT_CHECK_EQ(resp.tag, std::uint32_t{0xCAFEBABEu});
        MCT_CHECK(!resp.is_prefix);
        MCT_CHECK_EQ(resp.pubkey.size, std::size_t{32});

        Buf exp_pk = hex("68460ebef3b138164ec7fd8610e95800df7598f70f2f2ea7db5172ac74ebc144");
        MCT_CHECK_BYTES_EQ(resp.pubkey.data, 32, exp_pk.data, 32);

        std::uint8_t out[64];
        std::size_t  out_len = 0;
        s = encode_discover_resp(resp, byte_span{ out, sizeof out }, &out_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(out_len, std::size_t{38});
        MCT_CHECK_BYTES_EQ(out, out_len, f.payload.data, f.payload.size);
    }

    return mctest::report();
}
