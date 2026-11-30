// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_multipart.cpp
//
// Stage 7: §11.13 MULTIPART codec.  Drives the single multipart_ack
// synthetic vector, plus sub-header packing micro-tests.
//
// The vector:
//
//   multipart_ack_remaining_2     remaining=2, inner_type=ACK,
//                                 ack_crc=0x49f6cf60.  Direct-routed
//                                 with path 0x68,0xe7 (relay -> alice).

#include "test_main.h"
#include "meshcore/meshcore.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using meshcore_lite::byte_span;
using meshcore_lite::const_byte_span;
using meshcore_lite::decode_ack;
using meshcore_lite::decode_frame;
using meshcore_lite::decode_multipart;
using meshcore_lite::encode_multipart;
using meshcore_lite::Frame;
using meshcore_lite::MultipartHeader;
using meshcore_lite::multipart_inner_type;
using meshcore_lite::multipart_remaining;
using meshcore_lite::pack_multipart_sub_header;
using meshcore_lite::PayloadType;
using meshcore_lite::Status;
using meshcore_lite::Ack;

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
    // ---- sub-header pack/unpack micro-tests -------------------------------
    {
        // remaining=2, inner=3 -> 0x23
        MCT_CHECK_EQ(static_cast<int>(pack_multipart_sub_header(2, 3)), 0x23);
        MCT_CHECK_EQ(static_cast<int>(multipart_remaining(0x23)),       2);
        MCT_CHECK_EQ(static_cast<int>(multipart_inner_type(0x23)),      3);

        // remaining=15, inner=15 -> 0xFF
        MCT_CHECK_EQ(static_cast<int>(pack_multipart_sub_header(15, 15)), 0xFF);
        MCT_CHECK_EQ(static_cast<int>(multipart_remaining(0xFF)),         15);
        MCT_CHECK_EQ(static_cast<int>(multipart_inner_type(0xFF)),        15);

        // remaining=0, inner=0 -> 0x00
        MCT_CHECK_EQ(static_cast<int>(pack_multipart_sub_header(0, 0)), 0x00);

        // Argument values >15 truncated to low 4 bits in pack.
        MCT_CHECK_EQ(static_cast<int>(pack_multipart_sub_header(0x12, 0x34)), 0x24);
    }

    // ---- multipart_ack_remaining_2 vector ---------------------------------
    {
        std::printf("[mp]    multipart_ack_remaining_2\n");
        Buf raw = hex("2a0268e72349f6cf60");
        MCT_CHECK_EQ(raw.size, std::size_t{9});

        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type),
                     static_cast<int>(PayloadType::Multipart));

        // Path = relay (0x68) -> alice (0xe7).
        MCT_CHECK_EQ(f.path.size, std::size_t{2});
        MCT_CHECK_EQ(static_cast<int>(f.path.data[0]), 0x68);
        MCT_CHECK_EQ(static_cast<int>(f.path.data[1]), 0xe7);

        MultipartHeader mh;
        s = decode_multipart(f.payload, mh);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(mh.remaining), 2);
        MCT_CHECK_EQ(static_cast<int>(mh.inner_payload_type), 3);   // ACK
        MCT_CHECK_EQ(mh.inner_payload.size, std::size_t{4});

        // The inner_payload bytes are exactly an ACK 4-byte CRC.
        Ack ack;
        s = decode_ack(mh.inner_payload, ack);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(ack.crc[0]), 0x49);
        MCT_CHECK_EQ(static_cast<int>(ack.crc[1]), 0xf6);
        MCT_CHECK_EQ(static_cast<int>(ack.crc[2]), 0xcf);
        MCT_CHECK_EQ(static_cast<int>(ack.crc[3]), 0x60);

        // Re-encode the multipart payload and verify byte equality.
        std::uint8_t out[16];
        std::size_t  out_len = 0;
        s = encode_multipart(mh, byte_span{ out, sizeof out }, &out_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(out_len, std::size_t{5});
        MCT_CHECK_BYTES_EQ(out, out_len, f.payload.data, f.payload.size);
    }

    // ---- empty payload -> MalformedFrame ----------------------------------
    {
        std::uint8_t empty[1] = {0};   // size=0 case
        MultipartHeader mh;
        Status s = decode_multipart(const_byte_span{ empty, 0 }, mh);
        MCT_CHECK(s == Status::MalformedFrame);
    }

    return mctest::report();
}
