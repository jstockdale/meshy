// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_path.cpp
//
// Stage 7: §11.11 PATH plaintext codec inside a PAIR-ENC envelope.
//
// Two synthetic vectors:
//
//   path_return_no_extra_dummy_0xff   bob -> alice, 1-hop path 0x68,
//                                      extra_type=0xFF + 4 dummy bytes
//                                      (0xCAFEBABE, masked = 0x0F = RawCustom)
//   path_return_with_ack_piggyback    bob -> alice, 1-hop path 0x68,
//                                      extra_type=0x03 (ACK) + 4-byte CRC
//                                      0x49f6cf60 (the same CRC the
//                                      ack_flood vector carries)
//
// Both decrypt with the alice<->bob pinned shared secret.  Test
// confirms the path bytes round-trip, the masked extra_type matches
// expectations, and the extra_data span carries the expected bytes
// (with possible §3 zero-pad tail).

#include "test_main.h"
#include "meshcore/meshcore.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using meshcore_lite::byte_span;
using meshcore_lite::composite_decrypt;
using meshcore_lite::composite_encrypt;
using meshcore_lite::const_byte_span;
using meshcore_lite::decode_frame;
using meshcore_lite::decode_pair_enc_envelope;
using meshcore_lite::decode_path_return_plaintext;
using meshcore_lite::encode_pair_enc_envelope;
using meshcore_lite::encode_path_return_plaintext;
using meshcore_lite::Frame;
using meshcore_lite::PairEncEnvelope;
using meshcore_lite::path_extra_is_dummy;
using meshcore_lite::path_extra_type_masked;
using meshcore_lite::PathReturnPlaintext;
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
    constexpr const char* kAliceBobShared =
        "dc10065ba65914f0acc1a52964511ac3a72b659449140e3a82d0574f62dc423d";

    struct PathFixture {
        const char*   label;
        const char*   raw_frame_hex;
        std::uint8_t  expected_extra_type;       // raw, before masking
        std::uint8_t  expected_extra_type_masked;
        bool          expected_extra_is_dummy;
        // First 4 bytes of the extra_data field on the wire.  For the
        // dummy vector this is the random padding (0xCAFEBABE LE
        // pinned in the JSON); for the ACK piggyback this is the
        // ack_crc bytes 0x49f6cf60.
        const char*   expected_extra_data_first4_hex;
    };

    constexpr PathFixture kFixtures[] = {
        {
            "path_return_no_extra_dummy_0xff",
            "2100e77df8ae8614c8aa7c90a6ca3b487f0377d660b9",
            0xFF, 0x0F, true,  "cafebabe",
        },
        {
            "path_return_with_ack_piggyback",
            "2100e77d7a42908d67def614dc38797cf1e2900d359a",
            0x03, 0x03, false, "49f6cf60",
        },
    };

    Buf shared = hex(kAliceBobShared);
    MCT_CHECK_EQ(shared.size, std::size_t{32});

    for (const auto& fx : kFixtures) {
        std::printf("[path]  %s\n", fx.label);

        Buf raw = hex(fx.raw_frame_hex);
        MCT_CHECK_EQ(raw.size, std::size_t{22});

        // §6 envelope.
        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type),
                     static_cast<int>(PayloadType::Path));

        // PAIR-ENC envelope: bob (0x7d) -> alice (0xe7).
        PairEncEnvelope env;
        s = decode_pair_enc_envelope(f.payload, env);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(env.dest_hash), 0xe7);  // alice
        MCT_CHECK_EQ(static_cast<int>(env.src_hash),  0x7d);  // bob

        // Decrypt.
        std::uint8_t padded_pt[256];
        std::size_t  padded_pt_len = 0;
        s = composite_decrypt(
            shared.data, env.ciphertext, env.mac,
            byte_span{ padded_pt, sizeof padded_pt }, &padded_pt_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(padded_pt_len, env.ciphertext.size);

        // Parse PATH plaintext.
        PathReturnPlaintext pt;
        s = decode_path_return_plaintext(
            const_byte_span{ padded_pt, padded_pt_len }, pt);
        MCT_CHECK(s == Status::Ok);

        // Both fixtures pin path_length_byte = 0x01 (1 hop, 1-byte hash)
        // and the path is just 0x68 (relay's first byte).
        MCT_CHECK_EQ(static_cast<int>(pt.path_length_byte), 0x01);
        MCT_CHECK_EQ(pt.path.size, std::size_t{1});
        MCT_CHECK_EQ(static_cast<int>(pt.path.data[0]), 0x68);

        // extra_type and its masked form.
        MCT_CHECK_EQ(static_cast<int>(pt.extra_type),
                     static_cast<int>(fx.expected_extra_type));
        MCT_CHECK_EQ(static_cast<int>(path_extra_type_masked(pt.extra_type)),
                     static_cast<int>(fx.expected_extra_type_masked));
        MCT_CHECK_EQ(path_extra_is_dummy(pt.extra_type), fx.expected_extra_is_dummy);

        // First 4 bytes of extra_data (real piggyback or dummy random).
        Buf exp = hex(fx.expected_extra_data_first4_hex);
        MCT_CHECK(pt.extra_data.size >= 4);
        MCT_CHECK_BYTES_EQ(pt.extra_data.data, 4, exp.data, 4);

        // Re-encode plaintext and re-encrypt; envelope bytes must match.
        std::uint8_t pt_buf[256];
        std::size_t  pt_len = 0;
        s = encode_path_return_plaintext(pt, byte_span{ pt_buf, sizeof pt_buf }, &pt_len);
        MCT_CHECK(s == Status::Ok);

        std::uint8_t ct_buf[256];
        std::uint8_t mac_buf[2] = {};
        std::size_t  ct_len = 0;
        s = composite_encrypt(
            shared.data, const_byte_span{ pt_buf, pt_len },
            byte_span{ ct_buf, sizeof ct_buf }, mac_buf, &ct_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(ct_len, env.ciphertext.size);
        MCT_CHECK_BYTES_EQ(ct_buf, ct_len, env.ciphertext.data, env.ciphertext.size);
        MCT_CHECK_BYTES_EQ(mac_buf, 2, env.mac, 2);
    }

    return mctest::report();
}
