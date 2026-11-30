// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_grp.cpp
//
// Stage 7: §11.1 CHAN-ENC envelope, §12 channel hash + secret
// derivation, §11.8 GRP_TXT (TxtMsgPlaintext shape), §11.9 GRP_DATA.
//
// Vectors (all flood-routed with no path):
//
//   grp_txt_flood_public_channel              16 B PSK, hash 0x11
//   grp_data_flood_dev_namespace              16 B PSK, hash 0x11
//   grp_txt_flood_private_channel_32byte_psk  32 B PSK, hash 0xae
//
// Needs SHA-256 / HMAC / AES at runtime; no Ed25519 / X25519 here, so
// runs unconditionally on OPENSSL and MBEDTLS.  Excluded on NULL.

#include "test_main.h"
#include "meshcore/meshcore.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using meshcore_lite::byte_span;
using meshcore_lite::ChanEncEnvelope;
using meshcore_lite::chan_enc_decrypt;
using meshcore_lite::chan_enc_encrypt;
using meshcore_lite::channel_hash_from_psk;
using meshcore_lite::channel_secret_from_psk;
using meshcore_lite::const_byte_span;
using meshcore_lite::decode_chan_enc_envelope;
using meshcore_lite::decode_frame;
using meshcore_lite::decode_grp_data_plaintext;
using meshcore_lite::decode_txt_msg_plaintext;
using meshcore_lite::encode_chan_enc_envelope;
using meshcore_lite::encode_grp_data_plaintext;
using meshcore_lite::encode_txt_msg_plaintext;
using meshcore_lite::Frame;
using meshcore_lite::GrpDataPlaintext;
using meshcore_lite::pack_txt_flags;
using meshcore_lite::PayloadType;
using meshcore_lite::Status;
using meshcore_lite::TxtMsgPlaintext;
using meshcore_lite::TxtType;

struct Buf { std::uint8_t data[256]; std::size_t size = 0; };

Buf hex(const char* h) {
    Buf b;
    const std::size_t hlen = std::strlen(h);
    if (hlen > 2 * sizeof b.data) {
        std::fprintf(stderr, "hex too long\n"); std::abort();
    }
    Status s = meshcore_lite::hex_decode(
        const_byte_span{ reinterpret_cast<const std::uint8_t*>(h), hlen },
        byte_span      { b.data, sizeof b.data }, &b.size);
    if (s != Status::Ok) { std::fprintf(stderr, "hex_decode fail: %s\n", h); std::abort(); }
    return b;
}

}  // namespace

int main() {
    // ---- §12 channel hash + secret derivation ------------------------------
    {
        // 16-byte PSK -> hash byte 0x11.
        Buf psk16 = hex("8b3387e9c5cdea6ac9e5edbaa115cd72");
        MCT_CHECK_EQ(psk16.size, std::size_t{16});
        MCT_CHECK_EQ(static_cast<int>(channel_hash_from_psk(
            const_byte_span{ psk16.data, 16 })), 0x11);

        std::uint8_t secret16[32];
        Status s = channel_secret_from_psk(
            const_byte_span{ psk16.data, 16 }, secret16);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_BYTES_EQ(secret16, 16, psk16.data, 16);
        for (int i = 16; i < 32; ++i) MCT_CHECK_EQ(static_cast<int>(secret16[i]), 0);

        // 32-byte PSK -> hash byte 0xae, secret = PSK as-is.
        Buf psk32 = hex("0102030405060708090a0b0c0d0e0f10"
                        "1112131415161718191a1b1c1d1e1f20");
        MCT_CHECK_EQ(psk32.size, std::size_t{32});
        MCT_CHECK_EQ(static_cast<int>(channel_hash_from_psk(
            const_byte_span{ psk32.data, 32 })), 0xae);

        std::uint8_t secret32[32];
        s = channel_secret_from_psk(const_byte_span{ psk32.data, 32 }, secret32);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_BYTES_EQ(secret32, 32, psk32.data, 32);

        // 17-byte / 31-byte PSK -> rejected.
        std::uint8_t junk[17] = {};
        s = channel_secret_from_psk(const_byte_span{ junk, 17 }, secret32);
        MCT_CHECK(s == Status::MalformedFrame);
    }

    // ---- §11.9 GRP_DATA plaintext round-trip (no encryption) --------------
    {
        const std::uint8_t data[5] = { 0x01, 0x02, 0x03, 0x04, 0x05 };
        GrpDataPlaintext pt;
        pt.data_type = 0xFF42u;
        pt.data = const_byte_span{ data, 5 };

        std::uint8_t out[32];
        std::size_t  out_len = 0;
        Status s = encode_grp_data_plaintext(pt, byte_span{ out, sizeof out }, &out_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(out_len, std::size_t{8});  // 2 + 1 + 5
        // Wire bytes: 0x42 0xFF 0x05 01 02 03 04 05
        MCT_CHECK_EQ(static_cast<int>(out[0]), 0x42);
        MCT_CHECK_EQ(static_cast<int>(out[1]), 0xFF);
        MCT_CHECK_EQ(static_cast<int>(out[2]), 0x05);

        // Decode the same bytes (zero-padded to 16 to mimic composite_decrypt
        // output).
        std::uint8_t padded[16] = {};
        std::memcpy(padded, out, out_len);
        GrpDataPlaintext rt;
        s = decode_grp_data_plaintext(const_byte_span{ padded, 16 }, rt);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(rt.data_type), 0xFF42);
        MCT_CHECK_EQ(rt.data.size, std::size_t{5});
        MCT_CHECK_BYTES_EQ(rt.data.data, 5, data, 5);

        // data_len overflow: 256 bytes is too long.
        std::uint8_t big[256] = {};
        pt.data = const_byte_span{ big, 256 };
        s = encode_grp_data_plaintext(pt, byte_span{ out, sizeof out }, &out_len);
        MCT_CHECK(s == Status::PayloadTooLong);
    }

    // ---- Three CHAN-ENC vectors: full decrypt + parse + re-encrypt --------
    struct ChanEncFixture {
        const char*  label;
        const char*  raw_frame_hex;
        const char*  psk_hex;
        std::uint8_t expected_channel_hash;
        std::uint8_t inner_payload_type;   // PayloadType::GrpTxt or GrpData
        // For GRP_TXT: expected body string
        const char*  expected_grp_txt_body;
        std::uint32_t expected_grp_txt_timestamp;
        // For GRP_DATA:
        std::uint16_t expected_grp_data_type;
        const char*   expected_grp_data_hex;
    };

    constexpr ChanEncFixture kFixtures[] = {
        {
            "grp_txt_flood_public_channel",
            "15001195511e5af31a4cf943a6e27a5a11fc1c4d39b587042cc5c26ebf55942a5c300b90d1",
            "8b3387e9c5cdea6ac9e5edbaa115cd72",
            0x11,
            static_cast<std::uint8_t>(PayloadType::GrpTxt),
            "Alice: hello channel", 1730000200u,
            0, "",
        },
        {
            "grp_data_flood_dev_namespace",
            "19001129551302c0f5b8ba657c17500654c82e9325",
            "8b3387e9c5cdea6ac9e5edbaa115cd72",
            0x11,
            static_cast<std::uint8_t>(PayloadType::GrpData),
            "", 0,
            0xFF42, "0102030405",
        },
        {
            "grp_txt_flood_private_channel_32byte_psk",
            "1500ae7875957d89c9801cefeab2443987fcdb8a528833c7885136dabadfeb830fd36910e7",
            "0102030405060708090a0b0c0d0e0f10"
            "1112131415161718191a1b1c1d1e1f20",
            0xae,
            static_cast<std::uint8_t>(PayloadType::GrpTxt),
            "Alice: secret message", 1730000200u,
            0, "",
        },
    };

    for (const auto& fx : kFixtures) {
        std::printf("[grp]   %s\n", fx.label);

        Buf raw = hex(fx.raw_frame_hex);
        Buf psk = hex(fx.psk_hex);

        // Derive channel hash and secret.
        const std::uint8_t got_hash = channel_hash_from_psk(
            const_byte_span{ psk.data, psk.size });
        MCT_CHECK_EQ(static_cast<int>(got_hash),
                     static_cast<int>(fx.expected_channel_hash));

        std::uint8_t secret[32];
        Status s = channel_secret_from_psk(
            const_byte_span{ psk.data, psk.size }, secret);
        MCT_CHECK(s == Status::Ok);

        // Decode the frame envelope.
        Frame f;
        s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type),
                     static_cast<int>(fx.inner_payload_type));

        // Decode the CHAN-ENC envelope and verify channel_hash matches.
        ChanEncEnvelope env;
        s = decode_chan_enc_envelope(f.payload, env);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(env.channel_hash),
                     static_cast<int>(fx.expected_channel_hash));

        // Decrypt.
        std::uint8_t padded_pt[256];
        std::size_t  padded_pt_len = 0;
        s = chan_enc_decrypt(secret,
                             f.payload,
                             byte_span{ padded_pt, sizeof padded_pt },
                             &padded_pt_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(padded_pt_len, env.ciphertext.size);

        // Parse and re-encode based on inner payload type.
        if (fx.inner_payload_type == static_cast<std::uint8_t>(PayloadType::GrpTxt)) {
            TxtMsgPlaintext pt;
            s = decode_txt_msg_plaintext(
                const_byte_span{ padded_pt, padded_pt_len }, pt);
            MCT_CHECK(s == Status::Ok);
            MCT_CHECK_EQ(pt.timestamp, fx.expected_grp_txt_timestamp);
            MCT_CHECK_EQ(static_cast<int>(pt.txt_type), 0);
            MCT_CHECK_EQ(pt.body.size, std::strlen(fx.expected_grp_txt_body));
            MCT_CHECK_BYTES_EQ(pt.body.data, pt.body.size,
                               reinterpret_cast<const std::uint8_t*>(fx.expected_grp_txt_body),
                               std::strlen(fx.expected_grp_txt_body));

            // Re-encode plaintext, re-encrypt.
            std::uint8_t pt_buf[256];
            std::size_t  pt_len = 0;
            s = encode_txt_msg_plaintext(pt, byte_span{ pt_buf, sizeof pt_buf }, &pt_len);
            MCT_CHECK(s == Status::Ok);

            std::uint8_t out_payload[256];
            std::size_t  out_payload_len = 0;
            s = chan_enc_encrypt(secret, env.channel_hash,
                                  const_byte_span{ pt_buf, pt_len },
                                  byte_span{ out_payload, sizeof out_payload },
                                  &out_payload_len);
            MCT_CHECK(s == Status::Ok);
            MCT_CHECK_BYTES_EQ(out_payload, out_payload_len,
                               f.payload.data, f.payload.size);
        } else {
            GrpDataPlaintext pt;
            s = decode_grp_data_plaintext(
                const_byte_span{ padded_pt, padded_pt_len }, pt);
            MCT_CHECK(s == Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(pt.data_type),
                         static_cast<int>(fx.expected_grp_data_type));
            Buf exp_data = hex(fx.expected_grp_data_hex);
            MCT_CHECK_EQ(pt.data.size, exp_data.size);
            MCT_CHECK_BYTES_EQ(pt.data.data, pt.data.size,
                               exp_data.data, exp_data.size);

            // Re-encode plaintext, re-encrypt.
            std::uint8_t pt_buf[256];
            std::size_t  pt_len = 0;
            s = encode_grp_data_plaintext(pt, byte_span{ pt_buf, sizeof pt_buf }, &pt_len);
            MCT_CHECK(s == Status::Ok);

            std::uint8_t out_payload[256];
            std::size_t  out_payload_len = 0;
            s = chan_enc_encrypt(secret, env.channel_hash,
                                  const_byte_span{ pt_buf, pt_len },
                                  byte_span{ out_payload, sizeof out_payload },
                                  &out_payload_len);
            MCT_CHECK(s == Status::Ok);
            MCT_CHECK_BYTES_EQ(out_payload, out_payload_len,
                               f.payload.data, f.payload.size);
        }
    }

    return mctest::report();
}
