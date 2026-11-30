// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_advert.cpp
//
// Stage 6: §11.7 ADVERT codec + §13 app-data TLV codec.  Drives the
// three synthetic-vector ADVERT frames through decode + verify +
// app-data parse + re-encode round-trip + signature recompute.
//
// The three vectors:
//
//   advert_chat_alice_name_only       alice / chat / name="Alice"
//   advert_chat_alice_with_location   alice / chat / lat-lon + name
//   advert_repeater_name_only         relay / repeater / name="RepeaterX"
//
// Skipped under NULL and stock mbedTLS 3.6.0 (PSA EdDSA still not
// runtime-implemented there); same MESHCORE_TEST_SKIP_ED25519_SIGN
// flag the bootstrap test uses.

#include "test_main.h"
#include "meshcore/meshcore.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using meshcore_lite::Advert;
using meshcore_lite::AdvertAppData;
using meshcore_lite::AdvertType;
using meshcore_lite::byte_span;
using meshcore_lite::const_byte_span;
using meshcore_lite::decode_advert;
using meshcore_lite::decode_advert_app_data;
using meshcore_lite::decode_frame;
using meshcore_lite::encode_advert;
using meshcore_lite::encode_advert_app_data;
using meshcore_lite::Frame;
using meshcore_lite::PayloadType;
using meshcore_lite::sign_advert;
using meshcore_lite::Status;
using meshcore_lite::verify_advert;

struct Buf { std::uint8_t data[256]; std::size_t size = 0; };

Buf hex(const char* h) {
    Buf b;
    const std::size_t hlen = std::strlen(h);
    if (hlen > 2 * sizeof b.data) {
        std::fprintf(stderr, "hex too long\n");
        std::abort();
    }
    Status s = meshcore_lite::hex_decode(
        const_byte_span{ reinterpret_cast<const std::uint8_t*>(h), hlen },
        byte_span      { b.data, sizeof b.data },
        &b.size);
    if (s != Status::Ok) {
        std::fprintf(stderr, "hex_decode failed: %s\n", h);
        std::abort();
    }
    return b;
}

}  // namespace

int main() {
    // ---- app_data TLV codec, isolated --------------------------------------
    //
    // Spec §13: flags byte | optional fields | optional name.  These
    // hand-built micro-vectors exercise every flag combo the spec
    // allows in isolation, before the full ADVERT vectors below.
    {
        // flags = 0x00 (no fields, no name)
        std::uint8_t b0[1] = { 0x00 };
        AdvertAppData ad;
        Status s = decode_advert_app_data(const_byte_span{ b0, 1 }, ad);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(ad.type), 0);
        MCT_CHECK(!ad.has_lat_lon);
        MCT_CHECK(!ad.has_feature_1);
        MCT_CHECK(!ad.has_feature_2);
        MCT_CHECK(!ad.has_name);
        MCT_CHECK_EQ(ad.name.size, std::size_t{0});

        // flags = 0x81 -- chat type + name
        std::uint8_t b1[6] = { 0x81, 'B','o','b','b','y' };
        s = decode_advert_app_data(const_byte_span{ b1, 6 }, ad);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(ad.type), 1);
        MCT_CHECK( ad.has_name);
        MCT_CHECK_EQ(ad.name.size, std::size_t{5});
        MCT_CHECK_BYTES_EQ(ad.name.data, ad.name.size, b1 + 1, 5);

        // flags = 0x91 -- chat + lat/lon + name; lat=37810000, lon=-122270000
        std::uint8_t b2[1 + 8 + 5];
        b2[0] = 0x91;
        // 37810000 LE: 0x50, 0xef, 0x40, 0x02
        b2[1] = 0x50; b2[2] = 0xef; b2[3] = 0x40; b2[4] = 0x02;
        // -122270000 LE: 0xd0, 0x4e, 0xb6, 0xf8 (two's complement int32)
        b2[5] = 0xd0; b2[6] = 0x4e; b2[7] = 0xb6; b2[8] = 0xf8;
        b2[9]  = 'A'; b2[10] = 'l'; b2[11] = 'i'; b2[12] = 'c'; b2[13] = 'e';
        s = decode_advert_app_data(const_byte_span{ b2, sizeof b2 }, ad);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(ad.type), 1);
        MCT_CHECK( ad.has_lat_lon);
        MCT_CHECK( ad.has_name);
        MCT_CHECK_EQ(ad.latitude_e6,   37810000);
        MCT_CHECK_EQ(ad.longitude_e6, -122270000);
        MCT_CHECK_EQ(ad.name.size, std::size_t{5});
        MCT_CHECK_BYTES_EQ(ad.name.data, 5, b2 + 9, 5);

        // Re-encode and confirm byte-for-byte match.
        std::uint8_t out[32];
        std::size_t  out_len = 0;
        s = encode_advert_app_data(ad, byte_span{ out, sizeof out }, &out_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(out_len, sizeof b2);
        MCT_CHECK_BYTES_EQ(out, out_len, b2, sizeof b2);
    }

    // ---- decoder layout: alice chat-name-only (always runnable) ------------
    //
    // The decoder doesn't need a working Ed25519 backend -- only
    // verify_advert / sign_advert do.  So we always check that the
    // bytes-to-fields parse is correct, even on NULL / mbedTLS-stock.
    {
        const char* raw_hex =
            "1100"
            "e734ea6c2b6257de72355e472aa05a4c487e6b463c029ed306df2f01b5636b58"   // pubkey
            "80b41d67"                                                             // ts LE
            "0c3bde1a1b560b0aaa6a8ab083905dfc904708062e33b65640eaa43fdac45d09"
            "7a4be64bc09cb6d14b5fc17ea13c1b934ee02d4c0f5f9959989955639537cd0c"     // sig
            "81416c696365";                                                         // app_data: 0x81 "Alice"

        Buf raw = hex(raw_hex);
        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type),
                     static_cast<int>(PayloadType::Advert));

        Advert adv;
        s = decode_advert(f.payload, adv);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(adv.pubkey[0]), 0xe7);
        MCT_CHECK_EQ(adv.timestamp, std::uint32_t{1730000000});
        MCT_CHECK_EQ(adv.app_data.size, std::size_t{6});

        AdvertAppData ad;
        s = decode_advert_app_data(adv.app_data, ad);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(ad.type),
                     static_cast<int>(AdvertType::Chat));
        MCT_CHECK( ad.has_name);
        MCT_CHECK(!ad.has_lat_lon);
        MCT_CHECK_EQ(ad.name.size, std::size_t{5});
        MCT_CHECK_BYTES_EQ(ad.name.data, 5,
                           reinterpret_cast<const std::uint8_t*>("Alice"), 5);

        // Re-encode the ADVERT payload and confirm bytes match the
        // original payload section of the frame.
        std::uint8_t out_pl[256];
        std::size_t  out_pl_len = 0;
        s = encode_advert(adv, byte_span{ out_pl, sizeof out_pl }, &out_pl_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_BYTES_EQ(out_pl, out_pl_len,
                           f.payload.data, f.payload.size);
    }

#ifndef MESHCORE_TEST_SKIP_ED25519_SIGN
    // ---- Three synthetic ADVERT vectors: full sign/verify round-trip ------
    struct AdvertFixture {
        const char*    label;
        const char*    raw_frame_hex;
        const char*    seed_hex;             // signer's identity seed
        std::uint8_t   first_pk_byte;
        std::uint32_t  expected_timestamp;
        std::uint8_t   expected_advert_type; // AdvertType numeric
        bool           expected_has_lat_lon;
        std::int32_t   expected_lat_e6;
        std::int32_t   expected_lon_e6;
        const char*    expected_name;
    };
    constexpr AdvertFixture kAdverts[] = {
        {
            "advert_chat_alice_name_only",
            "1100e734ea6c2b6257de72355e472aa05a4c487e6b463c029ed306df2f01b5636b58"
            "80b41d670c3bde1a1b560b0aaa6a8ab083905dfc904708062e33b65640eaa43fdac4"
            "5d097a4be64bc09cb6d14b5fc17ea13c1b934ee02d4c0f5f9959989955639537cd0c"
            "81416c696365",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            0xe7, 1730000000u,
            static_cast<std::uint8_t>(AdvertType::Chat),
            false, 0, 0,
            "Alice",
        },
        {
            "advert_chat_alice_with_location",
            "1100e734ea6c2b6257de72355e472aa05a4c487e6b463c029ed306df2f01b5636b58"
            "80b41d67c4d01f18df6873887812801589f3b449bc26670463ecac33bd03226986f6"
            "07e3fb1046a97c20b1ba3cbe6f45cb5d60f6be2127f8be14fff0895c8fc4512f710f"
            "9150ef4002d04eb6f8416c696365",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            0xe7, 1730000000u,
            static_cast<std::uint8_t>(AdvertType::Chat),
            true, 37810000, -122270000,
            "Alice",
        },
        {
            "advert_repeater_name_only",
            "110068460ebef3b138164ec7fd8610e95800df7598f70f2f2ea7db5172ac74ebc144"
            "80b41d67848718685b289b20218efb827678a28f74bd9ec8142d822f18ce90ff7468"
            "a6e32bab7cdefdd882854a642b8ad6e75c42e75939d9d128ccb562453a65e08d2d05"
            "82526570656174657258",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            0x68, 1730000000u,
            static_cast<std::uint8_t>(AdvertType::Repeater),
            false, 0, 0,
            "RepeaterX",
        },
    };

    for (const auto& fx : kAdverts) {
        std::printf("[advert] %s\n", fx.label);

        Buf raw = hex(fx.raw_frame_hex);
        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type),
                     static_cast<int>(PayloadType::Advert));

        Advert adv;
        s = decode_advert(f.payload, adv);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(adv.pubkey[0]),
                     static_cast<int>(fx.first_pk_byte));
        MCT_CHECK_EQ(adv.timestamp, fx.expected_timestamp);

        AdvertAppData ad;
        s = decode_advert_app_data(adv.app_data, ad);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(ad.type),
                     static_cast<int>(fx.expected_advert_type));
        MCT_CHECK_EQ(ad.has_lat_lon, fx.expected_has_lat_lon);
        if (fx.expected_has_lat_lon) {
            MCT_CHECK_EQ(ad.latitude_e6,  fx.expected_lat_e6);
            MCT_CHECK_EQ(ad.longitude_e6, fx.expected_lon_e6);
        }
        MCT_CHECK( ad.has_name);
        MCT_CHECK_EQ(ad.name.size, std::strlen(fx.expected_name));
        MCT_CHECK_BYTES_EQ(ad.name.data, ad.name.size,
                           reinterpret_cast<const std::uint8_t*>(fx.expected_name),
                           std::strlen(fx.expected_name));

        // Verify signature against the on-wire pubkey + timestamp + app_data.
        MCT_CHECK(verify_advert(adv));

        // Re-encode the ADVERT payload byte-for-byte.
        std::uint8_t out_pl[256];
        std::size_t  out_pl_len = 0;
        s = encode_advert(adv, byte_span{ out_pl, sizeof out_pl }, &out_pl_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_BYTES_EQ(out_pl, out_pl_len,
                           f.payload.data, f.payload.size);

        // Sign the same canonical message with the signer's seed and
        // confirm the resulting signature equals the on-wire one
        // (Ed25519 is deterministic: identical seed + identical
        // message produces an identical 64-byte signature).
        Buf seed = hex(fx.seed_hex);
        MCT_CHECK_EQ(seed.size, std::size_t{32});
        Advert resigned;
        std::memcpy(resigned.pubkey, adv.pubkey, 32);
        resigned.timestamp = adv.timestamp;
        resigned.app_data  = adv.app_data;   // same bytes
        s = sign_advert(seed.data, resigned);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_BYTES_EQ(resigned.signature, 64, adv.signature, 64);

        // Tampered signature must fail verification.
        Advert tampered = adv;
        tampered.signature[0] = static_cast<std::uint8_t>(tampered.signature[0] ^ 0x01u);
        MCT_CHECK(!verify_advert(tampered));

        // Tampered timestamp must also fail (changes the signed
        // message; the pinned signature won't recompute).
        Advert ts_tampered = adv;
        ts_tampered.timestamp = adv.timestamp + 1u;
        MCT_CHECK(!verify_advert(ts_tampered));
    }
#else
    std::printf("[skip]  ADVERT signature verify/sign (active backend lacks PSA EdDSA at runtime)\n");
#endif

    return mctest::report();
}
