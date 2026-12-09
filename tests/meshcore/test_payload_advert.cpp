// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_advert.cpp
//
// §11.7 ADVERT codec, §13 app-data TLV codec, and the small-order public
// key guard (identity.h).
//
// Expected values come from generated includes, never from hex typed in
// here:
//
//   payload_vectors.inc     the three ADVERT frames of the spec author's
//                           synthetic pack;
//   crosscheck_vectors.inc  eight ADVERT frames from the implementation
//                           team's cross-check pack (generated from the
//                           spec author's reference meshcore_synth.py,
//                           NOT authoritative) covering the §13 flag
//                           combinations the synthetic pack lacks:
//                           lat/lon without name, feature_1 only,
//                           feature_2 only, both features, everything,
//                           empty app_data, flags byte only, a 32-byte
//                           app_data.
//   identity.h              the small-order table itself, derived by
//                           tests/meshcore/scripts/gen_small_order_table.py (the
//                           py_small_order_table test re-derives it).
//
// Signature sections decide at run time.  When ed25519_available() is
// true they verify every vector and re-sign it byte for byte; when it is
// false (stock mbedTLS 3.6) they assert the documented failure behaviour
// instead: verify_advert() refuses and sign_advert() returns
// BackendNotAvailable.  Under the NULL backend every primitive aborts, so
// MESHY_MESHCORE_TEST_NULL_BACKEND skips signatures, ECDH and hashing at
// compile time; the structural sections, and the small-order refusal in
// verify_advert (which must happen before any backend call), still run.

#include "test_main.h"
#include "vector_util.h"
#include "meshy/meshcore/meshcore.h"
#include "payload_vectors.inc"
#include "crosscheck_vectors.inc"

#include <cstdio>
#include <cstring>

namespace {

using namespace meshy::meshcore;
using vu::Buf;
using vu::hex;
using vu::u8;

#if defined(MESHY_MESHCORE_TEST_NULL_BACKEND)
constexpr bool kWithCrypto = false;
#else
constexpr bool kWithCrypto = true;
#endif

// 0 = no Ed25519 checks (NULL), 1 = backend has Ed25519, 2 = it does not.
int g_ed25519_mode = 0;

// Signature checks for one decoded advert, by what the backend can do.
void check_signature(const Advert& adv, const Buf& signer_seed, bool signature_valid) {
    if (g_ed25519_mode == 1) {
        MCT_CHECK_EQ(verify_advert(adv), signature_valid);
        // Ed25519 is deterministic: re-signing gives the on-air signature.
        Advert resigned;
        std::memcpy(resigned.pubkey, adv.pubkey, 32);
        resigned.timestamp = adv.timestamp;
        resigned.app_data  = adv.app_data;
        MCT_CHECK_STATUS(sign_advert(signer_seed.data, resigned), Status::Ok);
        MCT_CHECK_BYTES_EQ(resigned.signature, 64, adv.signature, 64);
        // Tampering with the signature or the timestamp breaks it.
        Advert t = adv;
        t.signature[0] = static_cast<std::uint8_t>(t.signature[0] ^ 0x01u);
        MCT_CHECK(!verify_advert(t));
        t = adv;
        t.timestamp = adv.timestamp + 1u;
        MCT_CHECK(!verify_advert(t));
    } else if (g_ed25519_mode == 2) {
        MCT_CHECK(!verify_advert(adv));
        Advert resigned = adv;
        MCT_CHECK_STATUS(sign_advert(signer_seed.data, resigned), Status::BackendNotAvailable);
        const std::uint8_t zero[64] = {};
        MCT_CHECK_BYTES_EQ(resigned.signature, 64, zero, 64);
    }
}

// Mock primitives for generate_identity: a constant "random" seed whose
// "public key" always starts with the reserved byte 0xFF, so every
// attempt is rejected (port of reproducer r05, case "identity").
bool mock_rng_5a(std::uint8_t* out, std::size_t n) { std::memset(out, 0x5A, n); return true; }
bool mock_pk_ff(const std::uint8_t*, std::uint8_t pk[32]) { std::memset(pk, 0xFF, 32); return true; }

// The fixture whose public key is `pk`, or SIZE_MAX.
std::size_t fixture_of(const std::uint8_t pk[32]) {
    for (std::size_t k = 0; k < payload_vectors::kIdentities_count; ++k) {
        const Buf f = hex(payload_vectors::kIdentities[k].pubkey_hex);
        if (std::memcmp(f.data, pk, 32) == 0) return k;
    }
    return static_cast<std::size_t>(-1);
}

}  // namespace

int main() {
#if defined(MESHY_MESHCORE_TEST_NULL_BACKEND)
    g_ed25519_mode = 0;
    std::printf("[skip]  ADVERT signatures, ECDH and hashes: NULL backend "
                "(every crypto primitive aborts by design)\n");
#else
    g_ed25519_mode = ed25519_available() ? 1 : 2;
    if (g_ed25519_mode == 2) {
        std::printf("[skip]  ADVERT sign/verify round trips: this backend has no Ed25519 "
                    "(ed25519_available() is false); checking instead that verify_advert() "
                    "refuses and sign_advert() returns BackendNotAvailable\n");
    }
#endif

    MCT_CHECK_EQ(payload_vectors::kAdvertVecs_count,    std::size_t{3});
    MCT_CHECK_EQ(crosscheck_vectors::kAdvertVecs_count, std::size_t{8});

    // ---- The synthetic pack's three ADVERT frames ---------------------------
    for (std::size_t i = 0; i < payload_vectors::kAdvertVecs_count; ++i) {
        const auto& v = payload_vectors::kAdvertVecs[i];
        std::printf("[advert] %s\n", v.frame.label);
        const Buf raw = hex(v.frame.raw_frame_hex);
        const Buf pk  = hex(v.pubkey_hex);
        const Buf seed = hex(payload_vectors::kIdentities[v.signer].seed_hex);

        Frame f;
        MCT_CHECK_STATUS(decode_frame(raw.span(), f), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type), static_cast<int>(PayloadType::Advert));
        vu::check_frame(v.frame, raw, f, kWithCrypto);

        Advert adv;
        MCT_CHECK_STATUS(decode_advert(f.payload, adv), Status::Ok);
        MCT_CHECK_BYTES_EQ(adv.pubkey, 32, pk.data, pk.size);          // all 32 bytes
        MCT_CHECK_EQ(fixture_of(adv.pubkey), v.signer);
        MCT_CHECK_EQ(adv.timestamp, v.timestamp);
        MCT_CHECK(!is_small_order_pubkey(adv.pubkey));

        AdvertAppData ad;
        MCT_CHECK_STATUS(decode_advert_app_data(adv.app_data, ad), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(ad.type), v.type);
        MCT_CHECK_EQ(ad.has_lat_lon, v.has_lat_lon);
        if (v.has_lat_lon) {
            MCT_CHECK_EQ(ad.latitude_e6,  v.latitude_e6);
            MCT_CHECK_EQ(ad.longitude_e6, v.longitude_e6);
        }
        MCT_CHECK_EQ(ad.has_name, v.has_name);
        if (v.has_name) {
            MCT_CHECK_EQ(ad.name.size, std::strlen(v.name));
            MCT_CHECK_BYTES_EQ(ad.name.data, ad.name.size, u8(v.name), std::strlen(v.name));
        }

        // app_data and the whole payload re-encode byte for byte.
        std::uint8_t app[kAdvertMaxAppData];
        std::size_t  app_len = 0;
        MCT_CHECK_STATUS(encode_advert_app_data(ad, byte_span{ app, sizeof app }, &app_len), Status::Ok);
        MCT_CHECK_BYTES_EQ(app, app_len, adv.app_data.data, adv.app_data.size);
        std::uint8_t pl[kMaxPacketPayload];
        std::size_t  pl_len = 0;
        MCT_CHECK_STATUS(encode_advert(adv, byte_span{ pl, sizeof pl }, &pl_len), Status::Ok);
        MCT_CHECK_BYTES_EQ(pl, pl_len, f.payload.data, f.payload.size);

        check_signature(adv, seed, v.signature_valid);
    }

    // ---- Cross-check pack: every §13 flag combination -----------------------
    {
        bool saw_ll_only = false, saw_f1 = false, saw_f2 = false, saw_both = false,
             saw_all = false, saw_empty = false;
        for (std::size_t i = 0; i < crosscheck_vectors::kAdvertVecs_count; ++i) {
            const auto& v = crosscheck_vectors::kAdvertVecs[i];
            std::printf("[xc]     %s\n", v.label);
            const Buf raw  = hex(v.raw_frame_hex);
            const Buf pk   = hex(v.pubkey_hex);
            const Buf app  = hex(v.app_data_hex);
            const Buf seed = hex(crosscheck_vectors::kIdentities[v.signer].seed_hex);

            Frame f;
            MCT_CHECK_STATUS(decode_frame(raw.span(), f), Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(f.payload_type), static_cast<int>(PayloadType::Advert));

            Advert adv;
            MCT_CHECK_STATUS(decode_advert(f.payload, adv), Status::Ok);
            MCT_CHECK_BYTES_EQ(adv.pubkey, 32, pk.data, pk.size);
            MCT_CHECK_EQ(adv.timestamp, v.timestamp);
            MCT_CHECK_EQ(adv.app_data.size, app.size);
            if (app.size > 0) MCT_CHECK_BYTES_EQ(adv.app_data.data, adv.app_data.size, app.data, app.size);

            AdvertAppData ad;
            MCT_CHECK_STATUS(decode_advert_app_data(adv.app_data, ad), Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(pack_advert_app_data_flags(ad)), v.flags);
            MCT_CHECK_EQ(static_cast<int>(ad.type), v.type);
            MCT_CHECK_EQ(ad.has_lat_lon,   v.has_lat_lon);
            MCT_CHECK_EQ(ad.has_feature_1, v.has_feature_1);
            MCT_CHECK_EQ(ad.has_feature_2, v.has_feature_2);
            MCT_CHECK_EQ(ad.has_name,      v.has_name);
            MCT_CHECK_EQ(ad.latitude_e6,  v.has_lat_lon ? v.latitude_e6  : 0);
            MCT_CHECK_EQ(ad.longitude_e6, v.has_lat_lon ? v.longitude_e6 : 0);
            MCT_CHECK_EQ(static_cast<unsigned>(ad.feature_1), v.has_feature_1 ? v.feature_1 : 0u);
            MCT_CHECK_EQ(static_cast<unsigned>(ad.feature_2), v.has_feature_2 ? v.feature_2 : 0u);
            if (v.has_name) {
                MCT_CHECK_EQ(ad.name.size, std::strlen(v.name));
                MCT_CHECK_BYTES_EQ(ad.name.data, ad.name.size, u8(v.name), std::strlen(v.name));
            } else {
                MCT_CHECK_EQ(ad.name.size, std::size_t{0});
            }

            // Re-encode.  Empty app_data is the one case that does not
            // round-trip: it decodes to a default struct, which encodes as
            // the single byte 0x00 (documented in payload_advert.h).
            std::uint8_t out[kAdvertMaxAppData];
            std::size_t  n = 0;
            MCT_CHECK_STATUS(encode_advert_app_data(ad, byte_span{ out, sizeof out }, &n), Status::Ok);
            if (app.size == 0) {
                MCT_CHECK_EQ(n, std::size_t{1});
                MCT_CHECK_EQ(static_cast<int>(out[0]), 0);
            } else {
                MCT_CHECK_BYTES_EQ(out, n, app.data, app.size);
            }

            std::uint8_t pl[kMaxPacketPayload];
            std::size_t  pl_len = 0;
            MCT_CHECK_STATUS(encode_advert(adv, byte_span{ pl, sizeof pl }, &pl_len), Status::Ok);
            MCT_CHECK_BYTES_EQ(pl, pl_len, f.payload.data, f.payload.size);

            check_signature(adv, seed, v.signature_valid);

            saw_ll_only |= v.has_lat_lon && !v.has_name && !v.has_feature_1 && !v.has_feature_2;
            saw_f1      |= v.has_feature_1 && !v.has_feature_2 && !v.has_lat_lon && !v.has_name;
            saw_f2      |= v.has_feature_2 && !v.has_feature_1 && !v.has_lat_lon && !v.has_name;
            saw_both    |= v.has_feature_1 && v.has_feature_2 && !v.has_lat_lon && !v.has_name;
            saw_all     |= v.has_lat_lon && v.has_feature_1 && v.has_feature_2 && v.has_name;
            saw_empty   |= app.size == 0;
        }
        MCT_CHECK(saw_ll_only && saw_f1 && saw_f2 && saw_both && saw_all && saw_empty);
    }

    // ---- app_data decoder: framing, leniency, full re-initialisation -------
    //
    // Hand-built micro-vectors; each comment gives the flags byte and the
    // §13 fields that follow it.
    {
        AdvertAppData ad;
        // 0x91 = chat + lat/lon + name, but only 7 of the 8 lat/lon bytes.
        const std::uint8_t ll_short[8] = { 0x91, 1, 2, 3, 4, 5, 6, 7 };
        MCT_CHECK_STATUS(decode_advert_app_data(const_byte_span{ ll_short, sizeof ll_short }, ad),
                         Status::MalformedFrame);
        // 0x22 = repeater + feature_1, one byte of it.
        const std::uint8_t f1_short[2] = { 0x22, 0x34 };
        MCT_CHECK_STATUS(decode_advert_app_data(const_byte_span{ f1_short, sizeof f1_short }, ad),
                         Status::MalformedFrame);
        // 0x62 = feature_1 + feature_2, three of the four bytes.
        const std::uint8_t f2_short[4] = { 0x62, 0x01, 0x02, 0x03 };
        MCT_CHECK_STATUS(decode_advert_app_data(const_byte_span{ f2_short, sizeof f2_short }, ad),
                         Status::MalformedFrame);
        // 33 bytes is over the §11.7 / §13 limit.
        std::uint8_t big[33] = { 0x81 };
        std::memset(big + 1, 'n', 32);
        MCT_CHECK_STATUS(decode_advert_app_data(const_byte_span{ big, 33 }, ad), Status::PayloadTooLong);
        MCT_CHECK_STATUS(decode_advert_app_data(const_byte_span{ big, 32 }, ad), Status::Ok);
        MCT_CHECK_EQ(ad.name.size, std::size_t{31});

        // Leniency: no name flag but bytes left over -- ignored, not an error.
        // 0x24 = sensor + feature_1 (0x1234), then two stray bytes.
        const std::uint8_t stray[5] = { 0x24, 0x34, 0x12, 'x', 'y' };
        MCT_CHECK_STATUS(decode_advert_app_data(const_byte_span{ stray, sizeof stray }, ad), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(ad.type), 4);
        MCT_CHECK(ad.has_feature_1);
        MCT_CHECK_EQ(static_cast<int>(ad.feature_1), 0x1234);
        MCT_CHECK(!ad.has_name);
        MCT_CHECK_EQ(ad.name.size, std::size_t{0});

        // A reused struct carries nothing over.  Decode everything ...
        // 0xF1 = chat + all four flags: lat, lon, f1, f2, name "Z".
        const std::uint8_t all[1 + 8 + 2 + 2 + 1] = { 0xF1, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 4, 0, 'Z' };
        MCT_CHECK_STATUS(decode_advert_app_data(const_byte_span{ all, sizeof all }, ad), Status::Ok);
        MCT_CHECK_EQ(ad.latitude_e6, 1);
        MCT_CHECK_EQ(static_cast<int>(ad.feature_2), 4);
        // ... then a flags-only app_data (0x02, repeater): no stale fields.
        const std::uint8_t flags_only[1] = { 0x02 };
        MCT_CHECK_STATUS(decode_advert_app_data(const_byte_span{ flags_only, 1 }, ad), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(ad.type), 2);
        MCT_CHECK(!ad.has_lat_lon && !ad.has_feature_1 && !ad.has_feature_2 && !ad.has_name);
        MCT_CHECK_EQ(ad.latitude_e6, 0);
        MCT_CHECK_EQ(ad.longitude_e6, 0);
        MCT_CHECK_EQ(static_cast<int>(ad.feature_1), 0);
        MCT_CHECK_EQ(static_cast<int>(ad.feature_2), 0);
        MCT_CHECK(ad.name.data == nullptr);
        // ... and a failed decode leaves a default struct too.
        MCT_CHECK_STATUS(decode_advert_app_data(const_byte_span{ all, sizeof all }, ad), Status::Ok);
        MCT_CHECK_STATUS(decode_advert_app_data(const_byte_span{ ll_short, sizeof ll_short }, ad),
                         Status::MalformedFrame);
        MCT_CHECK_EQ(static_cast<int>(ad.type), 0);
        MCT_CHECK(!ad.has_feature_2);
        MCT_CHECK_EQ(static_cast<int>(ad.feature_2), 0);
        // Empty app_data: a default struct.
        MCT_CHECK_STATUS(decode_advert_app_data(const_byte_span{ all, sizeof all }, ad), Status::Ok);
        MCT_CHECK_STATUS(decode_advert_app_data(const_byte_span{}, ad), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(ad.type), 0);
        MCT_CHECK(!ad.has_name && ad.name.data == nullptr);
    }

    // ---- app_data encoder: rejections -----------------------------------
    {
        std::uint8_t out[64];
        std::size_t  n = 0;
        AdvertAppData ad;
        ad.type = 15;                                     // largest 4-bit type
        MCT_CHECK_STATUS(encode_advert_app_data(ad, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(out[0]), 0x0F);
        ad.type = 16;                                     // would spill into has_lat_lon
        MCT_CHECK_STATUS(encode_advert_app_data(ad, byte_span{ out, sizeof out }, &n),
                         Status::InvalidArgument);
        ad.type = 1;

        // Name length is checked before it is added to anything.
        static const std::uint8_t src[40] = {};
        ad.has_name = true;
        ad.name = const_byte_span{ src, static_cast<std::size_t>(-1) };
        MCT_CHECK_STATUS(encode_advert_app_data(ad, byte_span{ out, sizeof out }, &n),
                         Status::PayloadTooLong);
        // 1 + 31 = 32 fits; with lat/lon, 1 + 8 + 23 = 32 fits, 24 does not.
        ad.name = const_byte_span{ src, 31 };
        MCT_CHECK_STATUS(encode_advert_app_data(ad, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{32});
        ad.name = const_byte_span{ src, 32 };
        MCT_CHECK_STATUS(encode_advert_app_data(ad, byte_span{ out, sizeof out }, &n),
                         Status::PayloadTooLong);
        ad.has_lat_lon = true;
        ad.name = const_byte_span{ src, 23 };
        MCT_CHECK_STATUS(encode_advert_app_data(ad, byte_span{ out, sizeof out }, &n), Status::Ok);
        ad.name = const_byte_span{ src, 24 };
        MCT_CHECK_STATUS(encode_advert_app_data(ad, byte_span{ out, sizeof out }, &n),
                         Status::PayloadTooLong);
        ad.name = const_byte_span{ src, 23 };
        MCT_CHECK_STATUS(encode_advert_app_data(ad, byte_span{ out, 31 }, &n), Status::BufferTooSmall);

        // A name the flags would not announce is refused, not dropped.
        ad.has_lat_lon = false;
        ad.has_name = false;
        ad.name = const_byte_span{ u8("Bob"), 3 };
        MCT_CHECK_STATUS(encode_advert_app_data(ad, byte_span{ out, sizeof out }, &n),
                         Status::InvalidArgument);
        // has_name with an empty name: 0x81 alone, and it reads back so.
        ad.has_name = true;
        ad.name = const_byte_span{};
        MCT_CHECK_STATUS(encode_advert_app_data(ad, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{1});
        MCT_CHECK_EQ(static_cast<int>(out[0]), 0x81);
        AdvertAppData rt;
        MCT_CHECK_STATUS(decode_advert_app_data(const_byte_span{ out, n }, rt), Status::Ok);
        MCT_CHECK(rt.has_name);
        MCT_CHECK_EQ(rt.name.size, std::size_t{0});
    }

    // ---- ADVERT payload length limits -------------------------------------
    {
        std::uint8_t p[kAdvertHeaderSize + kAdvertMaxAppData + 1] = {};
        p[0] = 0x42;
        Advert adv;
        MCT_CHECK_STATUS(decode_advert(const_byte_span{ p, kAdvertHeaderSize - 1 }, adv),
                         Status::MalformedFrame);
        MCT_CHECK_STATUS(decode_advert(const_byte_span{ p, kAdvertHeaderSize }, adv), Status::Ok);
        MCT_CHECK_EQ(adv.app_data.size, std::size_t{0});
        MCT_CHECK_STATUS(decode_advert(const_byte_span{ p, kAdvertHeaderSize + kAdvertMaxAppData }, adv),
                         Status::Ok);
        MCT_CHECK_EQ(adv.app_data.size, kAdvertMaxAppData);
        MCT_CHECK_STATUS(decode_advert(const_byte_span{ p, sizeof p }, adv), Status::PayloadTooLong);
        // A failed decode leaves a default struct.
        MCT_CHECK_EQ(static_cast<int>(adv.pubkey[0]), 0);
        MCT_CHECK(adv.app_data.data == nullptr);

        std::uint8_t out[256];
        std::size_t  n = 0;
        adv.app_data = const_byte_span{ p, kAdvertMaxAppData + 1 };
        MCT_CHECK_STATUS(encode_advert(adv, byte_span{ out, sizeof out }, &n), Status::PayloadTooLong);
        adv.app_data = const_byte_span{ p, kAdvertMaxAppData };
        MCT_CHECK_STATUS(encode_advert(adv, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{132});
        MCT_CHECK_STATUS(encode_advert(adv, byte_span{ out, 131 }, &n), Status::BufferTooSmall);

        // advert_signed_bytes: no size arithmetic on an oversize length.
        std::uint8_t sm[68];
        adv.app_data = const_byte_span{ p, static_cast<std::size_t>(-1) - 35 };
        MCT_CHECK_EQ(advert_signed_bytes(adv, byte_span{ sm, sizeof sm }), std::size_t{0});
        MCT_CHECK(!verify_advert(adv));
        adv.app_data = const_byte_span{ p, kAdvertMaxAppData + 1 };
        MCT_CHECK_EQ(advert_signed_bytes(adv, byte_span{ sm, sizeof sm }), std::size_t{0});
        MCT_CHECK(!verify_advert(adv));
        const Buf seed = hex(payload_vectors::kIdentities[0].seed_hex);
        MCT_CHECK_STATUS(sign_advert(seed.data, adv), Status::PayloadTooLong);
        adv.app_data = const_byte_span{ p, kAdvertMaxAppData };
        MCT_CHECK_EQ(advert_signed_bytes(adv, byte_span{ sm, sizeof sm }), std::size_t{68});
        MCT_CHECK_EQ(advert_signed_bytes(adv, byte_span{ sm, 67 }), std::size_t{0});
    }

    // ---- Small-order public keys -------------------------------------------
    //
    // The table is identity.h's, derived from the curve equation by
    // gen_small_order_table.py.  Each entry is checked independently of
    // that script, through the crypto backend: X25519 from any seed must
    // refuse it.
    {
        MCT_CHECK_EQ(detail::kSmallOrderPubkeyCount, std::size_t{14});
        const Buf seed0 = hex(payload_vectors::kIdentities[0].seed_hex);
        for (std::size_t i = 0; i < detail::kSmallOrderPubkeyCount; ++i) {
            const std::uint8_t* key = detail::kSmallOrderPubkeys[i];
            MCT_CHECK(is_small_order_pubkey(key));

            // One flipped bit is not on the list.
            std::uint8_t near[32];
            std::memcpy(near, key, 32);
            near[1] = static_cast<std::uint8_t>(near[1] ^ 0x01u);
            MCT_CHECK(!is_small_order_pubkey(near));

            // Port of reproducer r02: a forged advert under the key, with
            // R = the identity encoding and S = 0, which a verifier without
            // a small-order check accepts for any message.  Under NULL this
            // also proves the refusal happens before any backend call.
            std::uint8_t payload[kAdvertHeaderSize + 5] = {};
            std::memcpy(payload, key, 32);
            store_le_u32(payload + 32, 1900000000u);
            payload[36] = 0x01;                          // R = identity, S = 0
            payload[100] = 0x81;                         // chat, has_name
            std::memcpy(payload + 101, "Evil", 4);
            Advert forged;
            MCT_CHECK_STATUS(decode_advert(const_byte_span{ payload, sizeof payload }, forged), Status::Ok);
            MCT_CHECK(!verify_advert(forged));
            forged.timestamp = 1900000001u;              // "any message"
            MCT_CHECK(!verify_advert(forged));

            if (kWithCrypto) {
                std::uint8_t ss[32];
                std::memset(ss, 0x5A, sizeof ss);
                MCT_CHECK(!detail::current_backend()->x25519_ecdh_from_ed25519(seed0.data, key, ss));
                const std::uint8_t zero[32] = {};
                MCT_CHECK_BYTES_EQ(ss, 32, zero, 32);
            }
        }
        // The fixture keys are ordinary: not on the list, and ECDH works.
        for (std::size_t k = 0; k < payload_vectors::kIdentities_count; ++k) {
            const Buf pk = hex(payload_vectors::kIdentities[k].pubkey_hex);
            MCT_CHECK(!is_small_order_pubkey(pk.data));
            if (kWithCrypto) {
                std::uint8_t ss[32];
                MCT_CHECK(detail::current_backend()->x25519_ecdh_from_ed25519(seed0.data, pk.data, ss));
            }
        }

#if !defined(MESHY_MESHCORE_TEST_NULL_BACKEND)
        // For the record: what the backend's own verify says about the
        // forged identity-key advert.  Informational only, because it is a
        // property of the crypto library and may change; the guard above
        // must hold either way.
        if (g_ed25519_mode == 1) {
            std::uint8_t payload[kAdvertHeaderSize] = {};
            payload[0] = 0x01;
            payload[36] = 0x01;
            Advert forged;
            MCT_CHECK_STATUS(decode_advert(const_byte_span{ payload, sizeof payload }, forged), Status::Ok);
            std::uint8_t sm[36];
            const std::size_t sm_len = advert_signed_bytes(forged, byte_span{ sm, sizeof sm });
            const bool raw_ok = detail::current_backend()->ed25519_verify(
                forged.pubkey, forged.signature, sm, sm_len);
            std::printf("[info]  backend ed25519_verify on the forged identity-key advert: %s "
                        "(verify_advert refuses it regardless)\n",
                        raw_ok ? "ACCEPTS" : "rejects");
        }
#endif
    }

    // ---- Identity: = {} initialisers and the RngExhausted wipe -------------
    {
        Identity id;
        const std::uint8_t zero[32] = {};
        MCT_CHECK_BYTES_EQ(id.seed, 32, zero, 32);
        MCT_CHECK_BYTES_EQ(id.pubkey, 32, zero, 32);

        // Every attempt rejected: RngExhausted, and the last rejected seed
        // (0x5A...) is not left in the caller's struct.  The mock replaces
        // the only two primitives generate_identity calls, so this runs
        // under NULL too.
        detail::CryptoBackend mock = *detail::default_backend();
        mock.random_secure = mock_rng_5a;
        mock.ed25519_pubkey_from_seed = mock_pk_ff;
        detail::set_test_backend(&mock);
        MCT_CHECK_STATUS(generate_identity(id, 3), Status::RngExhausted);
        MCT_CHECK_BYTES_EQ(id.seed, 32, zero, 32);
        MCT_CHECK_BYTES_EQ(id.pubkey, 32, zero, 32);
        // max_attempts = 0 never draws a seed: zeroed struct, RngExhausted.
        std::memset(id.seed, 0x77, 32);
        std::memset(id.pubkey, 0x77, 32);
        MCT_CHECK_STATUS(generate_identity(id, 0), Status::RngExhausted);
        MCT_CHECK_BYTES_EQ(id.seed, 32, zero, 32);
        MCT_CHECK_BYTES_EQ(id.pubkey, 32, zero, 32);
        detail::set_test_backend(nullptr);
    }

    return mctest::report();
}
