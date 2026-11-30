// SPDX-License-Identifier: BSD-3-Clause
//
// meshcore/detail/payload_advert.h
//
// §11.7 ADVERT codec and §13 app-data TLV codec.  Allocation-free.
//
// On the wire (after the §6 envelope), an ADVERT payload is:
//
//     pubkey   (32)
//     timestamp(4 LE)
//     signature(64)
//     app_data (0..32 -- TLV; see §13)
//
// The signature is Ed25519 over `pubkey || timestamp_le || app_data`
// (i.e. the bytes that occupy offsets 0..32 and 100..end of the
// payload, but NOT the signature bytes themselves at offsets 36..100).
// Receivers verify the signature, then apply the §11.7 strict-per-
// pubkey monotonicity check on the timestamp.

#ifndef MESHCORE_LITE_DETAIL_PAYLOAD_ADVERT_H
#define MESHCORE_LITE_DETAIL_PAYLOAD_ADVERT_H

#include "meshcore/detail/common.h"
#include "meshcore/detail/crypto_backend.h"
#include "meshcore/detail/endian.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace meshcore_lite {

inline constexpr std::size_t kAdvertPubkeySize    = 32;
inline constexpr std::size_t kAdvertTimestampSize = 4;
inline constexpr std::size_t kAdvertSignatureSize = 64;
inline constexpr std::size_t kAdvertHeaderSize    =
    kAdvertPubkeySize + kAdvertTimestampSize + kAdvertSignatureSize;  // 100
inline constexpr std::size_t kAdvertMaxAppData    = 32;

// ---------------------------------------------------------------------------
// §13 app-data TLV.
//
//   byte 0:    flags  (low 4 bits = type, then 4 single-bit flags)
//   if has_lat_lon:    4 B int32 LE latitude_e6 + 4 B int32 LE longitude_e6
//   if has_feature_1:  2 B uint16 LE
//   if has_feature_2:  2 B uint16 LE
//   if has_name:       remaining bytes -- UTF-8, NOT null-terminated
//
// flags bit layout:  type(4) | has_lat_lon(1) | has_feat_1(1) | has_feat_2(1) | has_name(1)
// ---------------------------------------------------------------------------

enum class AdvertType : std::uint8_t {
    None       = 0,
    Chat       = 1,
    Repeater   = 2,
    RoomServer = 3,
    Sensor     = 4,
    // 5..15 reserved
};

struct AdvertAppData {
    std::uint8_t   type            = 0;          // low 4 bits of flags
    bool           has_lat_lon     = false;
    bool           has_feature_1   = false;
    bool           has_feature_2   = false;
    bool           has_name        = false;

    std::int32_t   latitude_e6     = 0;
    std::int32_t   longitude_e6    = 0;
    std::uint16_t  feature_1       = 0;
    std::uint16_t  feature_2       = 0;

    // `name` points into the original payload buffer (or the encoder's
    // input).  May span up to whatever is left after the optional fixed
    // fields (capped overall by kAdvertMaxAppData on the wire).
    const_byte_span name;
};

inline std::uint8_t pack_advert_app_data_flags(const AdvertAppData& ad) noexcept {
    std::uint8_t f = static_cast<std::uint8_t>(ad.type & 0x0Fu);
    if (ad.has_lat_lon)   f = static_cast<std::uint8_t>(f | 0x10u);
    if (ad.has_feature_1) f = static_cast<std::uint8_t>(f | 0x20u);
    if (ad.has_feature_2) f = static_cast<std::uint8_t>(f | 0x40u);
    if (ad.has_name)      f = static_cast<std::uint8_t>(f | 0x80u);
    return f;
}

inline Status decode_advert_app_data(const_byte_span ad_bytes,
                                     AdvertAppData&  out) noexcept {
    if (ad_bytes.size > kAdvertMaxAppData) return Status::PayloadTooLong;
    if (ad_bytes.size == 0) {
        out = {};   // entirely absent app_data is legal; flags-byte=0 implied
        return Status::Ok;
    }

    const std::uint8_t flags = ad_bytes.data[0];
    out.type           = static_cast<std::uint8_t>(flags & 0x0Fu);
    out.has_lat_lon    = (flags & 0x10u) != 0;
    out.has_feature_1  = (flags & 0x20u) != 0;
    out.has_feature_2  = (flags & 0x40u) != 0;
    out.has_name       = (flags & 0x80u) != 0;

    std::size_t off = 1;
    if (out.has_lat_lon) {
        if (off + 8 > ad_bytes.size) return Status::MalformedFrame;
        out.latitude_e6  = load_le_i32(ad_bytes.data + off);
        out.longitude_e6 = load_le_i32(ad_bytes.data + off + 4);
        off += 8;
    }
    if (out.has_feature_1) {
        if (off + 2 > ad_bytes.size) return Status::MalformedFrame;
        out.feature_1 = load_le_u16(ad_bytes.data + off);
        off += 2;
    }
    if (out.has_feature_2) {
        if (off + 2 > ad_bytes.size) return Status::MalformedFrame;
        out.feature_2 = load_le_u16(ad_bytes.data + off);
        off += 2;
    }
    if (out.has_name) {
        // Whatever's left.
        out.name = const_byte_span{ ad_bytes.data + off, ad_bytes.size - off };
    } else {
        // No name flag, but if bytes remain it's a malformed app_data.
        if (off != ad_bytes.size) return Status::MalformedFrame;
        out.name = const_byte_span{};
    }
    return Status::Ok;
}

inline Status encode_advert_app_data(const AdvertAppData& ad,
                                     byte_span            out,
                                     std::size_t*         out_len = nullptr) noexcept {
    std::size_t need = 1u
        + (ad.has_lat_lon   ? 8u : 0u)
        + (ad.has_feature_1 ? 2u : 0u)
        + (ad.has_feature_2 ? 2u : 0u)
        + (ad.has_name      ? ad.name.size : 0u);
    if (need > kAdvertMaxAppData) return Status::PayloadTooLong;
    if (need > out.size) return Status::BufferTooSmall;

    std::size_t off = 0;
    out.data[off++] = pack_advert_app_data_flags(ad);
    if (ad.has_lat_lon) {
        store_le_i32(out.data + off,     ad.latitude_e6);
        store_le_i32(out.data + off + 4, ad.longitude_e6);
        off += 8;
    }
    if (ad.has_feature_1) { store_le_u16(out.data + off, ad.feature_1); off += 2; }
    if (ad.has_feature_2) { store_le_u16(out.data + off, ad.feature_2); off += 2; }
    if (ad.has_name && ad.name.size > 0) {
        std::memcpy(out.data + off, ad.name.data, ad.name.size);
        off += ad.name.size;
    }
    if (out_len) *out_len = off;
    return Status::Ok;
}

// ---------------------------------------------------------------------------
// ADVERT payload struct.
// ---------------------------------------------------------------------------

struct Advert {
    std::uint8_t    pubkey[32]    = {};
    std::uint32_t   timestamp     = 0;
    std::uint8_t    signature[64] = {};
    // Raw app_data bytes, used for signature input.  Up to 32 bytes.
    const_byte_span app_data;
};

inline Status decode_advert(const_byte_span payload, Advert& out) noexcept {
    if (payload.size < kAdvertHeaderSize) return Status::MalformedFrame;
    const std::size_t app_data_len = payload.size - kAdvertHeaderSize;
    if (app_data_len > kAdvertMaxAppData) return Status::PayloadTooLong;

    std::memcpy(out.pubkey, payload.data, 32);
    out.timestamp = load_le_u32(payload.data + 32);
    std::memcpy(out.signature, payload.data + 36, 64);
    out.app_data = const_byte_span{ payload.data + 100, app_data_len };
    return Status::Ok;
}

inline Status encode_advert(const Advert& adv,
                            byte_span     out,
                            std::size_t*  out_len = nullptr) noexcept {
    if (adv.app_data.size > kAdvertMaxAppData) return Status::PayloadTooLong;
    const std::size_t need = kAdvertHeaderSize + adv.app_data.size;
    if (out.size < need) return Status::BufferTooSmall;

    std::memcpy(out.data,        adv.pubkey,    32);
    store_le_u32(out.data + 32,  adv.timestamp);
    std::memcpy(out.data + 36,   adv.signature, 64);
    if (adv.app_data.size > 0) {
        std::memcpy(out.data + 100, adv.app_data.data, adv.app_data.size);
    }
    if (out_len) *out_len = need;
    return Status::Ok;
}

// ---------------------------------------------------------------------------
// Signed-message construction & sign / verify.
//
// signed_message = pubkey(32) || timestamp_le(4) || app_data(0..32)
//
// Helper writes the canonical bytes into `out` and returns their
// length, or 0 on insufficient capacity.  Capacity needed:
// 36 + adv.app_data.size, capped at 36 + kAdvertMaxAppData = 68.
// ---------------------------------------------------------------------------

inline std::size_t advert_signed_bytes(const Advert& adv,
                                       byte_span     out) noexcept {
    const std::size_t need = 32u + 4u + adv.app_data.size;
    if (out.size < need) return 0;
    std::memcpy(out.data,      adv.pubkey, 32);
    store_le_u32(out.data + 32, adv.timestamp);
    if (adv.app_data.size > 0) {
        std::memcpy(out.data + 36, adv.app_data.data, adv.app_data.size);
    }
    return need;
}

inline bool verify_advert(const Advert& adv) noexcept {
    std::uint8_t sm[32 + 4 + kAdvertMaxAppData];
    const std::size_t sm_len = advert_signed_bytes(adv, byte_span{ sm, sizeof sm });
    if (sm_len == 0) return false;

    return detail::current_backend()->ed25519_verify(
        adv.pubkey, adv.signature, sm, sm_len);
}

inline Status sign_advert(const std::uint8_t seed[32], Advert& adv) noexcept {
    std::uint8_t sm[32 + 4 + kAdvertMaxAppData];
    const std::size_t sm_len = advert_signed_bytes(adv, byte_span{ sm, sizeof sm });
    if (sm_len == 0) return Status::BufferTooSmall;

    if (!detail::current_backend()->ed25519_sign(seed, sm, sm_len, adv.signature)) {
        // The backend has no Ed25519 (see ed25519_available in identity.h).
        std::memset(adv.signature, 0, sizeof adv.signature);
        return Status::BackendNotAvailable;
    }
    return Status::Ok;
}

}  // namespace meshcore_lite

#endif  // MESHCORE_LITE_DETAIL_PAYLOAD_ADVERT_H
