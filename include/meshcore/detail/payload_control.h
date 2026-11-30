// SPDX-License-Identifier: BSD-3-Clause
//
// meshcore/detail/payload_control.h
//
// §11.14 CONTROL packet codecs.  Two well-known sub-types:
//
//   DISCOVER_REQ   (sub_type 0x8)  zero-hop direct probe for neighbors
//   DISCOVER_RESP  (sub_type 0x9)  reply to DISCOVER_REQ
//
// CONTROL's first byte packs the sub-type and per-sub-type flags:
//
//   bit 7..4: sub_type (4 bits)
//   bit 3..0: per-sub-type flags (4 bits)
//
// Per the Round-1 spec correction (§11.14): DISCOVER_REQ's `since`
// field is detected purely by total payload length:
//
//   payload_len == 6   no since (treat as 0)
//   payload_len == 10  since = uint32 LE at offset 6
//   anything else      malformed, drop
//
// Bit 1 of the flags nibble is NOT a has_since indicator -- it's
// currently unused.  Implementers who treat it as such will get
// interop bugs.

#ifndef MESHCORE_LITE_DETAIL_PAYLOAD_CONTROL_H
#define MESHCORE_LITE_DETAIL_PAYLOAD_CONTROL_H

#include "meshcore/detail/common.h"
#include "meshcore/detail/endian.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace meshcore_lite {

inline constexpr std::uint8_t kControlSubTypeDiscoverReq  = 0x8;
inline constexpr std::uint8_t kControlSubTypeDiscoverResp = 0x9;

// First-byte helpers: high nibble = sub_type, low nibble = flags.
constexpr std::uint8_t pack_control_first_byte(std::uint8_t sub_type,
                                                std::uint8_t flags_low_nibble) noexcept {
    return static_cast<std::uint8_t>(
        ((sub_type & 0x0Fu) << 4) | (flags_low_nibble & 0x0Fu));
}
constexpr std::uint8_t control_sub_type(std::uint8_t b) noexcept {
    return static_cast<std::uint8_t>((b >> 4) & 0x0Fu);
}
constexpr std::uint8_t control_flags_low_nibble(std::uint8_t b) noexcept {
    return static_cast<std::uint8_t>(b & 0x0Fu);
}

// ---- DISCOVER_REQ ---------------------------------------------------------

struct DiscoverReq {
    bool          prefix_only   = false;   // bit 0 of flags nibble
    std::uint8_t  type_filter   = 0;       // 1 byte at offset 1: bitmask of advert types
    std::uint32_t tag           = 0;       // 4 bytes at offset 2
    bool          has_since     = false;   // length-based, NOT flag-based
    std::uint32_t since         = 0;       // 4 bytes at offset 6 if present
};

inline Status decode_discover_req(const_byte_span payload,
                                   DiscoverReq& out) noexcept {
    if (payload.size != 6 && payload.size != 10) return Status::MalformedFrame;

    const std::uint8_t b0 = payload.data[0];
    if (control_sub_type(b0) != kControlSubTypeDiscoverReq) return Status::MalformedFrame;
    const std::uint8_t flags = control_flags_low_nibble(b0);

    out.prefix_only = (flags & 0x01u) != 0;
    out.type_filter = payload.data[1];
    out.tag         = load_le_u32(payload.data + 2);

    if (payload.size == 10) {
        out.has_since = true;
        out.since     = load_le_u32(payload.data + 6);
    } else {
        out.has_since = false;
        out.since     = 0;
    }
    return Status::Ok;
}

inline Status encode_discover_req(const DiscoverReq& req,
                                   byte_span    out,
                                   std::size_t* out_len = nullptr) noexcept {
    const std::size_t need = req.has_since ? 10u : 6u;
    if (out.size < need) return Status::BufferTooSmall;

    const std::uint8_t flags = static_cast<std::uint8_t>(req.prefix_only ? 0x01u : 0x00u);
    out.data[0] = pack_control_first_byte(kControlSubTypeDiscoverReq, flags);
    out.data[1] = req.type_filter;
    store_le_u32(out.data + 2, req.tag);
    if (req.has_since) {
        store_le_u32(out.data + 6, req.since);
    }
    if (out_len) *out_len = need;
    return Status::Ok;
}

// ---- DISCOVER_RESP --------------------------------------------------------

struct DiscoverResp {
    std::uint8_t    node_type = 0;     // low nibble of flags byte; 1..4 per §13
    std::int8_t     snr_x4    = 0;     // observed SNR of the request × 4
    std::uint32_t   tag       = 0;     // echoed from the corresponding REQ
    bool            is_prefix = false; // false -> 32-byte pubkey, true -> 8-byte prefix
    const_byte_span pubkey;            // 8 or 32 bytes; points into payload
};

inline Status decode_discover_resp(const_byte_span payload,
                                    DiscoverResp& out) noexcept {
    if (payload.size != 14 && payload.size != 38) return Status::MalformedFrame;

    const std::uint8_t b0 = payload.data[0];
    if (control_sub_type(b0) != kControlSubTypeDiscoverResp) return Status::MalformedFrame;

    out.node_type = control_flags_low_nibble(b0);
    out.snr_x4    = static_cast<std::int8_t>(payload.data[1]);
    out.tag       = load_le_u32(payload.data + 2);

    const std::size_t pk_len = payload.size - 6;
    if (pk_len != 8 && pk_len != 32) return Status::MalformedFrame;
    out.is_prefix = (pk_len == 8);
    out.pubkey    = const_byte_span{ payload.data + 6, pk_len };
    return Status::Ok;
}

inline Status encode_discover_resp(const DiscoverResp& resp,
                                    byte_span    out,
                                    std::size_t* out_len = nullptr) noexcept {
    if (resp.pubkey.size != 8 && resp.pubkey.size != 32) return Status::MalformedFrame;
    const std::size_t need = 6 + resp.pubkey.size;
    if (out.size < need) return Status::BufferTooSmall;

    out.data[0] = pack_control_first_byte(
        kControlSubTypeDiscoverResp,
        static_cast<std::uint8_t>(resp.node_type & 0x0Fu));
    out.data[1] = static_cast<std::uint8_t>(resp.snr_x4);
    store_le_u32(out.data + 2, resp.tag);
    std::memcpy(out.data + 6, resp.pubkey.data, resp.pubkey.size);
    if (out_len) *out_len = need;
    return Status::Ok;
}

}  // namespace meshcore_lite

#endif  // MESHCORE_LITE_DETAIL_PAYLOAD_CONTROL_H
