// SPDX-License-Identifier: BSD-3-Clause
//
// meshcore/detail/payload_multipart.h
//
// §11.13 MULTIPART codec.  A MULTIPART payload starts with a single
// "sub-header" byte:
//
//   bit 7..4: remaining_count (0..15)
//   bit 3..0: inner_payload_type (4 bits)
//
// The remainder of the payload is the body of `inner_payload_type`.
// The currently-defined inner type is ACK (`0x03`), with the inner
// body being the same 4-byte CRC as a standalone ACK.  The receive
// path reconstructs a synthetic single-ACK packet from the
// `inner_payload` bytes for dedup-table lookup, then processes it as
// a normal ACK.
//
// MULTIPART ACKs are sent direct (with the path from the original
// flood packet's accumulated path), spaced ~300 ms apart, and serve
// as redundant ACKs to improve delivery reliability over lossy
// routes.

#ifndef MESHCORE_LITE_DETAIL_PAYLOAD_MULTIPART_H
#define MESHCORE_LITE_DETAIL_PAYLOAD_MULTIPART_H

#include "meshcore/detail/common.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace meshcore_lite {

constexpr std::uint8_t pack_multipart_sub_header(std::uint8_t remaining_count,
                                                  std::uint8_t inner_payload_type) noexcept {
    return static_cast<std::uint8_t>(
        ((remaining_count    & 0x0Fu) << 4) |
         (inner_payload_type & 0x0Fu));
}
constexpr std::uint8_t multipart_remaining(std::uint8_t b) noexcept {
    return static_cast<std::uint8_t>((b >> 4) & 0x0Fu);
}
constexpr std::uint8_t multipart_inner_type(std::uint8_t b) noexcept {
    return static_cast<std::uint8_t>(b & 0x0Fu);
}

struct MultipartHeader {
    std::uint8_t    remaining          = 0;
    std::uint8_t    inner_payload_type = 0;
    const_byte_span inner_payload;     // bytes after the sub-header byte
};

inline Status decode_multipart(const_byte_span payload,
                               MultipartHeader& out) noexcept {
    if (payload.size < 1) return Status::MalformedFrame;
    const std::uint8_t sub = payload.data[0];
    out.remaining          = multipart_remaining(sub);
    out.inner_payload_type = multipart_inner_type(sub);
    out.inner_payload = const_byte_span{ payload.data + 1, payload.size - 1 };
    return Status::Ok;
}

inline Status encode_multipart(const MultipartHeader& mh,
                               byte_span    out,
                               std::size_t* out_len = nullptr) noexcept {
    const std::size_t need = 1 + mh.inner_payload.size;
    if (out.size < need) return Status::BufferTooSmall;
    out.data[0] = pack_multipart_sub_header(mh.remaining, mh.inner_payload_type);
    if (mh.inner_payload.size > 0) {
        std::memcpy(out.data + 1, mh.inner_payload.data, mh.inner_payload.size);
    }
    if (out_len) *out_len = need;
    return Status::Ok;
}

}  // namespace meshcore_lite

#endif  // MESHCORE_LITE_DETAIL_PAYLOAD_MULTIPART_H
