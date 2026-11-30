// SPDX-License-Identifier: BSD-3-Clause
//
// meshcore/detail/payload_path.h
//
// §11.11 PATH plaintext codec.  PATH travels inside a PAIR-ENC
// envelope (see payload_pair_enc.h).  After decryption the inner
// plaintext is:
//
//   path_length_byte (1)    Same packing as §6.4
//   path             (N)    hop_count × hash_size bytes
//   extra_type       (1)    Real piggyback type code, OR 0xFF sentinel
//   extra_data       (M)    For real piggyback: the inner payload's
//                           bytes (e.g. ACK's 4-byte CRC).
//                           For the 0xFF sentinel: 4 random bytes
//                           that perturb the §7 packet hash so this
//                           PATH-return doesn't dedup against a
//                           previous one (§11.11 Round-1 correction).
//
// On receive, parsers MUST mask `extra_type & 0x0F` before dispatching
// (§11.11):
//
//   real ACK       extra_type = 0x03 -> mask = 0x03 (Ack)
//   no piggyback   extra_type = 0xFF -> mask = 0x0F (RawCustom)
//
// `extra_data` length on receive is whatever's left in the decrypted
// padded plaintext after the path bytes and extra_type byte; this
// includes any §3 zero-padding tail.  The caller dispatches based on
// the masked extra_type and the inner payload's own length convention
// (ACK = always 4 bytes; further bytes are pad).

#ifndef MESHCORE_LITE_DETAIL_PAYLOAD_PATH_H
#define MESHCORE_LITE_DETAIL_PAYLOAD_PATH_H

#include "meshcore/detail/common.h"
#include "meshcore/detail/wire.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace meshcore_lite {

// Sentinel value the originator writes when there's no real
// piggyback.  Followed by 4 random bytes per §11.11.
inline constexpr std::uint8_t kPathDummyExtraType = 0xFFu;

// 4 dummy bytes follow when extra_type == 0xFF.
inline constexpr std::size_t  kPathDummyExtraDataSize = 4;

struct PathReturnPlaintext {
    std::uint8_t    path_length_byte = 0;   // §6.4 packing rules
    const_byte_span path;                    // hop_count × hash_size bytes
    std::uint8_t    extra_type = 0;          // raw, NOT masked
    const_byte_span extra_data;              // remainder of plaintext (incl. pad)
};

// Convenience: the masked extra_type as a PayloadType-style nibble.
constexpr std::uint8_t path_extra_type_masked(std::uint8_t extra_type) noexcept {
    return static_cast<std::uint8_t>(extra_type & 0x0Fu);
}

constexpr bool path_extra_is_dummy(std::uint8_t extra_type) noexcept {
    return extra_type == kPathDummyExtraType;
}

inline Status decode_path_return_plaintext(const_byte_span padded_pt,
                                           PathReturnPlaintext& out) noexcept {
    if (padded_pt.size < 2) return Status::MalformedFrame;
    out.path_length_byte = padded_pt.data[0];

    // Compute path bytes from the §6.4 packing.
    const std::uint8_t hop_count = hop_count_from_path_byte(out.path_length_byte);
    const std::uint8_t size_code = size_code_from_path_byte(out.path_length_byte);
    const std::uint8_t hash_size = hash_size_for_code(size_code);
    if (hash_size == 0) return Status::ReservedSizeCode;
    const std::size_t path_bytes =
        static_cast<std::size_t>(hop_count) * static_cast<std::size_t>(hash_size);
    if (path_bytes > kMaxPath) return Status::PathTooLong;
    if (1 + path_bytes + 1 > padded_pt.size) return Status::MalformedFrame;

    out.path = const_byte_span{ padded_pt.data + 1, path_bytes };
    out.extra_type = padded_pt.data[1 + path_bytes];

    // extra_data is whatever's left.  For real piggyback this is the
    // inner payload's body (ACK = 4 bytes + zero-pad tail).  For the
    // 0xFF sentinel this is 4 random bytes + zero-pad tail.
    out.extra_data = const_byte_span{
        padded_pt.data + 1 + path_bytes + 1,
        padded_pt.size - 1 - path_bytes - 1
    };
    return Status::Ok;
}

inline Status encode_path_return_plaintext(const PathReturnPlaintext& pt,
                                           byte_span    out,
                                           std::size_t* out_len = nullptr) noexcept {
    const std::size_t need = 1 + pt.path.size + 1 + pt.extra_data.size;
    // Spec §11.11 caps the inner plaintext at 169 bytes.
    if (need > 169u) return Status::PayloadTooLong;
    if (out.size < need) return Status::BufferTooSmall;

    out.data[0] = pt.path_length_byte;
    if (pt.path.size > 0) {
        std::memcpy(out.data + 1, pt.path.data, pt.path.size);
    }
    out.data[1 + pt.path.size] = pt.extra_type;
    if (pt.extra_data.size > 0) {
        std::memcpy(out.data + 1 + pt.path.size + 1,
                    pt.extra_data.data, pt.extra_data.size);
    }
    if (out_len) *out_len = need;
    return Status::Ok;
}

}  // namespace meshcore_lite

#endif  // MESHCORE_LITE_DETAIL_PAYLOAD_PATH_H
