// SPDX-License-Identifier: BSD-3-Clause
//
// meshcore/detail/payload_trace.h
//
// §11.12 TRACE codec.  TRACE has an unusual wire format that differs
// from every other direct-routed packet -- naive analogy to TXT_MSG /
// ACK direct routing produces non-interoperable code.
//
// Wire layout (after a §6 envelope decode that yields path_length_byte
// = K and path = K bytes):
//
//   payload structure (NEVER mutated by relays):
//     tag           (4 LE)   uint32, originator-chosen (typically random)
//     auth_code     (4 LE)   uint32, originator-supplied opaque value
//     flags         (1)      bits 0..1 = path_hash_size_code; rest reserved
//     forward_path  (N × bytes_per_entry)
//
//   path field (in the §6 envelope, mutates per hop):
//     K signed `SNR × 4` bytes, one per processed hop
//
// Hash-size irregularity (§11.12): forward_path entries are
// 1 << path_hash_size_code bytes -- 1, 2, or 4.  This differs from
// §6.4's 1, 2, 3 sizing.  Code 3 is reserved here too.
//
// Mutation at a relay:
//   1. K = path_length_byte (raw)
//   2. bytes_per_entry = 1 << (flags & 0x03)
//   3. offset = K × bytes_per_entry
//   4. forward_path_total = payload_len - 9
//   5. If offset >= forward_path_total: trace complete; deliver locally,
//      do NOT forward.
//   6. Otherwise compare forward_path[offset .. offset + bytes_per_entry]
//      to relay's pubkey[0 .. bytes_per_entry].
//      - Match: append signed SNR×4 to path field, increment K, forward.
//      - No match: silently drop.
//
// TRACE always travels direct-routed (route_type 2 or 3); flood TRACE
// is not supported.

#ifndef MESHCORE_LITE_DETAIL_PAYLOAD_TRACE_H
#define MESHCORE_LITE_DETAIL_PAYLOAD_TRACE_H

#include "meshcore/detail/common.h"
#include "meshcore/detail/endian.h"
#include "meshcore/detail/wire.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace meshcore_lite {

inline constexpr std::size_t kTracePayloadHeaderSize = 9;  // tag(4) + auth(4) + flags(1)
inline constexpr std::uint8_t kTraceFlagsHashSizeMask = 0x03u;

// Decoded view of a TRACE payload.  forward_path is a span into the
// original payload bytes.  hash_size_bytes is derived from the flags
// byte: code 0 -> 1, 1 -> 2, 2 -> 4 (note: NOT 3, that's §6.4's
// scheme).
struct TracePayload {
    std::uint32_t   tag        = 0;
    std::uint32_t   auth_code  = 0;
    std::uint8_t    flags      = 0;
    std::uint8_t    hash_size_code = 0;   // bits 0..1 of flags
    std::uint8_t    hash_size_bytes = 0;  // 1 << hash_size_code
    const_byte_span forward_path;
};

// §11.12 hash size code -> bytes_per_entry: 1, 2, 4 (NOT 3).
constexpr std::uint8_t trace_hash_size_for_code(std::uint8_t code) noexcept {
    switch (code & 0x03u) {
        case 0: return 1;
        case 1: return 2;
        case 2: return 4;
        default: return 0;   // reserved
    }
}

inline Status decode_trace_payload(const_byte_span payload,
                                   TracePayload& out) noexcept {
    if (payload.size < kTracePayloadHeaderSize) return Status::MalformedFrame;
    out.tag       = load_le_u32(payload.data);
    out.auth_code = load_le_u32(payload.data + 4);
    out.flags     = payload.data[8];
    out.hash_size_code  = static_cast<std::uint8_t>(out.flags & kTraceFlagsHashSizeMask);
    out.hash_size_bytes = trace_hash_size_for_code(out.hash_size_code);
    if (out.hash_size_bytes == 0) return Status::ReservedSizeCode;

    const std::size_t fp_len = payload.size - kTracePayloadHeaderSize;
    if ((fp_len % out.hash_size_bytes) != 0) return Status::MalformedFrame;
    out.forward_path = const_byte_span{
        payload.data + kTracePayloadHeaderSize, fp_len };
    return Status::Ok;
}

inline Status encode_trace_payload(const TracePayload& tp,
                                   byte_span    out,
                                   std::size_t* out_len = nullptr) noexcept {
    if (tp.hash_size_bytes != trace_hash_size_for_code(tp.hash_size_code)) {
        return Status::MalformedFrame;
    }
    if (tp.hash_size_bytes == 0) return Status::ReservedSizeCode;
    if ((tp.forward_path.size % tp.hash_size_bytes) != 0) return Status::MalformedFrame;

    const std::size_t need = kTracePayloadHeaderSize + tp.forward_path.size;
    if (out.size < need) return Status::BufferTooSmall;
    store_le_u32(out.data,     tp.tag);
    store_le_u32(out.data + 4, tp.auth_code);
    out.data[8] = tp.flags;
    if (tp.forward_path.size > 0) {
        std::memcpy(out.data + kTracePayloadHeaderSize,
                    tp.forward_path.data, tp.forward_path.size);
    }
    if (out_len) *out_len = need;
    return Status::Ok;
}

// True if the trace has reached its destination per §11.12 step 5:
// `K × bytes_per_entry >= forward_path_total_bytes`.
inline bool trace_at_destination(std::uint8_t        path_length_byte_raw,
                                 const TracePayload& tp) noexcept {
    if (tp.hash_size_bytes == 0) return false;
    const std::size_t offset =
        static_cast<std::size_t>(path_length_byte_raw) *
        static_cast<std::size_t>(tp.hash_size_bytes);
    return offset >= tp.forward_path.size;
}

// Match the next forward-path entry against the relay's pubkey prefix.
// Returns true if forward_path[K * bytes_per_entry .. + bytes_per_entry]
// equals pubkey[0 .. bytes_per_entry].  False if at-destination or
// mismatch.
inline bool trace_match_next(std::uint8_t        path_length_byte_raw,
                             const TracePayload& tp,
                             const std::uint8_t  pubkey[32]) noexcept {
    if (tp.hash_size_bytes == 0) return false;
    const std::size_t offset =
        static_cast<std::size_t>(path_length_byte_raw) *
        static_cast<std::size_t>(tp.hash_size_bytes);
    if (offset + tp.hash_size_bytes > tp.forward_path.size) return false;
    return std::memcmp(tp.forward_path.data + offset, pubkey,
                       tp.hash_size_bytes) == 0;
}

// Append a signed SNR×4 byte to the path field and increment the
// path_length_byte (raw cursor).  Used at a relay that has matched
// the next forward-path entry and is forwarding the trace.
//
// `snr_x4_byte` is the relay's measured SNR multiplied by 4, clamped
// to int8 (caller responsibility; we just write the byte).
//
// Returns Status::PathTooLong if appending would push the path field
// past kMaxPath (§6.5), or BufferTooSmall if the buffer is shorter
// than the new path length.
inline Status trace_path_append(std::uint8_t* path_buf,
                                std::size_t   path_buf_capacity,
                                std::uint8_t& path_length_byte_io,
                                std::int8_t   snr_x4_byte) noexcept {
    const std::size_t cur = static_cast<std::size_t>(path_length_byte_io);
    const std::size_t nxt = cur + 1u;
    if (nxt > kMaxPath) return Status::PathTooLong;
    if (nxt > path_buf_capacity) return Status::BufferTooSmall;
    path_buf[cur] = static_cast<std::uint8_t>(snr_x4_byte);
    path_length_byte_io = static_cast<std::uint8_t>(nxt);
    return Status::Ok;
}

}  // namespace meshcore_lite

#endif  // MESHCORE_LITE_DETAIL_PAYLOAD_TRACE_H
