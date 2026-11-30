// SPDX-License-Identifier: BSD-3-Clause
//
// meshcore/detail/payload_ack.h
//
// §11.6 ACK payload codec.
//
// Standard ACK (used by repeater, sensor, regular text-message ACKs):
// a 4-byte payload that is the expected CRC the sender pre-computed
// (or the receiver re-computed) per §11.5.1 / §14.  No encryption.
//
// Room-server KEEP_ALIVE response (Round-4 finding, will be added to
// spec v1.2 §11.6): the payload is extended to 5 bytes:
//
//     ack_payload = ack_crc(4) || unsynced_count(1)
//
// where `unsynced_count` is the room server's count of messages the
// requesting client hasn't yet synced.  uint8 saturating at 0xFF
// (≥255 messages → 0xFF, semantically "you should sync soon").
//
// On the wire, receivers distinguish between the two forms by
// `payload_len`, NOT by any type tag.  A node that doesn't understand
// the 5-byte form simply doesn't read past byte 4 and the response
// works fine for ACK semantics; it just loses the unsynced-count side
// channel.  This length-extension pattern is what the reference
// firmware implements.
//
// Dedup of ACKs (§7) is by raw 4-byte CRC value (the first four bytes
// of the payload), not by §7 packet hash; that's handled by the
// routing pipeline.  Both 4-byte and 5-byte ACK forms dedup against
// the same 4-byte CRC.
//
// The CRC formulas live in payload_txt_msg.h since they're keyed by
// the originating TXT_MSG / KEEP_ALIVE fields.  This header just
// wraps the wire payload form.

#ifndef MESHCORE_LITE_DETAIL_PAYLOAD_ACK_H
#define MESHCORE_LITE_DETAIL_PAYLOAD_ACK_H

#include "meshcore/detail/common.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace meshcore_lite {

inline constexpr std::size_t kAckCrcSize             = 4;
inline constexpr std::size_t kAckPayloadMinBytes     = 4;
inline constexpr std::size_t kAckPayloadMaxBytes     = 5;
inline constexpr std::size_t kAckUnsyncedCountOffset = 4;  // 5-byte form

// ---------------------------------------------------------------------------
// Strict 4-byte API (unchanged from Stage 6).
//
// Use this when you know the payload is the standard 4-byte ACK form
// (e.g. you already gated on `payload.size == 4` upstream, or you're
// extracting an ACK from a multipart envelope's inner payload).
// ---------------------------------------------------------------------------

struct Ack {
    std::uint8_t crc[kAckCrcSize] = {};
};

inline Status decode_ack(const_byte_span payload, Ack& out) noexcept {
    if (payload.size != kAckCrcSize) return Status::MalformedFrame;
    std::memcpy(out.crc, payload.data, kAckCrcSize);
    return Status::Ok;
}

inline Status encode_ack(const Ack&   ack,
                         byte_span    out,
                         std::size_t* out_len = nullptr) noexcept {
    if (out.size < kAckCrcSize) return Status::BufferTooSmall;
    std::memcpy(out.data, ack.crc, kAckCrcSize);
    if (out_len) *out_len = kAckCrcSize;
    return Status::Ok;
}

// ---------------------------------------------------------------------------
// Length-aware decode for the receive path (Round-4 addition).
//
// Accepts both the 4-byte and 5-byte ACK payload forms.  The receiver
// uses `has_unsynced_count` to know whether to expose `unsynced_count`
// to the application.  Payloads of any other length are
// MalformedFrame.
//
// On the receive pipeline, the typical flow is:
//
//     AckDecoded a;
//     if (decode_ack_lenient(frame.payload, a) != Status::Ok) drop;
//     if (!ack_dedup.insert(a.crc)) return;          // §7 ACK CRC dedup
//     application->onAck(a.crc, a.has_unsynced_count
//                                  ? &a.unsynced_count
//                                  : nullptr);
// ---------------------------------------------------------------------------

struct AckDecoded {
    std::uint8_t  crc[kAckCrcSize]    = {};
    bool          has_unsynced_count  = false;   // true iff payload_len == 5
    std::uint8_t  unsynced_count      = 0;       // valid only when above true
};

inline Status decode_ack_lenient(const_byte_span payload,
                                 AckDecoded&     out) noexcept {
    if (payload.size != kAckPayloadMinBytes &&
        payload.size != kAckPayloadMaxBytes) {
        return Status::MalformedFrame;
    }
    std::memcpy(out.crc, payload.data, kAckCrcSize);
    if (payload.size == kAckPayloadMaxBytes) {
        out.has_unsynced_count = true;
        out.unsynced_count     = payload.data[kAckUnsyncedCountOffset];
    } else {
        out.has_unsynced_count = false;
        out.unsynced_count     = 0;
    }
    return Status::Ok;
}

// ---------------------------------------------------------------------------
// Encode helpers for the two ACK forms.
//
// `build_ack_payload`           — 4-byte standard ACK (CRC only).
// `build_keepalive_ack_payload` — 5-byte room-server KEEP_ALIVE ACK
//                                  (CRC || unsynced_count).
//
// Both write to a caller-owned span; both report bytes-written via
// out_len.  Use the right one for the use case; the codec layer does
// not auto-pick.
// ---------------------------------------------------------------------------

inline Status build_ack_payload(const std::uint8_t crc[kAckCrcSize],
                                byte_span          out,
                                std::size_t*       out_len = nullptr) noexcept {
    if (out.size < kAckCrcSize) return Status::BufferTooSmall;
    std::memcpy(out.data, crc, kAckCrcSize);
    if (out_len) *out_len = kAckCrcSize;
    return Status::Ok;
}

inline Status build_keepalive_ack_payload(const std::uint8_t crc[kAckCrcSize],
                                          std::uint8_t       unsynced_count,
                                          byte_span          out,
                                          std::size_t*       out_len = nullptr) noexcept {
    if (out.size < kAckPayloadMaxBytes) return Status::BufferTooSmall;
    std::memcpy(out.data, crc, kAckCrcSize);
    out.data[kAckUnsyncedCountOffset] = unsynced_count;
    if (out_len) *out_len = kAckPayloadMaxBytes;
    return Status::Ok;
}

}  // namespace meshcore_lite

#endif  // MESHCORE_LITE_DETAIL_PAYLOAD_ACK_H
