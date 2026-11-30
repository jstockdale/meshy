// SPDX-License-Identifier: BSD-3-Clause
//
// meshcore/detail/pipeline.h
//
// §18 Receive-pipeline decision helpers.  Stateless, allocation-free.
//
// The full §18 receive pipeline is part data-plane (frame validation,
// direct-route head-match, transport-scope filtering, packet-hash
// dedup) and part radio-timing policy (score-delay scheduling,
// retransmit jitter, CSMA gating, duty-cycle accounting).  The
// timing parts depend on the host application's radio stack and live
// in the optional node layer; the data-plane parts are codec-layer
// work and live here.
//
// This header provides the small set of pure functions an integrator
// stitches together, in roughly the order §18 describes:
//
//   - direct_route_role()             §18 step 5: am I the
//                                                   destination, a
//                                                   relay, or off-path?
//   - matches_any_transport_scope()   §18 step 6: does this packet
//                                                   match any scope I
//                                                   participate in?
//   - should_forward_flood()          §18 step 8: should I re-flood
//                                                   this packet given
//                                                   my dedup state +
//                                                   role?
//   - prepare_direct_forward()        §18 step 5b: mutate the frame
//                                                   for direct-route
//                                                   forwarding (pop
//                                                   first path entry).
//   - prepare_flood_forward()         §18 step 8 :  mutate the frame
//                                                   for flood
//                                                   forwarding (append
//                                                   self to path).
//
// The helpers DO NOT touch dedup-table state mutation -- that's left
// to the caller, which knows the exact sequence (§18 step 9: "Mark
// seen" comes last).

#ifndef MESHCORE_LITE_DETAIL_PIPELINE_H
#define MESHCORE_LITE_DETAIL_PIPELINE_H

#include "meshcore/detail/common.h"
#include "meshcore/detail/dedup.h"
#include "meshcore/detail/transport_code.h"
#include "meshcore/detail/wire.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace meshcore_lite {

// -----------------------------------------------------------------------
// §11.12 + Round-3 clarification: receivers MUST silently drop TRACE
// packets with non-direct route_type.
//
// Returns true iff this frame is a flood-routed TRACE that the
// receive pipeline should drop at validation time before any
// payload processing.  Spec v1.2 will roll an explicit "receivers
// MUST silently drop" sentence into §11.12; the codec layer
// implements it now to match the reference firmware's behavior
// (which silently bails when dispatching a flood TRACE).
// -----------------------------------------------------------------------

inline bool is_flood_trace_drop(const Frame& f) noexcept {
    if (f.payload_type != static_cast<std::uint8_t>(PayloadType::Trace)) return false;
    return !is_direct(static_cast<RouteType>(f.route_type));
}

// -----------------------------------------------------------------------
// §18 step 5: direct-route head-match.
// -----------------------------------------------------------------------

enum class DirectRouteRole : std::uint8_t {
    Destination,   // hop_count == 0: this packet has reached its target
    Relay,         // first path entry matches self: pop & forward
    OffPath,       // first path entry doesn't match self: drop silently
    NotDirect,     // route_type isn't direct; helper not applicable
};

inline DirectRouteRole direct_route_role(const Frame&        f,
                                          const std::uint8_t  self_pk[32]) noexcept {
    const RouteType rt = static_cast<RouteType>(f.route_type);
    if (!is_direct(rt)) return DirectRouteRole::NotDirect;

    // TRACE has its own path semantics (§11.12) -- the path field is
    // K SNR bytes, not a list of node hashes.  Don't apply this
    // helper to TRACE; the trace_match_next() helper does the
    // equivalent role-decision against the forward_path inside the
    // payload.
    if (f.payload_type == static_cast<std::uint8_t>(PayloadType::Trace)) {
        return DirectRouteRole::NotDirect;
    }

    const std::uint8_t hop_count = hop_count_from_path_byte(f.path_length_byte);
    if (hop_count == 0) return DirectRouteRole::Destination;

    if (path_match_first(f.path.data, f.path_length_byte, self_pk)) {
        return DirectRouteRole::Relay;
    }
    return DirectRouteRole::OffPath;
}

// -----------------------------------------------------------------------
// §18 step 6: transport-scope filtering.
// -----------------------------------------------------------------------

// Iterate over a list of 16-byte transport keys; return true iff any
// of them produces a transport_code_1 matching the frame's.  Caller
// passes a contiguous array of `key_count` keys, each `kTransportKeySize`
// bytes long, packed back-to-back.
//
// Returns true also for non-scoped frames (route_type ∈ {1, 2}) since
// they're never filtered out by transport scope.
inline bool matches_any_transport_scope(const Frame&        f,
                                         const std::uint8_t* keys,
                                         std::size_t         key_count) noexcept {
    if (!f.has_transport_codes) return true;
    for (std::size_t i = 0; i < key_count; ++i) {
        const std::uint16_t code = compute_transport_code(
            keys + i * kTransportKeySize,
            f.payload_type,
            f.payload);
        if (code == f.transport_code_1) return true;
    }
    return false;
}

// -----------------------------------------------------------------------
// §18 step 8: flood-forwarding decision.
// -----------------------------------------------------------------------

// Returns true iff this flood packet should be re-broadcast.  Caller
// passes the (already-computed) packet hash and a const reference to
// the dedup table.
//
// Dropped if:
//   - this isn't a flood frame
//   - the hash is already in the seen-table
//   - appending one more hop would overflow §6.5 (path > 64 bytes)
//   - forwarding is disabled (e.g. companion role)
inline bool should_forward_flood(const Frame&            f,
                                  bool                    forwarding_allowed,
                                  const std::uint8_t      packet_hash[8],
                                  const PacketHashDedup&  seen) noexcept {
    const RouteType rt = static_cast<RouteType>(f.route_type);
    if (!is_flood(rt)) return false;
    if (!forwarding_allowed) return false;

    if (seen.contains(packet_hash)) return false;

    const std::uint8_t hop_count = hop_count_from_path_byte(f.path_length_byte);
    const std::uint8_t size_code = size_code_from_path_byte(f.path_length_byte);
    const std::uint8_t hash_size = hash_size_for_code(size_code);
    if (hash_size == 0) return false;
    const std::size_t need = (static_cast<std::size_t>(hop_count) + 1u) *
                              static_cast<std::size_t>(hash_size);
    if (need > kMaxPath) return false;
    if (hop_count >= kMaxHopCount) return false;

    return true;
}

// -----------------------------------------------------------------------
// Frame mutation helpers used during forwarding.
//
// These rebuild the on-air frame bytes after the decision logic above
// has chosen to forward.  They mutate a writable copy of the input
// frame buffer in place, since serialize-from-Frame would be a
// near-identical operation but with worse ergonomics (the caller
// already has a contiguous byte buffer at this point).
// -----------------------------------------------------------------------

// Pop the first path entry (direct forwarding) and rewrite the path-
// length byte.  Buffer layout MUST match a freshly-decoded frame:
// [header(1) | transport_codes? | path_length(1) | path(...) | payload(...)].
//
// Returns Status::MalformedFrame if the buffer is too short to
// contain at least one full path entry.
inline Status prepare_direct_forward(byte_span    frame_buf,
                                     std::size_t* frame_len_io,
                                     bool         has_transport_codes) noexcept {
    if (frame_len_io == nullptr || *frame_len_io < 2) return Status::MalformedFrame;
    std::size_t plb_off = 1 + (has_transport_codes ? kTransportCodesSize : 0);
    if (plb_off >= *frame_len_io) return Status::MalformedFrame;

    const std::uint8_t plb = frame_buf.data[plb_off];
    const std::uint8_t hop_count = hop_count_from_path_byte(plb);
    const std::uint8_t size_code = size_code_from_path_byte(plb);
    const std::uint8_t hash_size = hash_size_for_code(size_code);
    if (hash_size == 0) return Status::ReservedSizeCode;
    if (hop_count == 0) return Status::MalformedFrame;

    const std::size_t path_off = plb_off + 1;
    const std::size_t old_path_bytes =
        static_cast<std::size_t>(hop_count) * static_cast<std::size_t>(hash_size);
    if (path_off + old_path_bytes > *frame_len_io) return Status::MalformedFrame;

    // Shift everything from `path_off + hash_size` to end leftward by
    // `hash_size`.  Updates the length.
    const std::size_t tail_bytes = *frame_len_io - path_off - hash_size;
    std::memmove(frame_buf.data + path_off,
                 frame_buf.data + path_off + hash_size,
                 tail_bytes);

    frame_buf.data[plb_off] = pack_path_length_byte(
        static_cast<std::uint8_t>(hop_count - 1u), size_code);
    *frame_len_io -= hash_size;
    return Status::Ok;
}

// Append the relay's hash to the path field (flood forwarding) and
// rewrite the path-length byte.  Caller passes the relay's pubkey;
// the first `hash_size` bytes are written.  Returns
// Status::PathTooLong if appending would exceed §6.5 limits, or
// Status::BufferTooSmall if `frame_buf.size` is too small.
inline Status prepare_flood_forward(byte_span          frame_buf,
                                    std::size_t*       frame_len_io,
                                    const std::uint8_t pubkey[32],
                                    bool               has_transport_codes) noexcept {
    if (frame_len_io == nullptr || *frame_len_io < 2) return Status::MalformedFrame;
    std::size_t plb_off = 1 + (has_transport_codes ? kTransportCodesSize : 0);
    if (plb_off >= *frame_len_io) return Status::MalformedFrame;

    const std::uint8_t plb = frame_buf.data[plb_off];
    const std::uint8_t hop_count = hop_count_from_path_byte(plb);
    const std::uint8_t size_code = size_code_from_path_byte(plb);
    const std::uint8_t hash_size = hash_size_for_code(size_code);
    if (hash_size == 0) return Status::ReservedSizeCode;
    if (hop_count >= kMaxHopCount) return Status::HopCountOverflow;

    const std::size_t path_off = plb_off + 1;
    const std::size_t old_path_bytes =
        static_cast<std::size_t>(hop_count) * static_cast<std::size_t>(hash_size);
    const std::size_t new_path_bytes = old_path_bytes + hash_size;
    if (new_path_bytes > kMaxPath) return Status::PathTooLong;

    const std::size_t new_frame_len = *frame_len_io + hash_size;
    if (new_frame_len > frame_buf.size) return Status::BufferTooSmall;
    if (new_frame_len > kMaxFrameSize)  return Status::MalformedFrame;

    // Shift payload (everything from `path_off + old_path_bytes` to end)
    // rightward by `hash_size`.
    const std::size_t tail_off   = path_off + old_path_bytes;
    const std::size_t tail_bytes = *frame_len_io - tail_off;
    std::memmove(frame_buf.data + tail_off + hash_size,
                 frame_buf.data + tail_off,
                 tail_bytes);
    // Write the new hop bytes.
    std::memcpy(frame_buf.data + tail_off, pubkey, hash_size);

    frame_buf.data[plb_off] = pack_path_length_byte(
        static_cast<std::uint8_t>(hop_count + 1u), size_code);
    *frame_len_io = new_frame_len;
    return Status::Ok;
}

}  // namespace meshcore_lite

#endif  // MESHCORE_LITE_DETAIL_PIPELINE_H
