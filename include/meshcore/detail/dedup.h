// SPDX-License-Identifier: BSD-3-Clause
//
// meshcore/detail/dedup.h
//
// §7 Packet-hash deduplication tables.  Two independent rings:
//
//   - 8-byte packet hashes for non-ACK packets (typical depth 128)
//   - 4-byte ACK CRC values for ACK payloads     (typical depth  64)
//
// Implemented here as a single templated POD ring buffer
// `PodDedupTable<KEY_SIZE, CAPACITY>`.  Both rings need:
//
//   - O(1) insert (oldest entry is evicted when full)
//   - O(N) check  (linear scan; CAPACITY is small enough that this
//                  is preferable to a hash map for an embedded target)
//   - allocation-free
//
// Concurrency note: instances are NOT thread-safe.  In a multi-task
// environment the caller serializes access (typically via the radio
// driver's task or a single dedicated network task).
//
// Behavioral details from §7 / §18:
//
//   - Packet-hash dedup applies to all non-ACK packets.  ACKs use the
//     separate ACK CRC table.
//   - When a node transmits its own packet it MUST mark that packet's
//     hash as seen too, to suppress its own bounceback (§7).
//   - The ACK CRC dedup is checked AT FORWARDING time, not at the
//     local-application delivery time -- §18 step 5 specifies that
//     "ACK early-delivery" is unconditional, so dedup gating only
//     prevents *re-forwarding* duplicate ACKs.

#ifndef MESHCORE_LITE_DETAIL_DEDUP_H
#define MESHCORE_LITE_DETAIL_DEDUP_H

#include "meshcore/detail/common.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace meshcore_lite {

inline constexpr std::size_t kPacketHashDedupCapacity = 128;
inline constexpr std::size_t kAckCrcDedupCapacity     =  64;
inline constexpr std::size_t kPacketHashKeySize       =   8;
inline constexpr std::size_t kAckCrcKeySize           =   4;

// Generic fixed-size POD ring buffer with O(N) lookup.  Stable
// behavior under repeated insertion of the same key (no exists-then-
// insert race; insertions always advance the write cursor).
//
// `CAPACITY` slots, each holding a `KEY_SIZE`-byte key.  Used slots
// are tracked by a separate counter so we don't need a sentinel value
// in the key bytes themselves (any 8-byte hash is a valid key).
template <std::size_t KEY_SIZE, std::size_t CAPACITY>
class PodDedupTable {
public:
    constexpr PodDedupTable() noexcept = default;

    // Returns true iff `key` is already present in the table.
    bool contains(const std::uint8_t* key) const noexcept {
        for (std::size_t i = 0; i < used_; ++i) {
            if (std::memcmp(slots_[i], key, KEY_SIZE) == 0) return true;
        }
        return false;
    }

    // Insert `key` unconditionally.  If the table is full, the
    // oldest slot is overwritten.  Returns true if `key` was already
    // present (so the caller can branch on "is-this-new"); false if
    // the key was newly inserted.
    bool insert(const std::uint8_t* key) noexcept {
        // Check first.
        for (std::size_t i = 0; i < used_; ++i) {
            if (std::memcmp(slots_[i], key, KEY_SIZE) == 0) return true;
        }
        // Not present -- write at write_idx_ and bump.
        std::memcpy(slots_[write_idx_], key, KEY_SIZE);
        write_idx_ = (write_idx_ + 1) % CAPACITY;
        if (used_ < CAPACITY) ++used_;
        return false;
    }

    // Forget all entries.  Useful for tests, role changes, or after
    // a long sleep where stale dedup keys would suppress legitimate
    // retransmissions.
    void clear() noexcept {
        used_ = 0;
        write_idx_ = 0;
    }

    constexpr std::size_t size()     const noexcept { return used_; }
    constexpr std::size_t capacity() const noexcept { return CAPACITY; }

private:
    std::uint8_t slots_[CAPACITY][KEY_SIZE] = {};
    std::size_t  used_      = 0;
    std::size_t  write_idx_ = 0;
};

// Concrete instantiations.
using PacketHashDedup = PodDedupTable<kPacketHashKeySize,
                                       kPacketHashDedupCapacity>;
using AckCrcDedup     = PodDedupTable<kAckCrcKeySize,
                                       kAckCrcDedupCapacity>;

}  // namespace meshcore_lite

#endif  // MESHCORE_LITE_DETAIL_DEDUP_H
