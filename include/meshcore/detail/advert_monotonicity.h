// SPDX-License-Identifier: BSD-3-Clause
//
// meshcore/detail/advert_monotonicity.h
//
// §11.7 ADVERT replay guard.  After signature verification the
// receiver applies one further check: the advert's timestamp MUST
// be strictly greater than the stored `last_advert_timestamp` for
// the sender's pubkey.  Equal is rejected; there is no clamp, no
// future-window check, no sanity bound.
//
// For a new contact (no stored entry) the advert is accepted and
// the timestamp is recorded as-is.  Implementations should be
// robust to peers with skewed clocks.
//
// This module provides a small fixed-capacity table keyed by the
// full 32-byte pubkey.  Capacity is configurable via the template
// parameter; typical embedded use is on the order of dozens to
// hundreds of contacts.  Lookup is O(N); within the design's
// expected contact-list sizes this is fine.

#ifndef MESHCORE_LITE_DETAIL_ADVERT_MONOTONICITY_H
#define MESHCORE_LITE_DETAIL_ADVERT_MONOTONICITY_H

#include "meshcore/detail/common.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace meshcore_lite {

template <std::size_t CAPACITY>
class AdvertMonotonicityTable {
public:
    constexpr AdvertMonotonicityTable() noexcept = default;

    // Apply the §11.7 monotonicity check for `(pubkey, timestamp)`.
    //
    // Returns:
    //   true   accept this advert: either the sender is new (no
    //          prior entry) or `timestamp` is strictly greater than
    //          the stored value.  In both cases the stored value is
    //          updated to `timestamp`.
    //   false  reject this advert: the timestamp is equal-or-less
    //          than the stored last-seen value.  The table is NOT
    //          updated.
    //
    // If the table is full (no slot for a brand-new pubkey), the
    // oldest entry is evicted (by simple write-cursor wrap).  This
    // is a deliberate approximation: the spec doesn't pin a specific
    // eviction policy, and a strict LRU would require extra
    // bookkeeping that doesn't pay for itself at typical sizes.
    bool admit(const std::uint8_t pubkey[32], std::uint32_t timestamp) noexcept {
        for (std::size_t i = 0; i < used_; ++i) {
            if (std::memcmp(slots_[i].pubkey, pubkey, 32) == 0) {
                if (timestamp > slots_[i].last_timestamp) {
                    slots_[i].last_timestamp = timestamp;
                    return true;
                }
                return false;
            }
        }
        // New entry.
        std::memcpy(slots_[write_idx_].pubkey, pubkey, 32);
        slots_[write_idx_].last_timestamp = timestamp;
        write_idx_ = (write_idx_ + 1) % CAPACITY;
        if (used_ < CAPACITY) ++used_;
        return true;
    }

    // Look up the last-seen timestamp for a pubkey.  Returns false
    // if no entry exists.
    bool lookup(const std::uint8_t pubkey[32],
                std::uint32_t& out_timestamp) const noexcept {
        for (std::size_t i = 0; i < used_; ++i) {
            if (std::memcmp(slots_[i].pubkey, pubkey, 32) == 0) {
                out_timestamp = slots_[i].last_timestamp;
                return true;
            }
        }
        return false;
    }

    void clear() noexcept {
        used_ = 0;
        write_idx_ = 0;
    }
    constexpr std::size_t size()     const noexcept { return used_; }
    constexpr std::size_t capacity() const noexcept { return CAPACITY; }

private:
    struct Slot {
        std::uint8_t   pubkey[32]      = {};
        std::uint32_t  last_timestamp  = 0;
    };
    Slot         slots_[CAPACITY] = {};
    std::size_t  used_      = 0;
    std::size_t  write_idx_ = 0;
};

}  // namespace meshcore_lite

#endif  // MESHCORE_LITE_DETAIL_ADVERT_MONOTONICITY_H
