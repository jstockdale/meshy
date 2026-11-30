// SPDX-License-Identifier: BSD-3-Clause
//
// meshcore/detail/identity.h
//
// Identity = (Ed25519 seed, derived Ed25519 public key) pair.  Spec §4
// constrains the public key's first byte to the open interval
// [0x01, 0xFE]: 0x00 and 0xFF are reserved sentinels in routing-table
// slots and CRC-collision cases, so a pubkey starting with either is
// rejected and the seed must be regenerated.
//
// Helpers in this header:
//
//   pubkey_from_seed(seed, out)         pure derivation through the active
//                                       backend's ed25519_pubkey_from_seed.
//   is_valid_pubkey(pubkey)             constexpr predicate; true iff
//                                       pubkey[0] in [0x01, 0xFE].
//   identity_hash(pubkey)               returns pubkey[0]; this is the
//                                       routing-table hash byte used by
//                                       PATH and CRC matching (§4, §11).
//   identity_from_seed(seed, out)       fill an Identity from a known
//                                       seed.  Returns Status::KeyRejected
//                                       on a forbidden first byte.
//   generate_identity(out, max_attempts)
//                                       loop: random_secure -> derive ->
//                                       validate; bounded retry budget.

#ifndef MESHCORE_LITE_DETAIL_IDENTITY_H
#define MESHCORE_LITE_DETAIL_IDENTITY_H

#include "meshcore/detail/common.h"
#include "meshcore/detail/crypto_backend.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace meshcore_lite {

// 32-byte seed plus its derived 32-byte Ed25519 public key.
//
// The seed is the canonical RFC 8032 secret; everything else (signing
// key, X25519 secret via the meshcore transposition, hash byte) is
// derived from it.  Storing the pubkey alongside is a memory/CPU
// trade -- 32 bytes saves a SHA-512 + scalar multiplication every time
// we send a packet.
struct Identity {
    std::uint8_t seed  [32];
    std::uint8_t pubkey[32];
};

// First byte of the public key, used everywhere as a 1-byte routing /
// CRC-match hint.  See §4 for the definition.
constexpr std::uint8_t identity_hash(const std::uint8_t pubkey[32]) noexcept {
    return pubkey[0];
}

// True iff the first byte of `pubkey` lies in the open interval
// [0x01, 0xFE].  0x00 and 0xFF are reserved sentinels and cause the
// identity to be rejected at generation time.
constexpr bool is_valid_pubkey(const std::uint8_t pubkey[32]) noexcept {
    return pubkey[0] != 0x00u && pubkey[0] != 0xFFu;
}

// Drive the active crypto backend to derive the public key for `seed`.
// Equivalent to `current_backend()->ed25519_pubkey_from_seed(seed, out)`,
// available without exposing the vtable to user code.
inline void pubkey_from_seed(const std::uint8_t seed[32],
                             std::uint8_t       pubkey[32]) noexcept {
    detail::current_backend()->ed25519_pubkey_from_seed(seed, pubkey);
}

// Build an Identity from a known seed.  Useful for restoring from
// storage and for testing with fixed fixture seeds.  Returns
// Status::KeyRejected if the derived pubkey violates the §4 first-byte
// rule -- in that case the caller must regenerate (typically by calling
// generate_identity), which is exactly what generate_identity does
// internally.
inline Status identity_from_seed(const std::uint8_t seed[32],
                                 Identity&          out) noexcept {
    std::memcpy(out.seed, seed, 32);
    pubkey_from_seed(seed, out.pubkey);
    return is_valid_pubkey(out.pubkey) ? Status::Ok : Status::KeyRejected;
}

// Bounded retry budget for generate_identity.  At rejection probability
// p = 2/256 = 1/128, sixty-four attempts give a (1 - p)^64 ≈ 0.6
// chance of success on the very first attempt and a (1 - p)^64 ≈
// 1 - 1.5e-21 chance of any single attempt being valid -- exhausting
// the budget would imply a broken RNG (or extreme bad luck).
inline constexpr std::size_t kIdentityMaxAttempts = 64;

// Generate a fresh Identity.  Pulls 32 bytes from random_secure, derives
// the pubkey, and either accepts or retries.  Returns:
//
//   Status::Ok                  -- `out` holds a valid Identity.
//   Status::BackendNotAvailable -- no active backend.
//   Status::RngExhausted        -- max_attempts exceeded without
//                                  finding a valid first byte.
//
// The function is allocation-free and noexcept; it may abort if the
// backend's RNG or pubkey-derivation primitive panics, which is the
// correct behaviour under the null backend.
inline Status generate_identity(Identity&   out,
                                std::size_t max_attempts = kIdentityMaxAttempts) noexcept {
    const auto* be = detail::current_backend();
    if (!be) return Status::BackendNotAvailable;

    for (std::size_t i = 0; i < max_attempts; ++i) {
        be->random_secure(out.seed, 32);
        be->ed25519_pubkey_from_seed(out.seed, out.pubkey);
        if (is_valid_pubkey(out.pubkey)) {
            return Status::Ok;
        }
    }
    return Status::RngExhausted;
}

}  // namespace meshcore_lite

#endif  // MESHCORE_LITE_DETAIL_IDENTITY_H
