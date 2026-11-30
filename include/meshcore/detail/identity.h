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
//   ed25519_available()                 start-up check: can this backend
//                                       really sign and verify?
//   is_valid_pubkey(pubkey)             constexpr predicate; true iff
//                                       pubkey[0] in [0x01, 0xFE].
//   identity_hash(pubkey)               returns pubkey[0]; this is the
//                                       routing-table hash byte used by
//                                       PATH and CRC matching (§4, §11).
//   identity_from_seed(seed, out)       fill an Identity from a known
//                                       seed.  Returns Status::KeyRejected
//                                       on a forbidden first byte, or
//                                       BackendNotAvailable without Ed25519.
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
// Returns false, with `pubkey` unspecified, if the backend has no
// Ed25519 implementation (see ed25519_available below).
inline bool pubkey_from_seed(const std::uint8_t seed[32],
                             std::uint8_t       pubkey[32]) noexcept {
    return detail::current_backend()->ed25519_pubkey_from_seed(seed, pubkey);
}

// True iff the active crypto backend can really do Ed25519.
//
// Call this once at start-up.  It matters on the mbedTLS backend: stock
// mbedTLS 3.6.x (including the one bundled with ESP-IDF v5.4) exposes
// the PSA EdDSA API without implementing it.  When this returns false:
//
//   * verify_advert() rejects EVERY advert, genuine ones included,
//     because "cannot verify" and "bad signature" look the same to it;
//   * identity_from_seed(), generate_identity() and sign_advert()
//     return Status::BackendNotAvailable.
//
// Hashing, HMAC, AES and X25519 key agreement are unaffected, so
// everything except ADVERT signatures and identity creation still
// works.
//
// The check is a known-answer test: it verifies RFC 8032 section 7.1
// TEST 1 (empty message) through the active backend.  Do not call it
// under the NULL backend, which aborts on every primitive by design.
inline bool ed25519_available() noexcept {
    static constexpr std::uint8_t kPub[32] = {
        0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
        0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a };
    static constexpr std::uint8_t kSig[64] = {
        0xe5,0x56,0x43,0x00,0xc3,0x60,0xac,0x72,0x90,0x86,0xe2,0xcc,0x80,0x6e,0x82,0x8a,
        0x84,0x87,0x7f,0x1e,0xb8,0xe5,0xd9,0x74,0xd8,0x73,0xe0,0x65,0x22,0x49,0x01,0x55,
        0x5f,0xb8,0x82,0x15,0x90,0xa3,0x3b,0xac,0xc6,0x1e,0x39,0x70,0x1c,0xf9,0xb4,0x6b,
        0xd2,0x5b,0xf5,0xf0,0x59,0x5b,0xbe,0x24,0x65,0x51,0x41,0x43,0x8e,0x7a,0x10,0x0b };
    // Non-null pointer for the zero-length message.
    static constexpr std::uint8_t kEmpty[1] = { 0 };
    return detail::current_backend()->ed25519_verify(kPub, kSig, kEmpty, 0);
}

// Build an Identity from a known seed.  Useful for restoring from
// storage and for testing with fixed fixture seeds.  Returns:
//
//   Status::Ok                  -- `out` holds a valid Identity.
//   Status::KeyRejected         -- the derived pubkey violates the §4
//                                  first-byte rule; the caller must
//                                  regenerate (generate_identity does
//                                  exactly that internally).
//   Status::BackendNotAvailable -- the backend has no Ed25519; `out`
//                                  is not usable.
inline Status identity_from_seed(const std::uint8_t seed[32],
                                 Identity&          out) noexcept {
    std::memcpy(out.seed, seed, 32);
    if (!pubkey_from_seed(seed, out.pubkey)) {
        std::memset(out.pubkey, 0, 32);
        return Status::BackendNotAvailable;
    }
    return is_valid_pubkey(out.pubkey) ? Status::Ok : Status::KeyRejected;
}

// Bounded retry budget for generate_identity.  Each attempt is rejected
// with probability 2/256 = 1/128 (first byte 0x00 or 0xFF), so a single
// attempt succeeds 127 times in 128 and all sixty-four failing has
// probability (1/128)^64, about 1e-135.  Exhausting the budget
// therefore means the RNG is broken, not that we were unlucky.
inline constexpr std::size_t kIdentityMaxAttempts = 64;

// Generate a fresh Identity.  Pulls 32 bytes from random_secure, derives
// the pubkey, and either accepts or retries.  Returns:
//
//   Status::Ok                  -- `out` holds a valid Identity.
//   Status::BackendNotAvailable -- no active backend, or the backend
//                                  has no Ed25519.
//   Status::RngExhausted        -- max_attempts exceeded without
//                                  finding a valid first byte.
//
// Allocation-free and noexcept.  Under the NULL backend it aborts, as
// every primitive does there.
inline Status generate_identity(Identity&   out,
                                std::size_t max_attempts = kIdentityMaxAttempts) noexcept {
    const auto* be = detail::current_backend();
    if (!be) return Status::BackendNotAvailable;

    for (std::size_t i = 0; i < max_attempts; ++i) {
        be->random_secure(out.seed, 32);
        if (!be->ed25519_pubkey_from_seed(out.seed, out.pubkey)) {
            std::memset(out.seed,   0, 32);
            std::memset(out.pubkey, 0, 32);
            return Status::BackendNotAvailable;
        }
        if (is_valid_pubkey(out.pubkey)) {
            return Status::Ok;
        }
    }
    return Status::RngExhausted;
}

}  // namespace meshcore_lite

#endif  // MESHCORE_LITE_DETAIL_IDENTITY_H
