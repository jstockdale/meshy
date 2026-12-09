// SPDX-License-Identifier: BSD-3-Clause
//
// meshy/meshcore/detail/crypto_null.h
//
// The "null" crypto backend.  Every primitive aborts on call.  It is the
// default when no backend is chosen, and is a tripwire: a build that
// selects NULL should never reach a crypto primitive at runtime, and if
// it does we want a loud failure rather than silently zeroed output.
// It is what lets the purely structural parts of the codec (wire
// envelope, TRACE, CONTROL, MULTIPART) build and be tested with no
// crypto library present.
//
// Selecting this backend at compile time is done via
// `#define MESHY_MESHCORE_CRYPTO_USE_NULL` before including <meshcore.h>.

#ifndef MESHY_MESHCORE_DETAIL_CRYPTO_NULL_H
#define MESHY_MESHCORE_DETAIL_CRYPTO_NULL_H

#include "meshy/meshcore/detail/crypto_backend.h"

#include <cstdio>
#include <cstdlib>

namespace meshy::meshcore {
namespace detail {

// Body of every null-backend primitive: write a one-line diagnostic to
// stderr (so tests that probe for a specific abort can match on the
// message), then std::abort.  No way to "recover" from this -- by
// design, since calling crypto under the null backend is a programming
// error.
[[noreturn]] inline void null_backend_panic(const char* primitive) noexcept {
    std::fprintf(stderr,
                 "meshy-meshcore: null crypto backend called: %s\n",
                 primitive);
    std::abort();
}

namespace null_be {

inline void sha256(const std::uint8_t*, std::size_t, std::uint8_t[32]) {
    null_backend_panic("sha256");
}

inline void hmac_sha256(const std::uint8_t*, std::size_t,
                        const std::uint8_t*, std::size_t,
                        std::uint8_t[32]) {
    null_backend_panic("hmac_sha256");
}

inline void aes128_ecb_encrypt(const std::uint8_t[16],
                               const std::uint8_t[16],
                               std::uint8_t[16]) {
    null_backend_panic("aes128_ecb_encrypt");
}

inline void aes128_ecb_decrypt(const std::uint8_t[16],
                               const std::uint8_t[16],
                               std::uint8_t[16]) {
    null_backend_panic("aes128_ecb_decrypt");
}

inline bool ed25519_sign(const std::uint8_t[32],
                         const std::uint8_t*, std::size_t,
                         std::uint8_t[64]) {
    null_backend_panic("ed25519_sign");
}

inline bool ed25519_verify(const std::uint8_t[32],
                           const std::uint8_t[64],
                           const std::uint8_t*, std::size_t) {
    null_backend_panic("ed25519_verify");
}

inline bool ed25519_pubkey_from_seed(const std::uint8_t[32],
                                     std::uint8_t[32]) {
    null_backend_panic("ed25519_pubkey_from_seed");
}

inline bool x25519_ecdh_from_ed25519(const std::uint8_t[32],
                                     const std::uint8_t[32],
                                     std::uint8_t[32]) {
    null_backend_panic("x25519_ecdh_from_ed25519");
}

inline void random_secure(std::uint8_t*, std::size_t) {
    null_backend_panic("random_secure");
}

inline void random_fast(std::uint8_t*, std::size_t) {
    null_backend_panic("random_fast");
}

}  // namespace null_be

// Returns the singleton null-backend vtable.  inline so that the storage
// is a single COMDAT across translation units (no ODR drama).
inline const CryptoBackend* null_backend_vtable() noexcept {
    static const CryptoBackend vt = {
        &null_be::sha256,
        &null_be::hmac_sha256,
        &null_be::aes128_ecb_encrypt,
        &null_be::aes128_ecb_decrypt,
        &null_be::ed25519_sign,
        &null_be::ed25519_verify,
        &null_be::ed25519_pubkey_from_seed,
        &null_be::x25519_ecdh_from_ed25519,
        &null_be::random_secure,
        &null_be::random_fast,
    };
    return &vt;
}

}  // namespace detail
}  // namespace meshy::meshcore

// ---------------------------------------------------------------------------
// stb-style implementation block: bind `default_backend()` to the null
// vtable when this backend is the chosen one for the current build.
// ---------------------------------------------------------------------------

#if defined(MESHY_MESHCORE_IMPLEMENTATION) && defined(MESHY_MESHCORE_CRYPTO_USE_NULL)

namespace meshy::meshcore {
namespace detail {

const CryptoBackend* default_backend() noexcept {
    return null_backend_vtable();
}

}  // namespace detail
}  // namespace meshy::meshcore

#endif  // MESHY_MESHCORE_IMPLEMENTATION && MESHY_MESHCORE_CRYPTO_USE_NULL

#endif  // MESHY_MESHCORE_DETAIL_CRYPTO_NULL_H
