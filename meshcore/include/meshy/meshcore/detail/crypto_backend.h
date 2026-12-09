// SPDX-License-Identifier: BSD-3-Clause
//
// meshy/meshcore/detail/crypto_backend.h
//
// The crypto backend is reached through an opaque vtable so that public
// headers do not transitively include any third-party crypto library
// (`<openssl/...>` or `<mbedtls/...>`).  The vtable is a plain C-ABI
// struct of function pointers; concrete backend implementations supply
// a `default_backend()` returning a pointer to a static instance of it.
//
// One backend is selected at compile time via exactly one of:
//
//   #define MESHY_MESHCORE_CRYPTO_USE_OPENSSL
//   #define MESHY_MESHCORE_CRYPTO_USE_MBEDTLS
//   #define MESHY_MESHCORE_CRYPTO_USE_NULL
//
// These are typically set by the build system (CMake or IDF component).
//
// Failure model
// -------------
// Primitives whose only inputs are correctly sized buffers the codec
// itself controls (SHA-256, HMAC, AES, the RNGs) return void and treat
// an internal library failure as fatal: it cannot be provoked by bytes
// off the air.
//
// Primitives that can legitimately fail return bool, and the codec maps
// `false` to a Status code instead of aborting:
//
//   ed25519_sign, ed25519_pubkey_from_seed
//       false when the backend has no Ed25519 implementation (stock
//       mbedTLS 3.6.x ships the PSA EdDSA API surface without the
//       algorithm behind it).  -> Status::BackendNotAvailable.
//   ed25519_verify
//       false for a bad signature, a malformed public key, OR a backend
//       without Ed25519.  Use ed25519_available() (identity.h) at
//       start-up to tell the last case apart.
//   x25519_ecdh_from_ed25519
//       false when the peer's public key is unusable: an encoding with
//       no Curve25519 image (y = 1 mod p) or a low-order point whose
//       shared secret is all zero.  The peer key arrives off the air in
//       ANON_REQ, so this MUST NOT abort.  -> Status::KeyRejected.

#ifndef MESHY_MESHCORE_DETAIL_CRYPTO_BACKEND_H
#define MESHY_MESHCORE_DETAIL_CRYPTO_BACKEND_H

#include <cstddef>
#include <cstdint>

namespace meshy::meshcore {
namespace detail {

// Plain C-ABI vtable.  Pointer + length is preferred over the codec
// core's `byte_span` here so the struct is straightforward to expose
// across binary boundaries (shared libraries, FFI) if a downstream user
// ever needs to.  Higher-level wrappers in the codec accept span types
// and forward into these pointers.
struct CryptoBackend {

    // SHA-256.  Writes 32 bytes to `out`.
    void (*sha256)(const std::uint8_t* in,
                   std::size_t         in_len,
                   std::uint8_t        out[32]);

    // HMAC-SHA-256.  Writes 32 bytes to `out`.  Caller truncates as
    // needed (the protocol uses 2-byte truncation everywhere).
    void (*hmac_sha256)(const std::uint8_t* key,
                        std::size_t         key_len,
                        const std::uint8_t* msg,
                        std::size_t         msg_len,
                        std::uint8_t        out[32]);

    // AES-128-ECB single 16-byte block.  `key` is 16 bytes, `in` and
    // `out` are 16 bytes each.  No padding, no IV.
    void (*aes128_ecb_encrypt)(const std::uint8_t key[16],
                               const std::uint8_t in [16],
                               std::uint8_t       out[16]);
    void (*aes128_ecb_decrypt)(const std::uint8_t key[16],
                               const std::uint8_t in [16],
                               std::uint8_t       out[16]);

    // Ed25519.  `seed` is the 32-byte seed (the conventional input to
    // the canonical RFC 8032 signing algorithm).  `sig` is 64 bytes.
    // Sign returns false if the backend cannot sign (see the failure
    // model above); `sig` is then unspecified.  Verify returns true on
    // a clean signature, false on tamper, malformed inputs, or a
    // backend without Ed25519.
    bool (*ed25519_sign)(const std::uint8_t  seed[32],
                         const std::uint8_t* msg,
                         std::size_t         msg_len,
                         std::uint8_t        sig[64]);
    bool (*ed25519_verify)(const std::uint8_t  pubkey[32],
                           const std::uint8_t  sig[64],
                           const std::uint8_t* msg,
                           std::size_t         msg_len);

    // Derive the 32-byte Ed25519 public key from the 32-byte seed.
    // Used by Identity::generate to apply the spec's pubkey-first-byte
    // rejection rule (`pubkey[0] in [0x01, 0xFE]`) without a sign call,
    // and by anyone needing to recover their own pubkey from a stored
    // seed.  Same Ed25519 backend dependency as ed25519_sign; returns
    // false (with `pubkey` unspecified) if the backend cannot do it.
    bool (*ed25519_pubkey_from_seed)(const std::uint8_t seed  [32],
                                     std::uint8_t       pubkey[32]);

    // X25519 ECDH with the meshcore-specific Ed25519->Curve25519
    // transposition baked in.  Inputs are an Ed25519 seed (mine) and
    // an Ed25519 public key (peer's); output is the 32-byte shared
    // secret.  Implementations that try to use a separate Curve25519
    // keypair will not interoperate; the spec §3 ECDH Note is explicit
    // about this.
    //
    // Returns false, leaving `shared_secret` zeroed, if the peer key is
    // unusable (no Curve25519 image, or a low-order point giving an
    // all-zero secret).  Never aborts on a hostile peer key.
    bool (*x25519_ecdh_from_ed25519)(const std::uint8_t my_seed             [32],
                                     const std::uint8_t peer_pubkey_ed25519 [32],
                                     std::uint8_t       shared_secret       [32]);

    // Two RNG surfaces per spec §17.6:
    //
    //   random_secure -- crypto-strength.  Required for keypair generation.
    //   random_fast   -- fast PRNG; cryptographic weakness OK.  Used for
    //                    jitter, dedup-perturbation, on-the-wire RNG outputs
    //                    such as PATH dummy random4 and TRACE/DISCOVER tags.
    //
    // On platforms with a hardware TRNG that is both fast and crypto-strength
    // (notably ESP32-P4 via esp_fill_random()), backends may collapse the two
    // surfaces to a single underlying source.
    void (*random_secure)(std::uint8_t* out, std::size_t n);
    void (*random_fast)  (std::uint8_t* out, std::size_t n);
};

// Returns a pointer to the static backend selected at compile time.
// Provided by the chosen backend's _impl.h.  Never returns nullptr.
const CryptoBackend* default_backend() noexcept;

// Returns the currently active backend.  Equal to default_backend()
// unless a test has overridden it.  Never returns nullptr.
const CryptoBackend* current_backend() noexcept;

// For tests only: replace the active backend.  Pass nullptr to revert
// to default_backend().  Not thread-safe; intended for single-threaded
// test fixtures.
void set_test_backend(const CryptoBackend* backend) noexcept;

}  // namespace detail
}  // namespace meshy::meshcore

// ---------------------------------------------------------------------------
// stb-style implementation block.  Defined when, and only when, the user
// pulls this header in from a translation unit that has previously
// `#define`d MESHY_MESHCORE_IMPLEMENTATION.  Convention: that TU is
// `src/meshcore_impl.cpp` in the desktop CMake build, or whichever single
// source file the IDF component manifest designates.
// ---------------------------------------------------------------------------

#ifdef MESHY_MESHCORE_IMPLEMENTATION

namespace meshy::meshcore {
namespace detail {
namespace {
// Single mutable test override.  Reads of `g_test_backend` race-free
// with writes are not guaranteed across threads; tests must serialise
// their own override/restore steps.
const CryptoBackend* g_test_backend = nullptr;
}  // namespace

const CryptoBackend* current_backend() noexcept {
    return g_test_backend ? g_test_backend : default_backend();
}

void set_test_backend(const CryptoBackend* backend) noexcept {
    g_test_backend = backend;
}

}  // namespace detail
}  // namespace meshy::meshcore

#endif  // MESHY_MESHCORE_IMPLEMENTATION

#endif  // MESHY_MESHCORE_DETAIL_CRYPTO_BACKEND_H
