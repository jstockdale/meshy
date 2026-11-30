// SPDX-License-Identifier: BSD-3-Clause
//
// meshcore/detail/crypto_mbedtls.h
//
// mbedTLS 3.x backend for the meshcore-lite crypto vtable.  Selected
// at compile time via `#define MESHCORE_CRYPTO_USE_MBEDTLS`.  Uses the
// PSA Crypto API throughout, since (a) PSA is the future-proof
// surface in mbedTLS 4.x and (b) PSA is the only API that exposes
// Ed25519 / X25519 in mbedTLS 3.x.
//
// The wrapper requires mbedTLS 3.x.  On 2.x the compile aborts with a
// clear `#error`; the legacy 2.28 LTS desktop install does not have
// Ed25519 / X25519 support of any kind and cannot drive this backend.
//
// As with the OpenSSL backend, every PSA call's failure is treated as
// a programming error (not a recoverable runtime fault) -- the codec
// core only invokes the vtable on valid inputs, so a failure here
// means a build-config or library mismatch.  A loud abort makes that
// easy to diagnose.

#ifndef MESHCORE_LITE_DETAIL_CRYPTO_MBEDTLS_H
#define MESHCORE_LITE_DETAIL_CRYPTO_MBEDTLS_H

#include "meshcore/detail/crypto_backend.h"

// ---------------------------------------------------------------------------
// Implementation block.  Active only in the single TU that defined
// MESHCORE_IMPLEMENTATION and MESHCORE_CRYPTO_USE_MBEDTLS.
// ---------------------------------------------------------------------------

#if defined(MESHCORE_IMPLEMENTATION) && defined(MESHCORE_CRYPTO_USE_MBEDTLS)

#include <mbedtls/version.h>

#if !defined(MBEDTLS_VERSION_MAJOR) || (MBEDTLS_VERSION_MAJOR < 3)
  #error "meshcore-lite mbedTLS backend requires mbedTLS 3.x. " \
         "The legacy 2.28 LTS branch lacks Ed25519 / X25519 support " \
         "(both via the legacy API and via PSA Crypto). Use the " \
         "OpenSSL backend on the desktop and target mbedTLS 3.x via " \
         "ESP-IDF >= v5.x for the embedded build."
#endif

// PSA's public macros (PSA_SUCCESS, PSA_ALG_*, PSA_KEY_TYPE_*, etc.)
// expand to C-style casts, and PSA structs use C99 flexible array
// members.  Both are accepted by every compiler we target but trip
// -Wold-style-cast / -Wpedantic / -Wsign-conversion.  Suppress for the
// duration of this header's includes and namespace scope so the wrapper
// can compile cleanly under our standard warning set.  User code that
// doesn't include <psa/crypto.h> never sees this relaxation.
#if defined(__GNUC__) || defined(__clang__)
  #pragma GCC diagnostic push
  #pragma GCC diagnostic ignored "-Wold-style-cast"
  #pragma GCC diagnostic ignored "-Wsign-conversion"
  #pragma GCC diagnostic ignored "-Wconversion"
  #pragma GCC diagnostic ignored "-Wpedantic"
#endif

#include <mbedtls/bignum.h>
#include <mbedtls/platform_util.h>
#include <psa/crypto.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace meshcore_lite {
namespace detail {
namespace mbedtls_be {

[[noreturn]] inline void mbed_panic(const char* what, int rc) noexcept {
    std::fprintf(stderr, "meshcore-lite/mbedtls: %s failed (rc=%d)\n",
                 what, rc);
    std::abort();
}

// Initialise PSA Crypto exactly once per process.  The C++11 magic-static
// guarantee gives us a thread-safe one-shot.  psa_crypto_init() is
// idempotent (returns PSA_SUCCESS on a second call) so this is safe even
// if the embedding host calls it earlier in startup.
inline void psa_init_once() noexcept {
    static const psa_status_t st = psa_crypto_init();
    if (st != PSA_SUCCESS) {
        mbed_panic("psa_crypto_init", static_cast<int>(st));
    }
}

// Helper: import a key with given attrs+material, returning the id.
// Caller is responsible for psa_destroy_key on the returned id.
inline psa_key_id_t import_key(const psa_key_attributes_t* attr,
                               const std::uint8_t* material,
                               std::size_t         material_len,
                               const char*         what) noexcept {
    psa_key_id_t kid = 0;
    const psa_status_t st = psa_import_key(attr, material, material_len, &kid);
    if (st != PSA_SUCCESS) mbed_panic(what, static_cast<int>(st));
    return kid;
}

// ---- SHA-256 -----------------------------------------------------------

inline void sha256(const std::uint8_t* in, std::size_t in_len,
                   std::uint8_t out[32]) noexcept {
    psa_init_once();
    std::size_t outlen = 0;
    const psa_status_t st = psa_hash_compute(
        PSA_ALG_SHA_256, in, in_len, out, 32, &outlen);
    if (st != PSA_SUCCESS || outlen != 32) {
        mbed_panic("psa_hash_compute(SHA-256)", static_cast<int>(st));
    }
}

// ---- HMAC-SHA-256 ------------------------------------------------------

inline void hmac_sha256(const std::uint8_t* key, std::size_t key_len,
                        const std::uint8_t* msg, std::size_t msg_len,
                        std::uint8_t out[32]) noexcept {
    psa_init_once();
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
    psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);

    psa_key_id_t kid = import_key(&attr, key, key_len, "psa_import_key(HMAC)");

    std::size_t outlen = 0;
    const psa_status_t st = psa_mac_compute(
        kid, PSA_ALG_HMAC(PSA_ALG_SHA_256),
        msg, msg_len, out, 32, &outlen);
    psa_destroy_key(kid);
    if (st != PSA_SUCCESS || outlen != 32) {
        mbed_panic("psa_mac_compute(HMAC-SHA256)", static_cast<int>(st));
    }
}

// ---- AES-128-ECB single block -----------------------------------------
//
// PSA's psa_cipher_encrypt / decrypt one-shot accepts a 16-byte input
// and produces a 16-byte output for ECB-NO_PADDING (no IV is generated
// or consumed for ECB).  We import the key, run one block, destroy
// the key.

namespace aes_helpers {
inline void aes128_ecb(const std::uint8_t key[16],
                       const std::uint8_t in [16],
                       std::uint8_t       out[16],
                       bool               encrypt) noexcept {
    psa_init_once();
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, encrypt ? PSA_KEY_USAGE_ENCRYPT
                                            : PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_ECB_NO_PADDING);
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);

    psa_key_id_t kid = import_key(&attr, key, 16, "psa_import_key(AES-128)");

    std::size_t outlen = 0;
    const psa_status_t st = encrypt
        ? psa_cipher_encrypt(kid, PSA_ALG_ECB_NO_PADDING,
                             in, 16, out, 16, &outlen)
        : psa_cipher_decrypt(kid, PSA_ALG_ECB_NO_PADDING,
                             in, 16, out, 16, &outlen);
    psa_destroy_key(kid);
    if (st != PSA_SUCCESS || outlen != 16) {
        mbed_panic(encrypt ? "psa_cipher_encrypt(AES-128-ECB)"
                            : "psa_cipher_decrypt(AES-128-ECB)",
                   static_cast<int>(st));
    }
}
}  // namespace aes_helpers

inline void aes128_ecb_encrypt(const std::uint8_t key[16],
                               const std::uint8_t in [16],
                               std::uint8_t       out[16]) noexcept {
    aes_helpers::aes128_ecb(key, in, out, /*encrypt=*/true);
}

inline void aes128_ecb_decrypt(const std::uint8_t key[16],
                               const std::uint8_t in [16],
                               std::uint8_t       out[16]) noexcept {
    aes_helpers::aes128_ecb(key, in, out, /*encrypt=*/false);
}

// ---- Ed25519 sign / verify --------------------------------------------

inline void ed25519_sign(const std::uint8_t  seed[32],
                         const std::uint8_t* msg, std::size_t msg_len,
                         std::uint8_t        sig[64]) noexcept {
    psa_init_once();
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_PURE_EDDSA);
    psa_set_key_type(&attr,
        PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS));
    psa_set_key_bits(&attr, 255);

    psa_key_id_t kid = import_key(&attr, seed, 32,
                                  "psa_import_key(Ed25519 seed)");

    std::size_t outlen = 0;
    const psa_status_t st = psa_sign_message(
        kid, PSA_ALG_PURE_EDDSA, msg, msg_len, sig, 64, &outlen);
    psa_destroy_key(kid);
    if (st != PSA_SUCCESS || outlen != 64) {
        mbed_panic("psa_sign_message(Ed25519)", static_cast<int>(st));
    }
}

inline bool ed25519_verify(const std::uint8_t  pubkey[32],
                           const std::uint8_t  sig[64],
                           const std::uint8_t* msg, std::size_t msg_len) noexcept {
    psa_init_once();
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_PURE_EDDSA);
    psa_set_key_type(&attr,
        PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_TWISTED_EDWARDS));
    psa_set_key_bits(&attr, 255);

    psa_key_id_t kid = 0;
    psa_status_t st = psa_import_key(&attr, pubkey, 32, &kid);
    if (st != PSA_SUCCESS) {
        // Malformed pubkey -- not a panic, just verify-fail.
        return false;
    }
    st = psa_verify_message(kid, PSA_ALG_PURE_EDDSA,
                            msg, msg_len, sig, 64);
    psa_destroy_key(kid);
    return st == PSA_SUCCESS;
}

inline void ed25519_pubkey_from_seed(const std::uint8_t seed[32],
                                     std::uint8_t       pubkey[32]) noexcept {
    psa_init_once();
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    // EXPORT is required for psa_export_public_key to be allowed; the
    // attribute applies to public-key derivation from the imported
    // keypair regardless of the SIGN_MESSAGE flag.
    psa_set_key_usage_flags(&attr,
        PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, PSA_ALG_PURE_EDDSA);
    psa_set_key_type(&attr,
        PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS));
    psa_set_key_bits(&attr, 255);

    psa_key_id_t kid = import_key(&attr, seed, 32,
                                  "psa_import_key(Ed25519 seed) for pubkey extraction");

    std::size_t outlen = 0;
    const psa_status_t st = psa_export_public_key(
        kid, pubkey, 32, &outlen);
    psa_destroy_key(kid);
    if (st != PSA_SUCCESS || outlen != 32) {
        mbed_panic("psa_export_public_key(Ed25519)", static_cast<int>(st));
    }
}

// ---- X25519 ECDH from Ed25519 (the load-bearing transposition) --------
//
// Same two-piece composition as the OpenSSL backend, but using PSA for
// the SHA-512 + ECDH and mbedTLS's mbedtls_mpi for the field arithmetic
// in the birational map.  See crypto_openssl.h for the full algebra.

inline void ed25519_seed_to_x25519_secret(const std::uint8_t seed[32],
                                          std::uint8_t       x_sk[32]) noexcept {
    psa_init_once();
    std::uint8_t h[64];
    std::size_t outlen = 0;
    const psa_status_t st = psa_hash_compute(
        PSA_ALG_SHA_512, seed, 32, h, 64, &outlen);
    if (st != PSA_SUCCESS || outlen != 64) {
        mbed_panic("psa_hash_compute(SHA-512) for X25519 secret derivation",
                   static_cast<int>(st));
    }
    h[0]  &= 0xF8u;
    h[31] &= 0x7Fu;
    h[31] |= 0x40u;
    std::memcpy(x_sk, h, 32);
    mbedtls_platform_zeroize(h, sizeof h);
}

inline void ed25519_pubkey_to_x25519_pubkey(const std::uint8_t ed_pk[32],
                                            std::uint8_t       x_pk[32]) noexcept {
    // Strip sign-of-x bit; the remaining 255 bits encode y in LE.
    std::uint8_t y_le[32];
    std::memcpy(y_le, ed_pk, 32);
    y_le[31] &= 0x7Fu;

    mbedtls_mpi p, one, y, num, den, den_inv, u;
    mbedtls_mpi_init(&p);
    mbedtls_mpi_init(&one);
    mbedtls_mpi_init(&y);
    mbedtls_mpi_init(&num);
    mbedtls_mpi_init(&den);
    mbedtls_mpi_init(&den_inv);
    mbedtls_mpi_init(&u);

    int rc;

    // p = 2^255 - 19.
    rc = mbedtls_mpi_lset(&p, 1);              if (rc) mbed_panic("mbedtls_mpi_lset(p,1)", rc);
    rc = mbedtls_mpi_shift_l(&p, 255);         if (rc) mbed_panic("mbedtls_mpi_shift_l(p)", rc);
    rc = mbedtls_mpi_sub_int(&p, &p, 19);      if (rc) mbed_panic("mbedtls_mpi_sub_int(p,19)", rc);

    rc = mbedtls_mpi_lset(&one, 1);            if (rc) mbed_panic("mbedtls_mpi_lset(one)", rc);

    // mbedTLS 3.x supports little-endian binary I/O directly via
    // mbedtls_mpi_read_binary_le / mbedtls_mpi_write_binary_le.
    rc = mbedtls_mpi_read_binary_le(&y, y_le, 32);
    if (rc) mbed_panic("mbedtls_mpi_read_binary_le(y)", rc);

    // num = (1 + y) mod p
    rc = mbedtls_mpi_add_mpi(&num, &one, &y);  if (rc) mbed_panic("mbedtls_mpi_add_mpi", rc);
    rc = mbedtls_mpi_mod_mpi(&num, &num, &p);  if (rc) mbed_panic("mbedtls_mpi_mod_mpi(num)", rc);

    // den = (1 - y) mod p
    rc = mbedtls_mpi_sub_mpi(&den, &one, &y);  if (rc) mbed_panic("mbedtls_mpi_sub_mpi", rc);
    rc = mbedtls_mpi_mod_mpi(&den, &den, &p);  if (rc) mbed_panic("mbedtls_mpi_mod_mpi(den)", rc);

    // den_inv = den^-1 mod p.  Real Ed25519 pubkeys never produce y == 1,
    // so a failure here means the peer pubkey is malformed; abort.
    rc = mbedtls_mpi_inv_mod(&den_inv, &den, &p);
    if (rc) mbed_panic("mbedtls_mpi_inv_mod (1 - y) -- malformed peer Ed25519 pubkey", rc);

    // u = num * den_inv mod p
    rc = mbedtls_mpi_mul_mpi(&u, &num, &den_inv); if (rc) mbed_panic("mbedtls_mpi_mul_mpi(u)", rc);
    rc = mbedtls_mpi_mod_mpi(&u, &u, &p);         if (rc) mbed_panic("mbedtls_mpi_mod_mpi(u)", rc);

    rc = mbedtls_mpi_write_binary_le(&u, x_pk, 32);
    if (rc) mbed_panic("mbedtls_mpi_write_binary_le(u)", rc);

    mbedtls_mpi_free(&p);
    mbedtls_mpi_free(&one);
    mbedtls_mpi_free(&y);
    mbedtls_mpi_free(&num);
    mbedtls_mpi_free(&den);
    mbedtls_mpi_free(&den_inv);
    mbedtls_mpi_free(&u);
}

inline void x25519_ecdh_from_ed25519(const std::uint8_t my_seed              [32],
                                     const std::uint8_t peer_pubkey_ed25519  [32],
                                     std::uint8_t       shared_secret        [32]) noexcept {
    psa_init_once();
    std::uint8_t my_x_sk [32];
    std::uint8_t peer_x_pk[32];
    ed25519_seed_to_x25519_secret(my_seed, my_x_sk);
    ed25519_pubkey_to_x25519_pubkey(peer_pubkey_ed25519, peer_x_pk);

    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
    psa_set_key_type(&attr,
        PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
    psa_set_key_bits(&attr, 255);

    psa_key_id_t kid = 0;
    psa_status_t st = psa_import_key(&attr, my_x_sk, 32, &kid);
    if (st != PSA_SUCCESS) {
        mbedtls_platform_zeroize(my_x_sk, sizeof my_x_sk);
        mbed_panic("psa_import_key(X25519 sk)", static_cast<int>(st));
    }

    std::size_t outlen = 0;
    st = psa_raw_key_agreement(PSA_ALG_ECDH, kid,
                               peer_x_pk, 32,
                               shared_secret, 32, &outlen);
    psa_destroy_key(kid);
    mbedtls_platform_zeroize(my_x_sk, sizeof my_x_sk);
    if (st != PSA_SUCCESS || outlen != 32) {
        mbed_panic("psa_raw_key_agreement(X25519)", static_cast<int>(st));
    }
}

// ---- RNGs -------------------------------------------------------------

inline void random_secure(std::uint8_t* out, std::size_t n) noexcept {
    psa_init_once();
    const psa_status_t st = psa_generate_random(out, n);
    if (st != PSA_SUCCESS) mbed_panic("psa_generate_random", static_cast<int>(st));
}

inline void random_fast(std::uint8_t* out, std::size_t n) noexcept {
    // Same source as random_secure on this backend; the embedded host
    // is free to substitute a cheaper non-crypto PRNG (a single-seed
    // LCG, xorshift, etc.) for the fast surface to satisfy spec §17.6
    // without burning the CSPRNG budget.  See README.md.
    random_secure(out, n);
}

// ---- vtable singleton --------------------------------------------------

inline const CryptoBackend* vtable() noexcept {
    static const CryptoBackend vt = {
        &sha256,
        &hmac_sha256,
        &aes128_ecb_encrypt,
        &aes128_ecb_decrypt,
        &ed25519_sign,
        &ed25519_verify,
        &ed25519_pubkey_from_seed,
        &x25519_ecdh_from_ed25519,
        &random_secure,
        &random_fast,
    };
    return &vt;
}

}  // namespace mbedtls_be

const CryptoBackend* default_backend() noexcept {
    return mbedtls_be::vtable();
}

}  // namespace detail
}  // namespace meshcore_lite

#if defined(__GNUC__) || defined(__clang__)
  #pragma GCC diagnostic pop
#endif

#endif  // MESHCORE_IMPLEMENTATION && MESHCORE_CRYPTO_USE_MBEDTLS

#endif  // MESHCORE_LITE_DETAIL_CRYPTO_MBEDTLS_H
