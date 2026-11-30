// SPDX-License-Identifier: BSD-3-Clause
//
// meshcore/detail/crypto_openssl.h
//
// OpenSSL 3.x backend for the meshcore-lite crypto vtable.  Selected
// at compile time via `#define MESHCORE_CRYPTO_USE_OPENSSL`.  All
// OpenSSL types and headers are kept strictly inside the
// implementation block so that this header is harmless to include
// from any TU.

#ifndef MESHCORE_LITE_DETAIL_CRYPTO_OPENSSL_H
#define MESHCORE_LITE_DETAIL_CRYPTO_OPENSSL_H

#include "meshcore/detail/crypto_backend.h"

// ---------------------------------------------------------------------------
// Implementation block.  Active only in the single TU that defined
// MESHCORE_IMPLEMENTATION and MESHCORE_CRYPTO_USE_OPENSSL.
// ---------------------------------------------------------------------------

#if defined(MESHCORE_IMPLEMENTATION) && defined(MESHCORE_CRYPTO_USE_OPENSSL)

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace meshcore_lite {
namespace detail {
namespace openssl_be {

// Bail out loudly if a primitive returns an OpenSSL-level failure.  At
// this layer we treat every error as a programming bug: inputs to the
// vtable functions are size-checked at call sites in the codec core,
// and the protocol relies on the primitives never failing on valid
// inputs.  std::abort() gives us a clean fault on the desktop; on the
// device the IDF panic handler picks it up.
[[noreturn]] inline void ossl_panic(const char* what) noexcept {
    std::fprintf(stderr, "meshcore-lite/openssl: %s failed\n", what);
    std::abort();
}

// ---- SHA-256 -----------------------------------------------------------

inline void sha256(const std::uint8_t* in, std::size_t in_len,
                   std::uint8_t out[32]) noexcept {
    std::size_t outlen = 32;
    if (EVP_Q_digest(nullptr, "SHA256", nullptr,
                     in, in_len, out, &outlen) != 1 || outlen != 32) {
        ossl_panic("EVP_Q_digest(SHA256)");
    }
}

// ---- HMAC-SHA-256 ------------------------------------------------------

inline void hmac_sha256(const std::uint8_t* key, std::size_t key_len,
                        const std::uint8_t* msg, std::size_t msg_len,
                        std::uint8_t out[32]) noexcept {
    std::size_t outlen = 32;
    // EVP_Q_mac returns the output pointer on success, NULL on failure.
    if (EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr,
                  key, key_len, msg, msg_len,
                  out, 32, &outlen) == nullptr || outlen != 32) {
        ossl_panic("EVP_Q_mac(HMAC, SHA256)");
    }
}

// ---- AES-128-ECB single block -----------------------------------------
//
// The codec only ever operates on single 16-byte blocks (the §3
// composite drives the chaining itself).  We disable PKCS#7 padding
// explicitly so OpenSSL doesn't try to add or strip a block.

namespace aes_helpers {
inline void aes128_ecb(const std::uint8_t key[16],
                       const std::uint8_t in[16],
                       std::uint8_t       out[16],
                       int                enc) noexcept {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) ossl_panic("EVP_CIPHER_CTX_new");

    if (EVP_CipherInit_ex(ctx, EVP_aes_128_ecb(), nullptr, key, nullptr, enc) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        ossl_panic("EVP_CipherInit_ex(AES-128-ECB)");
    }
    if (EVP_CIPHER_CTX_set_padding(ctx, 0) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        ossl_panic("EVP_CIPHER_CTX_set_padding(0)");
    }
    int outl = 0;
    if (EVP_CipherUpdate(ctx, out, &outl, in, 16) != 1 || outl != 16) {
        EVP_CIPHER_CTX_free(ctx);
        ossl_panic("EVP_CipherUpdate(AES-128-ECB, 16-byte block)");
    }
    int outl2 = 0;
    if (EVP_CipherFinal_ex(ctx, out + outl, &outl2) != 1 || outl2 != 0) {
        EVP_CIPHER_CTX_free(ctx);
        ossl_panic("EVP_CipherFinal_ex(AES-128-ECB)");
    }
    EVP_CIPHER_CTX_free(ctx);
}
}  // namespace aes_helpers

inline void aes128_ecb_encrypt(const std::uint8_t key[16],
                               const std::uint8_t in [16],
                               std::uint8_t       out[16]) noexcept {
    aes_helpers::aes128_ecb(key, in, out, 1);
}

inline void aes128_ecb_decrypt(const std::uint8_t key[16],
                               const std::uint8_t in [16],
                               std::uint8_t       out[16]) noexcept {
    aes_helpers::aes128_ecb(key, in, out, 0);
}

// ---- Ed25519 sign / verify --------------------------------------------

inline void ed25519_sign(const std::uint8_t  seed[32],
                         const std::uint8_t* msg, std::size_t msg_len,
                         std::uint8_t        sig[64]) noexcept {
    EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_ED25519, nullptr, seed, 32);
    if (!pkey) ossl_panic("EVP_PKEY_new_raw_private_key(ED25519)");

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_PKEY_free(pkey);
        ossl_panic("EVP_MD_CTX_new");
    }
    if (EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, pkey) != 1) {
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        ossl_panic("EVP_DigestSignInit(ED25519)");
    }
    std::size_t siglen = 64;
    if (EVP_DigestSign(ctx, sig, &siglen, msg, msg_len) != 1 || siglen != 64) {
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        ossl_panic("EVP_DigestSign(ED25519)");
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
}

inline bool ed25519_verify(const std::uint8_t  pubkey[32],
                           const std::uint8_t  sig[64],
                           const std::uint8_t* msg, std::size_t msg_len) noexcept {
    EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(
        EVP_PKEY_ED25519, nullptr, pubkey, 32);
    if (!pkey) return false;

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_PKEY_free(pkey);
        return false;
    }
    bool ok = false;
    if (EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, pkey) == 1) {
        const int rc = EVP_DigestVerify(ctx, sig, 64, msg, msg_len);
        ok = (rc == 1);
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}

inline void ed25519_pubkey_from_seed(const std::uint8_t seed[32],
                                     std::uint8_t       pubkey[32]) noexcept {
    EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_ED25519, nullptr, seed, 32);
    if (!pkey) ossl_panic("EVP_PKEY_new_raw_private_key(ED25519) for pubkey extraction");

    std::size_t outlen = 32;
    if (EVP_PKEY_get_raw_public_key(pkey, pubkey, &outlen) != 1 || outlen != 32) {
        EVP_PKEY_free(pkey);
        ossl_panic("EVP_PKEY_get_raw_public_key(ED25519)");
    }
    EVP_PKEY_free(pkey);
}

// ---- X25519 ECDH from Ed25519 (the load-bearing transposition) ---------
//
// Two halves:
//
//  (a) my side: the X25519 secret scalar is the first 32 bytes of
//      SHA-512(my_ed25519_seed), with the standard RFC 7748 clamp
//      (clear bits 0..2 of byte 0; set bit 6 of byte 31; clear bit 7
//      of byte 31).  This is what libsodium's
//      crypto_sign_ed25519_sk_to_curve25519 produces.
//
//  (b) peer side: the X25519 public u-coordinate is recovered from
//      the Ed25519 public y-coordinate via the birational map
//          u = (1 + y) / (1 - y)  mod p,    p = 2^255 - 19.
//      The Ed25519 pubkey encoding stores y in little-endian over
//      bytes [0..31] with the sign of x in the high bit of byte 31;
//      we mask that bit off before using it as y.
//
// Once both pieces are derived we hand them to OpenSSL's standard
// X25519 (EVP_PKEY_X25519) for the scalar multiplication.

inline void ed25519_seed_to_x25519_secret(const std::uint8_t seed[32],
                                          std::uint8_t       x_sk[32]) noexcept {
    std::uint8_t h[64];
    std::size_t hlen = 64;
    if (EVP_Q_digest(nullptr, "SHA512", nullptr, seed, 32, h, &hlen) != 1 ||
        hlen != 64) {
        ossl_panic("EVP_Q_digest(SHA512) for X25519 secret derivation");
    }
    // RFC 7748 clamp on the first 32 bytes.
    h[0]  &= 0xF8u;
    h[31] &= 0x7Fu;
    h[31] |= 0x40u;

    std::memcpy(x_sk, h, 32);
    OPENSSL_cleanse(h, sizeof h);
}

inline void ed25519_pubkey_to_x25519_pubkey(const std::uint8_t ed_pk[32],
                                            std::uint8_t       x_pk[32]) noexcept {
    // Strip the sign-of-x bit; the remaining 255 bits encode y in LE.
    std::uint8_t y_le[32];
    std::memcpy(y_le, ed_pk, 32);
    y_le[31] &= 0x7Fu;

    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* p   = BN_new();
    BIGNUM* one = BN_new();
    BIGNUM* y   = BN_new();
    BIGNUM* num = BN_new();   // 1 + y
    BIGNUM* den = BN_new();   // 1 - y
    BIGNUM* den_inv = BN_new();
    BIGNUM* u   = BN_new();
    if (!ctx || !p || !one || !y || !num || !den || !den_inv || !u) {
        ossl_panic("BN_new (Ed25519->X25519 pubkey conversion)");
    }

    // p = 2^255 - 19.
    if (BN_set_bit(p, 255) != 1 || BN_sub_word(p, 19) != 1) {
        ossl_panic("BN_set_bit / BN_sub_word for p");
    }
    if (BN_one(one) != 1) ossl_panic("BN_one");
    if (BN_lebin2bn(y_le, 32, y) == nullptr) ossl_panic("BN_lebin2bn(y)");

    if (BN_mod_add(num, one, y, p, ctx) != 1) ossl_panic("BN_mod_add");
    if (BN_mod_sub(den, one, y, p, ctx) != 1) ossl_panic("BN_mod_sub");
    if (BN_mod_inverse(den_inv, den, p, ctx) == nullptr) {
        // Hits if y == 1 mod p.  Real Ed25519 pubkeys never produce this,
        // but a malformed peer pubkey could.  Treat as fatal.
        ossl_panic("BN_mod_inverse (1 - y) -- malformed peer Ed25519 pubkey");
    }
    if (BN_mod_mul(u, num, den_inv, p, ctx) != 1) ossl_panic("BN_mod_mul");
    if (BN_bn2lebinpad(u, x_pk, 32) != 32) {
        ossl_panic("BN_bn2lebinpad(u)");
    }

    BN_clear_free(y);
    BN_clear_free(num);
    BN_clear_free(den);
    BN_clear_free(den_inv);
    BN_clear_free(u);
    BN_free(one);
    BN_free(p);
    BN_CTX_free(ctx);

    // Symmetric with ed25519_seed_to_x25519_secret, which wipes its
    // SHA-512 scratch buffer.  The pubkey itself is public information
    // so wiping y_le is defensive-only (per Agent A's R4 review item
    // #3), but the symmetry costs nothing and avoids leaving derivable
    // intermediates on the stack for cold-boot or analyzer tools.
    OPENSSL_cleanse(y_le, sizeof y_le);
}

inline void x25519_ecdh_from_ed25519(const std::uint8_t my_seed              [32],
                                     const std::uint8_t peer_pubkey_ed25519  [32],
                                     std::uint8_t       shared_secret        [32]) noexcept {
    std::uint8_t my_x_sk[32];
    std::uint8_t peer_x_pk[32];
    ed25519_seed_to_x25519_secret(my_seed, my_x_sk);
    ed25519_pubkey_to_x25519_pubkey(peer_pubkey_ed25519, peer_x_pk);

    EVP_PKEY* sk = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_X25519, nullptr, my_x_sk, 32);
    EVP_PKEY* pk = EVP_PKEY_new_raw_public_key(
        EVP_PKEY_X25519, nullptr, peer_x_pk, 32);
    if (!sk || !pk) ossl_panic("EVP_PKEY_new_raw_*_key(X25519)");

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(sk, nullptr);
    if (!ctx) ossl_panic("EVP_PKEY_CTX_new(X25519)");
    if (EVP_PKEY_derive_init(ctx) != 1) ossl_panic("EVP_PKEY_derive_init");
    if (EVP_PKEY_derive_set_peer(ctx, pk) != 1) ossl_panic("EVP_PKEY_derive_set_peer");

    std::size_t shared_len = 32;
    if (EVP_PKEY_derive(ctx, shared_secret, &shared_len) != 1 || shared_len != 32) {
        ossl_panic("EVP_PKEY_derive(X25519)");
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(sk);
    EVP_PKEY_free(pk);
    OPENSSL_cleanse(my_x_sk, sizeof my_x_sk);
}

// ---- RNGs -------------------------------------------------------------

inline void random_secure(std::uint8_t* out, std::size_t n) noexcept {
    // Crypto-strength source.  RAND_priv_bytes is the documented
    // entry point for material that must be kept secret (the
    // "private DRBG"); we use it for keypair generation.
    if (RAND_priv_bytes(out, static_cast<int>(n)) != 1) {
        ossl_panic("RAND_priv_bytes");
    }
}

inline void random_fast(std::uint8_t* out, std::size_t n) noexcept {
    // Stage 2: identical source as random_secure on desktop. Spec
    // §17.6 splits these so embedded targets can swap in a cheaper
    // PRNG; on a desktop CI host the difference doesn't matter.  The
    // on-the-wire RNG outputs that flow through random_fast (PATH
    // dummy random4, TRACE tag, DISCOVER_REQ tag) are pinned by the
    // synthetic vectors anyway.
    if (RAND_bytes(out, static_cast<int>(n)) != 1) {
        ossl_panic("RAND_bytes");
    }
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

}  // namespace openssl_be

const CryptoBackend* default_backend() noexcept {
    return openssl_be::vtable();
}

}  // namespace detail
}  // namespace meshcore_lite

#endif  // MESHCORE_IMPLEMENTATION && MESHCORE_CRYPTO_USE_OPENSSL

#endif  // MESHCORE_LITE_DETAIL_CRYPTO_OPENSSL_H
