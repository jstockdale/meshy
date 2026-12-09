// SPDX-License-Identifier: BSD-3-Clause
//
// tests/death_test_null_backend.cpp
//
// Driver for the per-primitive death tests.  CTest invokes this binary
// once per primitive name, expecting a non-zero exit (signal 6 from
// std::abort).  A return-with-success from this program therefore means
// the null backend silently accepted a call when it should have
// panicked -- which would be a real bug, and CTest's WILL_FAIL flips
// that into a test failure.

#include "meshy/meshcore/meshcore.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

void panic_via_sha256(const meshy::meshcore::detail::CryptoBackend* be) {
    std::uint8_t out[32];
    be->sha256(nullptr, 0, out);
}

void panic_via_hmac(const meshy::meshcore::detail::CryptoBackend* be) {
    std::uint8_t out[32];
    be->hmac_sha256(nullptr, 0, nullptr, 0, out);
}

void panic_via_aes_enc(const meshy::meshcore::detail::CryptoBackend* be) {
    std::uint8_t key[16] = {};
    std::uint8_t in [16] = {};
    std::uint8_t out[16] = {};
    be->aes128_ecb_encrypt(key, in, out);
}

void panic_via_aes_dec(const meshy::meshcore::detail::CryptoBackend* be) {
    std::uint8_t key[16] = {};
    std::uint8_t in [16] = {};
    std::uint8_t out[16] = {};
    be->aes128_ecb_decrypt(key, in, out);
}

void panic_via_ed25519_sign(const meshy::meshcore::detail::CryptoBackend* be) {
    std::uint8_t seed[32] = {};
    std::uint8_t sig [64] = {};
    be->ed25519_sign(seed, nullptr, 0, sig);
}

void panic_via_ed25519_verify(const meshy::meshcore::detail::CryptoBackend* be) {
    std::uint8_t pk [32] = {};
    std::uint8_t sig[64] = {};
    (void)be->ed25519_verify(pk, sig, nullptr, 0);
}

void panic_via_ed25519_pubkey_from_seed(const meshy::meshcore::detail::CryptoBackend* be) {
    std::uint8_t seed [32] = {};
    std::uint8_t pk   [32] = {};
    be->ed25519_pubkey_from_seed(seed, pk);
}

void panic_via_x25519(const meshy::meshcore::detail::CryptoBackend* be) {
    std::uint8_t seed[32]   = {};
    std::uint8_t peer[32]   = {};
    std::uint8_t shared[32] = {};
    be->x25519_ecdh_from_ed25519(seed, peer, shared);
}

void panic_via_random_secure(const meshy::meshcore::detail::CryptoBackend* be) {
    std::uint8_t out[16] = {};
    be->random_secure(out, sizeof out);
}

void panic_via_random_fast(const meshy::meshcore::detail::CryptoBackend* be) {
    std::uint8_t out[16] = {};
    be->random_fast(out, sizeof out);
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <primitive-name>\n", argv[0]);
        return 2;
    }
    // Always test the *null* backend's panic behaviour, regardless of
    // which backend the build selected as default.  null_backend_vtable()
    // is an inline helper unconditionally defined in crypto_null.h.
    const auto* be = meshy::meshcore::detail::null_backend_vtable();
    const char* name = argv[1];

    if      (std::strcmp(name, "sha256")              == 0) panic_via_sha256(be);
    else if (std::strcmp(name, "hmac")                == 0) panic_via_hmac(be);
    else if (std::strcmp(name, "aes_enc")             == 0) panic_via_aes_enc(be);
    else if (std::strcmp(name, "aes_dec")             == 0) panic_via_aes_dec(be);
    else if (std::strcmp(name, "ed25519_sign")        == 0) panic_via_ed25519_sign(be);
    else if (std::strcmp(name, "ed25519_verify")      == 0) panic_via_ed25519_verify(be);
    else if (std::strcmp(name, "ed25519_pubkey_from_seed") == 0)
                                                            panic_via_ed25519_pubkey_from_seed(be);
    else if (std::strcmp(name, "x25519")              == 0) panic_via_x25519(be);
    else if (std::strcmp(name, "random_secure")       == 0) panic_via_random_secure(be);
    else if (std::strcmp(name, "random_fast")         == 0) panic_via_random_fast(be);
    else {
        std::fprintf(stderr, "unknown primitive: %s\n", name);
        return 2;
    }

    // Reaching this point means the primitive returned without aborting,
    // which is a bug.  Return success so CTest's WILL_FAIL inverts it
    // into a visible test failure.
    std::fprintf(stderr, "BUG: null backend %s returned without aborting\n", name);
    return 0;
}
