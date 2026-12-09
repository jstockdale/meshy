// SPDX-License-Identifier: BSD-3-Clause
// R07: the 32-byte ECDH shared secret computed inside pair_enc_decrypt /
// pair_enc_encrypt / anon_enc_* is a plain local (`std::uint8_t shared[32]`)
// that is never wiped.  Demonstration: wrap the backend's ECDH to record
// where it wrote the secret, then after the codec function returns, peek at
// that (now dead) stack slot.
//
// Reading a dead stack slot is itself UB, so this is built WITHOUT ASan
// (see build line below) and is a demonstration, not a sanitizer proof.
//   g++ -std=c++17 -O0 -g -I<snap>/include -DMESHY_MESHCORE_CRYPTO_USE_OPENSSL r07.cpp -lcrypto
//   g++ -std=c++17 -O2 -g ...   (also shown: survives at -O2 too)
#define MESHY_MESHCORE_IMPLEMENTATION
#include <meshy/meshcore/meshcore.h>
#include <cstdio>
#include <cstring>

using namespace meshy::meshcore;

static volatile std::uint8_t* g_where = nullptr;
static std::uint8_t g_copy[32];
static const detail::CryptoBackend* g_real = nullptr;

static bool spy_ecdh(const std::uint8_t a[32], const std::uint8_t b[32], std::uint8_t out[32]) {
    const bool ok = g_real->x25519_ecdh_from_ed25519(a, b, out);
    g_where = out;
    std::memcpy(g_copy, out, 32);
    return ok;
}

__attribute__((noinline)) static void report(const char* what) {
    std::uint8_t now[32];
    for (int i = 0; i < 32; ++i) now[i] = g_where[i];
    std::printf("%-22s shared secret still at %p after return: %s\n", what, (void*)g_where,
                std::memcmp(now, g_copy, 32) == 0 ? "YES (not wiped)" : "no");
}

int main() {
    g_real = detail::default_backend();
    detail::CryptoBackend spy = *g_real;
    spy.x25519_ecdh_from_ed25519 = spy_ecdh;
    detail::set_test_backend(&spy);

    std::uint8_t bob_seed[32]; std::memset(bob_seed, 0xBB, 32);
    std::uint8_t alice_pk[32]; std::uint8_t s[32]; std::memset(s, 0xAA, 32); pubkey_from_seed(s, alice_pk);

    std::uint8_t wire[4 + 16] = {0x7d, 0xe7, 0x00, 0x00};   // bad MAC
    std::uint8_t pt[16];
    Status st = pair_enc_decrypt(bob_seed, alice_pk, {wire, sizeof wire}, {pt, sizeof pt});
    std::printf("pair_enc_decrypt -> %s\n", to_string(st));
    report("pair_enc_decrypt");

    std::uint8_t out[64]; const std::uint8_t msg[] = "hello";
    pair_enc_encrypt(bob_seed, alice_pk, 0xe7, 0x7d, {msg, sizeof msg}, {out, sizeof out});
    report("pair_enc_encrypt");
    return 0;
}
