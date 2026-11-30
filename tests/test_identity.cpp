// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_identity.cpp
//
// Stage 4: Identity (seed + pubkey, first-byte rejection rule, bounded
// keygen).  Covers:
//
//   * Fixture identities -- the four Agent-A-published fixture seeds
//     (alice/bob/carl/relay) must derive to their pinned pubkeys; the
//     first byte must equal the published hash.
//   * is_valid_pubkey predicate -- exhaustive on the boundary cases
//     0x00 (reject), 0x01 (accept), 0x80 (accept), 0xFE (accept),
//     0xFF (reject).
//   * identity_from_seed rejection path -- verified through a mock
//     backend that returns a forbidden first byte.
//   * generate_identity rejection-loop -- mock backend serves
//     {bad, bad, good} and we confirm the loop took exactly three
//     attempts.
//   * generate_identity exhaustion -- mock backend always returns bad,
//     final status is Status::RngExhausted at the configured limit.
//   * Statistical: 16 fresh identities must all be valid and round-trip
//     through pubkey_from_seed.
//
// The fixture-pubkey and statistical sections need a working Ed25519
// pubkey-from-seed primitive at runtime, which stock mbedTLS 3.6.0
// does not provide.  Those sections are gated on
// MESHCORE_TEST_SKIP_ED25519_SIGN, the same flag the bootstrap test
// uses for ed25519_sign / ed25519_verify.

#include "test_main.h"
#include "meshcore/meshcore.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using meshcore_lite::Identity;
using meshcore_lite::Status;
using meshcore_lite::generate_identity;
using meshcore_lite::identity_from_seed;
using meshcore_lite::identity_hash;
using meshcore_lite::is_valid_pubkey;
using meshcore_lite::pubkey_from_seed;
using meshcore_lite::detail::CryptoBackend;
using meshcore_lite::detail::set_test_backend;

// Hex decoder copied from the crypto-primitives test -- aborts on bad
// input since fixture data is build-time-fixed.
struct [[maybe_unused]] Buf { std::uint8_t data[64]; std::size_t size = 0; };
[[maybe_unused]] Buf hex(const char* h) {
    Buf b;
    const std::size_t hlen = std::strlen(h);
    if (hlen > 2 * sizeof b.data) {
        std::fprintf(stderr, "hex string too long: %zu chars\n", hlen);
        std::abort();
    }
    Status s = meshcore_lite::hex_decode(
        meshcore_lite::const_byte_span{
            reinterpret_cast<const std::uint8_t*>(h), hlen },
        meshcore_lite::byte_span{ b.data, sizeof b.data },
        &b.size);
    if (s != Status::Ok) {
        std::fprintf(stderr, "hex_decode failed for: %s\n", h);
        std::abort();
    }
    return b;
}

// ---- Mock backend ---------------------------------------------------------
//
// Used to script the keygen rejection loop without depending on the
// active crypto backend.  Tracks call counts and feeds caller-supplied
// pubkey return values; random_secure produces a deterministic
// counter-derived sequence so the test can also assert how many
// random_secure calls happened.

struct MockState {
    std::size_t rng_calls    = 0;
    std::size_t pubkey_calls = 0;

    // Up to 16 scripted pubkeys.  Used by mock_pubkey_from_seed in
    // order; once exhausted the mock returns all-zeros (which makes
    // is_valid_pubkey reject: pubkey[0] == 0).
    std::uint8_t scripted[16][32] = {};
    std::size_t  scripted_count   = 0;
};

MockState g_mock;

void mock_random_secure(std::uint8_t* out, std::size_t n) {
    for (std::size_t i = 0; i < n; ++i) {
        out[i] = static_cast<std::uint8_t>(g_mock.rng_calls + i);
    }
    g_mock.rng_calls++;
}

void mock_random_fast(std::uint8_t* out, std::size_t n) {
    mock_random_secure(out, n);
}

bool mock_pubkey_from_seed(const std::uint8_t /*seed*/[32],
                           std::uint8_t pubkey[32]) {
    if (g_mock.pubkey_calls < g_mock.scripted_count) {
        std::memcpy(pubkey, g_mock.scripted[g_mock.pubkey_calls], 32);
    } else {
        std::memset(pubkey, 0, 32);   // first byte 0x00 -> reject
    }
    g_mock.pubkey_calls++;
    return true;
}

// A backend with no Ed25519 at all, as stock mbedTLS 3.6.x behaves.
bool mock_pubkey_unsupported(const std::uint8_t /*seed*/[32],
                             std::uint8_t /*pubkey*/[32]) {
    g_mock.pubkey_calls++;
    return false;
}

CryptoBackend make_mock_backend() {
    CryptoBackend mb = {};
    mb.random_secure            = &mock_random_secure;
    mb.random_fast              = &mock_random_fast;
    mb.ed25519_pubkey_from_seed = &mock_pubkey_from_seed;
    // Other slots intentionally null; tests must not invoke them.
    return mb;
}

// ---- Fixture identities ---------------------------------------------------
//
// Pinned by Agent-A's synthetic-vector fixtures.  The pubkey first
// bytes (the routing hash) are published as a sanity reference.

struct Fixture {
    const char*  name;
    const char*  seed_hex;
    const char*  pubkey_hex;
    std::uint8_t hash;
};

constexpr Fixture kFixtures[] = {
    { "alice",
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "e734ea6c2b6257de72355e472aa05a4c487e6b463c029ed306df2f01b5636b58",
      0xe7 },
    { "bob",
      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "7d59c5623dd40a74aa4d5a32ac645d3b3f95daeae4c22be25476dd6a486f7382",
      0x7d },
    { "carl",
      "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "ca57eed30e4a7274ef4c648f56f58f880b20d2ca25725d9e5c13c83c08c09aeb",
      0xca },
    { "relay",
      "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
      "68460ebef3b138164ec7fd8610e95800df7598f70f2f2ea7db5172ac74ebc144",
      0x68 },
};

}  // namespace

int main() {
    // ---- is_valid_pubkey + identity_hash predicate ------------------------
    {
        std::uint8_t pk_zero[32] = {}; pk_zero[0] = 0x00;
        std::uint8_t pk_one [32] = {}; pk_one [0] = 0x01;
        std::uint8_t pk_mid [32] = {}; pk_mid [0] = 0x80;
        std::uint8_t pk_fe  [32] = {}; pk_fe  [0] = 0xFE;
        std::uint8_t pk_ff  [32] = {}; pk_ff  [0] = 0xFF;

        MCT_CHECK(!is_valid_pubkey(pk_zero));
        MCT_CHECK( is_valid_pubkey(pk_one));
        MCT_CHECK( is_valid_pubkey(pk_mid));
        MCT_CHECK( is_valid_pubkey(pk_fe));
        MCT_CHECK(!is_valid_pubkey(pk_ff));

        MCT_CHECK_EQ(static_cast<int>(identity_hash(pk_mid)), 0x80);
        MCT_CHECK_EQ(static_cast<int>(identity_hash(pk_fe)),  0xFE);
    }

    // ---- identity_from_seed rejection (mock backend) ----------------------
    {
        g_mock = MockState{};
        g_mock.scripted_count = 1;
        g_mock.scripted[0][0] = 0x00;        // forbidden first byte
        const CryptoBackend mb = make_mock_backend();
        set_test_backend(&mb);

        std::uint8_t any_seed[32] = {};
        Identity id;
        const Status s = identity_from_seed(any_seed, id);
        MCT_CHECK(s == Status::KeyRejected);
        MCT_CHECK_EQ(g_mock.pubkey_calls, std::size_t{1});

        // Same shape with 0xFF.
        g_mock = MockState{};
        g_mock.scripted_count = 1;
        g_mock.scripted[0][0] = 0xFF;
        const CryptoBackend mb2 = make_mock_backend();
        set_test_backend(&mb2);
        const Status s2 = identity_from_seed(any_seed, id);
        MCT_CHECK(s2 == Status::KeyRejected);

        set_test_backend(nullptr);
    }

    // ---- generate_identity rejection loop (mock backend) ------------------
    {
        g_mock = MockState{};
        g_mock.scripted_count = 3;
        g_mock.scripted[0][0] = 0x00;   // reject
        g_mock.scripted[1][0] = 0xFF;   // reject
        g_mock.scripted[2][0] = 0x42;   // accept
        const CryptoBackend mb = make_mock_backend();
        set_test_backend(&mb);

        Identity id;
        const Status s = generate_identity(id);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(id.pubkey[0]), 0x42);
        MCT_CHECK_EQ(g_mock.pubkey_calls, std::size_t{3});   // exactly three attempts
        MCT_CHECK_EQ(g_mock.rng_calls,    std::size_t{3});   // one RNG draw per attempt

        set_test_backend(nullptr);
    }

    // ---- generate_identity exhaustion (mock backend) ----------------------
    {
        g_mock = MockState{};
        // No scripted returns -> mock falls back to all-zeros, which
        // every iteration rejects.
        const CryptoBackend mb = make_mock_backend();
        set_test_backend(&mb);

        Identity id;
        const std::size_t budget = 8;
        const Status s = generate_identity(id, budget);
        MCT_CHECK(s == Status::RngExhausted);
        MCT_CHECK_EQ(g_mock.pubkey_calls, budget);
        MCT_CHECK_EQ(g_mock.rng_calls,    budget);

        set_test_backend(nullptr);
    }

    // ---- Backend without Ed25519 (mock): clean Status, no abort ------------
    //
    // Stock mbedTLS 3.6.x behaves this way.  Both entry points must
    // report BackendNotAvailable, stop after the first attempt (retrying
    // cannot help), and leave no key material in the output.
    {
        g_mock = MockState{};
        CryptoBackend mb = make_mock_backend();
        mb.ed25519_pubkey_from_seed = &mock_pubkey_unsupported;
        set_test_backend(&mb);

        Identity id;
        std::memset(id.seed,   0x5A, sizeof id.seed);
        std::memset(id.pubkey, 0x5A, sizeof id.pubkey);
        Status s = generate_identity(id, 8);
        MCT_CHECK(s == Status::BackendNotAvailable);
        MCT_CHECK_EQ(g_mock.pubkey_calls, std::size_t{1});
        MCT_CHECK_EQ(g_mock.rng_calls,    std::size_t{1});
        for (std::uint8_t b : id.seed)   MCT_CHECK_EQ(static_cast<int>(b), 0);
        for (std::uint8_t b : id.pubkey) MCT_CHECK_EQ(static_cast<int>(b), 0);

        const std::uint8_t seed[32] = { 0xAA };
        std::memset(id.seed,   0x5A, sizeof id.seed);
        std::memset(id.pubkey, 0x5A, sizeof id.pubkey);
        s = identity_from_seed(seed, id);
        MCT_CHECK(s == Status::BackendNotAvailable);
        for (std::uint8_t b : id.pubkey) MCT_CHECK_EQ(static_cast<int>(b), 0);

        set_test_backend(nullptr);
    }

#ifndef MESHCORE_TEST_SKIP_ED25519_SIGN
    // ---- Fixture identities -- seed -> pubkey (Agent-A fixtures) ----------
    for (const Fixture& f : kFixtures) {
        std::printf("[fixture] %s\n", f.name);
        Buf seed_buf = hex(f.seed_hex);
        Buf exp_pk   = hex(f.pubkey_hex);
        MCT_CHECK_EQ(seed_buf.size, std::size_t{32});
        MCT_CHECK_EQ(exp_pk.size,   std::size_t{32});

        Identity id;
        const Status s = identity_from_seed(seed_buf.data, id);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_BYTES_EQ(id.seed,   32, seed_buf.data, 32);
        MCT_CHECK_BYTES_EQ(id.pubkey, 32, exp_pk.data,   32);
        MCT_CHECK_EQ(static_cast<int>(identity_hash(id.pubkey)),
                     static_cast<int>(f.hash));

        // Belt-and-braces: pubkey_from_seed alone matches.
        std::uint8_t direct[32];
        pubkey_from_seed(seed_buf.data, direct);
        MCT_CHECK_BYTES_EQ(direct, 32, exp_pk.data, 32);
    }

    // ---- Statistical: generate_identity yields valid identities -----------
    //
    // Each iteration uses the active backend's RNG (real OpenSSL/PSA),
    // so the seeds vary per run.  Sixteen identities is far below any
    // statistical concern: the rejection probability is 2/256, so
    // P(any single iteration rejects) is ~0.0078, P(>= 8 of 16 reject)
    // is < 1e-8.
    for (int i = 0; i < 16; ++i) {
        Identity id;
        const Status s = generate_identity(id);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK(is_valid_pubkey(id.pubkey));

        // Round-trip: re-derive pubkey from seed and confirm it matches.
        std::uint8_t derived[32];
        pubkey_from_seed(id.seed, derived);
        MCT_CHECK_BYTES_EQ(derived, 32, id.pubkey, 32);
    }
#else
    std::printf("[skip]  fixture identities + statistical generate_identity\n");
    std::printf("        (active backend lacks runtime Ed25519 pubkey derivation)\n");
#endif

    return mctest::report();
}
