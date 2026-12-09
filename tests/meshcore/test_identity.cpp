// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_identity.cpp
//
// Identity (seed + pubkey, first-byte rejection rule, bounded
// keygen).  Covers:
//
//   * Fixture identities -- the four Agent-A-published fixture seeds
//     (alice/bob/carl/relay) must derive to their pinned pubkeys, and
//     identity_hash() must return the pinned pubkey's first byte (§4).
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
// The fixture identities come from the synthetic pack through
// tests/meshcore/scripts/gen_synthetic_fixtures_inc.py (synthetic_fixtures.inc);
// no key material is typed in here.
//
// The fixture and statistical sections need a real Ed25519, so:
//
//   * NULL backend: compiled out (MESHY_MESHCORE_TEST_SKIP_ED25519_SIGN),
//     because every primitive aborts there by design;
//   * OPENSSL / MBEDTLS: decided at run time by ed25519_available().
//     When true, the sections run in full.  When false (stock mbedTLS
//     3.6 has no PSA EdDSA), the test checks the documented failure
//     behaviour instead: pubkey_from_seed returns false and
//     identity_from_seed / generate_identity return BackendNotAvailable.
//     The OpenSSL build defines MESHY_MESHCORE_TEST_EXPECT_ED25519, which
//     makes "not available" a failure.

#include "test_main.h"
#include "meshy/meshcore/meshcore.h"
#if !defined(MESHY_MESHCORE_TEST_SKIP_ED25519_SIGN)
#include "synthetic_fixtures.inc"
#endif

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using meshy::meshcore::Identity;
using meshy::meshcore::Status;
using meshy::meshcore::generate_identity;
using meshy::meshcore::identity_from_seed;
using meshy::meshcore::identity_hash;
using meshy::meshcore::is_valid_pubkey;
using meshy::meshcore::pubkey_from_seed;
using meshy::meshcore::detail::CryptoBackend;
using meshy::meshcore::detail::set_test_backend;

// Hex decoder copied from the crypto-primitives test -- aborts on bad
// input since fixture data is build-time-fixed.  Unused under NULL.
struct [[maybe_unused]] Buf { std::uint8_t data[64]; std::size_t size = 0; };
[[maybe_unused]] Buf hex(const char* h) {
    Buf b;
    const std::size_t hlen = std::strlen(h);
    if (hlen > 2 * sizeof b.data) {
        std::fprintf(stderr, "hex string too long: %zu chars\n", hlen);
        std::abort();
    }
    Status s = meshy::meshcore::hex_decode(
        meshy::meshcore::const_byte_span{
            reinterpret_cast<const std::uint8_t*>(h), hlen },
        meshy::meshcore::byte_span{ b.data, sizeof b.data },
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

bool mock_random_secure(std::uint8_t* out, std::size_t n) {
    for (std::size_t i = 0; i < n; ++i) {
        out[i] = static_cast<std::uint8_t>(g_mock.rng_calls + i);
    }
    g_mock.rng_calls++;
    return true;
}

bool mock_random_fast(std::uint8_t* out, std::size_t n) {
    return mock_random_secure(out, n);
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

#if !defined(MESHY_MESHCORE_TEST_SKIP_ED25519_SIGN)
    const bool have_ed25519 = meshy::meshcore::ed25519_available();
    std::printf("[ed25519] available on this backend: %s\n", have_ed25519 ? "yes" : "NO");
#if defined(MESHY_MESHCORE_TEST_EXPECT_ED25519)
    MCT_CHECK(have_ed25519);
#endif

    // ---- Fixture identities -- seed -> pubkey (synthetic pack) -------------
    MCT_CHECK_EQ(synthetic_fixtures::kIdentities_count, std::size_t{4});
    for (std::size_t i = 0; i < synthetic_fixtures::kIdentities_count; ++i) {
        const auto& f = synthetic_fixtures::kIdentities[i];
        std::printf("[fixture] %s\n", f.name);
        Buf seed_buf = hex(f.seed_hex);
        Buf exp_pk   = hex(f.pubkey_hex);
        MCT_CHECK_EQ(seed_buf.size, std::size_t{32});
        MCT_CHECK_EQ(exp_pk.size,   std::size_t{32});

        Identity id;
        const Status s = identity_from_seed(seed_buf.data, id);
        std::uint8_t direct[32];
        const bool derived = pubkey_from_seed(seed_buf.data, direct);
        if (have_ed25519) {
            MCT_CHECK_STATUS(s, Status::Ok);
            MCT_CHECK_BYTES_EQ(id.seed,   32, seed_buf.data, 32);
            MCT_CHECK_BYTES_EQ(id.pubkey, 32, exp_pk.data,   32);
            // The §4 routing hash is the first public-key byte.
            MCT_CHECK_EQ(static_cast<int>(identity_hash(id.pubkey)),
                         static_cast<int>(exp_pk.data[0]));
            MCT_CHECK(is_valid_pubkey(id.pubkey));

            // Belt-and-braces: pubkey_from_seed alone matches.
            MCT_CHECK(derived);
            MCT_CHECK_BYTES_EQ(direct, 32, exp_pk.data, 32);
        } else {
            MCT_CHECK_STATUS(s, Status::BackendNotAvailable);
            MCT_CHECK(!derived);
        }
    }

    // ---- Statistical: generate_identity yields valid identities -----------
    //
    // Each iteration uses the active backend's RNG (real OpenSSL/PSA),
    // so the seeds vary per run.  Sixteen identities is far below any
    // statistical concern: the rejection probability is 2/256, and
    // generate_identity retries internally (§4), so a single call fails
    // only if 64 draws in a row are rejected.
    if (have_ed25519) {
        for (int i = 0; i < 16; ++i) {
            Identity id;
            const Status s = generate_identity(id);
            MCT_CHECK_STATUS(s, Status::Ok);
            MCT_CHECK(is_valid_pubkey(id.pubkey));

            // Round-trip: re-derive pubkey from seed and confirm it matches.
            std::uint8_t derived[32];
            MCT_CHECK(pubkey_from_seed(id.seed, derived));
            MCT_CHECK_BYTES_EQ(derived, 32, id.pubkey, 32);
        }
    } else {
        Identity id;
        MCT_CHECK_STATUS(generate_identity(id), Status::BackendNotAvailable);
        std::printf("[skip]  fixture seed -> pubkey known answers and statistical\n");
        std::printf("        generate_identity NOT checked: ed25519_available() is false\n");
        std::printf("        on this backend; checked that they fail cleanly instead.\n");
    }
#else
    std::printf("[skip]  fixture identities + statistical generate_identity\n");
    std::printf("        (NULL backend: every crypto primitive aborts by design)\n");
#endif

    return mctest::report();
}
