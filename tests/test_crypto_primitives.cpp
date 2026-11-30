// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_crypto_primitives.cpp
//
// Drive the active crypto backend through every bootstrap vector that
// maps to a primitive in the vtable.  Same fixtures the Python
// verifier consumes; passing here means the C++ backend produces
// byte-identical outputs to RFC / FIPS reference values.
//
// The vectors reach this file through
// tests/scripts/gen_bootstrap_vectors_inc.py, which refuses unknown
// kinds and keys.  The number of vectors of each kind is pinned below so
// that nothing can pass by iterating over an empty table.
//
// Not consumed, on purpose, and listed by the generator as
// kKnownUnconsumed so the omission is visible and counted: the
// `x25519_raw` vector and the two `pubkey_*_curve25519_hex` fields of
// the transposition vector.  The backend exposes X25519 only as the
// composite Ed25519->Curve25519-then-scalarmult primitive meshcore uses,
// so there is no entry point to feed a raw scalar or a Curve25519 key
// to.  The transposition vector covers that composite end to end.
//
// Ed25519 is decided at run time by ed25519_available() (identity.h),
// because whether a backend has it is a property of the linked library,
// not of the build: when it is available every Ed25519 vector runs;
// when it is not (stock mbedTLS 3.6), the test checks instead that sign
// and public-key derivation report failure and that verify rejects even
// a valid signature, and says so.  On OpenSSL the build defines
// MESHY_MESHCORE_TEST_EXPECT_ED25519, and "not available" is a failure.

#include "test_main.h"
#include "meshy/meshcore/meshcore.h"
#include "bootstrap_vectors.inc"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using meshy::meshcore::byte_span;
using meshy::meshcore::const_byte_span;
using meshy::meshcore::Status;
using meshy::meshcore::detail::current_backend;

// Decode a hex string into a fixed-capacity buffer.  Aborts on
// malformed input -- vectors are auto-generated, a malformed entry
// here is a build-system bug, not a test failure to recover from.
struct Buf {
    std::uint8_t data[256];
    std::size_t  size = 0;
};

Buf hex(const char* h) {
    Buf b;
    const std::size_t hlen = std::strlen(h);
    if (hlen > 2 * sizeof b.data) {
        std::fprintf(stderr, "hex string too long: %zu chars\n", hlen);
        std::abort();
    }
    Status s = meshy::meshcore::hex_decode(
        const_byte_span{ reinterpret_cast<const std::uint8_t*>(h), hlen },
        byte_span{ b.data, sizeof b.data },
        &b.size);
    if (s != Status::Ok) {
        std::fprintf(stderr, "hex_decode failed for: %s\n", h);
        std::abort();
    }
    return b;
}

}  // namespace

int main() {
    const auto* be = current_backend();

    // ---- The generator saw every vector kind the pack holds ----------------
    //
    // From meshcore_lite_bootstrap_vectors.json: 3 hash, 4 HMAC, 2 AES,
    // 7 encrypt-then-MAC, 2 Ed25519 sign/verify, 1 Ed25519 negative,
    // 1 raw X25519, 1 transposition = 21 vectors, plus 6 section markers.
    namespace bv = bootstrap_vectors;
    MCT_CHECK_EQ(bv::kHashVecs_count,                  std::size_t{3});
    MCT_CHECK_EQ(bv::kHmacVecs_count,                  std::size_t{4});
    MCT_CHECK_EQ(bv::kAesVecs_count,                   std::size_t{2});
    MCT_CHECK_EQ(bv::kEtmVecs_count,                   std::size_t{7});
    MCT_CHECK_EQ(bv::kEd25519SignVerifyVecs_count,     std::size_t{2});
    MCT_CHECK_EQ(bv::kEd25519VerifyNegativeVecs_count, std::size_t{1});
    MCT_CHECK_EQ(bv::kX25519RawVecs_count,             std::size_t{1});
    MCT_CHECK_EQ(bv::kEcdhTranspositionVecs_count,     std::size_t{1});
    MCT_CHECK_EQ(bv::kAllVectors_count,                std::size_t{21});
    MCT_CHECK_EQ(bv::kSectionMarkers_count,            std::size_t{6});

    // ---- Known-unconsumed vectors and fields, named and counted ------------
    //
    // Exactly the raw X25519 vector and the transposition vector's two
    // Curve25519 public keys (see the file comment for why).
    MCT_CHECK_EQ(bv::kKnownUnconsumed_count, std::size_t{3});
    for (std::size_t i = 0; i < bv::kKnownUnconsumed_count; ++i) {
        const auto& u = bv::kKnownUnconsumed[i];
        std::printf("[unconsumed] %s %s: %s\n", u.label, u.field, u.reason);
    }
    MCT_CHECK(std::strcmp(bv::kKnownUnconsumed[0].label, bv::kX25519RawVecs[0].label) == 0);
    MCT_CHECK(std::strcmp(bv::kKnownUnconsumed[1].label, bv::kEcdhTranspositionVecs[0].label) == 0);
    MCT_CHECK(std::strcmp(bv::kKnownUnconsumed[1].field, "pubkey_a_curve25519_hex") == 0);
    MCT_CHECK(std::strcmp(bv::kKnownUnconsumed[2].field, "pubkey_b_curve25519_hex") == 0);

    // ---- SHA-256 -----------------------------------------------------------
    for (std::size_t i = 0; i < bootstrap_vectors::kHashVecs_count; ++i) {
        const auto& v = bootstrap_vectors::kHashVecs[i];
        std::printf("[hash]  %s\n", v.label);
        Buf in  = hex(v.input_hex);
        Buf exp = hex(v.output_hex);
        MCT_CHECK_EQ(exp.size, std::size_t{32});
        std::uint8_t got[32];
        be->sha256(in.data, in.size, got);
        MCT_CHECK_BYTES_EQ(got, sizeof got, exp.data, exp.size);
    }

    // ---- HMAC-SHA-256 with 2-byte truncation ------------------------------
    for (std::size_t i = 0; i < bootstrap_vectors::kHmacVecs_count; ++i) {
        const auto& v = bootstrap_vectors::kHmacVecs[i];
        std::printf("[hmac]  %s\n", v.label);
        Buf key      = hex(v.key_hex);
        Buf in       = hex(v.input_hex);
        Buf exp_full = hex(v.full_hmac_hex);
        Buf exp_trun = hex(v.truncated_2byte_hex);
        MCT_CHECK_EQ(exp_full.size, std::size_t{32});
        MCT_CHECK_EQ(exp_trun.size, std::size_t{2});

        std::uint8_t got[32];
        be->hmac_sha256(key.data, key.size, in.data, in.size, got);
        MCT_CHECK_BYTES_EQ(got, sizeof got, exp_full.data, exp_full.size);
        // Truncation matches the protocol's 2-byte usage.
        MCT_CHECK_BYTES_EQ(got, 2, exp_trun.data, exp_trun.size);
    }

    // ---- AES-128-ECB (single block, both directions) ----------------------
    for (std::size_t i = 0; i < bootstrap_vectors::kAesVecs_count; ++i) {
        const auto& v = bootstrap_vectors::kAesVecs[i];
        std::printf("[aes]   %s\n", v.label);
        Buf key = hex(v.key_hex);
        Buf pt  = hex(v.plaintext_hex);
        Buf ct  = hex(v.ciphertext_hex);
        MCT_CHECK_EQ(key.size, std::size_t{16});
        MCT_CHECK_EQ(pt.size,  std::size_t{16});
        MCT_CHECK_EQ(ct.size,  std::size_t{16});

        std::uint8_t enc[16];
        be->aes128_ecb_encrypt(key.data, pt.data, enc);
        MCT_CHECK_BYTES_EQ(enc, 16, ct.data, 16);

        std::uint8_t dec[16];
        be->aes128_ecb_decrypt(key.data, ct.data, dec);
        MCT_CHECK_BYTES_EQ(dec, 16, pt.data, 16);
    }

    // ---- §3 encrypt-then-MAC composite helper -----------------------------
    //
    // Stage 3 helper: composite_encrypt / composite_decrypt drive
    // AES-128-ECB + HMAC-SHA-256 with the spec's no-extra-block-when-
    // aligned padding rule.  Same bootstrap §3 vectors as before,
    // now invoked through the public composite API.
    using meshy::meshcore::byte_span;
    using meshy::meshcore::const_byte_span;
    using meshy::meshcore::Status;
    using meshy::meshcore::composite_ciphertext_size;
    using meshy::meshcore::composite_decrypt;
    using meshy::meshcore::composite_encrypt;
    for (std::size_t i = 0; i < bootstrap_vectors::kEtmVecs_count; ++i) {
        const auto& v = bootstrap_vectors::kEtmVecs[i];
        std::printf("[etm]   %s\n", v.label);
        Buf key  = hex(v.key_hex);
        Buf pt   = hex(v.plaintext_hex);
        Buf emac = hex(v.mac_hex);
        Buf ect  = hex(v.ciphertext_hex);
        MCT_CHECK_EQ(key.size, std::size_t{32});
        MCT_CHECK_EQ(emac.size, std::size_t{2});

        // The JSON's stated lengths match its hex, and the size formula
        // (no extra block when aligned, R1.A2) maps one to the other.
        MCT_CHECK_EQ(pt.size,  v.plaintext_len);
        MCT_CHECK_EQ(ect.size, v.ciphertext_len);
        MCT_CHECK_EQ(composite_ciphertext_size(v.plaintext_len), v.ciphertext_len);
        MCT_CHECK_EQ(composite_ciphertext_size(pt.size), ect.size);

        // ----- encrypt -------------------------------------------------
        std::uint8_t got_ct [256];
        std::uint8_t got_mac[2] = {0, 0};
        std::size_t  got_ct_len = 0;
        Status s = composite_encrypt(
            key.data,
            const_byte_span{ pt.data, pt.size },
            byte_span      { got_ct, sizeof got_ct },
            got_mac,
            &got_ct_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(got_ct_len, ect.size);
        MCT_CHECK_BYTES_EQ(got_ct, got_ct_len, ect.data, ect.size);
        MCT_CHECK_BYTES_EQ(got_mac, 2, emac.data, 2);

        // ----- decrypt round-trip --------------------------------------
        std::uint8_t got_pt[256];
        std::size_t  got_pt_len = 0;
        s = composite_decrypt(
            key.data,
            const_byte_span{ got_ct, got_ct_len },
            got_mac,
            byte_span      { got_pt, sizeof got_pt },
            &got_pt_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(got_pt_len, ect.size);
        // First pt.size bytes of the recovered padded plaintext must
        // match the original; bytes past that must be zero (the §3
        // pad).
        MCT_CHECK_BYTES_EQ(got_pt, pt.size, pt.data, pt.size);
        for (std::size_t k = pt.size; k < got_pt_len; ++k) {
            MCT_CHECK_EQ(static_cast<int>(got_pt[k]), 0);
        }

        // ----- tampered MAC must fail ---------------------------------
        std::uint8_t bad_mac[2] = { static_cast<std::uint8_t>(got_mac[0] ^ 0x01),
                                    got_mac[1] };
        Status sb = composite_decrypt(
            key.data,
            const_byte_span{ got_ct, got_ct_len },
            bad_mac,
            byte_span      { got_pt, sizeof got_pt },
            &got_pt_len);
        MCT_CHECK(sb == Status::MacMismatch);

        // ----- ciphertext-size invariant: not multiple of 16 -> Malformed
        if (got_ct_len > 0) {
            std::size_t junk_len = 0;
            std::uint8_t junk[256];
            Status sm = composite_decrypt(
                key.data,
                // Truncate by 1 byte to break the multiple-of-16 rule.
                const_byte_span{ got_ct, got_ct_len - 1 },
                got_mac,
                byte_span      { junk, sizeof junk },
                &junk_len);
            MCT_CHECK(sm == Status::MalformedFrame);
        }
    }

    // ---- Ed25519 (RFC 8032 deterministic), decided at run time -------------
    //
    // ed25519_available() is a known-answer check through the active
    // backend.  Stock mbedTLS 3.6.0 exposes the PSA EdDSA API without
    // the algorithm, so there it is false; the ECDH-via-transposition
    // test below runs regardless, because it composes SHA-512 + bignum +
    // X25519 and never touches PSA EdDSA.
    const bool have_ed25519 = meshy::meshcore::ed25519_available();
#if defined(MESHY_MESHCORE_TEST_EXPECT_ED25519)
    // This build's backend (OpenSSL) always has Ed25519.
    MCT_CHECK(have_ed25519);
#endif
    for (std::size_t i = 0; i < bv::kEd25519SignVerifyVecs_count; ++i) {
        const auto& v = bv::kEd25519SignVerifyVecs[i];
        std::printf("[ed25519+] %s\n", v.label);
        Buf seed = hex(v.seed_hex);
        Buf pk   = hex(v.pubkey_hex);
        Buf msg  = hex(v.message_hex);
        Buf esig = hex(v.signature_hex);
        MCT_CHECK_EQ(seed.size, std::size_t{32});
        MCT_CHECK_EQ(pk.size,   std::size_t{32});
        MCT_CHECK_EQ(esig.size, std::size_t{64});
        MCT_CHECK(v.verify_clean);

        std::uint8_t sig[64];
        std::uint8_t derived[32];
        const bool signed_ok  = be->ed25519_sign(seed.data, msg.data, msg.size, sig);
        const bool derived_ok = be->ed25519_pubkey_from_seed(seed.data, derived);
        const bool verify_ok  = be->ed25519_verify(pk.data, esig.data, msg.data, msg.size);
        if (have_ed25519) {
            // Determinism: same seed + same message -> the RFC signature.
            MCT_CHECK(signed_ok);
            MCT_CHECK_BYTES_EQ(sig, 64, esig.data, 64);
            MCT_CHECK(derived_ok);
            MCT_CHECK_BYTES_EQ(derived, 32, pk.data, 32);
            MCT_CHECK(verify_ok == v.verify_clean);
            // Our own signature verifies too.
            MCT_CHECK(be->ed25519_verify(pk.data, sig, msg.data, msg.size));
        } else {
            // Documented failure behaviour (crypto_backend.h): no
            // signature, no public key, and verify says no.
            MCT_CHECK(!signed_ok);
            MCT_CHECK(!derived_ok);
            MCT_CHECK(!verify_ok);
            std::uint8_t pk_out[32];
            MCT_CHECK(!meshy::meshcore::pubkey_from_seed(seed.data, pk_out));
        }
    }

    // ---- Ed25519 negative verification ------------------------------------
    for (std::size_t i = 0; i < bv::kEd25519VerifyNegativeVecs_count; ++i) {
        const auto& v = bv::kEd25519VerifyNegativeVecs[i];
        std::printf("[ed25519-] %s\n", v.label);
        Buf pk   = hex(v.pubkey_hex);
        Buf msg  = hex(v.message_hex);
        Buf sig  = hex(v.signature_hex);
        MCT_CHECK_EQ(pk.size,  std::size_t{32});
        MCT_CHECK_EQ(sig.size, std::size_t{64});
        MCT_CHECK(!v.verify_clean);

        // Rejected whether or not the backend has Ed25519.
        const bool ok = be->ed25519_verify(pk.data, sig.data, msg.data, msg.size);
        MCT_CHECK(ok == v.verify_clean);
    }

    if (!have_ed25519) {
        std::printf("[skip]  Ed25519 RFC 8032 sign/verify/derive known answers NOT checked:\n");
        std::printf("        ed25519_available() is false on this backend, so only the\n");
        std::printf("        failure behaviour (sign/derive return false, verify rejects)\n");
        std::printf("        was checked above.\n");
    }

    // ---- ECDH via Ed25519 -> Curve25519 transposition ---------------------
    //
    // The load-bearing meshcore primitive.  Each vector is run from
    // both endpoints; the two computed shared secrets must agree and
    // both must equal the JSON's expected value.
    for (std::size_t i = 0; i < bootstrap_vectors::kEcdhTranspositionVecs_count; ++i) {
        const auto& v = bootstrap_vectors::kEcdhTranspositionVecs[i];
        std::printf("[ecdh]  %s\n", v.label);
        Buf seed_a = hex(v.seed_a_hex);
        Buf seed_b = hex(v.seed_b_hex);
        Buf pk_a   = hex(v.pubkey_a_hex);
        Buf pk_b   = hex(v.pubkey_b_hex);
        Buf eshared = hex(v.shared_secret_hex);
        MCT_CHECK_EQ(seed_a.size, std::size_t{32});
        MCT_CHECK_EQ(seed_b.size, std::size_t{32});
        MCT_CHECK_EQ(pk_a.size,   std::size_t{32});
        MCT_CHECK_EQ(pk_b.size,   std::size_t{32});
        MCT_CHECK_EQ(eshared.size, std::size_t{32});

        // A's view: my seed = seed_a, peer's pubkey = pk_b.
        std::uint8_t shared_from_a[32];
        MCT_CHECK(be->x25519_ecdh_from_ed25519(seed_a.data, pk_b.data, shared_from_a));
        MCT_CHECK_BYTES_EQ(shared_from_a, 32, eshared.data, 32);

        // B's view: my seed = seed_b, peer's pubkey = pk_a.
        std::uint8_t shared_from_b[32];
        MCT_CHECK(be->x25519_ecdh_from_ed25519(seed_b.data, pk_a.data, shared_from_b));
        MCT_CHECK_BYTES_EQ(shared_from_b, 32, eshared.data, 32);

        // And the two endpoints agree (this is the property the
        // spec relies on for symmetric pair-keying).
        MCT_CHECK_BYTES_EQ(shared_from_a, 32, shared_from_b, 32);
    }

    // ---- ECDH must reject a hostile peer key, never abort ------------------
    //
    // The peer's Ed25519 public key reaches this primitive straight off
    // the air (ANON_REQ carries it in the clear), so an attacker picks
    // its 32 bytes.  Before v0.1.0 each of the first five keys below
    // aborted the process on both real backends.  They must come back
    // as a clean `false` with the output zeroed.
    {
        struct Hostile { const char* what; std::uint8_t pk[32]; bool usable; };
        Hostile cases[6] = {};

        cases[0].what = "y = 1: (1 - y) has no inverse";
        cases[0].pk[0] = 0x01;

        cases[1].what = "y = p - 1: u = 0, a low-order point";
        std::memset(cases[1].pk, 0xff, 32);
        cases[1].pk[0] = 0xec; cases[1].pk[31] = 0x7f;

        cases[2].what = "y = 0: u = 1, a low-order point";

        cases[3].what = "y = 1 with the sign-of-x bit set";
        cases[3].pk[0] = 0x01; cases[3].pk[31] = 0x80;

        cases[4].what = "y = p + 1: non-canonical encoding of y = 1";
        std::memset(cases[4].pk, 0xff, 32);
        cases[4].pk[0] = 0xee; cases[4].pk[31] = 0x7f;

        // Control: an arbitrary non-degenerate encoding still works, so
        // the checks above are not simply rejecting everything.
        cases[5].what = "all 0xFF: unusual but usable";
        std::memset(cases[5].pk, 0xff, 32);
        cases[5].usable = true;

        std::uint8_t my_seed[32];
        std::memset(my_seed, 0xBB, 32);

        for (const Hostile& c : cases) {
            std::printf("[ecdh!] %s\n", c.what);
            std::uint8_t shared[32];
            std::memset(shared, 0x5A, 32);
            const bool ok = be->x25519_ecdh_from_ed25519(my_seed, c.pk, shared);
            MCT_CHECK(ok == c.usable);

            bool all_zero = true;
            for (std::uint8_t x : shared) { if (x != 0) { all_zero = false; break; } }
            // A rejected key leaves no secret behind; an accepted one
            // never yields the all-zero secret.
            MCT_CHECK(all_zero == !c.usable);
        }
    }

    // ---- RNG sanity: random_secure produces non-trivial output ------------
    //
    // Cannot byte-compare a random output, but we can check it isn't
    // all-zero (which would mean a stub/dummy backend slipped through)
    // and that two consecutive calls produce different output.
    {
        std::uint8_t a[32] = {};
        std::uint8_t b[32] = {};
        be->random_secure(a, sizeof a);
        be->random_secure(b, sizeof b);
        bool a_nonzero = false;
        for (std::uint8_t x : a) { if (x != 0) { a_nonzero = true; break; } }
        MCT_CHECK(a_nonzero);
        MCT_CHECK(std::memcmp(a, b, sizeof a) != 0);

        std::uint8_t c[16] = {};
        std::uint8_t d[16] = {};
        be->random_fast(c, sizeof c);
        be->random_fast(d, sizeof d);
        bool c_nonzero = false;
        for (std::uint8_t x : c) { if (x != 0) { c_nonzero = true; break; } }
        MCT_CHECK(c_nonzero);
        MCT_CHECK(std::memcmp(c, d, sizeof c) != 0);
    }

    return mctest::report();
}
