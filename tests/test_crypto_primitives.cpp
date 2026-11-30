// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_crypto_primitives.cpp
//
// Drive the active crypto backend through every bootstrap vector that
// maps to a primitive in the vtable.  Same fixtures the Python
// verifier consumes; passing here means the C++ backend produces
// byte-identical outputs to RFC / FIPS reference values.
//
// Skipped on purpose: `x25519_raw` -- our vtable exposes only the
// composed Ed25519->Curve25519-then-scalarmult primitive used by
// meshcore.  The transposition test
// (`ecdh_via_ed25519_transposition`) covers the same OpenSSL X25519
// path through the API meshcore actually depends on.

#include "test_main.h"
#include "meshcore/meshcore.h"
#include "bootstrap_vectors.inc"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using meshcore_lite::byte_span;
using meshcore_lite::const_byte_span;
using meshcore_lite::Status;
using meshcore_lite::detail::current_backend;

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
    Status s = meshcore_lite::hex_decode(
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

    // ---- SHA-256 -----------------------------------------------------------
    for (std::size_t i = 0; i < bootstrap_vectors::kHashVecs_count; ++i) {
        const auto& v = bootstrap_vectors::kHashVecs[i];
        std::printf("[hash]  %s\n", v.label);
        Buf in  = hex(v.input_hex);
        Buf exp = hex(v.output_hex);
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
    using meshcore_lite::byte_span;
    using meshcore_lite::const_byte_span;
    using meshcore_lite::Status;
    using meshcore_lite::composite_ciphertext_size;
    using meshcore_lite::composite_decrypt;
    using meshcore_lite::composite_encrypt;
    for (std::size_t i = 0; i < bootstrap_vectors::kEtmVecs_count; ++i) {
        const auto& v = bootstrap_vectors::kEtmVecs[i];
        std::printf("[etm]   %s\n", v.label);
        Buf key  = hex(v.key_hex);
        Buf pt   = hex(v.plaintext_hex);
        Buf emac = hex(v.mac_hex);
        Buf ect  = hex(v.ciphertext_hex);
        MCT_CHECK_EQ(key.size, std::size_t{32});
        MCT_CHECK_EQ(emac.size, std::size_t{2});

        // Size formula matches the no-extra-block-when-aligned rule.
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

    // ---- Ed25519 sign + verify (RFC 8032 deterministic) -------------------
    //
    // Skipped when the active mbedTLS does not yet implement PSA EdDSA
    // (stock 3.6.0 is in this state).  The ECDH-via-transposition test
    // below runs regardless, because it composes SHA-512 + MPI bignum +
    // X25519 (all supported in 3.6.0) and never invokes PSA EdDSA.
#if !defined(MESHCORE_TEST_SKIP_ED25519_SIGN)
    for (std::size_t i = 0; i < bootstrap_vectors::kEd25519SignVerifyVecs_count; ++i) {
        const auto& v = bootstrap_vectors::kEd25519SignVerifyVecs[i];
        std::printf("[ed25519+] %s\n", v.label);
        Buf seed = hex(v.seed_hex);
        Buf pk   = hex(v.pubkey_hex);
        Buf msg  = hex(v.message_hex);
        Buf esig = hex(v.signature_hex);
        MCT_CHECK_EQ(seed.size, std::size_t{32});
        MCT_CHECK_EQ(pk.size,   std::size_t{32});
        MCT_CHECK_EQ(esig.size, std::size_t{64});

        // Determinism: same seed + same message -> same 64-byte signature.
        std::uint8_t sig[64];
        be->ed25519_sign(seed.data, msg.data, msg.size, sig);
        MCT_CHECK_BYTES_EQ(sig, 64, esig.data, 64);

        // Verify must accept the canonical signature.
        const bool ok = be->ed25519_verify(pk.data, sig, msg.data, msg.size);
        MCT_CHECK(ok == v.verify_clean);
    }

    // ---- Ed25519 negative verification ------------------------------------
    for (std::size_t i = 0; i < bootstrap_vectors::kEd25519VerifyNegativeVecs_count; ++i) {
        const auto& v = bootstrap_vectors::kEd25519VerifyNegativeVecs[i];
        std::printf("[ed25519-] %s\n", v.label);
        Buf pk   = hex(v.pubkey_hex);
        Buf msg  = hex(v.message_hex);
        Buf sig  = hex(v.signature_hex);
        MCT_CHECK_EQ(pk.size,  std::size_t{32});
        MCT_CHECK_EQ(sig.size, std::size_t{64});

        const bool ok = be->ed25519_verify(pk.data, sig.data, msg.data, msg.size);
        MCT_CHECK(!ok);
    }
#else
    std::printf("[skip]  Ed25519 sign/verify (active backend lacks PSA EdDSA at runtime)\n");
    std::printf("        Wrapper code is built and linked, just not exercised here.\n");
    std::printf("        ESP-IDF host tests will cover this path.\n");
#endif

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
        be->x25519_ecdh_from_ed25519(seed_a.data, pk_b.data, shared_from_a);
        MCT_CHECK_BYTES_EQ(shared_from_a, 32, eshared.data, 32);

        // B's view: my seed = seed_b, peer's pubkey = pk_a.
        std::uint8_t shared_from_b[32];
        be->x25519_ecdh_from_ed25519(seed_b.data, pk_a.data, shared_from_b);
        MCT_CHECK_BYTES_EQ(shared_from_b, 32, eshared.data, 32);

        // And the two endpoints agree (this is the property the
        // spec relies on for symmetric pair-keying).
        MCT_CHECK_BYTES_EQ(shared_from_a, 32, shared_from_b, 32);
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
