// SPDX-License-Identifier: BSD-3-Clause
//
// tests/meshcore/test_ed25519.cpp
//
// Ed25519 on every real backend, held to the standard and to OpenSSL.
//
// The OpenSSL backend uses OpenSSL's Ed25519. The mbedTLS backend has none
// in the library and uses Monocypher (src/monocypher/). Both must:
//
//   1. derive the public key, reproduce the signature (Ed25519 is
//      deterministic) and verify, for the five vectors of RFC 8032 section
//      7.1 and for 128 key pairs and messages made with OpenSSL;
//   2. refuse 255 broken variants of those, each of which OpenSSL refuses:
//      a flipped bit in the message, in R, in S or in the public key; S
//      replaced by S + L; a shortened or lengthened message; another key;
//      an all-zero signature; the two halves exchanged;
//   3. give the codec working identities and ADVERT signatures.
//
// The expected values are generated from the packs in tests/meshcore/vectors
// by scripts/gen_ed25519_inc.py; none is typed here.

#include "test_main.h"
#include "meshy/meshcore/meshcore.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "ed25519_vectors.inc"

namespace {

using namespace meshy::meshcore;

void check_positive(const Ed25519Positive& v, int& derived_ok, int& signed_ok, int& verified_ok) {
    const auto* be = detail::current_backend();

    std::uint8_t pub[32];
    std::memset(pub, 0xA5, sizeof pub);
    if (be->ed25519_pubkey_from_seed(v.seed, pub) && std::memcmp(pub, v.pubkey, 32) == 0) {
        ++derived_ok;
    } else {
        std::fprintf(stderr, "  public key differs: %s\n", v.label);
    }

    std::uint8_t sig[64];
    std::memset(sig, 0xA5, sizeof sig);
    if (be->ed25519_sign(v.seed, v.msg, v.msg_len, sig) && std::memcmp(sig, v.sig, 64) == 0) {
        ++signed_ok;
    } else {
        std::fprintf(stderr, "  signature differs: %s\n", v.label);
    }
    // The same call again gives the same bytes: nothing random goes in.
    std::uint8_t again[64];
    MCT_CHECK(be->ed25519_sign(v.seed, v.msg, v.msg_len, again));
    MCT_CHECK(std::memcmp(again, sig, 64) == 0);

    if (be->ed25519_verify(v.pubkey, v.sig, v.msg, v.msg_len)) {
        ++verified_ok;
    } else {
        std::fprintf(stderr, "  genuine signature refused: %s\n", v.label);
    }
}

}  // namespace

int main() {
    const auto* be = detail::current_backend();

    // Every real backend has Ed25519. (Up to 0.9.0 the mbedTLS backend had
    // none, and this was false there.)
    MCT_CHECK(ed25519_available());

    // The packs are what the generator says they are.
    MCT_CHECK_EQ(kEd25519RfcCount, static_cast<std::size_t>(5));
    MCT_CHECK_EQ(kEd25519PositivesCount, static_cast<std::size_t>(128));
    MCT_CHECK_EQ(kEd25519NegativesCount, static_cast<std::size_t>(255));
    MCT_CHECK_EQ(kEd25519NegativeKindsCount, static_cast<std::size_t>(10));
    for (std::size_t i = 0; i < kEd25519NegativeKindsCount; ++i) {
        MCT_CHECK(kEd25519NegativeKinds[i].count >= 20);
    }

    // ---- RFC 8032 section 7.1 ---------------------------------------------
    {
        int derived = 0, signed_ok = 0, verified = 0;
        for (std::size_t i = 0; i < kEd25519RfcCount; ++i) {
            check_positive(kEd25519Rfc[i], derived, signed_ok, verified);
        }
        MCT_CHECK_EQ(derived, 5);
        MCT_CHECK_EQ(signed_ok, 5);
        MCT_CHECK_EQ(verified, 5);
        std::printf("[rfc8032] %d of 5 public keys, %d of 5 signatures, %d of 5 verified\n", derived, signed_ok, verified);
    }

    // ---- What OpenSSL made -------------------------------------------------
    {
        int derived = 0, signed_ok = 0, verified = 0;
        std::size_t longest = 0;
        for (std::size_t i = 0; i < kEd25519PositivesCount; ++i) {
            check_positive(kEd25519Positives[i], derived, signed_ok, verified);
            if (kEd25519Positives[i].msg_len > longest) longest = kEd25519Positives[i].msg_len;
        }
        MCT_CHECK_EQ(derived, 128);
        MCT_CHECK_EQ(signed_ok, 128);
        MCT_CHECK_EQ(verified, 128);
        MCT_CHECK(longest >= 2048);          // long messages are in the pack
        std::printf("[differential+] %d public keys, %d signatures, %d verified of 128\n", derived, signed_ok, verified);
    }

    // ---- What OpenSSL refuses ----------------------------------------------
    {
        int refused = 0;
        std::size_t by_kind[10] = {};
        for (std::size_t i = 0; i < kEd25519NegativesCount; ++i) {
            const Ed25519Negative& v = kEd25519Negatives[i];
            if (!be->ed25519_verify(v.pubkey, v.sig, v.msg, v.msg_len)) {
                ++refused;
                for (std::size_t k = 0; k < kEd25519NegativeKindsCount; ++k) {
                    if (std::strcmp(v.kind, kEd25519NegativeKinds[k].kind) == 0) ++by_kind[k];
                }
            } else {
                std::fprintf(stderr, "  ACCEPTED a broken signature: %s\n", v.label);
            }
        }
        MCT_CHECK_EQ(refused, 255);
        // Each kind of damage, counted on its own: a backend that let one
        // kind through cannot hide behind the total.
        for (std::size_t k = 0; k < kEd25519NegativeKindsCount; ++k) {
            MCT_CHECK_EQ(by_kind[k], kEd25519NegativeKinds[k].count);
        }
        std::printf("[differential-] %d of 255 refused\n", refused);
    }

    // ---- Through the codec: identities and ADVERT signatures ---------------
    {
        int identities = 0, rejected_by_first_byte_rule = 0;
        for (std::size_t i = 0; i < kEd25519PositivesCount; ++i) {
            const Ed25519Positive& v = kEd25519Positives[i];
            Identity id;
            const Status s = identity_from_seed(v.seed, id);
            // §4: a public key whose first byte is 0x00 or 0xFF is not a
            // usable identity. Either way the key derived is the pack's.
            MCT_CHECK(s == Status::Ok || s == Status::KeyRejected);
            MCT_CHECK_EQ(s == Status::Ok, is_valid_pubkey(v.pubkey));
            MCT_CHECK(std::memcmp(id.pubkey, v.pubkey, 32) == 0);
            if (s == Status::Ok) ++identities; else ++rejected_by_first_byte_rule;

            if (s != Status::Ok || i % 8 != 0) continue;
            // Sign an ADVERT with this identity, verify it, and break it.
            static const std::uint8_t app_data[5] = { 0x01, 'n', 'o', 'd', 'e' };
            Advert adv;
            std::memcpy(adv.pubkey, id.pubkey, 32);
            adv.timestamp = 1765238400u + static_cast<std::uint32_t>(i);
            adv.app_data  = const_byte_span{ app_data, sizeof app_data };
            MCT_CHECK_STATUS(sign_advert(id.seed, adv), Status::Ok);
            MCT_CHECK(verify_advert(adv));

            Advert later = adv;
            later.timestamp += 1;
            MCT_CHECK(!verify_advert(later));               // the timestamp is signed

            static const std::uint8_t other_data[5] = { 0x01, 'n', 'o', 'd', 'f' };
            Advert renamed = adv;
            renamed.app_data = const_byte_span{ other_data, sizeof other_data };
            MCT_CHECK(!verify_advert(renamed));             // so is the app data

            Advert damaged = adv;
            damaged.signature[40] ^= 0x01;
            MCT_CHECK(!verify_advert(damaged));

            // Signed with one identity, presented under another's key.
            const Ed25519Positive& other = kEd25519Positives[(i + 1) % kEd25519PositivesCount];
            Advert stolen = adv;
            std::memcpy(stolen.pubkey, other.pubkey, 32);
            MCT_CHECK(!verify_advert(stolen));
        }
        MCT_CHECK(identities >= 120);
        MCT_CHECK_EQ(static_cast<std::size_t>(identities + rejected_by_first_byte_rule), kEd25519PositivesCount);
        std::printf("[codec] %d identities from seeds (%d refused by the first-byte rule)\n",
                    identities, rejected_by_first_byte_rule);
    }

    // generate_identity gives a key pair that signs and verifies.
    {
        Identity id;
        MCT_CHECK_STATUS(generate_identity(id), Status::Ok);
        MCT_CHECK(is_valid_pubkey(id.pubkey));
        std::uint8_t derived[32];
        MCT_CHECK(pubkey_from_seed(id.seed, derived));
        MCT_CHECK(std::memcmp(derived, id.pubkey, 32) == 0);
        static const std::uint8_t msg[4] = { 't', 'e', 's', 't' };
        std::uint8_t sig[64];
        MCT_CHECK(be->ed25519_sign(id.seed, msg, sizeof msg, sig));
        MCT_CHECK(be->ed25519_verify(id.pubkey, sig, msg, sizeof msg));
        Identity second;
        MCT_CHECK_STATUS(generate_identity(second), Status::Ok);
        MCT_CHECK(std::memcmp(second.seed, id.seed, 32) != 0);      // two draws, two keys
    }

    return mctest::report();
}
