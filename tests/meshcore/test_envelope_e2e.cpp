// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_envelope_e2e.cpp
//
// End-to-end coverage of the one-shot envelope entry points, the ones an
// integrator actually calls:
//
//   pair_enc_encrypt / pair_enc_decrypt     (TXT_MSG, PATH, REQ, RESPONSE)
//   anon_enc_encrypt / anon_enc_decrypt     (ANON_REQ)
//
// The per-payload tests decrypt with the shared secret pinned in the
// JSON, which checks the framing and the composite but skips the step
// where the secret is derived from "my seed + the peer's public key".
// This test closes that gap.  For every PAIR-ENC and ANON-ENC vector in
// the synthetic pack, starting from the fixture seeds and public keys:
//
//   1. both ends derive the same secret, and it equals the pinned one;
//   2. the recipient's seed decrypts the on-air payload;
//   3. the sender's seed re-encrypts that plaintext to the identical
//      on-air bytes;
//   4. a flipped ciphertext bit, and the wrong recipient, are refused.
//
// It also pins the hostile-key behaviour: a degenerate public key in an
// ANON_REQ (where the sender picks the key bytes) or handed to PAIR-ENC
// must produce Status::KeyRejected.  Before v0.1.0 it aborted the
// process, so one crafted packet could reboot a node.
//
// Everything here is generated from the JSON by
// tests/meshcore/scripts/gen_synthetic_fixtures_inc.py; no hex is typed in.
//
// Needs SHA-256 / HMAC / AES / X25519 but not Ed25519, so it runs in
// full on both OpenSSL and stock mbedTLS.  The last section checks that
// ed25519_available() tells the truth about the active backend.

#include "test_main.h"
#include "meshy/meshcore/meshcore.h"
#include "synthetic_fixtures.inc"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using meshy::meshcore::byte_span;
using meshy::meshcore::const_byte_span;
using meshy::meshcore::Frame;
using meshy::meshcore::Status;

struct Buf { std::uint8_t data[256]; std::size_t size = 0; };

Buf hex(const char* h) {
    Buf b;
    const std::size_t hlen = std::strlen(h);
    if (hlen > 2 * sizeof b.data) { std::fprintf(stderr, "hex too long\n"); std::abort(); }
    const Status s = meshy::meshcore::hex_decode(
        const_byte_span{ reinterpret_cast<const std::uint8_t*>(h), hlen },
        byte_span      { b.data, sizeof b.data }, &b.size);
    if (s != Status::Ok) { std::fprintf(stderr, "hex_decode fail: %s\n", h); std::abort(); }
    return b;
}

struct Ident { Buf seed; Buf pk; };

Ident ident(std::size_t i) {
    const auto& f = synthetic_fixtures::kIdentities[i];
    return Ident{ hex(f.seed_hex), hex(f.pubkey_hex) };
}

// The five degenerate Ed25519 public-key encodings, plus one control.
struct HostileKey { const char* what; std::uint8_t pk[32]; };

void fill_hostile(HostileKey out[5]) {
    for (int i = 0; i < 5; ++i) std::memset(out[i].pk, 0, 32);
    out[0].what = "y = 1";                       out[0].pk[0] = 0x01;
    out[1].what = "y = p - 1 (u = 0)";           std::memset(out[1].pk, 0xff, 32);
                                                 out[1].pk[0] = 0xec; out[1].pk[31] = 0x7f;
    out[2].what = "y = 0 (u = 1)";
    out[3].what = "y = 1, sign bit set";         out[3].pk[0] = 0x01; out[3].pk[31] = 0x80;
    out[4].what = "y = p + 1 (non-canonical 1)"; std::memset(out[4].pk, 0xff, 32);
                                                 out[4].pk[0] = 0xee; out[4].pk[31] = 0x7f;
}

}  // namespace

int main() {
    using namespace meshy::meshcore;
    const auto* be = detail::current_backend();

    // The generated tables must not be empty, or the loops below would
    // pass vacuously.
    MCT_CHECK_EQ(synthetic_fixtures::kIdentities_count,    std::size_t{4});
    MCT_CHECK(synthetic_fixtures::kSharedSecrets_count >= 6);
    MCT_CHECK(synthetic_fixtures::kEncVecs_count       >= 12);

    // ---- Every pinned pairwise secret, derived from both ends -------------
    for (std::size_t i = 0; i < synthetic_fixtures::kSharedSecrets_count; ++i) {
        const auto& s = synthetic_fixtures::kSharedSecrets[i];
        std::printf("[shared] %s\n", s.name);
        const Ident a = ident(s.a);
        const Ident b = ident(s.b);
        const Buf want = hex(s.secret_hex);
        MCT_CHECK_EQ(want.size, std::size_t{32});

        std::uint8_t ab[32], ba[32];
        MCT_CHECK(be->x25519_ecdh_from_ed25519(a.seed.data, b.pk.data, ab));
        MCT_CHECK(be->x25519_ecdh_from_ed25519(b.seed.data, a.pk.data, ba));
        MCT_CHECK_BYTES_EQ(ab, 32, want.data, 32);
        MCT_CHECK_BYTES_EQ(ba, 32, want.data, 32);
    }

    // ---- Every PAIR-ENC / ANON-ENC vector, seed-to-wire and back ----------
    std::size_t pair_seen = 0, anon_seen = 0;
    for (std::size_t i = 0; i < synthetic_fixtures::kEncVecs_count; ++i) {
        const auto& v = synthetic_fixtures::kEncVecs[i];
        std::printf("[e2e]   %s\n", v.label);
        const Buf   raw    = hex(v.raw_frame_hex);
        const Ident sender = ident(v.sender);
        const Ident rcpt   = ident(v.recipient);
        const Buf   pinned = hex(v.shared_secret_hex);

        Frame f;
        MCT_CHECK(decode_frame(const_byte_span{ raw.data, raw.size }, f) == Status::Ok);

        // 1. Both ends derive the pinned secret.
        std::uint8_t ss[32];
        MCT_CHECK(be->x25519_ecdh_from_ed25519(rcpt.seed.data, sender.pk.data, ss));
        MCT_CHECK_BYTES_EQ(ss, 32, pinned.data, 32);
        MCT_CHECK(be->x25519_ecdh_from_ed25519(sender.seed.data, rcpt.pk.data, ss));
        MCT_CHECK_BYTES_EQ(ss, 32, pinned.data, 32);

        // 2. The recipient decrypts from its seed alone.
        std::uint8_t pt[256];
        std::size_t  pt_len = 0;
        Status s;
        if (v.is_anon) {
            // ANON-ENC: the sender's key is read out of the frame itself.
            s = anon_enc_decrypt(rcpt.seed.data, f.payload,
                                 byte_span{ pt, sizeof pt }, &pt_len);
            ++anon_seen;
        } else {
            s = pair_enc_decrypt(rcpt.seed.data, sender.pk.data, f.payload,
                                 byte_span{ pt, sizeof pt }, &pt_len);
            ++pair_seen;
        }
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK(pt_len > 0);
        MCT_CHECK_EQ(pt_len % 16, std::size_t{0});

        // It must be the same plaintext the pinned secret yields, so the
        // one-shot path and the composite path cannot drift apart.
        {
            const std::size_t hdr = v.is_anon ? kAnonEncHeaderSize : kPairEncHeaderSize;
            const std::uint8_t* mac = f.payload.data + (v.is_anon ? 33 : 2);
            std::uint8_t ref[256];
            std::size_t  ref_len = 0;
            MCT_CHECK(composite_decrypt(
                pinned.data,
                const_byte_span{ f.payload.data + hdr, f.payload.size - hdr },
                mac, byte_span{ ref, sizeof ref }, &ref_len) == Status::Ok);
            MCT_CHECK_BYTES_EQ(pt, pt_len, ref, ref_len);
        }

        // 3. The sender re-encrypts to the identical on-air payload.  The
        // decrypted plaintext is already zero-padded to the block size,
        // which is exactly the padding encryption would add.
        std::uint8_t wire[256];
        std::size_t  wire_len = 0;
        if (v.is_anon) {
            s = anon_enc_encrypt(sender.seed.data, sender.pk.data, rcpt.pk.data,
                                 /*dest_hash*/ rcpt.pk.data[0],
                                 const_byte_span{ pt, pt_len },
                                 byte_span{ wire, sizeof wire }, &wire_len);
        } else {
            s = pair_enc_encrypt(sender.seed.data, rcpt.pk.data,
                                 /*dest_hash*/ rcpt.pk.data[0],
                                 /*src_hash*/  sender.pk.data[0],
                                 const_byte_span{ pt, pt_len },
                                 byte_span{ wire, sizeof wire }, &wire_len);
        }
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_BYTES_EQ(wire, wire_len, f.payload.data, f.payload.size);

        // 4a. One flipped ciphertext bit is refused.
        std::uint8_t bad[256];
        std::memcpy(bad, f.payload.data, f.payload.size);
        bad[f.payload.size - 1] = static_cast<std::uint8_t>(bad[f.payload.size - 1] ^ 0x01u);
        std::uint8_t scratch[256];
        std::size_t  scratch_len = 0;
        if (v.is_anon) {
            s = anon_enc_decrypt(rcpt.seed.data,
                                 const_byte_span{ bad, f.payload.size },
                                 byte_span{ scratch, sizeof scratch }, &scratch_len);
        } else {
            s = pair_enc_decrypt(rcpt.seed.data, sender.pk.data,
                                 const_byte_span{ bad, f.payload.size },
                                 byte_span{ scratch, sizeof scratch }, &scratch_len);
        }
        MCT_CHECK(s == Status::MacMismatch);

        // 4b. A different recipient (a fixture that is neither party)
        // derives a different secret and is refused.
        std::size_t other = 0;
        while (other == v.sender || other == v.recipient) ++other;
        const Ident wrong = ident(other);
        if (v.is_anon) {
            s = anon_enc_decrypt(wrong.seed.data, f.payload,
                                 byte_span{ scratch, sizeof scratch }, &scratch_len);
        } else {
            s = pair_enc_decrypt(wrong.seed.data, sender.pk.data, f.payload,
                                 byte_span{ scratch, sizeof scratch }, &scratch_len);
        }
        MCT_CHECK(s == Status::MacMismatch);

        // Output buffer one byte short of the ciphertext is refused, not
        // overrun.
        const std::size_t ct_len =
            f.payload.size - (v.is_anon ? kAnonEncHeaderSize : kPairEncHeaderSize);
        if (v.is_anon) {
            s = anon_enc_decrypt(rcpt.seed.data, f.payload,
                                 byte_span{ scratch, ct_len - 1 }, &scratch_len);
        } else {
            s = pair_enc_decrypt(rcpt.seed.data, sender.pk.data, f.payload,
                                 byte_span{ scratch, ct_len - 1 }, &scratch_len);
        }
        MCT_CHECK(s == Status::BufferTooSmall);
    }
    // Both envelope kinds were really exercised.
    MCT_CHECK(pair_seen >= 10);
    MCT_CHECK(anon_seen >= 2);

    // ---- Hostile sender key in an ANON_REQ: reject, never abort -----------
    //
    // ANON_REQ carries the sender's public key in the clear and the
    // receiver must run ECDH on it before it can check the MAC, so these
    // 32 bytes are fully attacker-controlled.
    {
        HostileKey keys[5];
        fill_hostile(keys);
        const Ident bob = ident(1);

        for (const HostileKey& k : keys) {
            std::printf("[anon!] sender_pubkey with %s\n", k.what);

            // A well-formed frame: flood, ANON_REQ, no path, dest = bob,
            // the hostile key, a MAC and one ciphertext block.
            std::uint8_t frame[2 + kAnonEncHeaderSize + 16] = {};
            frame[0] = pack_header(static_cast<std::uint8_t>(RouteType::Flood),
                                   static_cast<std::uint8_t>(PayloadType::AnonReq));
            frame[1] = 0x00;
            frame[2] = bob.pk.data[0];
            std::memcpy(frame + 3, k.pk, 32);

            Frame f;
            MCT_CHECK(decode_frame(const_byte_span{ frame, sizeof frame }, f) == Status::Ok);

            std::uint8_t out[64];
            std::memset(out, 0x5A, sizeof out);
            std::size_t n = 0;
            const Status s = anon_enc_decrypt(bob.seed.data, f.payload,
                                              byte_span{ out, sizeof out }, &n);
            MCT_CHECK(s == Status::KeyRejected);
            // Nothing was written to the caller's buffer.
            for (std::uint8_t b : out) MCT_CHECK_EQ(static_cast<int>(b), 0x5A);

            // The same key as a PAIR-ENC peer, in both directions.
            std::uint8_t wire[64];
            const std::uint8_t msg[5] = { 'h', 'e', 'l', 'l', 'o' };
            MCT_CHECK(pair_enc_encrypt(bob.seed.data, k.pk, k.pk[0], bob.pk.data[0],
                                       const_byte_span{ msg, sizeof msg },
                                       byte_span{ wire, sizeof wire }, &n)
                      == Status::KeyRejected);
            MCT_CHECK(anon_enc_encrypt(bob.seed.data, bob.pk.data, k.pk, k.pk[0],
                                       const_byte_span{ msg, sizeof msg },
                                       byte_span{ wire, sizeof wire }, &n)
                      == Status::KeyRejected);
            const std::uint8_t pair_payload[4 + 16] = {};
            MCT_CHECK(pair_enc_decrypt(bob.seed.data, k.pk,
                                       const_byte_span{ pair_payload, sizeof pair_payload },
                                       byte_span{ out, sizeof out }, &n)
                      == Status::KeyRejected);
        }
    }

    // ---- ed25519_available() tells the truth about this backend -----------
    //
    // Either the backend has Ed25519 and identity + ADVERT signing work
    // end to end, or it does not and every dependent call says so with a
    // Status.  What must never happen is an abort, or a signature
    // operation that silently "succeeds".
    {
        const Ident alice = ident(0);
        const bool have = ed25519_available();
        std::printf("[ed25519] available on this backend: %s\n", have ? "yes" : "NO");

        Identity id;
        const Status s = identity_from_seed(alice.seed.data, id);

        Advert adv;
        std::memcpy(adv.pubkey, alice.pk.data, 32);
        adv.timestamp = 1730000000u;
        const std::uint8_t app[6] = { 0x81, 'A', 'l', 'i', 'c', 'e' };
        adv.app_data = const_byte_span{ app, sizeof app };
        const Status ss = sign_advert(alice.seed.data, adv);

        if (have) {
            MCT_CHECK(s == Status::Ok);
            MCT_CHECK_BYTES_EQ(id.pubkey, 32, alice.pk.data, 32);
            MCT_CHECK(ss == Status::Ok);
            MCT_CHECK(verify_advert(adv));
            Identity fresh;
            MCT_CHECK(generate_identity(fresh) == Status::Ok);
            MCT_CHECK(is_valid_pubkey(fresh.pubkey));
        } else {
            MCT_CHECK(s == Status::BackendNotAvailable);
            MCT_CHECK(ss == Status::BackendNotAvailable);
            MCT_CHECK(!verify_advert(adv));
            Identity fresh;
            MCT_CHECK(generate_identity(fresh) == Status::BackendNotAvailable);
        }
#if defined(MESHY_MESHCORE_TEST_EXPECT_ED25519)
        // The build says this backend must have Ed25519 (OpenSSL).
        MCT_CHECK(have);
#endif
    }

    return mctest::report();
}
