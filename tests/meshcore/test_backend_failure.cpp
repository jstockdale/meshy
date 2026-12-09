// SPDX-License-Identifier: BSD-3-Clause
//
// tests/meshcore/test_backend_failure.cpp
//
// What the codec does when the crypto backend cannot do its job.
//
// The rule (crypto_backend.h, "Failure model"): no primitive aborts; each
// returns false, and the codec turns that into a Status and produces
// nothing.  A node whose heap is full, or a build with no crypto library,
// refuses the frame in hand and carries on.
//
// Three parts:
//
//   A  The NULL backend's ten primitives each return false and zero their
//      output.  (Up to 0.9.0 each called abort(), and ten death tests
//      checked that.  These checks replace them.)
//   B  With the NULL backend active, every codec entry point that needs
//      crypto reports Status::BackendNotAvailable and leaves no output.
//   C  With a working backend in which exactly one primitive fails, every
//      call site of that primitive fails closed.  The failing stubs are
//      hostile: they leave 0xCC in the output buffer they were given, so a
//      call site that used the output anyway is caught.
//
// A and B run on every backend, NULL included.  C needs a working backend
// underneath and is compiled out of the NULL build.

#include "test_main.h"
#include "meshy/meshcore/meshcore.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace {

using namespace meshy::meshcore;
using meshy::meshcore::detail::CryptoBackend;
using meshy::meshcore::detail::default_backend;
using meshy::meshcore::detail::null_backend_vtable;
using meshy::meshcore::detail::set_test_backend;

bool all_equal(const std::uint8_t* p, std::size_t n, std::uint8_t v) {
    for (std::size_t i = 0; i < n; ++i) if (p[i] != v) return false;
    return true;
}
bool all_zero(const std::uint8_t* p, std::size_t n) { return all_equal(p, n, 0x00); }

// Restores the default backend when a section ends, whatever it did.
struct BackendGuard {
    explicit BackendGuard(const CryptoBackend* be) { set_test_backend(be); }
    ~BackendGuard() { set_test_backend(nullptr); }
};

// ---------------------------------------------------------------------------
// Part C machinery: a backend that forwards to the real one, except for the
// calls the test has asked to fail.
// ---------------------------------------------------------------------------

struct Faults {
    bool sha256      = false;
    bool hmac        = false;
    int  aes_enc_at  = -1;      // fail the Nth encrypt call (0-based); -1 = never
    int  aes_dec_at  = -1;
    bool rng_secure  = false;
    bool rng_fast    = false;
    bool ecdh        = false;
    bool sign        = false;
    bool pubkey      = false;

    int  aes_enc_calls = 0;
    int  aes_dec_calls = 0;
    int  sha256_calls  = 0;
    int  hmac_calls    = 0;
};
Faults g_f;

constexpr std::uint8_t kGarbage = 0xCC;

bool f_sha256(const std::uint8_t* in, std::size_t n, std::uint8_t out[32]) {
    ++g_f.sha256_calls;
    if (g_f.sha256) { std::memset(out, kGarbage, 32); return false; }
    return default_backend()->sha256(in, n, out);
}
bool f_hmac(const std::uint8_t* k, std::size_t kn, const std::uint8_t* m, std::size_t mn, std::uint8_t out[32]) {
    ++g_f.hmac_calls;
    if (g_f.hmac) { std::memset(out, kGarbage, 32); return false; }
    return default_backend()->hmac_sha256(k, kn, m, mn, out);
}
bool f_aes_enc(const std::uint8_t k[16], const std::uint8_t in[16], std::uint8_t out[16]) {
    if (g_f.aes_enc_calls++ == g_f.aes_enc_at) { std::memset(out, kGarbage, 16); return false; }
    return default_backend()->aes128_ecb_encrypt(k, in, out);
}
bool f_aes_dec(const std::uint8_t k[16], const std::uint8_t in[16], std::uint8_t out[16]) {
    if (g_f.aes_dec_calls++ == g_f.aes_dec_at) { std::memset(out, kGarbage, 16); return false; }
    return default_backend()->aes128_ecb_decrypt(k, in, out);
}
bool f_sign(const std::uint8_t seed[32], const std::uint8_t* m, std::size_t n, std::uint8_t sig[64]) {
    if (g_f.sign) { std::memset(sig, kGarbage, 64); return false; }
    return default_backend()->ed25519_sign(seed, m, n, sig);
}
bool f_verify(const std::uint8_t pk[32], const std::uint8_t sig[64], const std::uint8_t* m, std::size_t n) {
    return default_backend()->ed25519_verify(pk, sig, m, n);
}
bool f_pubkey(const std::uint8_t seed[32], std::uint8_t pk[32]) {
    if (g_f.pubkey) { std::memset(pk, kGarbage, 32); return false; }
    return default_backend()->ed25519_pubkey_from_seed(seed, pk);
}
bool f_ecdh(const std::uint8_t seed[32], const std::uint8_t peer[32], std::uint8_t shared[32]) {
    if (g_f.ecdh) { std::memset(shared, kGarbage, 32); return false; }
    return default_backend()->x25519_ecdh_from_ed25519(seed, peer, shared);
}
bool f_rng_secure(std::uint8_t* out, std::size_t n) {
    if (g_f.rng_secure) { std::memset(out, kGarbage, n); return false; }
    return default_backend()->random_secure(out, n);
}
bool f_rng_fast(std::uint8_t* out, std::size_t n) {
    if (g_f.rng_fast) { std::memset(out, kGarbage, n); return false; }
    return default_backend()->random_fast(out, n);
}

const CryptoBackend kFaulty = {
    &f_sha256, &f_hmac, &f_aes_enc, &f_aes_dec,
    &f_sign, &f_verify, &f_pubkey, &f_ecdh,
    &f_rng_secure, &f_rng_fast,
};

// A scoped frame (TRANSPORT_FLOOD) whose first transport code is `tc1`.
Frame scoped_frame(const std::uint8_t* payload, std::size_t n, std::uint16_t tc1) {
    Frame f;
    f.route_type          = static_cast<std::uint8_t>(RouteType::TransportFlood);
    f.payload_type        = static_cast<std::uint8_t>(PayloadType::TxtMsg);
    f.has_transport_codes = true;
    f.transport_code_1    = tc1;
    f.payload             = const_byte_span{ payload, n };
    return f;
}

// ---------------------------------------------------------------------------
// Part A
// ---------------------------------------------------------------------------

void part_a_null_primitives() {
    const CryptoBackend* nul = null_backend_vtable();
    const std::uint8_t in[16]   = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    const std::uint8_t key[32]  = { 9 };

    std::uint8_t d[32];
    std::memset(d, 0xA5, sizeof d);
    MCT_CHECK(!nul->sha256(in, sizeof in, d));
    MCT_CHECK(all_zero(d, 32));

    std::memset(d, 0xA5, sizeof d);
    MCT_CHECK(!nul->hmac_sha256(key, 32, in, sizeof in, d));
    MCT_CHECK(all_zero(d, 32));

    std::uint8_t b[16];
    std::memset(b, 0xA5, sizeof b);
    MCT_CHECK(!nul->aes128_ecb_encrypt(key, in, b));
    MCT_CHECK(all_zero(b, 16));

    std::memset(b, 0xA5, sizeof b);
    MCT_CHECK(!nul->aes128_ecb_decrypt(key, in, b));
    MCT_CHECK(all_zero(b, 16));

    std::uint8_t sig[64];
    std::memset(sig, 0xA5, sizeof sig);
    MCT_CHECK(!nul->ed25519_sign(key, in, sizeof in, sig));
    MCT_CHECK(all_zero(sig, 64));

    MCT_CHECK(!nul->ed25519_verify(key, sig, in, sizeof in));

    std::memset(d, 0xA5, sizeof d);
    MCT_CHECK(!nul->ed25519_pubkey_from_seed(key, d));
    MCT_CHECK(all_zero(d, 32));

    std::memset(d, 0xA5, sizeof d);
    MCT_CHECK(!nul->x25519_ecdh_from_ed25519(key, key, d));
    MCT_CHECK(all_zero(d, 32));

    std::uint8_t r[24];
    std::memset(r, 0xA5, sizeof r);
    MCT_CHECK(!nul->random_secure(r, sizeof r));
    MCT_CHECK(all_zero(r, sizeof r));

    std::memset(r, 0xA5, sizeof r);
    MCT_CHECK(!nul->random_fast(r, sizeof r));
    MCT_CHECK(all_zero(r, sizeof r));

    // A zero-length request and a null buffer are refused, not crashed on.
    MCT_CHECK(!nul->random_secure(nullptr, 0));
    MCT_CHECK(!nul->random_fast(nullptr, 0));
}

// ---------------------------------------------------------------------------
// Part B
// ---------------------------------------------------------------------------

void part_b_codec_without_crypto() {
    BackendGuard guard(null_backend_vtable());

    const std::uint8_t payload[20] = { 0x11, 0x22, 0x33, 0x44, 0x55 };
    const std::uint8_t secret[32]  = { 0x42, 0x17 };
    std::uint8_t seed[32], peer[32];
    std::memset(seed, 0x31, sizeof seed);
    std::memset(peer, 0x68, sizeof peer);

    // The structural half still works with no crypto at all.
    {
        Frame f;
        f.route_type   = static_cast<std::uint8_t>(RouteType::Flood);
        f.payload_type = static_cast<std::uint8_t>(PayloadType::RawCustom);
        f.payload      = const_byte_span{ payload, sizeof payload };
        std::uint8_t raw[kMaxFrameSize];
        std::size_t  n = 0;
        MCT_CHECK_STATUS(encode_frame(f, byte_span{ raw, sizeof raw }, &n), Status::Ok);
        Frame g;
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ raw, n }, g), Status::Ok);
        MCT_CHECK_EQ(g.payload.size, sizeof payload);

        // §7 packet hash.
        std::uint8_t h[8];
        std::memset(h, 0xA5, sizeof h);
        MCT_CHECK_STATUS(packet_hash(g, h), Status::BackendNotAvailable);
        MCT_CHECK(all_zero(h, 8));
    }

    // §10 transport scope.
    {
        const char* scope = "#default";
        std::uint8_t key[kTransportKeySize];
        std::memset(key, 0xA5, sizeof key);
        MCT_CHECK_STATUS(transport_key_from_name(
            const_byte_span{ reinterpret_cast<const std::uint8_t*>(scope), std::strlen(scope) }, key),
            Status::BackendNotAvailable);
        MCT_CHECK(all_zero(key, sizeof key));

        std::memset(key, 0x07, sizeof key);
        MCT_CHECK_EQ(static_cast<unsigned>(compute_transport_code(
                         key, static_cast<std::uint8_t>(PayloadType::TxtMsg),
                         const_byte_span{ payload, sizeof payload })),
                     0u);
        // No code can be derived, so no scoped frame matches: not one
        // carrying 0x0000, and not one carrying anything else.
        MCT_CHECK(!matches_any_transport_scope(scoped_frame(payload, sizeof payload, 0x0000), key, 1));
        MCT_CHECK(!matches_any_transport_scope(scoped_frame(payload, sizeof payload, 0x1234), key, 1));
    }

    // §12 channels.
    {
        std::uint8_t hash = 0xA5;
        MCT_CHECK_STATUS(channel_hash_from_psk(const_byte_span{ secret, 16 }, hash),
                         Status::BackendNotAvailable);
        MCT_CHECK_EQ(static_cast<unsigned>(hash), 0u);

        std::uint8_t wire[kMaxPacketPayload];
        std::memset(wire, 0xA5, sizeof wire);
        std::size_t n = 77;
        MCT_CHECK_STATUS(chan_enc_encrypt(secret, 0x5C, const_byte_span{ payload, sizeof payload },
                                          byte_span{ wire, sizeof wire }, &n),
                         Status::BackendNotAvailable);
        MCT_CHECK_EQ(n, static_cast<std::size_t>(77));           // untouched
        // Header bytes untouched, ciphertext area wiped: nothing sendable.
        MCT_CHECK(all_equal(wire, kChanEncHeaderSize, 0xA5));
        MCT_CHECK(all_zero(wire + kChanEncHeaderSize, 32));

        std::uint8_t ct[kChanEncHeaderSize + 32] = { 0x5C, 0x00, 0x00 };
        std::uint8_t pt[32];
        std::memset(pt, 0xA5, sizeof pt);
        MCT_CHECK_STATUS(chan_enc_decrypt(secret, const_byte_span{ ct, sizeof ct },
                                          byte_span{ pt, sizeof pt }),
                         Status::BackendNotAvailable);
    }

    // §3 composite, directly.
    {
        std::uint8_t ct[32], mac[2] = { 0xA5, 0xA5 };
        std::memset(ct, 0xA5, sizeof ct);
        MCT_CHECK_STATUS(composite_encrypt(secret, const_byte_span{ payload, sizeof payload },
                                           byte_span{ ct, sizeof ct }, mac),
                         Status::BackendNotAvailable);
        MCT_CHECK(all_zero(ct, sizeof ct));
        MCT_CHECK(mac[0] == 0 && mac[1] == 0);

        // A tag of 00 00 is what a backend that hashes to zeros would
        // "verify".  It must not.
        const std::uint8_t zero_mac[2] = { 0, 0 };
        std::uint8_t pt[32];
        MCT_CHECK_STATUS(composite_decrypt(secret, const_byte_span{ ct, sizeof ct }, zero_mac,
                                           byte_span{ pt, sizeof pt }),
                         Status::BackendNotAvailable);
    }

    // §11 pairwise and anonymous envelopes: key agreement is unavailable,
    // which is not the peer key's fault.
    {
        std::uint8_t wire[kMaxPacketPayload];
        std::memset(wire, 0xA5, sizeof wire);
        MCT_CHECK_STATUS(pair_enc_encrypt(seed, peer, peer[0], 0x31,
                                          const_byte_span{ payload, sizeof payload },
                                          byte_span{ wire, sizeof wire }),
                         Status::BackendNotAvailable);
        MCT_CHECK(all_equal(wire, sizeof wire, 0xA5));

        std::uint8_t in[kPairEncHeaderSize + 16] = { 0x31, 0x68, 0, 0 };
        std::uint8_t pt[16];
        MCT_CHECK_STATUS(pair_enc_decrypt(seed, peer, const_byte_span{ in, sizeof in },
                                          byte_span{ pt, sizeof pt }),
                         Status::BackendNotAvailable);

        std::memset(wire, 0xA5, sizeof wire);
        MCT_CHECK_STATUS(anon_enc_encrypt(seed, peer, peer, peer[0],
                                          const_byte_span{ payload, sizeof payload },
                                          byte_span{ wire, sizeof wire }),
                         Status::BackendNotAvailable);
        MCT_CHECK(all_equal(wire, sizeof wire, 0xA5));

        std::uint8_t anon[kAnonEncHeaderSize + 16] = { 0x31 };
        std::memset(anon + 1, 0x68, 32);
        MCT_CHECK_STATUS(anon_enc_decrypt(seed, const_byte_span{ anon, sizeof anon },
                                          byte_span{ pt, sizeof pt }),
                         Status::BackendNotAvailable);
    }

    // §14 ACK CRCs.
    {
        std::uint8_t crc[4];
        std::memset(crc, 0xA5, sizeof crc);
        MCT_CHECK_STATUS(compute_ack_crc_txt_plain(1700000000u, 0x00,
                                                   const_byte_span{ payload, 5 }, peer, crc),
                         Status::BackendNotAvailable);
        MCT_CHECK(all_zero(crc, 4));

        std::memset(crc, 0xA5, sizeof crc);
        const std::uint8_t prefix[4] = { 1, 2, 3, 4 };
        MCT_CHECK_STATUS(compute_ack_crc_txt_signed(1700000000u, 0x08, prefix,
                                                    const_byte_span{ payload, 5 }, peer, crc),
                         Status::BackendNotAvailable);
        MCT_CHECK(all_zero(crc, 4));

        std::memset(crc, 0xA5, sizeof crc);
        MCT_CHECK_STATUS(compute_ack_crc_keepalive(const_byte_span{ payload, 9 }, peer, crc),
                         Status::BackendNotAvailable);
        MCT_CHECK(all_zero(crc, 4));
    }

    // §4 identities and §11.7 adverts.
    {
        MCT_CHECK(!ed25519_available());

        Identity id;
        std::memset(id.seed, 0xA5, 32);
        std::memset(id.pubkey, 0xA5, 32);
        MCT_CHECK_STATUS(generate_identity(id), Status::BackendNotAvailable);
        MCT_CHECK(all_zero(id.seed, 32));
        MCT_CHECK(all_zero(id.pubkey, 32));

        MCT_CHECK_STATUS(identity_from_seed(seed, id), Status::BackendNotAvailable);
        MCT_CHECK(all_zero(id.pubkey, 32));

        Advert adv;
        std::memset(adv.pubkey, 0x68, 32);
        std::memset(adv.signature, 0xA5, 64);
        adv.timestamp = 1700000000u;
        MCT_CHECK_STATUS(sign_advert(seed, adv), Status::BackendNotAvailable);
        MCT_CHECK(all_zero(adv.signature, 64));
        MCT_CHECK(!verify_advert(adv));
    }
}

// ---------------------------------------------------------------------------
// Part C
// ---------------------------------------------------------------------------

#ifndef MESHY_MESHCORE_TEST_NULL_BACKEND

void part_c_one_primitive_fails() {
    BackendGuard guard(&kFaulty);

    const std::uint8_t payload[40] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
    std::uint8_t secret[32];
    for (std::size_t i = 0; i < 32; ++i) secret[i] = static_cast<std::uint8_t>(0x40 + i);
    std::uint8_t key[kTransportKeySize];
    std::memset(key, 0x07, sizeof key);

    // Sanity: with no fault set, the faulty backend is the real one.
    g_f = Faults{};
    std::uint8_t good_ct[48], good_mac[2];
    std::size_t  good_len = 0;
    MCT_CHECK_STATUS(composite_encrypt(secret, const_byte_span{ payload, sizeof payload },
                                       byte_span{ good_ct, sizeof good_ct }, good_mac, &good_len),
                     Status::Ok);
    MCT_CHECK_EQ(good_len, static_cast<std::size_t>(48));
    MCT_CHECK_EQ(g_f.aes_enc_calls, 3);
    const std::uint16_t good_code = compute_transport_code(
        key, static_cast<std::uint8_t>(PayloadType::TxtMsg), const_byte_span{ payload, sizeof payload });
    MCT_CHECK(good_code != 0);
    MCT_CHECK(matches_any_transport_scope(scoped_frame(payload, sizeof payload, good_code), key, 1));

    // ---- SHA-256 fails ----------------------------------------------------
    {
        g_f = Faults{}; g_f.sha256 = true;
        Frame f;
        f.route_type   = static_cast<std::uint8_t>(RouteType::Flood);
        f.payload_type = static_cast<std::uint8_t>(PayloadType::TxtMsg);
        f.payload      = const_byte_span{ payload, sizeof payload };
        std::uint8_t h[8];
        std::memset(h, 0xA5, sizeof h);
        MCT_CHECK_STATUS(packet_hash(f, h), Status::BackendNotAvailable);
        MCT_CHECK(all_zero(h, 8));

        std::uint8_t tk[kTransportKeySize];
        std::memset(tk, 0xA5, sizeof tk);
        const char* scope = "#default";
        MCT_CHECK_STATUS(transport_key_from_name(
            const_byte_span{ reinterpret_cast<const std::uint8_t*>(scope), std::strlen(scope) }, tk),
            Status::BackendNotAvailable);
        MCT_CHECK(all_zero(tk, sizeof tk));

        std::uint8_t hash = 0xA5;
        MCT_CHECK_STATUS(channel_hash_from_psk(const_byte_span{ secret, 16 }, hash),
                         Status::BackendNotAvailable);
        MCT_CHECK_EQ(static_cast<unsigned>(hash), 0u);

        std::uint8_t crc[4];
        std::uint8_t pk[32];
        std::memset(pk, 0x68, sizeof pk);
        const std::uint8_t prefix[4] = { 1, 2, 3, 4 };
        std::memset(crc, 0xA5, sizeof crc);
        MCT_CHECK_STATUS(compute_ack_crc_txt_plain(1u, 0, const_byte_span{ payload, 6 }, pk, crc),
                         Status::BackendNotAvailable);
        MCT_CHECK(all_zero(crc, 4));
        std::memset(crc, 0xA5, sizeof crc);
        MCT_CHECK_STATUS(compute_ack_crc_txt_signed(1u, 0x08, prefix, const_byte_span{ payload, 6 }, pk, crc),
                         Status::BackendNotAvailable);
        MCT_CHECK(all_zero(crc, 4));
        std::memset(crc, 0xA5, sizeof crc);
        MCT_CHECK_STATUS(compute_ack_crc_keepalive(const_byte_span{ payload, 9 }, pk, crc),
                         Status::BackendNotAvailable);
        MCT_CHECK(all_zero(crc, 4));
        MCT_CHECK_EQ(g_f.sha256_calls, 6);          // every call site above reached the backend
    }

    // ---- HMAC fails -------------------------------------------------------
    {
        g_f = Faults{}; g_f.hmac = true;
        std::uint8_t ct[48], mac[2] = { 0xA5, 0xA5 };
        std::memset(ct, 0xA5, sizeof ct);
        std::size_t n = 77;
        MCT_CHECK_STATUS(composite_encrypt(secret, const_byte_span{ payload, sizeof payload },
                                           byte_span{ ct, sizeof ct }, mac, &n),
                         Status::BackendNotAvailable);
        // The blocks were encrypted before the tag failed.  A ciphertext
        // with no tag must not be left behind.
        MCT_CHECK(all_zero(ct, sizeof ct));
        MCT_CHECK(mac[0] == 0 && mac[1] == 0);
        MCT_CHECK_EQ(n, static_cast<std::size_t>(77));

        // A genuine frame: neither accepted nor called a forgery.
        std::uint8_t pt[48];
        std::memset(pt, 0xA5, sizeof pt);
        MCT_CHECK_STATUS(composite_decrypt(secret, const_byte_span{ good_ct, 48 }, good_mac,
                                           byte_span{ pt, sizeof pt }),
                         Status::BackendNotAvailable);
        MCT_CHECK_EQ(g_f.aes_dec_calls, 0);          // nothing decrypted unauthenticated
        MCT_CHECK(all_equal(pt, sizeof pt, 0xA5));
        // The stub left 0xCC 0xCC where the tag would be.  A frame carrying
        // that tag must not verify against it.
        const std::uint8_t garbage_mac[2] = { kGarbage, kGarbage };
        MCT_CHECK_STATUS(composite_decrypt(secret, const_byte_span{ good_ct, 48 }, garbage_mac,
                                           byte_span{ pt, sizeof pt }),
                         Status::BackendNotAvailable);
        MCT_CHECK_EQ(g_f.aes_dec_calls, 0);

        // Transport code: none, and nothing matches, including the frame
        // that carries the bytes the stub left behind.
        MCT_CHECK_EQ(static_cast<unsigned>(compute_transport_code(
                         key, static_cast<std::uint8_t>(PayloadType::TxtMsg),
                         const_byte_span{ payload, sizeof payload })),
                     0u);
        MCT_CHECK(!matches_any_transport_scope(scoped_frame(payload, sizeof payload, good_code), key, 1));
        MCT_CHECK(!matches_any_transport_scope(scoped_frame(payload, sizeof payload, 0x0000), key, 1));
        MCT_CHECK(!matches_any_transport_scope(scoped_frame(payload, sizeof payload, 0xCCCC), key, 1));
    }

    // ---- AES encrypt fails on the first, a middle, or the last block -----
    for (int at = 0; at < 3; ++at) {
        g_f = Faults{}; g_f.aes_enc_at = at;
        std::uint8_t ct[48], mac[2] = { 0xA5, 0xA5 };
        std::memset(ct, 0xA5, sizeof ct);
        MCT_CHECK_STATUS(composite_encrypt(secret, const_byte_span{ payload, sizeof payload },
                                           byte_span{ ct, sizeof ct }, mac),
                         Status::BackendNotAvailable);
        MCT_CHECK(all_zero(ct, sizeof ct));          // no block of it survives
        MCT_CHECK(mac[0] == 0 && mac[1] == 0);
        MCT_CHECK_EQ(g_f.hmac_calls, 0);             // no tag over a broken ciphertext

        // Through the channel entry point: no header is written either.
        g_f = Faults{}; g_f.aes_enc_at = at;
        std::uint8_t wire[kMaxPacketPayload];
        std::memset(wire, 0xA5, sizeof wire);
        std::size_t n = 77;
        MCT_CHECK_STATUS(chan_enc_encrypt(secret, 0x5C, const_byte_span{ payload, sizeof payload },
                                          byte_span{ wire, sizeof wire }, &n),
                         Status::BackendNotAvailable);
        MCT_CHECK(all_equal(wire, kChanEncHeaderSize, 0xA5));
        MCT_CHECK(all_zero(wire + kChanEncHeaderSize, 48));
        MCT_CHECK_EQ(n, static_cast<std::size_t>(77));
    }

    // ---- AES decrypt fails on the first, a middle, or the last block -----
    for (int at = 0; at < 3; ++at) {
        g_f = Faults{}; g_f.aes_dec_at = at;
        std::uint8_t pt[48];
        std::memset(pt, 0xA5, sizeof pt);
        std::size_t n = 77;
        MCT_CHECK_STATUS(composite_decrypt(secret, const_byte_span{ good_ct, 48 }, good_mac,
                                           byte_span{ pt, sizeof pt }, &n),
                         Status::BackendNotAvailable);
        MCT_CHECK(all_zero(pt, sizeof pt));          // no part of the plaintext survives
        MCT_CHECK_EQ(n, static_cast<std::size_t>(77));
    }

    // ---- The secure random source fails ----------------------------------
    {
        g_f = Faults{}; g_f.rng_secure = true;
        Identity id;
        std::memset(id.seed, 0xA5, 32);
        std::memset(id.pubkey, 0xA5, 32);
        MCT_CHECK_STATUS(generate_identity(id), Status::BackendNotAvailable);
        // Not the stub's 0xCC seed, and not a key derived from it.
        MCT_CHECK(all_zero(id.seed, 32));
        MCT_CHECK(all_zero(id.pubkey, 32));
    }

    // ---- Key agreement fails ---------------------------------------------
    //
    // With the rest of the backend alive this is a statement about the
    // peer's key; with the backend dead it is a statement about the
    // backend.
    {
        std::uint8_t seed[32], peer[32];
        std::memset(seed, 0x31, sizeof seed);
        std::memset(peer, 0x68, sizeof peer);
        std::uint8_t wire[kMaxPacketPayload];

        g_f = Faults{}; g_f.ecdh = true;
        std::memset(wire, 0xA5, sizeof wire);
        MCT_CHECK_STATUS(pair_enc_encrypt(seed, peer, peer[0], 0x31,
                                          const_byte_span{ payload, sizeof payload },
                                          byte_span{ wire, sizeof wire }),
                         Status::KeyRejected);
        MCT_CHECK(all_equal(wire, sizeof wire, 0xA5));
        MCT_CHECK_EQ(g_f.aes_enc_calls, 0);          // the stub's 0xCC "secret" was not used

        g_f = Faults{}; g_f.ecdh = true; g_f.sha256 = true;
        MCT_CHECK_STATUS(pair_enc_encrypt(seed, peer, peer[0], 0x31,
                                          const_byte_span{ payload, sizeof payload },
                                          byte_span{ wire, sizeof wire }),
                         Status::BackendNotAvailable);
        std::uint8_t anon[kAnonEncHeaderSize + 16] = { 0x31 };
        std::memset(anon + 1, 0x68, 32);
        std::uint8_t pt[16];
        MCT_CHECK_STATUS(anon_enc_decrypt(seed, const_byte_span{ anon, sizeof anon },
                                          byte_span{ pt, sizeof pt }),
                         Status::BackendNotAvailable);
        g_f = Faults{}; g_f.ecdh = true;
        MCT_CHECK_STATUS(anon_enc_decrypt(seed, const_byte_span{ anon, sizeof anon },
                                          byte_span{ pt, sizeof pt }),
                         Status::KeyRejected);
        MCT_CHECK_EQ(g_f.aes_dec_calls, 0);
        MCT_CHECK_EQ(g_f.hmac_calls, 0);
    }

    // ---- Signing and public-key derivation fail --------------------------
    {
        std::uint8_t seed[32];
        std::memset(seed, 0x31, sizeof seed);

        g_f = Faults{}; g_f.sign = true;
        Advert adv;
        std::memset(adv.pubkey, 0x68, 32);
        std::memset(adv.signature, 0xA5, 64);
        MCT_CHECK_STATUS(sign_advert(seed, adv), Status::BackendNotAvailable);
        MCT_CHECK(all_zero(adv.signature, 64));      // not the stub's 0xCC

        g_f = Faults{}; g_f.pubkey = true;
        Identity id;
        MCT_CHECK_STATUS(identity_from_seed(seed, id), Status::BackendNotAvailable);
        MCT_CHECK(all_zero(id.pubkey, 32));
        MCT_CHECK_STATUS(generate_identity(id), Status::BackendNotAvailable);
        MCT_CHECK(all_zero(id.seed, 32));
        MCT_CHECK(all_zero(id.pubkey, 32));
    }

    g_f = Faults{};
}

// The real backend's own primitives, called the way the codec calls them:
// they succeed, and say so.
void part_c_real_backend_reports_success() {
    const CryptoBackend* be = default_backend();
    const std::uint8_t in[16] = { 1, 2, 3 };
    std::uint8_t key[32];
    std::memset(key, 0x55, sizeof key);
    std::uint8_t d[32], b[16], b2[16], r[32];
    MCT_CHECK(be->sha256(in, sizeof in, d));
    MCT_CHECK(be->sha256(in, 0, d));
    MCT_CHECK(be->hmac_sha256(key, 32, in, sizeof in, d));
    MCT_CHECK(be->hmac_sha256(key, 32, in, 0, d));
    MCT_CHECK(be->aes128_ecb_encrypt(key, in, b));
    MCT_CHECK(be->aes128_ecb_decrypt(key, b, b2));
    MCT_CHECK(std::memcmp(b2, in, 16) == 0);
    std::memset(r, 0, sizeof r);
    MCT_CHECK(be->random_secure(r, sizeof r));
    MCT_CHECK(!all_zero(r, sizeof r));
    std::memset(r, 0, sizeof r);
    MCT_CHECK(be->random_fast(r, sizeof r));
    MCT_CHECK(!all_zero(r, sizeof r));
}

#endif  // !MESHY_MESHCORE_TEST_NULL_BACKEND

}  // namespace

int main() {
    part_a_null_primitives();
    part_b_codec_without_crypto();
#ifndef MESHY_MESHCORE_TEST_NULL_BACKEND
    part_c_one_primitive_fails();
    part_c_real_backend_reports_success();
#endif
    MCT_CHECK(meshy::meshcore::detail::current_backend() == default_backend());
    return mctest::report();
}
