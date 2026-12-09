// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_keepalive.cpp
//
// §14 KEEP_ALIVE ACK CRC (R3.Q6) and the §11.6 4- and 5-byte ACK
// payload forms (R4.Q3), driven by every vector of
// tests/meshcore/vectors/meshcore_lite_keepalive_vectors.json (v1.1) through
// tests/meshcore/scripts/gen_keepalive_vectors_inc.py.
//
// For each vector the test asserts every field the JSON states: the
// 9-byte REQ plaintext built from timestamp / req_type / sync_since
// (against plaintext_9_hex where given), the ACK CRC, the ACK payload
// bytes and length, the unsynced count, and for the vector with a
// full_frame_on_wire: the frame bytes and length, route type, path,
// hop count, hash size, payload and packet hash.
//
// The KEEP_ALIVE sender is alice in every vector (the pack's fixtures
// and R3.Q6 / R4.Q3, "alice as client"); her public key is taken from
// the pack's fixtures.
//
// Needs SHA-256 / HMAC / AES at runtime; no Ed25519 / X25519, since
// the shared secret is pinned in the JSON.  Runs on OPENSSL and
// MBEDTLS.

#include "test_main.h"
#include "meshy/meshcore/meshcore.h"
#include "keepalive_vectors.inc"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using namespace meshy::meshcore;
namespace kv = keepalive_vectors;

struct Buf { std::uint8_t data[256]; std::size_t size = 0; };

Buf hex(const char* h) {
    Buf b;
    const std::size_t hlen = std::strlen(h);
    if (hlen > 2 * sizeof b.data) { std::fprintf(stderr, "hex too long\n"); std::abort(); }
    const Status s = hex_decode(
        const_byte_span{ reinterpret_cast<const std::uint8_t*>(h), hlen },
        byte_span      { b.data, sizeof b.data }, &b.size);
    if (s != Status::Ok) { std::fprintf(stderr, "hex_decode fail: %s\n", h); std::abort(); }
    return b;
}

}  // namespace

int main() {
    MCT_CHECK_EQ(kv::kVectors_count, std::size_t{5});

    const Buf alice_pk = hex(kv::kAlicePubkeyHex);
    const Buf shared   = hex(kv::kSharedSecretAliceToBobHex);
    MCT_CHECK_EQ(alice_pk.size, std::size_t{32});
    MCT_CHECK_EQ(shared.size,   std::size_t{32});

    std::size_t with_plaintext = 0, with_unsynced = 0, with_frame = 0;

    for (std::size_t i = 0; i < kv::kVectors_count; ++i) {
        const kv::KeepAliveVec& v = kv::kVectors[i];
        std::printf("[ka]    %s\n", v.label);
        const int failed_before = mctest::stats().failed;

        // ---- REQ plaintext from its fields ------------------------------
        KeepAliveReqPlaintext pt;
        pt.timestamp  = v.timestamp;
        pt.req_type   = static_cast<std::uint8_t>(v.req_type);
        pt.sync_since = v.sync_since;
        MCT_CHECK_EQ(v.req_type, unsigned{kReqTypeKeepAlive});
        std::uint8_t pt_buf[16];
        std::size_t  pt_len = 0;
        MCT_CHECK_STATUS(encode_keepalive_req_plaintext(pt, byte_span{ pt_buf, sizeof pt_buf }, &pt_len),
                         Status::Ok);
        MCT_CHECK_EQ(pt_len, kKeepAliveReqPlaintextSize);
        if (v.has_plaintext_9) {
            ++with_plaintext;
            const Buf want = hex(v.plaintext_9_hex);
            MCT_CHECK_BYTES_EQ(pt_buf, pt_len, want.data, want.size);
        }
        KeepAliveReqPlaintext back;
        MCT_CHECK_STATUS(decode_keepalive_req_plaintext(const_byte_span{ pt_buf, pt_len }, back),
                         Status::Ok);
        MCT_CHECK_EQ(back.timestamp, v.timestamp);
        MCT_CHECK_EQ(unsigned{back.req_type}, v.req_type);
        MCT_CHECK_EQ(back.sync_since, v.sync_since);

        // ---- §14 ACK CRC, all four bytes --------------------------------
        const Buf crc_want = hex(v.expected_ack_crc_hex);
        MCT_CHECK_EQ(crc_want.size, std::size_t{4});
        std::uint8_t crc[4] = {};
        MCT_CHECK_STATUS(compute_ack_crc_keepalive(const_byte_span{ pt_buf, pt_len }, alice_pk.data, crc), Status::Ok);
        MCT_CHECK_BYTES_EQ(crc, 4, crc_want.data, 4);
        // The same formula computed directly: SHA-256(plaintext_9 ||
        // sender_pubkey)[0..4] (R3.Q6), without compute_ack_crc_keepalive.
        {
            std::uint8_t in[9 + 32];
            std::memcpy(in, pt_buf, 9);
            std::memcpy(in + 9, alice_pk.data, 32);
            std::uint8_t digest[32];
            detail::current_backend()->sha256(in, sizeof in, digest);
            MCT_CHECK_BYTES_EQ(digest, 4, crc_want.data, 4);
        }
        // Another sender's key gives another CRC.
        {
            const Buf bob_pk = hex(kv::kBobPubkeyHex);
            std::uint8_t other[4] = {};
            MCT_CHECK_STATUS(compute_ack_crc_keepalive(const_byte_span{ pt_buf, pt_len }, bob_pk.data, other), Status::Ok);
            MCT_CHECK(std::memcmp(other, crc_want.data, 4) != 0);
        }

        // ---- ACK payload ------------------------------------------------
        const Buf payload = hex(v.ack_payload_hex);
        MCT_CHECK_EQ(payload.size, v.ack_payload_len);
        MCT_CHECK_EQ(v.ack_payload_len, v.has_unsynced_count ? std::size_t{5} : std::size_t{4});
        AckDecoded a;
        MCT_CHECK_STATUS(decode_ack_lenient(const_byte_span{ payload.data, payload.size }, a), Status::Ok);
        MCT_CHECK_BYTES_EQ(a.crc, 4, crc_want.data, 4);
        MCT_CHECK(a.has_unsynced_count == v.has_unsynced_count);
        MCT_CHECK_EQ(unsigned{a.unsynced_count}, v.unsynced_count);

        std::uint8_t out[8];
        std::size_t  out_len = 0;
        if (v.has_unsynced_count) {
            ++with_unsynced;
            MCT_CHECK_STATUS(build_keepalive_ack_payload(crc_want.data,
                                                         static_cast<std::uint8_t>(v.unsynced_count),
                                                         byte_span{ out, sizeof out }, &out_len),
                             Status::Ok);
            // The strict 4-byte decoder refuses the 5-byte form.
            Ack strict;
            MCT_CHECK_STATUS(decode_ack(const_byte_span{ payload.data, payload.size }, strict),
                             Status::MalformedFrame);
        } else {
            MCT_CHECK_STATUS(build_ack_payload(crc_want.data, byte_span{ out, sizeof out }, &out_len),
                             Status::Ok);
            Ack strict;
            MCT_CHECK_STATUS(decode_ack(const_byte_span{ payload.data, payload.size }, strict), Status::Ok);
            MCT_CHECK_BYTES_EQ(strict.crc, 4, crc_want.data, 4);
        }
        MCT_CHECK_BYTES_EQ(out, out_len, payload.data, payload.size);

        // ---- full frame on the wire -------------------------------------
        if (v.has_frame) {
            ++with_frame;
            const Buf raw = hex(v.raw_frame_hex);
            MCT_CHECK_EQ(raw.size, v.frame_len);
            Frame f;
            MCT_CHECK_STATUS(decode_frame(const_byte_span{ raw.data, raw.size }, f), Status::Ok);
            MCT_CHECK_EQ(unsigned{f.route_type}, v.route_type);
            MCT_CHECK_EQ(static_cast<int>(f.payload_type), static_cast<int>(PayloadType::Ack));
            const Buf path = hex(v.path_hex);
            MCT_CHECK_BYTES_EQ(f.path.data, f.path.size, path.data, path.size);
            MCT_CHECK_EQ(unsigned{hop_count_from_path_byte(f.path_length_byte)}, v.hop_count);
            MCT_CHECK_EQ(unsigned{hash_size_for_code(size_code_from_path_byte(f.path_length_byte))},
                         v.hash_size);
            MCT_CHECK_BYTES_EQ(f.payload.data, f.payload.size, payload.data, payload.size);

            AckDecoded fa;
            MCT_CHECK_STATUS(decode_ack_lenient(f.payload, fa), Status::Ok);
            MCT_CHECK_BYTES_EQ(fa.crc, 4, crc_want.data, 4);
            MCT_CHECK_EQ(unsigned{fa.unsynced_count}, v.unsynced_count);

            std::uint8_t ph[8];
            MCT_CHECK_STATUS(packet_hash(f, ph), Status::Ok);
            const Buf ph_want = hex(v.packet_hash_hex);
            MCT_CHECK_BYTES_EQ(ph, 8, ph_want.data, ph_want.size);

            std::uint8_t re[32];
            std::size_t  re_len = 0;
            MCT_CHECK_STATUS(encode_frame(f, byte_span{ re, sizeof re }, &re_len), Status::Ok);
            MCT_CHECK_BYTES_EQ(re, re_len, raw.data, raw.size);
        }

        if (mctest::stats().failed != failed_before) {
            std::fprintf(stderr, "    ^ in vector %s\n", v.label);
        }
    }
    MCT_CHECK_EQ(with_plaintext, std::size_t{2});
    MCT_CHECK_EQ(with_unsynced,  std::size_t{3});
    MCT_CHECK_EQ(with_frame,     std::size_t{1});

    // ---- PAIR-ENC envelope of the first vector (R3.Q6) -----------------
    //
    // The ciphertext and MAC below are NOT in the v1.1 JSON.  They come
    // from the spec author's round 3 answers (answers-to-agent-b-round3.md,
    // Q6, "Bonus: full PAIR-ENC envelope for Vector 1"), which state them
    // for this plaintext under the alice -> bob shared secret.  The shared
    // secret and the plaintext are taken from the JSON.
    {
        const kv::KeepAliveVec& v = kv::kVectors[0];
        std::printf("[ka]    %s: PAIR-ENC envelope (R3.Q6)\n", v.label);
        MCT_CHECK(v.has_plaintext_9);
        MCT_CHECK_EQ(v.sync_since, std::uint32_t{0});
        const Buf pt = hex(v.plaintext_9_hex);
        const Buf r3_ciphertext = hex("0f8df628c846577c23d074cfeb27419e");   // R3.Q6
        const Buf r3_mac        = hex("9acd");                               // R3.Q6

        std::uint8_t ct[16];
        std::uint8_t mac[2];
        std::size_t  ct_len = 0;
        MCT_CHECK_STATUS(composite_encrypt(shared.data, const_byte_span{ pt.data, pt.size },
                                           byte_span{ ct, sizeof ct }, mac, &ct_len),
                         Status::Ok);
        MCT_CHECK_BYTES_EQ(ct,  ct_len, r3_ciphertext.data, r3_ciphertext.size);
        MCT_CHECK_BYTES_EQ(mac, 2,      r3_mac.data,        r3_mac.size);

        // Decrypts to the 9-byte plaintext plus 7 zero bytes of padding,
        // and the CRC computed from the padded buffer is unchanged.
        std::uint8_t round[16];
        std::size_t  round_len = 0;
        MCT_CHECK_STATUS(composite_decrypt(shared.data, const_byte_span{ ct, ct_len }, mac,
                                           byte_span{ round, sizeof round }, &round_len),
                         Status::Ok);
        MCT_CHECK_EQ(round_len, std::size_t{16});
        MCT_CHECK_BYTES_EQ(round, 9, pt.data, 9);
        const std::uint8_t zero7[7] = {};
        MCT_CHECK_BYTES_EQ(round + 9, 7, zero7, 7);

        KeepAliveReqPlaintext d;
        MCT_CHECK_STATUS(decode_keepalive_req_plaintext(const_byte_span{ round, round_len }, d), Status::Ok);
        MCT_CHECK_EQ(d.timestamp, v.timestamp);
        MCT_CHECK_EQ(d.sync_since, v.sync_since);
        std::uint8_t crc[4] = {};
        MCT_CHECK_STATUS(compute_ack_crc_keepalive(const_byte_span{ round, kKeepAliveReqPlaintextSize }, alice_pk.data, crc),
                         Status::Ok);
        const Buf crc_want = hex(v.expected_ack_crc_hex);
        MCT_CHECK_BYTES_EQ(crc, 4, crc_want.data, 4);

        // Plaintext decoder negatives, derived from this plaintext.
        std::uint8_t bad[9];
        std::memcpy(bad, pt.data, 9);
        bad[4] = 0x01;                                    // not KEEP_ALIVE
        MCT_CHECK_STATUS(decode_keepalive_req_plaintext(const_byte_span{ bad, 9 }, d),
                         Status::MalformedFrame);
        MCT_CHECK_STATUS(decode_keepalive_req_plaintext(const_byte_span{ pt.data, 8 }, d),
                         Status::MalformedFrame);
    }

    // ---- decode_ack_lenient: every length (R4.Q3) ----------------------
    //
    // The 5-byte payload of the unsynced=7 vector, then two more bytes
    // (0xEE, 0xDD) appended by hand.  Fewer than 4 bytes: MalformedFrame.
    // 4: CRC only.  5 or more: CRC and unsynced_count; the rest ignored.
    {
        const kv::KeepAliveVec* v5 = nullptr;
        for (std::size_t i = 0; i < kv::kVectors_count; ++i) {
            if (kv::kVectors[i].has_frame) v5 = &kv::kVectors[i];
        }
        MCT_CHECK(v5 != nullptr);
        if (v5 != nullptr) {
            const Buf p = hex(v5->ack_payload_hex);
            std::uint8_t ext[8];
            std::memcpy(ext, p.data, p.size);
            ext[5] = 0xEE;
            ext[6] = 0xDD;
            const Buf crc_want = hex(v5->expected_ack_crc_hex);
            for (std::size_t n = 0; n <= 7; ++n) {
                AckDecoded a;
                a.has_unsynced_count = true;     // stale values a decode must clear
                a.unsynced_count = 0x55;
                std::memset(a.crc, 0x55, 4);
                const Status s = decode_ack_lenient(const_byte_span{ ext, n }, a);
                if (n < 4) {
                    MCT_CHECK_STATUS(s, Status::MalformedFrame);
                    const std::uint8_t zero4[4] = {};
                    MCT_CHECK_BYTES_EQ(a.crc, 4, zero4, 4);
                    MCT_CHECK(!a.has_unsynced_count);
                    MCT_CHECK_EQ(a.unsynced_count, std::uint8_t{0});
                    continue;
                }
                MCT_CHECK_STATUS(s, Status::Ok);
                MCT_CHECK_BYTES_EQ(a.crc, 4, crc_want.data, 4);
                MCT_CHECK(a.has_unsynced_count == (n >= 5));
                MCT_CHECK_EQ(unsigned{a.unsynced_count}, n >= 5 ? v5->unsynced_count : 0u);
            }
            AckDecoded a;
            MCT_CHECK_STATUS(decode_ack_lenient(const_byte_span{ nullptr, 0 }, a), Status::MalformedFrame);
            MCT_CHECK_STATUS(decode_ack_lenient(const_byte_span{ nullptr, 4 }, a), Status::InvalidArgument);
        }
    }

    // ---- encoder buffer limits -----------------------------------------
    {
        const Buf crc = hex(kv::kVectors[0].expected_ack_crc_hex);
        std::uint8_t small[5];
        std::size_t  n = 0;
        MCT_CHECK_STATUS(build_ack_payload(crc.data, byte_span{ small, 3 }, &n), Status::BufferTooSmall);
        MCT_CHECK_STATUS(build_ack_payload(crc.data, byte_span{ small, 4 }, &n), Status::Ok);
        MCT_CHECK_STATUS(build_keepalive_ack_payload(crc.data, 0, byte_span{ small, 4 }, &n),
                         Status::BufferTooSmall);
        MCT_CHECK_STATUS(build_keepalive_ack_payload(crc.data, 0, byte_span{ small, 5 }, &n), Status::Ok);
        MCT_CHECK_STATUS(build_ack_payload(nullptr, byte_span{ small, 4 }, &n), Status::InvalidArgument);
        MCT_CHECK_STATUS(build_ack_payload(crc.data, byte_span{ nullptr, 4 }, &n), Status::InvalidArgument);
    }

    return mctest::report();
}
