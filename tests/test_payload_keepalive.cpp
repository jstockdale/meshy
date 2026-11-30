// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_keepalive.cpp
//
// Stage 6/8 follow-up (Round 3, Q6): §14 KEEP_ALIVE ACK-CRC formula.
//
// Drives the two vectors from meshcore_lite_keepalive_vectors.json
// (Agent A, Round 3 attachment):
//
//   keepalive_alice_to_bob_sync_since_zero       sync_since = 0
//   keepalive_alice_to_bob_sync_since_ts_base    sync_since = TS_BASE
//
// Both pin alice's seed at 0xAA*32 and her pubkey at e734...b58, and
// both use timestamp = 1730000100, req_type = 0x02 (KEEP_ALIVE).
// Vector 1 additionally pins the full PAIR-ENC envelope (mac +
// 16-byte ciphertext) so we can validate end-to-end encrypt against
// the pinned alice<->bob shared secret dc10...423d.
//
// Needs SHA-256 / HMAC / AES at runtime; no Ed25519 / X25519, since
// the shared secret is pinned in the JSON.  Runs on OPENSSL and
// MBEDTLS.

#include "test_main.h"
#include "meshcore/meshcore.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using meshcore_lite::byte_span;
using meshcore_lite::composite_decrypt;
using meshcore_lite::composite_encrypt;
using meshcore_lite::compute_ack_crc_keepalive;
using meshcore_lite::const_byte_span;
using meshcore_lite::decode_keepalive_req_plaintext;
using meshcore_lite::encode_keepalive_req_plaintext;
using meshcore_lite::KeepAliveReqPlaintext;
using meshcore_lite::kKeepAliveReqPlaintextSize;
using meshcore_lite::kReqTypeKeepAlive;
using meshcore_lite::Status;

struct Buf { std::uint8_t data[256]; std::size_t size = 0; };

Buf hex(const char* h) {
    Buf b;
    const std::size_t hlen = std::strlen(h);
    if (hlen > 2 * sizeof b.data) { std::abort(); }
    Status s = meshcore_lite::hex_decode(
        const_byte_span{ reinterpret_cast<const std::uint8_t*>(h), hlen },
        byte_span      { b.data, sizeof b.data }, &b.size);
    if (s != Status::Ok) { std::abort(); }
    return b;
}

}  // namespace

int main() {
    constexpr const char* kAlicePubkeyHex =
        "e734ea6c2b6257de72355e472aa05a4c487e6b463c029ed306df2f01b5636b58";

    Buf alice_pk = hex(kAlicePubkeyHex);
    MCT_CHECK_EQ(alice_pk.size, std::size_t{32});

    // ---- plaintext codec round-trip --------------------------------------
    {
        KeepAliveReqPlaintext pt;
        pt.timestamp  = 1730000100u;
        pt.req_type   = kReqTypeKeepAlive;
        pt.sync_since = 0u;

        std::uint8_t bytes[16];
        std::size_t  n = 0;
        Status s = encode_keepalive_req_plaintext(pt, byte_span{ bytes, sizeof bytes }, &n);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{9});

        // Hand-verify the byte layout: ts(4 LE) | type(1) | sync_since(4 LE).
        // 1730000100 = 0x671db4e4 -> LE: e4 b4 1d 67
        Buf expected = hex("e4b41d670200000000");
        MCT_CHECK_BYTES_EQ(bytes, n, expected.data, expected.size);

        // Decode the same bytes (post-decryption form) and confirm the
        // round-trip recovers identical fields.
        KeepAliveReqPlaintext rt;
        s = decode_keepalive_req_plaintext(const_byte_span{ bytes, n }, rt);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(rt.timestamp,  std::uint32_t{1730000100u});
        MCT_CHECK_EQ(static_cast<int>(rt.req_type), 0x02);
        MCT_CHECK_EQ(rt.sync_since, std::uint32_t{0u});

        // Wrong req_type: rejected.
        std::uint8_t bad[9] = { 0xe4, 0xb4, 0x1d, 0x67, 0x01, 0,0,0,0 };  // type=0x01
        s = decode_keepalive_req_plaintext(const_byte_span{ bad, 9 }, rt);
        MCT_CHECK(s == Status::MalformedFrame);

        // Truncated: rejected.
        s = decode_keepalive_req_plaintext(const_byte_span{ bytes, 8 }, rt);
        MCT_CHECK(s == Status::MalformedFrame);

        // Padded buffer (16 bytes -- the typical post-decryption size):
        // decoder reads only the logical 9 bytes and ignores the rest.
        std::uint8_t padded[16] = {};
        std::memcpy(padded, bytes, 9);
        s = decode_keepalive_req_plaintext(const_byte_span{ padded, 16 }, rt);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(rt.sync_since, std::uint32_t{0u});
    }

    // ---- Vector 1: keepalive_alice_to_bob_sync_since_zero ----------------
    {
        std::printf("[ka]    keepalive_alice_to_bob_sync_since_zero\n");

        // Build the 9-byte plaintext from the structured fields.
        KeepAliveReqPlaintext pt;
        pt.timestamp  = 1730000100u;
        pt.req_type   = kReqTypeKeepAlive;
        pt.sync_since = 0u;

        std::uint8_t pt_buf[9];
        std::size_t  pt_len = 0;
        Status s = encode_keepalive_req_plaintext(pt, byte_span{ pt_buf, sizeof pt_buf }, &pt_len);
        MCT_CHECK(s == Status::Ok);

        // Match the JSON's plaintext_9_hex.
        Buf expected_pt = hex("e4b41d670200000000");
        MCT_CHECK_BYTES_EQ(pt_buf, pt_len, expected_pt.data, expected_pt.size);

        // Compute the §14 CRC and compare against expected_ack_crc_hex.
        std::uint8_t crc[4];
        compute_ack_crc_keepalive(
            const_byte_span{ pt_buf, pt_len }, alice_pk.data, crc);
        Buf expected_crc = hex("2613e8fa");
        MCT_CHECK_BYTES_EQ(crc, 4, expected_crc.data, 4);

        // End-to-end PAIR-ENC encrypt: feed the 9-byte plaintext into
        // composite_encrypt with the pinned alice->bob shared secret;
        // ciphertext + mac must match the JSON's pinned values.
        Buf shared = hex(
            "dc10065ba65914f0acc1a52964511ac3a72b659449140e3a82d0574f62dc423d");

        std::uint8_t ct[16];
        std::uint8_t mac[2];
        std::size_t  ct_len = 0;
        s = composite_encrypt(
            shared.data,
            const_byte_span{ pt_buf, pt_len },
            byte_span      { ct, sizeof ct },
            mac,
            &ct_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(ct_len, std::size_t{16});

        Buf expected_ct  = hex("0f8df628c846577c23d074cfeb27419e");
        Buf expected_mac = hex("9acd");
        MCT_CHECK_BYTES_EQ(ct,  ct_len, expected_ct.data,  expected_ct.size);
        MCT_CHECK_BYTES_EQ(mac, 2,      expected_mac.data, expected_mac.size);

        // Round-trip via composite_decrypt: ciphertext + mac under the
        // shared secret recovers the 9-byte plaintext (zero-padded to 16).
        std::uint8_t round_pt[16];
        std::size_t  round_pt_len = 0;
        s = composite_decrypt(
            shared.data,
            const_byte_span{ ct, ct_len },
            mac,
            byte_span      { round_pt, sizeof round_pt },
            &round_pt_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(round_pt_len, std::size_t{16});

        // The decoded 16-byte buffer's first 9 bytes are the logical
        // plaintext; bytes 9..15 are zero-pad.
        MCT_CHECK_BYTES_EQ(round_pt, 9, pt_buf, 9);
        for (std::size_t i = 9; i < 16; ++i) {
            MCT_CHECK_EQ(static_cast<int>(round_pt[i]), 0);
        }

        // And the round-tripped plaintext still produces the same CRC.
        std::uint8_t crc2[4];
        compute_ack_crc_keepalive(
            const_byte_span{ round_pt, kKeepAliveReqPlaintextSize },
            alice_pk.data, crc2);
        MCT_CHECK_BYTES_EQ(crc2, 4, expected_crc.data, 4);
    }

    // ---- Vector 2: keepalive_alice_to_bob_sync_since_ts_base -------------
    {
        std::printf("[ka]    keepalive_alice_to_bob_sync_since_ts_base\n");

        KeepAliveReqPlaintext pt;
        pt.timestamp  = 1730000100u;
        pt.req_type   = kReqTypeKeepAlive;
        pt.sync_since = 1730000000u;

        std::uint8_t pt_buf[9];
        std::size_t  pt_len = 0;
        Status s = encode_keepalive_req_plaintext(pt, byte_span{ pt_buf, sizeof pt_buf }, &pt_len);
        MCT_CHECK(s == Status::Ok);

        // sync_since = 1730000000 = 0x671db480 -> LE: 80 b4 1d 67
        Buf expected_pt = hex("e4b41d670280b41d67");
        MCT_CHECK_BYTES_EQ(pt_buf, pt_len, expected_pt.data, expected_pt.size);

        std::uint8_t crc[4];
        compute_ack_crc_keepalive(
            const_byte_span{ pt_buf, pt_len }, alice_pk.data, crc);
        Buf expected_crc = hex("ffd18f1f");
        MCT_CHECK_BYTES_EQ(crc, 4, expected_crc.data, 4);
    }

    // ---- Direct hash-input form: SHA-256(plaintext_9 || alice_pk)[0..4] --
    //
    // The JSON pins hash_input_hex; verify that compute_ack_crc_keepalive
    // produces the same first-4 of SHA-256 over that exact byte sequence.
    {
        Buf hash_input = hex(
            "e4b41d670200000000"  // 9-byte plaintext (vector 1)
            "e734ea6c2b6257de72355e472aa05a4c"
            "487e6b463c029ed306df2f01b5636b58"); // alice pubkey
        MCT_CHECK_EQ(hash_input.size, std::size_t{41});

        std::uint8_t digest[32];
        meshcore_lite::detail::current_backend()->sha256(
            hash_input.data, hash_input.size, digest);

        // First 4 bytes of digest must equal vector 1's expected CRC.
        Buf expected = hex("2613e8fa");
        MCT_CHECK_BYTES_EQ(digest, 4, expected.data, 4);
    }

    // ---- Round 4 §11.6 5-byte ACK form (room-server KEEP_ALIVE response) -
    //
    // The Round-4 finding: room-server KEEP_ALIVE responses extend the
    // 4-byte ACK payload by appending a 1-byte unsynced_count.  Receivers
    // distinguish by payload_len; the dedup key is still the first 4
    // bytes (the CRC).
    //
    // Vectors from meshcore_lite_keepalive_vectors.json v1.1:
    //   ack_payload "2613e8fa07"   unsynced=7
    //   ack_payload "2613e8fa00"   unsynced=0
    //   ack_payload "2613e8faff"   unsynced=255 (saturated)
    {
        using meshcore_lite::AckDecoded;
        using meshcore_lite::build_ack_payload;
        using meshcore_lite::build_keepalive_ack_payload;
        using meshcore_lite::decode_ack_lenient;
        using meshcore_lite::kAckCrcSize;
        using meshcore_lite::kAckPayloadMaxBytes;

        // ---- decode_ack_lenient on 4-byte standard ACK ---------------------
        {
            std::uint8_t bytes[4] = { 0x26, 0x13, 0xe8, 0xfa };
            AckDecoded a;
            Status s = decode_ack_lenient(const_byte_span{ bytes, 4 }, a);
            MCT_CHECK(s == Status::Ok);
            MCT_CHECK(!a.has_unsynced_count);
            MCT_CHECK_EQ(static_cast<int>(a.crc[0]), 0x26);
            MCT_CHECK_EQ(static_cast<int>(a.crc[3]), 0xfa);
            MCT_CHECK_EQ(static_cast<int>(a.unsynced_count), 0);
        }

        // ---- decode_ack_lenient on 5-byte room-server forms ---------------
        struct FiveByte {
            const char*  label;
            const char*  payload_hex;
            std::uint8_t expected_unsynced;
        };
        constexpr FiveByte k5b[] = {
            { "unsynced=7",      "2613e8fa07", 0x07 },
            { "unsynced=0",      "2613e8fa00", 0x00 },
            { "unsynced=0xFF",   "2613e8faff", 0xFF },
        };
        for (const auto& v : k5b) {
            std::printf("[ka]    5-byte ACK %s\n", v.label);
            Buf p = hex(v.payload_hex);
            MCT_CHECK_EQ(p.size, std::size_t{5});

            AckDecoded a;
            Status s = decode_ack_lenient(const_byte_span{ p.data, p.size }, a);
            MCT_CHECK(s == Status::Ok);
            MCT_CHECK(a.has_unsynced_count);
            // CRC is first 4 bytes regardless of form -- same value for
            // all three 5-byte vectors, since they share inputs.
            Buf exp_crc = hex("2613e8fa");
            MCT_CHECK_BYTES_EQ(a.crc, 4, exp_crc.data, 4);
            MCT_CHECK_EQ(static_cast<int>(a.unsynced_count),
                         static_cast<int>(v.expected_unsynced));
        }

        // ---- decode_ack_lenient rejects malformed lengths -----------------
        {
            std::uint8_t bad3[3] = { 0x26, 0x13, 0xe8 };
            std::uint8_t bad6[6] = { 0x26, 0x13, 0xe8, 0xfa, 0x07, 0x00 };
            AckDecoded a;
            MCT_CHECK(decode_ack_lenient(const_byte_span{ bad3, 3 }, a)
                      == Status::MalformedFrame);
            MCT_CHECK(decode_ack_lenient(const_byte_span{ bad6, 6 }, a)
                      == Status::MalformedFrame);
            MCT_CHECK(decode_ack_lenient(const_byte_span{ bad6, 0 }, a)
                      == Status::MalformedFrame);
        }

        // ---- build_ack_payload (4-byte) round-trip ------------------------
        {
            Buf crc = hex("2613e8fa");
            std::uint8_t out_buf[8];
            std::size_t  out_len = 0;
            Status s = build_ack_payload(crc.data,
                                          byte_span{ out_buf, sizeof out_buf },
                                          &out_len);
            MCT_CHECK(s == Status::Ok);
            MCT_CHECK_EQ(out_len, std::size_t{4});
            MCT_CHECK_BYTES_EQ(out_buf, out_len, crc.data, 4);
        }

        // ---- build_keepalive_ack_payload round-trip -----------------------
        for (const auto& v : k5b) {
            Buf crc = hex("2613e8fa");
            std::uint8_t out_buf[8];
            std::size_t  out_len = 0;
            Status s = build_keepalive_ack_payload(
                crc.data, v.expected_unsynced,
                byte_span{ out_buf, sizeof out_buf }, &out_len);
            MCT_CHECK(s == Status::Ok);
            MCT_CHECK_EQ(out_len, kAckPayloadMaxBytes);

            Buf expected = hex(v.payload_hex);
            MCT_CHECK_BYTES_EQ(out_buf, out_len, expected.data, expected.size);
        }

        // ---- buffer-too-small cases ---------------------------------------
        {
            Buf crc = hex("2613e8fa");
            std::uint8_t small3[3];
            std::uint8_t small4[4];
            std::size_t  out_len;
            MCT_CHECK(build_ack_payload(crc.data,
                                        byte_span{ small3, 3 }, &out_len)
                      == Status::BufferTooSmall);
            // 4 bytes is sufficient for build_ack_payload, but NOT for
            // build_keepalive_ack_payload (which needs 5).
            MCT_CHECK(build_ack_payload(crc.data,
                                        byte_span{ small4, 4 }, &out_len)
                      == Status::Ok);
            MCT_CHECK(build_keepalive_ack_payload(crc.data, 0,
                                                   byte_span{ small4, 4 }, &out_len)
                      == Status::BufferTooSmall);
        }
    }

    // ---- Round 4: full 5-byte ACK frame on the wire ----------------------
    //
    // Vector 3 in the v1.1 keepalive pack pins the entire on-air ACK
    // packet (header + path-length + path + 5-byte payload) plus its
    // packet hash.  Drives the §6 envelope decoder + the §11.6
    // length-aware ACK decoder + §7 packet hash for dedup.
    {
        std::printf("[ka]    full 5-byte ACK frame (relay-routed)\n");
        Buf raw = hex("0e0268e72613e8fa07");
        MCT_CHECK_EQ(raw.size, std::size_t{9});

        meshcore_lite::Frame f;
        Status s = meshcore_lite::decode_frame(
            const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type),
                     static_cast<int>(meshcore_lite::PayloadType::Ack));
        // Direct-routed, path = relay (0x68) -> alice (0xe7).
        MCT_CHECK_EQ(static_cast<int>(f.path_length_byte), 0x02);
        MCT_CHECK_EQ(f.path.size, std::size_t{2});
        MCT_CHECK_EQ(static_cast<int>(f.path.data[0]), 0x68);
        MCT_CHECK_EQ(static_cast<int>(f.path.data[1]), 0xe7);
        // Payload is exactly the 5-byte ACK form.
        MCT_CHECK_EQ(f.payload.size, std::size_t{5});

        meshcore_lite::AckDecoded a;
        s = meshcore_lite::decode_ack_lenient(f.payload, a);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK(a.has_unsynced_count);
        MCT_CHECK_EQ(static_cast<int>(a.unsynced_count), 7);
        Buf expected_crc = hex("2613e8fa");
        MCT_CHECK_BYTES_EQ(a.crc, 4, expected_crc.data, 4);

        // §7 packet hash matches the JSON's pinned value.
        std::uint8_t pkt_hash[8];
        meshcore_lite::packet_hash(f, pkt_hash);
        Buf expected_hash = hex("ea74398f4448389e");
        MCT_CHECK_BYTES_EQ(pkt_hash, 8, expected_hash.data, 8);

        // Re-encode the frame; bytes must match raw input.
        std::uint8_t out_frame[16];
        std::size_t  out_len = 0;
        s = meshcore_lite::encode_frame(f, byte_span{ out_frame, sizeof out_frame }, &out_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_BYTES_EQ(out_frame, out_len, raw.data, raw.size);
    }

    return mctest::report();
}
