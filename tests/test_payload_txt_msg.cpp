// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_txt_msg.cpp
//
// Stage 6: §11.1 PAIR-ENC envelope, §11.5 TXT_MSG plaintext, §14
// ACK-CRC formulas, §11.6 ACK payload codec.
//
// Drives the synthetic-vector TXT_MSG and ACK frames end to end:
//
//   * Decode the §6 envelope.
//   * Decode the PAIR-ENC envelope (dest/src hash, mac, ciphertext).
//   * Decrypt via composite_decrypt + the JSON's pinned shared_secret.
//   * Parse the recovered TXT_MSG plaintext and compare against the
//     ground-truth fields.
//   * Re-encode the plaintext and re-encrypt; the wire payload must
//     match byte-for-byte.
//   * Compute the §14 ACK CRC and compare against expected_ack_crc_hex.
//   * For the two ACK frames, decode/encode the 4-byte payload.
//
// Encryption + decryption ride on the §3 composite, which only needs
// SHA-256 / HMAC / AES (no Ed25519); test runs unconditionally on
// OPENSSL and MBEDTLS.  Skipped on NULL since SHA / HMAC / AES would
// panic.

#include "test_main.h"
#include "meshcore/meshcore.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using meshcore_lite::Ack;
using meshcore_lite::byte_span;
using meshcore_lite::compute_ack_crc_txt_plain;
using meshcore_lite::const_byte_span;
using meshcore_lite::decode_ack;
using meshcore_lite::decode_frame;
using meshcore_lite::decode_pair_enc_envelope;
using meshcore_lite::decode_txt_msg_plaintext;
using meshcore_lite::encode_ack;
using meshcore_lite::encode_pair_enc_envelope;
using meshcore_lite::encode_txt_msg_plaintext;
using meshcore_lite::Frame;
using meshcore_lite::pack_txt_flags;
using meshcore_lite::PairEncEnvelope;
using meshcore_lite::PayloadType;
using meshcore_lite::Status;
using meshcore_lite::TxtMsgPlaintext;
using meshcore_lite::TxtType;
using meshcore_lite::composite_decrypt;
using meshcore_lite::composite_encrypt;

struct Buf { std::uint8_t data[256]; std::size_t size = 0; };

Buf hex(const char* h) {
    Buf b;
    const std::size_t hlen = std::strlen(h);
    if (hlen > 2 * sizeof b.data) {
        std::fprintf(stderr, "hex too long\n"); std::abort();
    }
    Status s = meshcore_lite::hex_decode(
        const_byte_span{ reinterpret_cast<const std::uint8_t*>(h), hlen },
        byte_span      { b.data, sizeof b.data }, &b.size);
    if (s != Status::Ok) { std::fprintf(stderr, "hex_decode fail: %s\n", h); std::abort(); }
    return b;
}

}  // namespace

int main() {
    // ---- TXT flags helpers --------------------------------------------------
    {
        // type=0 (PLAIN), attempt=0 -> 0x00
        MCT_CHECK_EQ(static_cast<int>(pack_txt_flags(0, 0)), 0x00);
        // type=2 (SIGNED_PLAIN), attempt=1 -> (2 << 2) | 1 = 0x09
        MCT_CHECK_EQ(static_cast<int>(pack_txt_flags(2, 1)), 0x09);
        // type=1 (CLI_DATA), attempt=3 -> (1 << 2) | 3 = 0x07
        MCT_CHECK_EQ(static_cast<int>(pack_txt_flags(1, 3)), 0x07);
    }

    // ---- ACK 4-byte codec ---------------------------------------------------
    {
        // ack_flood vector: 0x49f6cf60
        std::uint8_t bytes[4] = { 0x49, 0xf6, 0xcf, 0x60 };
        Ack ack;
        Status s = decode_ack(const_byte_span{ bytes, 4 }, ack);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(ack.crc[0]), 0x49);
        MCT_CHECK_EQ(static_cast<int>(ack.crc[3]), 0x60);

        std::uint8_t out[8];
        std::size_t out_len = 0;
        s = encode_ack(ack, byte_span{ out, sizeof out }, &out_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(out_len, std::size_t{4});
        MCT_CHECK_BYTES_EQ(out, 4, bytes, 4);

        // Wrong size -> MalformedFrame
        s = decode_ack(const_byte_span{ bytes, 3 }, ack);
        MCT_CHECK(s == Status::MalformedFrame);
        s = decode_ack(const_byte_span{ bytes, 5 }, ack);
        MCT_CHECK(s == Status::MalformedFrame);
    }

    // ---- ACK envelope round-trip via the §6 frame ---------------------------
    {
        // ack_flood: route_type=1, payload_type=3, plb=0x00, payload=0x49f6cf60
        const char* raw_hex = "0d0049f6cf60";
        Buf raw = hex(raw_hex);
        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type),
                     static_cast<int>(PayloadType::Ack));
        Ack ack;
        s = decode_ack(f.payload, ack);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(ack.crc[0]), 0x49);

        // ack_direct_via_relay_to_alice: route=2, plb=0x02, path=68e7
        const char* raw_hex_direct = "0e0268e749f6cf60";
        Buf raw_d = hex(raw_hex_direct);
        s = decode_frame(const_byte_span{ raw_d.data, raw_d.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.path.size), 2);
        // Path bytes = 0x68 (relay first byte), 0xe7 (alice first byte).
        MCT_CHECK_EQ(static_cast<int>(f.path.data[0]), 0x68);
        MCT_CHECK_EQ(static_cast<int>(f.path.data[1]), 0xe7);
        s = decode_ack(f.payload, ack);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(ack.crc[0]), 0x49);
    }

    // ---- TXT_MSG plaintext round-trip (no encryption, just bytes) ----------
    //
    // Build a TXT_MSG plaintext for "Hello, Bob!" with timestamp
    // 1730000100, txt_type=PLAIN, attempt=0; encode_txt_msg_plaintext
    // writes a 5-byte header + 11-byte text + 1-byte NULL = 17 bytes.
    {
        TxtMsgPlaintext pt;
        pt.timestamp = 1730000100u;
        pt.txt_type  = static_cast<std::uint8_t>(TxtType::Plain);
        pt.attempt   = 0;
        const char* msg = "Hello, Bob!";
        pt.body = const_byte_span{
            reinterpret_cast<const std::uint8_t*>(msg), std::strlen(msg) };

        std::uint8_t out[64];
        std::size_t  out_len = 0;
        Status s = encode_txt_msg_plaintext(pt, byte_span{ out, sizeof out }, &out_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(out_len, std::size_t{17});

        // Round-trip: simulate the §3 composite's zero-pad to 32 bytes.
        std::uint8_t padded[32] = {};
        std::memcpy(padded, out, out_len);

        TxtMsgPlaintext rt;
        s = decode_txt_msg_plaintext(const_byte_span{ padded, 32 }, rt);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(rt.timestamp, std::uint32_t{1730000100u});
        MCT_CHECK_EQ(static_cast<int>(rt.txt_type), 0);
        MCT_CHECK_EQ(static_cast<int>(rt.attempt), 0);
        MCT_CHECK(!rt.extended_attempt);
        MCT_CHECK_EQ(rt.body.size, std::size_t{11});
        MCT_CHECK_BYTES_EQ(rt.body.data, rt.body.size,
                           reinterpret_cast<const std::uint8_t*>(msg), 11);
    }

    // ---- Extended-attempt round-trip ---------------------------------------
    {
        TxtMsgPlaintext pt;
        pt.timestamp = 1730000100u;
        pt.txt_type  = static_cast<std::uint8_t>(TxtType::Plain);
        pt.attempt   = 5;
        pt.extended_attempt = true;
        const char* msg = "Hello";
        pt.body = const_byte_span{
            reinterpret_cast<const std::uint8_t*>(msg), 5 };

        std::uint8_t out[64];
        std::size_t  out_len = 0;
        Status s = encode_txt_msg_plaintext(pt, byte_span{ out, sizeof out }, &out_len);
        MCT_CHECK(s == Status::Ok);
        // 5 (header) + 5 (body) + 1 (NULL) + 1 (extended) = 12 bytes
        MCT_CHECK_EQ(out_len, std::size_t{12});
        // Inline attempt bits in flags byte must be zero.
        MCT_CHECK_EQ(static_cast<int>(out[4]), 0x00);
        // Extended byte at offset 11.
        MCT_CHECK_EQ(static_cast<int>(out[11]), 0x05);

        // Round-trip through padded 16-byte plaintext.
        std::uint8_t padded[16] = {};
        std::memcpy(padded, out, out_len);
        TxtMsgPlaintext rt;
        s = decode_txt_msg_plaintext(const_byte_span{ padded, 16 }, rt);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK(rt.extended_attempt);
        MCT_CHECK_EQ(static_cast<int>(rt.attempt), 0x05);
        MCT_CHECK_EQ(rt.body.size, std::size_t{5});
        MCT_CHECK_BYTES_EQ(rt.body.data, 5,
                           reinterpret_cast<const std::uint8_t*>(msg), 5);
    }

    // ---- Synthetic TXT_MSG vectors: full decrypt + parse + CRC -------------
    //
    // shared_secret is the X25519 ECDH between alice (seed 0xAA*32)
    // and bob (seed 0xBB*32), pinned in the JSON.  The §3 composite
    // works regardless of how the secret was derived, so the test
    // doesn't actually need to call the Ed25519/X25519 backend.

    constexpr const char* kAliceBobSharedSecret =
        "dc10065ba65914f0acc1a52964511ac3a72b659449140e3a82d0574f62dc423d";

    // Alice's 32-byte pubkey (e7…) — used in the PLAIN ACK CRC formula
    // as `sender_pubkey`.
    constexpr const char* kAlicePubkeyHex =
        "e734ea6c2b6257de72355e472aa05a4c487e6b463c029ed306df2f01b5636b58";

    struct TxtMsgFixture {
        const char*  label;
        const char*  raw_frame_hex;
        const char*  text;
        bool         extended_attempt;
        std::uint8_t attempt_value;
        const char*  expected_ack_crc_hex;
    };
    constexpr TxtMsgFixture kFixtures[] = {
        { "txt_msg_flood_alice_to_bob_short",
          "09007de7e936a70016b5dc91309091fb09f5c8f8ef5d0f13fa57afa0d62a4ff388d3814496c1",
          "Hello, Bob!", false, 0, "d94d80a1" },
        { "txt_msg_flood_block_aligned_plaintext",
          "09007de754c0041247a3c29bad00517243e38f078ac4",
          "0123456789", false, 0, "0bdabe65" },
        { "txt_msg_flood_long_multiblock",
          "09007de76bf4e1db29823ba03c4d2147954c137f6241737618b88807b88840733dcde3c5ddc3391f0e79fde96dfff1783c9ce5b70d40658ddf5193a0e3bbe1ad4bef3f04b154003e3da4d40cc16909391a75d77a3e2b",
          "This is a longer message that crosses multiple AES blocks for testing",
          false, 0, "b1c3b930" },
        { "txt_msg_flood_extended_attempt_5",
          "09007de7aa4e0c12d99cdb7c79c26eca516cc7946fd3",
          "Hello", true, 5, "65b6f51e" },
        { "txt_msg_direct_alice_to_bob_via_relay",
          "0a02687d7de7d27767d9b60d1460da1083108c7c28ebb175",
          "Direct hi", false, 0, "b25a6b73" },
    };

    Buf shared_buf  = hex(kAliceBobSharedSecret);
    MCT_CHECK_EQ(shared_buf.size, std::size_t{32});
    Buf alice_pk    = hex(kAlicePubkeyHex);
    MCT_CHECK_EQ(alice_pk.size, std::size_t{32});

    for (const TxtMsgFixture& fx : kFixtures) {
        std::printf("[txt]   %s\n", fx.label);
        Buf raw = hex(fx.raw_frame_hex);

        // --- decode envelope ---
        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type),
                     static_cast<int>(PayloadType::TxtMsg));

        // --- decode PAIR-ENC envelope ---
        PairEncEnvelope env;
        s = decode_pair_enc_envelope(f.payload, env);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(env.dest_hash), 0x7d);   // bob
        MCT_CHECK_EQ(static_cast<int>(env.src_hash),  0xe7);   // alice

        // --- decrypt ciphertext via composite_decrypt + pinned secret ---
        std::uint8_t padded_pt[256];
        std::size_t  padded_pt_len = 0;
        s = composite_decrypt(
            shared_buf.data,
            env.ciphertext,
            env.mac,
            byte_span{ padded_pt, sizeof padded_pt },
            &padded_pt_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(padded_pt_len, env.ciphertext.size);

        // --- parse plaintext ---
        TxtMsgPlaintext pt;
        s = decode_txt_msg_plaintext(
            const_byte_span{ padded_pt, padded_pt_len }, pt);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(pt.timestamp, std::uint32_t{1730000100u});
        MCT_CHECK_EQ(static_cast<int>(pt.txt_type), 0);
        MCT_CHECK_EQ(pt.extended_attempt, fx.extended_attempt);
        MCT_CHECK_EQ(static_cast<int>(pt.attempt),
                     static_cast<int>(fx.attempt_value));
        MCT_CHECK_EQ(pt.body.size, std::strlen(fx.text));
        MCT_CHECK_BYTES_EQ(pt.body.data, pt.body.size,
                           reinterpret_cast<const std::uint8_t*>(fx.text),
                           std::strlen(fx.text));

        // --- §14 ACK CRC ---
        const std::uint8_t flags = pack_txt_flags(
            pt.txt_type,
            pt.extended_attempt ? 0u : pt.attempt);
        std::uint8_t crc[4];
        compute_ack_crc_txt_plain(pt.timestamp, flags, pt.body, alice_pk.data, crc);
        Buf expected_crc = hex(fx.expected_ack_crc_hex);
        MCT_CHECK_EQ(expected_crc.size, std::size_t{4});
        MCT_CHECK_BYTES_EQ(crc, 4, expected_crc.data, 4);

        // --- re-encode plaintext, re-encrypt, must match wire bytes ---
        std::uint8_t pt_buf[256];
        std::size_t  pt_len = 0;
        s = encode_txt_msg_plaintext(pt, byte_span{ pt_buf, sizeof pt_buf }, &pt_len);
        MCT_CHECK(s == Status::Ok);

        std::uint8_t ct_buf[256];
        std::uint8_t mac_buf[2] = {};
        std::size_t  ct_len = 0;
        s = composite_encrypt(
            shared_buf.data,
            const_byte_span{ pt_buf, pt_len },
            byte_span      { ct_buf, sizeof ct_buf },
            mac_buf,
            &ct_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(ct_len, env.ciphertext.size);
        MCT_CHECK_BYTES_EQ(ct_buf, ct_len, env.ciphertext.data, env.ciphertext.size);
        MCT_CHECK_BYTES_EQ(mac_buf, 2, env.mac, 2);

        // --- re-encode the full PAIR-ENC envelope ---
        PairEncEnvelope re;
        re.dest_hash = env.dest_hash;
        re.src_hash  = env.src_hash;
        re.mac[0] = mac_buf[0];
        re.mac[1] = mac_buf[1];
        re.ciphertext = const_byte_span{ ct_buf, ct_len };

        std::uint8_t out_payload[256];
        std::size_t  out_payload_len = 0;
        s = encode_pair_enc_envelope(re,
                                     byte_span{ out_payload, sizeof out_payload },
                                     &out_payload_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_BYTES_EQ(out_payload, out_payload_len,
                           f.payload.data, f.payload.size);
    }

    return mctest::report();
}
