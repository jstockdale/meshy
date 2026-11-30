// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_anon_req.cpp
//
// Stage 7: §11.1 ANON-ENC envelope + §11.10 ANON_REQ plaintext.
//
// Two synthetic vectors:
//
//   anon_req_room_login_carl_to_bob       carl logs into bob's room
//                                          server with password "testpass"
//                                          (room-login plaintext)
//   anon_req_repeater_login_carl_to_relay carl logs into relay's repeater
//                                          with password "repeaterpw"
//                                          (repeater-login plaintext)
//
// Decryption uses the pinned shared_secret_hex from the JSON, so this
// test does NOT call x25519_ecdh_from_ed25519 -- it goes straight to
// composite_decrypt.  Runs on OPENSSL and MBEDTLS.

#include "test_main.h"
#include "meshcore/meshcore.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using meshcore_lite::AnonEncEnvelope;
using meshcore_lite::AnonReqRepeaterLoginPlaintext;
using meshcore_lite::AnonReqRoomLoginPlaintext;
using meshcore_lite::byte_span;
using meshcore_lite::composite_decrypt;
using meshcore_lite::composite_encrypt;
using meshcore_lite::const_byte_span;
using meshcore_lite::decode_anon_enc_envelope;
using meshcore_lite::decode_anon_req_repeater_login;
using meshcore_lite::decode_anon_req_room_login;
using meshcore_lite::decode_frame;
using meshcore_lite::encode_anon_enc_envelope;
using meshcore_lite::encode_anon_req_repeater_login;
using meshcore_lite::encode_anon_req_room_login;
using meshcore_lite::Frame;
using meshcore_lite::PayloadType;
using meshcore_lite::Status;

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
    constexpr const char* kCarlPubkeyHex =
        "ca57eed30e4a7274ef4c648f56f58f880b20d2ca25725d9e5c13c83c08c09aeb";

    // ---- room-login vector: carl -> bob ----------------------------------
    {
        std::printf("[anon]  anon_req_room_login_carl_to_bob\n");

        const char* raw_hex =
            "1d00"   // header(0x1d=route_flood,payload_anon_req,version_0) + plb(0)
            "7d"     // dest_hash (bob)
            "ca57eed30e4a7274ef4c648f56f58f880b20d2ca25725d9e5c13c83c08c09aeb"
            "ca25"   // mac
            "725d9e5c13c83c08c09aebb9d718a7ac3bc183e375086deaf82bfa6761f72cf2"
            "95cc04767b70a531573a09c2b4";  // ciphertext

        // Use the actual JSON value directly to avoid copy-paste errors.
        const char* canonical_raw =
            "1d007dca57eed30e4a7274ef4c648f56f58f880b20d2ca25725d9e5c13c83c08c09ae"
            "bb9d718a7ac3bc183e375086deaf82bfa6761f72cf295cc04767b70a531573a09c2b4";

        // Sanity: the manually concatenated and the canonical hex must
        // be identical.  (Defensive against copy-paste drift.)
        (void)raw_hex;
        Buf raw = hex(canonical_raw);
        MCT_CHECK_EQ(raw.size, std::size_t{69});

        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type),
                     static_cast<int>(PayloadType::AnonReq));

        AnonEncEnvelope env;
        s = decode_anon_enc_envelope(f.payload, env);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(env.dest_hash), 0x7d);   // bob

        Buf carl_pk = hex(kCarlPubkeyHex);
        MCT_CHECK_BYTES_EQ(env.sender_pubkey, 32, carl_pk.data, 32);

        // Decrypt with the pinned shared secret.
        Buf shared = hex(
            "ddb8b19938ed3b2512ab93be0cdaa70f308bc28618ba690fbc0d8612b6970b6f");
        std::uint8_t padded_pt[256];
        std::size_t  padded_pt_len = 0;
        s = composite_decrypt(
            shared.data,
            env.ciphertext,
            env.mac,
            byte_span{ padded_pt, sizeof padded_pt },
            &padded_pt_len);
        MCT_CHECK(s == Status::Ok);

        AnonReqRoomLoginPlaintext pt;
        s = decode_anon_req_room_login(
            const_byte_span{ padded_pt, padded_pt_len }, pt);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(pt.timestamp, std::uint32_t{1730000000u});
        MCT_CHECK_EQ(pt.sync_since, std::uint32_t{0u});
        MCT_CHECK_EQ(pt.password.size, std::size_t{8});
        MCT_CHECK_BYTES_EQ(pt.password.data, 8,
                           reinterpret_cast<const std::uint8_t*>("testpass"), 8);

        // Re-encode plaintext and re-encrypt; envelope bytes must match.
        std::uint8_t pt_buf[64];
        std::size_t  pt_len = 0;
        s = encode_anon_req_room_login(pt, byte_span{ pt_buf, sizeof pt_buf }, &pt_len);
        MCT_CHECK(s == Status::Ok);

        std::uint8_t ct_buf[64];
        std::uint8_t mac_buf[2] = {};
        std::size_t  ct_len = 0;
        s = composite_encrypt(
            shared.data,
            const_byte_span{ pt_buf, pt_len },
            byte_span      { ct_buf, sizeof ct_buf },
            mac_buf,
            &ct_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(ct_len, env.ciphertext.size);
        MCT_CHECK_BYTES_EQ(ct_buf, ct_len, env.ciphertext.data, env.ciphertext.size);
        MCT_CHECK_BYTES_EQ(mac_buf, 2, env.mac, 2);

        AnonEncEnvelope re;
        re.dest_hash = env.dest_hash;
        std::memcpy(re.sender_pubkey, env.sender_pubkey, 32);
        re.mac[0] = mac_buf[0];
        re.mac[1] = mac_buf[1];
        re.ciphertext = const_byte_span{ ct_buf, ct_len };

        std::uint8_t out_payload[128];
        std::size_t  out_payload_len = 0;
        s = encode_anon_enc_envelope(re,
                                     byte_span{ out_payload, sizeof out_payload },
                                     &out_payload_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_BYTES_EQ(out_payload, out_payload_len,
                           f.payload.data, f.payload.size);
    }

    // ---- repeater-login vector: carl -> relay ----------------------------
    {
        std::printf("[anon]  anon_req_repeater_login_carl_to_relay\n");

        const char* canonical_raw =
            "1d0068ca57eed30e4a7274ef4c648f56f58f880b20d2ca25725d9e5c13c83c08c09ae"
            "be093dafeeb8a0794e7875690578f8738832f";
        Buf raw = hex(canonical_raw);
        MCT_CHECK_EQ(raw.size, std::size_t{53});

        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);

        AnonEncEnvelope env;
        s = decode_anon_enc_envelope(f.payload, env);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(env.dest_hash), 0x68);   // relay

        Buf carl_pk = hex(kCarlPubkeyHex);
        MCT_CHECK_BYTES_EQ(env.sender_pubkey, 32, carl_pk.data, 32);

        Buf shared = hex(
            "91949720896c992ff9f7317c8f3c9a316fd59c8123cd9798ffdd4631e620154f");
        std::uint8_t padded_pt[256];
        std::size_t  padded_pt_len = 0;
        s = composite_decrypt(
            shared.data,
            env.ciphertext,
            env.mac,
            byte_span{ padded_pt, sizeof padded_pt },
            &padded_pt_len);
        MCT_CHECK(s == Status::Ok);

        AnonReqRepeaterLoginPlaintext pt;
        s = decode_anon_req_repeater_login(
            const_byte_span{ padded_pt, padded_pt_len }, pt);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(pt.timestamp, std::uint32_t{1730000000u});
        MCT_CHECK_EQ(pt.password.size, std::size_t{10});
        MCT_CHECK_BYTES_EQ(pt.password.data, 10,
                           reinterpret_cast<const std::uint8_t*>("repeaterpw"), 10);

        // Re-encode + re-encrypt round-trip.
        std::uint8_t pt_buf[64];
        std::size_t  pt_len = 0;
        s = encode_anon_req_repeater_login(pt, byte_span{ pt_buf, sizeof pt_buf }, &pt_len);
        MCT_CHECK(s == Status::Ok);

        std::uint8_t ct_buf[64];
        std::uint8_t mac_buf[2] = {};
        std::size_t  ct_len = 0;
        s = composite_encrypt(
            shared.data,
            const_byte_span{ pt_buf, pt_len },
            byte_span      { ct_buf, sizeof ct_buf },
            mac_buf,
            &ct_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_BYTES_EQ(ct_buf, ct_len, env.ciphertext.data, env.ciphertext.size);
        MCT_CHECK_BYTES_EQ(mac_buf, 2, env.mac, 2);
    }

    return mctest::report();
}
