// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_anon_req.cpp
//
// §11.1 ANON-ENC envelope + §11.10 ANON_REQ plaintext.
//
// Drives both synthetic-pack ANON_REQ frames (room-server login and
// repeater login) from payload_vectors.inc (generated from the JSON; no
// hex typed here): frame ground truth, dest_hash, the sender's long-term
// public key in the clear, decryption with the pinned secret and from the
// recipient's seed, every plaintext field, and re-encode plus re-encrypt
// (with the pinned secret and one-shot from the sender's seed) to the
// exact on-air payload.
//
// Then the three sub-type requests of §11.10.1 (specification v1.2): an
// ANON_REQ to a repeater whose byte after the timestamp is 0x01..0x1F is
// not a login.  The library has no decoder for them yet, so the layout
// the pack states is checked on the decrypted bytes here, and what the
// login decoder makes of such a request today is pinned so that a change
// is noticed.
//
// Then the size limits (an ANON-ENC payload carries at most 144
// ciphertext bytes) and the plaintext codecs' rejections, with hand-built
// micro-vectors.
//
// Needs SHA-256 / HMAC / AES / X25519; not built under NULL.

#include "test_main.h"
#include "vector_util.h"
#include "meshy/meshcore/meshcore.h"
#include "payload_vectors.inc"

#include <cstdio>
#include <cstring>

int main() {
    using namespace meshy::meshcore;
    using vu::Buf;
    using vu::hex;
    using vu::u8;

    MCT_CHECK_EQ(payload_vectors::kAnonVecs_count, std::size_t{2});
    std::size_t room_seen = 0, repeater_seen = 0;
    for (std::size_t i = 0; i < payload_vectors::kAnonVecs_count; ++i) {
        const auto& v = payload_vectors::kAnonVecs[i];
        std::printf("[anon]  %s\n", v.frame.label);
        const Buf raw    = hex(v.frame.raw_frame_hex);
        const Buf secret = hex(v.shared_secret_hex);
        const auto& snd  = payload_vectors::kIdentities[v.sender];
        const auto& rcp  = payload_vectors::kIdentities[v.recipient];
        const Buf snd_pk = hex(snd.pubkey_hex), snd_seed = hex(snd.seed_hex);
        const Buf rcp_pk = hex(rcp.pubkey_hex), rcp_seed = hex(rcp.seed_hex);
        const Buf json_sender_pk = hex(v.sender_pubkey_hex);

        Frame f;
        MCT_CHECK_STATUS(decode_frame(raw.span(), f), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type), static_cast<int>(PayloadType::AnonReq));
        vu::check_frame(v.frame, raw, f, /*with_crypto=*/true);

        AnonEncEnvelope env;
        MCT_CHECK_STATUS(decode_anon_enc_envelope(f.payload, env), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(env.dest_hash), v.dest_hash);
        MCT_CHECK_EQ(static_cast<int>(rcp_pk.data[0]), v.dest_hash);
        MCT_CHECK_BYTES_EQ(env.sender_pubkey, 32, json_sender_pk.data, json_sender_pk.size);
        MCT_CHECK_BYTES_EQ(env.sender_pubkey, 32, snd_pk.data, snd_pk.size);

        std::uint8_t padded[256];
        std::size_t  padded_len = 0;
        MCT_CHECK_STATUS(composite_decrypt(secret.data, env.ciphertext, env.mac,
                                           byte_span{ padded, sizeof padded }, &padded_len),
                         Status::Ok);
        std::uint8_t from_seed[256];
        std::size_t  from_seed_len = 0;
        MCT_CHECK_STATUS(anon_enc_decrypt(rcp_seed.data, f.payload,
                                          byte_span{ from_seed, sizeof from_seed }, &from_seed_len),
                         Status::Ok);
        MCT_CHECK_BYTES_EQ(from_seed, from_seed_len, padded, padded_len);

        std::uint8_t pt_buf[256];
        std::size_t  pt_len = 0;
        const std::size_t pwlen = std::strlen(v.password);
        if (v.is_room_login) {
            ++room_seen;
            AnonReqRoomLoginPlaintext pt;
            MCT_CHECK_STATUS(decode_anon_req_room_login(const_byte_span{ padded, padded_len }, pt),
                             Status::Ok);
            MCT_CHECK_EQ(pt.timestamp,  v.timestamp);
            MCT_CHECK_EQ(pt.sync_since, v.sync_since);
            MCT_CHECK_EQ(pt.password.size, pwlen);
            MCT_CHECK_BYTES_EQ(pt.password.data, pt.password.size, u8(v.password), pwlen);
            MCT_CHECK_STATUS(encode_anon_req_room_login(pt, byte_span{ pt_buf, sizeof pt_buf }, &pt_len),
                             Status::Ok);
        } else {
            ++repeater_seen;
            AnonReqRepeaterLoginPlaintext pt;
            MCT_CHECK_STATUS(decode_anon_req_repeater_login(const_byte_span{ padded, padded_len }, pt),
                             Status::Ok);
            MCT_CHECK_EQ(pt.timestamp, v.timestamp);
            MCT_CHECK_EQ(pt.password.size, pwlen);
            MCT_CHECK_BYTES_EQ(pt.password.data, pt.password.size, u8(v.password), pwlen);
            MCT_CHECK_STATUS(encode_anon_req_repeater_login(pt, byte_span{ pt_buf, sizeof pt_buf }, &pt_len),
                             Status::Ok);
        }
        MCT_CHECK_BYTES_EQ(pt_buf, pt_len, padded, pt_len);
        for (std::size_t k = pt_len; k < padded_len; ++k) MCT_CHECK_EQ(static_cast<int>(padded[k]), 0);

        // Re-encrypt with the pinned secret, through the envelope encoder.
        std::uint8_t ct[256], mac[2];
        std::size_t  ct_len = 0;
        MCT_CHECK_STATUS(composite_encrypt(secret.data, const_byte_span{ pt_buf, pt_len },
                                           byte_span{ ct, sizeof ct }, mac, &ct_len), Status::Ok);
        AnonEncEnvelope re;
        re.dest_hash = env.dest_hash;
        std::memcpy(re.sender_pubkey, env.sender_pubkey, 32);
        re.mac[0] = mac[0];
        re.mac[1] = mac[1];
        re.ciphertext = const_byte_span{ ct, ct_len };
        std::uint8_t wire[256];
        std::size_t  wire_len = 0;
        MCT_CHECK_STATUS(encode_anon_enc_envelope(re, byte_span{ wire, sizeof wire }, &wire_len),
                         Status::Ok);
        MCT_CHECK_BYTES_EQ(wire, wire_len, f.payload.data, f.payload.size);

        // And one-shot from the sender's seed.
        MCT_CHECK_STATUS(anon_enc_encrypt(snd_seed.data, snd_pk.data, rcp_pk.data, rcp_pk.data[0],
                                          const_byte_span{ pt_buf, pt_len },
                                          byte_span{ wire, sizeof wire }, &wire_len), Status::Ok);
        MCT_CHECK_BYTES_EQ(wire, wire_len, f.payload.data, f.payload.size);
    }
    MCT_CHECK_EQ(room_seen, std::size_t{1});
    MCT_CHECK_EQ(repeater_seen, std::size_t{1});

    // ---- §11.10.1: sub-type requests to a repeater --------------------------
    //
    // Plaintext: timestamp(4 LE) | subtype_code(1) | reply_path_byte(1) |
    // reply_path(hop_count x hash_size), zero-padded.  Honoured only when
    // direct-routed.  A repeater tells one from a login by the byte at
    // offset 4: 0x01..0x1F is a sub-type; 0x00, or 0x20 and above, a login.
    MCT_CHECK_EQ(payload_vectors::kAnonSubVecs_count, std::size_t{3});
    {
        bool code_seen[4] = {};
        for (std::size_t i = 0; i < payload_vectors::kAnonSubVecs_count; ++i) {
            const auto& v = payload_vectors::kAnonSubVecs[i];
            std::printf("[asub]  %s (%s)\n", v.frame.label, v.subtype_name);
            const Buf raw    = hex(v.frame.raw_frame_hex);
            const Buf secret = hex(v.shared_secret_hex);
            const auto& snd  = payload_vectors::kIdentities[v.sender];
            const auto& rcp  = payload_vectors::kIdentities[v.recipient];
            const Buf snd_pk = hex(snd.pubkey_hex), snd_seed = hex(snd.seed_hex);
            const Buf rcp_pk = hex(rcp.pubkey_hex), rcp_seed = hex(rcp.seed_hex);
            const Buf reply_path = hex(v.reply_path_hex);

            Frame f;
            MCT_CHECK_STATUS(decode_frame(raw.span(), f), Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(f.payload_type), static_cast<int>(PayloadType::AnonReq));
            vu::check_frame(v.frame, raw, f, /*with_crypto=*/true);
            MCT_CHECK(is_direct(static_cast<RouteType>(f.route_type)));

            AnonEncEnvelope env;
            MCT_CHECK_STATUS(decode_anon_enc_envelope(f.payload, env), Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(env.dest_hash), v.dest_hash);
            MCT_CHECK_EQ(static_cast<int>(rcp_pk.data[0]), v.dest_hash);
            MCT_CHECK_BYTES_EQ(env.sender_pubkey, 32, snd_pk.data, snd_pk.size);

            std::uint8_t padded[256];
            std::size_t  padded_len = 0;
            MCT_CHECK_STATUS(composite_decrypt(secret.data, env.ciphertext, env.mac,
                                               byte_span{ padded, sizeof padded }, &padded_len),
                             Status::Ok);
            std::uint8_t from_seed[256];
            std::size_t  from_seed_len = 0;
            MCT_CHECK_STATUS(anon_enc_decrypt(rcp_seed.data, f.payload,
                                              byte_span{ from_seed, sizeof from_seed }, &from_seed_len),
                             Status::Ok);
            MCT_CHECK_BYTES_EQ(from_seed, from_seed_len, padded, padded_len);

            // The layout, on the decrypted bytes.
            const std::size_t used = 6 + reply_path.size;
            MCT_CHECK(padded_len >= used);
            MCT_CHECK_EQ(load_le_u32(padded), v.timestamp);
            MCT_CHECK_EQ(static_cast<int>(padded[4]), v.subtype_code);
            MCT_CHECK(padded[4] >= 0x01 && padded[4] <= 0x1F);
            MCT_CHECK_EQ(static_cast<int>(padded[5]), v.reply_path_byte);
            MCT_CHECK_EQ(reply_path.size,
                         static_cast<std::size_t>(hop_count_from_path_byte(padded[5])) *
                             hash_size_for_code(size_code_from_path_byte(padded[5])));
            MCT_CHECK_BYTES_EQ(padded + 6, reply_path.size, reply_path.data, reply_path.size);
            for (std::size_t k = used; k < padded_len; ++k) MCT_CHECK_EQ(static_cast<int>(padded[k]), 0);
            if (v.subtype_code >= 1 && v.subtype_code <= 3) code_seen[v.subtype_code] = true;

            // The same bytes, encrypted from the sender's seed, are the frame.
            std::uint8_t wire[256];
            std::size_t  wire_len = 0;
            MCT_CHECK_STATUS(anon_enc_encrypt(snd_seed.data, snd_pk.data, rcp_pk.data, rcp_pk.data[0],
                                              const_byte_span{ padded, used },
                                              byte_span{ wire, sizeof wire }, &wire_len), Status::Ok);
            MCT_CHECK_BYTES_EQ(wire, wire_len, f.payload.data, f.payload.size);

            // Pinned, not endorsed: with no sub-type decoder, the repeater
            // login decoder reads the request as a login whose "password"
            // is the code byte and what follows.  A caller in the repeater
            // role must look at byte 4 first.
            AnonReqRepeaterLoginPlaintext as_login;
            MCT_CHECK_STATUS(decode_anon_req_repeater_login(const_byte_span{ padded, padded_len }, as_login),
                             Status::Ok);
            MCT_CHECK_EQ(as_login.password.size, used - 4);
            MCT_CHECK_EQ(static_cast<int>(as_login.password.data[0]), v.subtype_code);
        }
        MCT_CHECK(code_seen[1] && code_seen[2] && code_seen[3]);
        std::printf("[note]  ANON_REQ sub-types are checked on the bytes; the library has no decoder for them\n");
    }

    // ---- ANON-ENC size limits ---------------------------------------------
    //
    // 184 - 35 header bytes = 149, rounded down to whole blocks = 144.
    {
        const Buf seed = hex(payload_vectors::kIdentities[2].seed_hex);
        const Buf me   = hex(payload_vectors::kIdentities[2].pubkey_hex);
        const Buf peer = hex(payload_vectors::kIdentities[1].pubkey_hex);
        std::uint8_t pt[256] = {};
        std::uint8_t wire[256];
        std::size_t  n = 0;
        MCT_CHECK_EQ(kAnonEncMaxCiphertext, std::size_t{144});
        MCT_CHECK_STATUS(anon_enc_encrypt(seed.data, me.data, peer.data, peer.data[0],
                                          const_byte_span{ pt, 144 }, byte_span{ wire, sizeof wire }, &n),
                         Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{35 + 144});
        MCT_CHECK_STATUS(anon_enc_encrypt(seed.data, me.data, peer.data, peer.data[0],
                                          const_byte_span{ pt, 145 }, byte_span{ wire, sizeof wire }, &n),
                         Status::PayloadTooLong);
        MCT_CHECK_STATUS(anon_enc_encrypt(seed.data, me.data, peer.data, peer.data[0],
                                          const_byte_span{ pt, static_cast<std::size_t>(-1) },
                                          byte_span{ wire, sizeof wire }, &n),
                         Status::PayloadTooLong);
        MCT_CHECK_STATUS(anon_enc_encrypt(seed.data, me.data, peer.data, peer.data[0],
                                          const_byte_span{ pt, 16 }, byte_span{ wire, 50 }, &n),
                         Status::BufferTooSmall);

        AnonEncEnvelope env;
        env.ciphertext = const_byte_span{ pt, 144 };
        MCT_CHECK_STATUS(encode_anon_enc_envelope(env, byte_span{ wire, sizeof wire }, &n), Status::Ok);
        env.ciphertext = const_byte_span{ pt, 160 };
        MCT_CHECK_STATUS(encode_anon_enc_envelope(env, byte_span{ wire, sizeof wire }, &n),
                         Status::PayloadTooLong);
        env.ciphertext = const_byte_span{ pt, 17 };
        MCT_CHECK_STATUS(encode_anon_enc_envelope(env, byte_span{ wire, sizeof wire }, &n),
                         Status::InvalidArgument);

        // Decoder: short and ragged payloads; full re-init on failure.
        std::uint8_t p[35 + 16] = { 0x7d, 0x11 };
        MCT_CHECK_STATUS(decode_anon_enc_envelope(const_byte_span{ p, sizeof p }, env), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(env.sender_pubkey[0]), 0x11);
        MCT_CHECK_STATUS(decode_anon_enc_envelope(const_byte_span{ p, sizeof p - 1 }, env),
                         Status::MalformedFrame);
        MCT_CHECK_EQ(static_cast<int>(env.sender_pubkey[0]), 0);
        MCT_CHECK_EQ(static_cast<int>(env.dest_hash), 0);
        MCT_CHECK_STATUS(decode_anon_enc_envelope(const_byte_span{ p, 34 }, env), Status::MalformedFrame);
    }

    // ---- Login plaintexts: rejections and limits ---------------------------
    {
        std::uint8_t pw[200];
        std::memset(pw, 'p', sizeof pw);
        std::uint8_t out[256];
        std::size_t  n = 0;

        // Room login: 8 + password + NUL <= 144, so at most 135 bytes.
        AnonReqRoomLoginPlaintext room;
        room.password = const_byte_span{ pw, 135 };
        MCT_CHECK_STATUS(encode_anon_req_room_login(room, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{144});
        room.password = const_byte_span{ pw, 136 };
        MCT_CHECK_STATUS(encode_anon_req_room_login(room, byte_span{ out, sizeof out }, &n),
                         Status::PayloadTooLong);
        room.password = const_byte_span{ pw, static_cast<std::size_t>(-1) };
        MCT_CHECK_STATUS(encode_anon_req_room_login(room, byte_span{ out, sizeof out }, &n),
                         Status::PayloadTooLong);
        // A NUL inside the password would end it early on receive.
        const std::uint8_t nul_pw[4] = { 'a', 0x00, 'b', 'c' };
        room.password = const_byte_span{ nul_pw, sizeof nul_pw };
        MCT_CHECK_STATUS(encode_anon_req_room_login(room, byte_span{ out, sizeof out }, &n),
                         Status::InvalidArgument);
        room.password = const_byte_span{ pw, 3 };
        MCT_CHECK_STATUS(encode_anon_req_room_login(room, byte_span{ out, 11 }, &n), Status::BufferTooSmall);

        // Repeater login: 4 + password + NUL <= 144, so at most 139 bytes.
        AnonReqRepeaterLoginPlaintext rep;
        rep.password = const_byte_span{ pw, 139 };
        MCT_CHECK_STATUS(encode_anon_req_repeater_login(rep, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{144});
        rep.password = const_byte_span{ pw, 140 };
        MCT_CHECK_STATUS(encode_anon_req_repeater_login(rep, byte_span{ out, sizeof out }, &n),
                         Status::PayloadTooLong);
        rep.password = const_byte_span{ nul_pw, sizeof nul_pw };
        MCT_CHECK_STATUS(encode_anon_req_repeater_login(rep, byte_span{ out, sizeof out }, &n),
                         Status::InvalidArgument);
        // An empty password is legal and round-trips.
        rep.timestamp = 7;
        rep.password = const_byte_span{};
        MCT_CHECK_STATUS(encode_anon_req_repeater_login(rep, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{5});
        std::uint8_t padded[16] = {};
        std::memcpy(padded, out, n);
        AnonReqRepeaterLoginPlaintext rt;
        MCT_CHECK_STATUS(decode_anon_req_repeater_login(const_byte_span{ padded, sizeof padded }, rt),
                         Status::Ok);
        MCT_CHECK_EQ(rt.timestamp, std::uint32_t{7});
        MCT_CHECK_EQ(rt.password.size, std::size_t{0});

        // Decoders: no NUL is malformed, and a failed decode leaves a
        // default struct.
        std::uint8_t nonul[12];
        std::memset(nonul, 'x', sizeof nonul);
        MCT_CHECK_STATUS(decode_anon_req_repeater_login(const_byte_span{ nonul, sizeof nonul }, rt),
                         Status::MalformedFrame);
        MCT_CHECK_EQ(rt.timestamp, std::uint32_t{0});
        MCT_CHECK(rt.password.data == nullptr);
        AnonReqRoomLoginPlaintext rr;
        MCT_CHECK_STATUS(decode_anon_req_room_login(const_byte_span{ padded, sizeof padded }, rr), Status::Ok);
        MCT_CHECK_STATUS(decode_anon_req_room_login(const_byte_span{ nonul, sizeof nonul }, rr),
                         Status::MalformedFrame);
        MCT_CHECK_EQ(rr.timestamp, std::uint32_t{0});
        MCT_CHECK_EQ(rr.sync_since, std::uint32_t{0});
        MCT_CHECK_STATUS(decode_anon_req_room_login(const_byte_span{ nonul, 7 }, rr), Status::MalformedFrame);
    }

    return mctest::report();
}
