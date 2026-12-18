// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_grp.cpp
//
// §11.1 CHAN-ENC envelope, §12 channel hash + secret derivation, §11.8
// GRP_TXT (TxtMsgPlaintext shape), §11.9 GRP_DATA.
//
// Drives the three synthetic-pack group frames from payload_vectors.inc
// (generated from the JSON; no hex typed here): frame ground truth,
// channel hash and secret from the PSK, decryption, every plaintext field
// the JSON states, and re-encode plus re-encrypt to the exact payload.
//
// Then the size limits (a GRP_DATA can carry at most 173 data bytes; a
// CHAN-ENC payload at most 176 ciphertext bytes) and the decoders'
// negatives, with hand-built micro-vectors.
//
// Needs SHA-256 / HMAC / AES; not built under NULL.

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

    MCT_CHECK_EQ(payload_vectors::kGrpVecs_count, std::size_t{5});   // pack v1.2.1: two fill their block
    std::size_t txt_seen = 0, data_seen = 0, psk16 = 0, psk32 = 0, block_filling = 0;
    for (std::size_t i = 0; i < payload_vectors::kGrpVecs_count; ++i) {
        const auto& v = payload_vectors::kGrpVecs[i];
        std::printf("[grp]   %s\n", v.frame.label);
        const Buf raw = hex(v.frame.raw_frame_hex);
        const Buf psk = hex(v.psk_hex);

        Frame f;
        MCT_CHECK_STATUS(decode_frame(raw.span(), f), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type),
                     static_cast<int>(v.is_data ? PayloadType::GrpData : PayloadType::GrpTxt));
        vu::check_frame(v.frame, raw, f, /*with_crypto=*/true);

        // §12.2 hash over the original PSK bytes; §12.1 secret.
        std::uint8_t channel_hash = 0xEE;
        MCT_CHECK_STATUS(channel_hash_from_psk(psk.span(), channel_hash), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(channel_hash), v.channel_hash);
        if (v.expected_channel_hash_hex) {
            const Buf h = hex(v.expected_channel_hash_hex);
            MCT_CHECK_EQ(static_cast<int>(h.data[0]), v.channel_hash);
        }
        std::uint8_t secret[32];
        MCT_CHECK_STATUS(channel_secret_from_psk(psk.span(), secret), Status::Ok);
        MCT_CHECK_BYTES_EQ(secret, psk.size, psk.data, psk.size);
        for (std::size_t k = psk.size; k < 32; ++k) MCT_CHECK_EQ(static_cast<int>(secret[k]), 0);
        if (psk.size == 16) ++psk16;
        if (psk.size == 32) ++psk32;

        ChanEncEnvelope env;
        MCT_CHECK_STATUS(decode_chan_enc_envelope(f.payload, env), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(env.channel_hash), v.channel_hash);

        std::uint8_t padded[256];
        std::size_t  padded_len = 0;
        MCT_CHECK_STATUS(chan_enc_decrypt(secret, f.payload, byte_span{ padded, sizeof padded },
                                          &padded_len), Status::Ok);
        MCT_CHECK_EQ(padded_len, env.ciphertext.size);

        std::uint8_t pt_buf[256];
        std::size_t  pt_len = 0;
        if (!v.is_data) {
            ++txt_seen;
            TxtMsgPlaintext pt;
            MCT_CHECK_STATUS(decode_txt_msg_plaintext(const_byte_span{ padded, padded_len }, pt),
                             Status::Ok);
            if (v.timestamp >= 0) MCT_CHECK_EQ(static_cast<long long>(pt.timestamp), v.timestamp);
            if (v.txt_type >= 0)  MCT_CHECK_EQ(static_cast<int>(pt.txt_type), v.txt_type);
            MCT_CHECK_EQ(pt.body.size, std::strlen(v.body));
            MCT_CHECK_BYTES_EQ(pt.body.data, pt.body.size, u8(v.body), std::strlen(v.body));
            MCT_CHECK_STATUS(encode_txt_msg_plaintext(pt, byte_span{ pt_buf, sizeof pt_buf }, &pt_len),
                             Status::Ok);
            // A channel text carries no zero byte after its body (§11.8,
            // v1.2).  Where the body fills its last block there is none in
            // the plaintext at all and no padding follows: stock devices
            // send channel texts so (docs/VALIDATION.md, 2026-12-16).
            if (v.plaintext_len >= 0) {
                MCT_CHECK_EQ(pt_len, static_cast<std::size_t>(v.plaintext_len));
            }
            if (pt_len % 16 == 0) {
                ++block_filling;
                MCT_CHECK(v.plaintext_len >= 0);
                MCT_CHECK_EQ(padded_len, pt_len);
                for (std::size_t k = 5; k < padded_len; ++k) MCT_CHECK(padded[k] != 0);
                MCT_CHECK(pt.body.data + pt.body.size == padded + padded_len);
            }
            // The form with a zero byte after the body, as senders wrote it
            // before v1.2, built by adding the byte: it must read the same.
            {
                std::uint8_t with_zero[256];
                std::memcpy(with_zero, pt_buf, pt_len);
                with_zero[pt_len] = 0;
                std::uint8_t zwire[256], zback[256];
                std::size_t  zwire_len = 0, zback_len = 0;
                MCT_CHECK_STATUS(chan_enc_encrypt(secret, env.channel_hash,
                                                  const_byte_span{ with_zero, pt_len + 1 },
                                                  byte_span{ zwire, sizeof zwire }, &zwire_len), Status::Ok);
                MCT_CHECK_EQ(zwire_len, f.payload.size + (pt_len % 16 == 0 ? 16u : 0u));
                MCT_CHECK_STATUS(chan_enc_decrypt(secret, const_byte_span{ zwire, zwire_len },
                                                  byte_span{ zback, sizeof zback }, &zback_len), Status::Ok);
                TxtMsgPlaintext again;
                MCT_CHECK_STATUS(decode_txt_msg_plaintext(const_byte_span{ zback, zback_len }, again),
                                 Status::Ok);
                MCT_CHECK_EQ(again.body.size, pt.body.size);
                MCT_CHECK_BYTES_EQ(again.body.data, again.body.size, pt.body.data, pt.body.size);
            }
        } else {
            ++data_seen;
            GrpDataPlaintext pt;
            MCT_CHECK_STATUS(decode_grp_data_plaintext(const_byte_span{ padded, padded_len }, pt),
                             Status::Ok);
            MCT_CHECK_EQ(static_cast<unsigned>(pt.data_type), v.data_type);
            MCT_CHECK_EQ(pt.data.size, static_cast<std::size_t>(v.data_len));
            const Buf want = hex(v.data_hex);
            MCT_CHECK_BYTES_EQ(pt.data.data, pt.data.size, want.data, want.size);
            MCT_CHECK_STATUS(encode_grp_data_plaintext(pt, byte_span{ pt_buf, sizeof pt_buf }, &pt_len),
                             Status::Ok);
        }
        // The re-encoded plaintext is the decrypted one minus zero padding.
        MCT_CHECK_BYTES_EQ(pt_buf, pt_len, padded, pt_len);
        for (std::size_t k = pt_len; k < padded_len; ++k) MCT_CHECK_EQ(static_cast<int>(padded[k]), 0);

        std::uint8_t wire[256];
        std::size_t  wire_len = 0;
        MCT_CHECK_STATUS(chan_enc_encrypt(secret, env.channel_hash, const_byte_span{ pt_buf, pt_len },
                                          byte_span{ wire, sizeof wire }, &wire_len), Status::Ok);
        MCT_CHECK_BYTES_EQ(wire, wire_len, f.payload.data, f.payload.size);
    }
    MCT_CHECK(txt_seen >= 1 && data_seen >= 1 && psk16 >= 1 && psk32 >= 1);
    MCT_CHECK_EQ(block_filling, std::size_t{2});

    // ---- §12.1: only 16- and 32-byte PSKs --------------------------------
    {
        std::uint8_t junk[33] = {};
        std::uint8_t secret[32];
        MCT_CHECK_STATUS(channel_secret_from_psk(const_byte_span{ junk, 17 }, secret),
                         Status::MalformedFrame);
        MCT_CHECK_STATUS(channel_secret_from_psk(const_byte_span{ junk, 31 }, secret),
                         Status::MalformedFrame);
        MCT_CHECK_STATUS(channel_secret_from_psk(const_byte_span{ junk, 33 }, secret),
                         Status::MalformedFrame);
    }

    // ---- GRP_DATA: 173 data bytes is the most that can be sent ------------
    //
    // 3 + 173 = 176 plaintext bytes = 176 ciphertext bytes, plus the
    // 3-byte CHAN-ENC header = 179 <= 184.  174 would need 192.
    {
        const Buf secret_psk = hex(payload_vectors::kGrpVecs[0].psk_hex);
        std::uint8_t secret[32];
        MCT_CHECK_STATUS(channel_secret_from_psk(secret_psk.span(), secret), Status::Ok);

        std::uint8_t data[256];
        for (std::size_t i = 0; i < sizeof data; ++i) data[i] = static_cast<std::uint8_t>(i ^ 0x5A);
        std::uint8_t out[256];
        std::size_t  n = 0;
        GrpDataPlaintext pt;
        pt.data_type = 0xFF01u;
        pt.data = const_byte_span{ data, kGrpDataMaxData };
        MCT_CHECK_EQ(kGrpDataMaxData, std::size_t{173});
        MCT_CHECK_STATUS(encode_grp_data_plaintext(pt, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{176});
        MCT_CHECK_EQ(static_cast<int>(out[2]), 173);
        std::uint8_t wire[256];
        std::size_t  wire_len = 0;
        MCT_CHECK_STATUS(chan_enc_encrypt(secret, 0x11, const_byte_span{ out, n },
                                          byte_span{ wire, sizeof wire }, &wire_len), Status::Ok);
        MCT_CHECK_EQ(wire_len, std::size_t{179});
        // ... and it decrypts and decodes back.
        std::uint8_t dec[256];
        std::size_t  dec_len = 0;
        MCT_CHECK_STATUS(chan_enc_decrypt(secret, const_byte_span{ wire, wire_len },
                                          byte_span{ dec, sizeof dec }, &dec_len), Status::Ok);
        GrpDataPlaintext rt;
        MCT_CHECK_STATUS(decode_grp_data_plaintext(const_byte_span{ dec, dec_len }, rt), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(rt.data_type), 0xFF01);
        MCT_CHECK_BYTES_EQ(rt.data.data, rt.data.size, data, kGrpDataMaxData);

        pt.data = const_byte_span{ data, kGrpDataMaxData + 1 };
        MCT_CHECK_STATUS(encode_grp_data_plaintext(pt, byte_span{ out, sizeof out }, &n),
                         Status::PayloadTooLong);
        pt.data = const_byte_span{ data, 255 };
        MCT_CHECK_STATUS(encode_grp_data_plaintext(pt, byte_span{ out, sizeof out }, &n),
                         Status::PayloadTooLong);
        pt.data = const_byte_span{ data, 5 };
        MCT_CHECK_STATUS(encode_grp_data_plaintext(pt, byte_span{ out, 7 }, &n), Status::BufferTooSmall);

        // Decoder: data_len larger than what follows is malformed; a
        // failed decode leaves a default struct.
        std::uint8_t p[16] = { 0x42, 0xFF, 14 };
        MCT_CHECK_STATUS(decode_grp_data_plaintext(const_byte_span{ p, sizeof p }, rt), Status::MalformedFrame);
        MCT_CHECK_EQ(static_cast<int>(rt.data_type), 0);
        MCT_CHECK(rt.data.data == nullptr);
        p[2] = 13;
        MCT_CHECK_STATUS(decode_grp_data_plaintext(const_byte_span{ p, sizeof p }, rt), Status::Ok);
        MCT_CHECK_EQ(rt.data.size, std::size_t{13});
        MCT_CHECK_STATUS(decode_grp_data_plaintext(const_byte_span{ p, 2 }, rt), Status::MalformedFrame);
    }

    // ---- CHAN-ENC: 176 ciphertext bytes, i.e. a 179-byte payload ----------
    {
        std::uint8_t secret[32] = { 1, 2, 3 };
        std::uint8_t pt[256] = {};
        std::uint8_t wire[256];
        std::size_t  n = 0;
        MCT_CHECK_EQ(kChanEncMaxCiphertext, std::size_t{176});
        MCT_CHECK_STATUS(chan_enc_encrypt(secret, 0x11, const_byte_span{ pt, 176 },
                                          byte_span{ wire, sizeof wire }, &n), Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{179});
        MCT_CHECK_STATUS(chan_enc_encrypt(secret, 0x11, const_byte_span{ pt, 177 },
                                          byte_span{ wire, sizeof wire }, &n), Status::PayloadTooLong);
        MCT_CHECK_STATUS(chan_enc_encrypt(secret, 0x11, const_byte_span{ pt, static_cast<std::size_t>(-1) },
                                          byte_span{ wire, sizeof wire }, &n), Status::PayloadTooLong);
        MCT_CHECK_STATUS(chan_enc_encrypt(secret, 0x11, const_byte_span{ pt, 17 },
                                          byte_span{ wire, 34 }, &n), Status::BufferTooSmall);

        ChanEncEnvelope env;
        env.channel_hash = 0x11;
        env.ciphertext = const_byte_span{ pt, 176 };
        MCT_CHECK_STATUS(encode_chan_enc_envelope(env, byte_span{ wire, sizeof wire }, &n), Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{179});
        env.ciphertext = const_byte_span{ pt, 192 };
        MCT_CHECK_STATUS(encode_chan_enc_envelope(env, byte_span{ wire, sizeof wire }, &n),
                         Status::PayloadTooLong);
        env.ciphertext = const_byte_span{ pt, 15 };
        MCT_CHECK_STATUS(encode_chan_enc_envelope(env, byte_span{ wire, sizeof wire }, &n),
                         Status::InvalidArgument);

        // Decoder: short header, ragged ciphertext; full re-init.
        const std::uint8_t p[19] = { 0x11, 0xAA, 0xBB };
        MCT_CHECK_STATUS(decode_chan_enc_envelope(const_byte_span{ p, 19 }, env), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(env.mac[0]), 0xAA);
        MCT_CHECK_STATUS(decode_chan_enc_envelope(const_byte_span{ p, 18 }, env), Status::MalformedFrame);
        MCT_CHECK_EQ(static_cast<int>(env.mac[0]), 0);
        MCT_CHECK_EQ(static_cast<int>(env.channel_hash), 0);
        MCT_CHECK_STATUS(decode_chan_enc_envelope(const_byte_span{ p, 2 }, env), Status::MalformedFrame);
        // A header with no ciphertext is well formed.
        MCT_CHECK_STATUS(decode_chan_enc_envelope(const_byte_span{ p, 3 }, env), Status::Ok);
        MCT_CHECK_EQ(env.ciphertext.size, std::size_t{0});
    }

    return mctest::report();
}
