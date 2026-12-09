// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_path.cpp
//
// §11.11 PATH plaintext codec inside a PAIR-ENC envelope.
//
// Drives both synthetic-pack PATH frames from payload_vectors.inc
// (generated from the JSON; no hex typed here): frame ground truth,
// dest/src hashes, decryption with the pinned secret and from the
// recipient's seed, every plaintext field (path_length_byte, path,
// extra_type raw and masked, extra_data), and re-encode plus re-encrypt
// to the exact on-air payload.
//
// Then the encoder's limits and rejections (169 / 170 bytes, size code 3,
// path over 64 bytes, path that disagrees with path_length_byte) and the
// decoder's leniency about oversize plaintexts (R3.Q4, R4.Q2), with
// hand-built micro-vectors.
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

    MCT_CHECK_EQ(payload_vectors::kPathVecs_count, std::size_t{2});
    std::size_t dummy_seen = 0, ack_seen = 0;
    for (std::size_t i = 0; i < payload_vectors::kPathVecs_count; ++i) {
        const auto& v = payload_vectors::kPathVecs[i];
        std::printf("[path]  %s\n", v.frame.label);
        const Buf raw    = hex(v.frame.raw_frame_hex);
        const Buf secret = hex(v.shared_secret_hex);
        const auto& snd  = payload_vectors::kIdentities[v.sender];
        const auto& rcp  = payload_vectors::kIdentities[v.recipient];
        const Buf snd_pk = hex(snd.pubkey_hex), snd_seed = hex(snd.seed_hex);
        const Buf rcp_pk = hex(rcp.pubkey_hex), rcp_seed = hex(rcp.seed_hex);

        Frame f;
        MCT_CHECK_STATUS(decode_frame(raw.span(), f), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type), static_cast<int>(PayloadType::Path));
        vu::check_frame(v.frame, raw, f, /*with_crypto=*/true);

        PairEncEnvelope env;
        MCT_CHECK_STATUS(decode_pair_enc_envelope(f.payload, env), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(env.dest_hash), v.dest_hash);
        MCT_CHECK_EQ(static_cast<int>(env.src_hash),  v.src_hash);

        std::uint8_t padded[256];
        std::size_t  padded_len = 0;
        MCT_CHECK_STATUS(composite_decrypt(secret.data, env.ciphertext, env.mac,
                                           byte_span{ padded, sizeof padded }, &padded_len),
                         Status::Ok);
        std::uint8_t from_seed[256];
        std::size_t  from_seed_len = 0;
        MCT_CHECK_STATUS(pair_enc_decrypt(rcp_seed.data, snd_pk.data, f.payload,
                                          byte_span{ from_seed, sizeof from_seed }, &from_seed_len),
                         Status::Ok);
        MCT_CHECK_BYTES_EQ(from_seed, from_seed_len, padded, padded_len);

        PathReturnPlaintext pt;
        MCT_CHECK_STATUS(decode_path_return_plaintext(const_byte_span{ padded, padded_len }, pt),
                         Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(pt.path_length_byte), v.path_length_byte);
        const Buf want_path = hex(v.path_hex);
        MCT_CHECK_EQ(pt.path.size, want_path.size);
        MCT_CHECK_BYTES_EQ(pt.path.data, pt.path.size, want_path.data, want_path.size);
        MCT_CHECK_EQ(static_cast<int>(pt.extra_type), v.extra_type);
        MCT_CHECK_EQ(static_cast<int>(path_extra_type_masked(pt.extra_type)), v.extra_type & 0x0F);
        MCT_CHECK_EQ(path_extra_is_dummy(pt.extra_type), v.extra_type == 0xFF);
        if (v.extra_type == 0xFF) ++dummy_seen;
        if ((v.extra_type & 0x0F) == static_cast<int>(PayloadType::Ack)) ++ack_seen;

        // extra_data: the stated bytes, then only §3 zero padding.
        const Buf want_extra = hex(v.extra_data_hex);
        MCT_CHECK(pt.extra_data.size >= want_extra.size);
        MCT_CHECK_BYTES_EQ(pt.extra_data.data, want_extra.size, want_extra.data, want_extra.size);
        for (std::size_t k = want_extra.size; k < pt.extra_data.size; ++k) {
            MCT_CHECK_EQ(static_cast<int>(pt.extra_data.data[k]), 0);
        }

        // Re-encode the logical plaintext (extra_data without padding) and
        // re-encrypt, with the pinned secret and one-shot from the seed.
        PathReturnPlaintext in = pt;
        in.extra_data = const_byte_span{ want_extra.data, want_extra.size };
        std::uint8_t pt_buf[256];
        std::size_t  pt_len = 0;
        MCT_CHECK_STATUS(encode_path_return_plaintext(in, byte_span{ pt_buf, sizeof pt_buf }, &pt_len),
                         Status::Ok);
        MCT_CHECK_EQ(pt_len, 1 + want_path.size + 1 + want_extra.size);
        MCT_CHECK_BYTES_EQ(pt_buf, pt_len, padded, pt_len);

        std::uint8_t ct[256], mac[2];
        std::size_t  ct_len = 0;
        MCT_CHECK_STATUS(composite_encrypt(secret.data, const_byte_span{ pt_buf, pt_len },
                                           byte_span{ ct, sizeof ct }, mac, &ct_len), Status::Ok);
        MCT_CHECK_BYTES_EQ(ct, ct_len, env.ciphertext.data, env.ciphertext.size);
        MCT_CHECK_BYTES_EQ(mac, 2, env.mac, 2);

        std::uint8_t wire[256];
        std::size_t  wire_len = 0;
        MCT_CHECK_STATUS(pair_enc_encrypt(snd_seed.data, rcp_pk.data, rcp_pk.data[0], snd_pk.data[0],
                                          const_byte_span{ pt_buf, pt_len },
                                          byte_span{ wire, sizeof wire }, &wire_len), Status::Ok);
        MCT_CHECK_BYTES_EQ(wire, wire_len, f.payload.data, f.payload.size);
    }
    MCT_CHECK_EQ(dummy_seen, std::size_t{1});
    MCT_CHECK_EQ(ack_seen,   std::size_t{1});

    // ---- Encoder: the 169-byte limit and the §6.4 packing rules -----------
    //
    // Hand-built: 1 (plb) + path + 1 (extra_type) + extra_data.
    {
        std::uint8_t extra[256];
        for (std::size_t i = 0; i < sizeof extra; ++i) extra[i] = static_cast<std::uint8_t>(i);
        const std::uint8_t path[64] = { 0x68, 0x7d, 0xca, 0xe7 };
        std::uint8_t out[256];
        std::size_t  n = 0;

        PathReturnPlaintext pt;
        pt.path_length_byte = 0x02;                 // 2 hops, 1-byte hashes
        pt.path = const_byte_span{ path, 2 };
        pt.extra_type = 0x03;
        pt.extra_data = const_byte_span{ extra, 165 };   // 1 + 2 + 1 + 165 = 169
        MCT_CHECK_STATUS(encode_path_return_plaintext(pt, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{169});
        pt.extra_data = const_byte_span{ extra, 166 };   // 170
        MCT_CHECK_STATUS(encode_path_return_plaintext(pt, byte_span{ out, sizeof out }, &n),
                         Status::PayloadTooLong);
        pt.extra_data = const_byte_span{ extra, static_cast<std::size_t>(-1) };   // would wrap
        MCT_CHECK_STATUS(encode_path_return_plaintext(pt, byte_span{ out, sizeof out }, &n),
                         Status::PayloadTooLong);
        pt.extra_data = const_byte_span{ extra, 165 };
        MCT_CHECK_STATUS(encode_path_return_plaintext(pt, byte_span{ out, 168 }, &n),
                         Status::BufferTooSmall);

        // The 169-byte plaintext fits the payload field once encrypted.
        MCT_CHECK_STATUS(encode_path_return_plaintext(pt, byte_span{ out, sizeof out }, &n), Status::Ok);
        const Buf seed = hex(payload_vectors::kIdentities[1].seed_hex);
        const Buf pk   = hex(payload_vectors::kIdentities[0].pubkey_hex);
        std::uint8_t wire[256];
        std::size_t  wire_len = 0;
        MCT_CHECK_STATUS(pair_enc_encrypt(seed.data, pk.data, pk.data[0], 0x7d,
                                          const_byte_span{ out, n },
                                          byte_span{ wire, sizeof wire }, &wire_len), Status::Ok);
        MCT_CHECK(wire_len <= kMaxPacketPayload);

        // Size code 3 is reserved.
        pt.extra_data = const_byte_span{ extra, 4 };
        pt.path_length_byte = 0xC2;
        MCT_CHECK_STATUS(encode_path_return_plaintext(pt, byte_span{ out, sizeof out }, &n),
                         Status::ReservedSizeCode);
        // 63 hops of 3 bytes = 189 path bytes > 64.
        pt.path_length_byte = 0xBF;
        MCT_CHECK_STATUS(encode_path_return_plaintext(pt, byte_span{ out, sizeof out }, &n),
                         Status::PathTooLong);
        // A path span over 64 bytes, whatever the length byte says.
        pt.path_length_byte = 0x02;
        pt.path = const_byte_span{ extra, 65 };
        MCT_CHECK_STATUS(encode_path_return_plaintext(pt, byte_span{ out, sizeof out }, &n),
                         Status::PathTooLong);
        // Path bytes that disagree with hop_count × hash_size.
        pt.path = const_byte_span{ path, 1 };            // byte says 2 hops x 1
        MCT_CHECK_STATUS(encode_path_return_plaintext(pt, byte_span{ out, sizeof out }, &n),
                         Status::InvalidArgument);
        pt.path_length_byte = 0x41;                      // 1 hop x 2 bytes
        MCT_CHECK_STATUS(encode_path_return_plaintext(pt, byte_span{ out, sizeof out }, &n),
                         Status::InvalidArgument);
        pt.path = const_byte_span{ path, 2 };
        MCT_CHECK_STATUS(encode_path_return_plaintext(pt, byte_span{ out, sizeof out }, &n), Status::Ok);
        // The largest legal path: 64 bytes (32 hops x 2).
        pt.path_length_byte = 0x60;                      // 32 hops x 2 bytes
        pt.path = const_byte_span{ path, 64 };
        MCT_CHECK_STATUS(encode_path_return_plaintext(pt, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{1 + 64 + 1 + 4});

        // Whatever the encoder accepts, the decoder reads back unchanged.
        std::uint8_t padded[80] = {};
        std::memcpy(padded, out, n);
        PathReturnPlaintext rt;
        MCT_CHECK_STATUS(decode_path_return_plaintext(const_byte_span{ padded, sizeof padded }, rt),
                         Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(rt.path_length_byte), 0x60);
        MCT_CHECK_BYTES_EQ(rt.path.data, rt.path.size, path, 64);
        MCT_CHECK_EQ(static_cast<int>(rt.extra_type), 0x03);
        MCT_CHECK_BYTES_EQ(rt.extra_data.data, 4, extra, 4);
    }

    // ---- Decoder: lenient about size, strict about packing ----------------
    {
        // A 192-byte plaintext, over the 169-byte sending limit: decodes,
        // and everything after extra_type is extra_data (R4.Q2).
        std::uint8_t big[192] = {};
        big[0] = 0x01;   // 1 hop, 1-byte hash
        big[1] = 0x68;
        big[2] = 0x03;
        for (std::size_t i = 3; i < sizeof big; ++i) big[i] = static_cast<std::uint8_t>(i);
        PathReturnPlaintext rt;
        MCT_CHECK_STATUS(decode_path_return_plaintext(const_byte_span{ big, sizeof big }, rt), Status::Ok);
        MCT_CHECK_EQ(rt.extra_data.size, sizeof big - 3);
        MCT_CHECK(rt.extra_data.data == big + 3);

        // And the same oversize plaintext really decrypts that way.
        const Buf secret = hex(payload_vectors::kPathVecs[0].shared_secret_hex);
        std::uint8_t ct[192], mac[2], dec[192];
        std::size_t  ct_len = 0, dec_len = 0;
        MCT_CHECK_STATUS(composite_encrypt(secret.data, const_byte_span{ big, sizeof big },
                                           byte_span{ ct, sizeof ct }, mac, &ct_len), Status::Ok);
        MCT_CHECK_STATUS(composite_decrypt(secret.data, const_byte_span{ ct, ct_len }, mac,
                                           byte_span{ dec, sizeof dec }, &dec_len), Status::Ok);
        MCT_CHECK_STATUS(decode_path_return_plaintext(const_byte_span{ dec, dec_len }, rt), Status::Ok);
        MCT_CHECK_EQ(rt.extra_data.size, sizeof big - 3);

        std::uint8_t p[8] = { 0xC1, 0x68, 0x03, 0, 0, 0, 0, 0 };
        MCT_CHECK_STATUS(decode_path_return_plaintext(const_byte_span{ p, sizeof p }, rt),
                         Status::ReservedSizeCode);
        p[0] = 0xBF;     // 189 path bytes
        MCT_CHECK_STATUS(decode_path_return_plaintext(const_byte_span{ p, sizeof p }, rt),
                         Status::PathTooLong);
        p[0] = 0x07;     // 7 path bytes + extra_type need 9 bytes; only 8
        MCT_CHECK_STATUS(decode_path_return_plaintext(const_byte_span{ p, sizeof p }, rt),
                         Status::MalformedFrame);
        MCT_CHECK_STATUS(decode_path_return_plaintext(const_byte_span{ p, 1 }, rt),
                         Status::MalformedFrame);
        // A failed decode leaves a default struct.
        MCT_CHECK_EQ(static_cast<int>(rt.path_length_byte), 0);
        MCT_CHECK(rt.path.data == nullptr && rt.extra_data.data == nullptr);
        MCT_CHECK_EQ(static_cast<int>(rt.extra_type), 0);
    }

    return mctest::report();
}
