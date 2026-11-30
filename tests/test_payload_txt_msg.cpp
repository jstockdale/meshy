// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_txt_msg.cpp
//
// §11.1 PAIR-ENC envelope, §11.5 TXT_MSG plaintext, §14 ACK-CRC
// formulas, §11.6 ACK payload codec.
//
// Expected values come from two generated includes, never from hex typed
// in here:
//
//   payload_vectors.inc     the spec author's synthetic pack: all eight
//                           TXT_MSG frames and both ACK frames;
//   crosscheck_vectors.inc  the implementation team's cross-check pack,
//                           generated from the spec author's reference
//                           meshcore_synth.py (NOT authoritative):
//                           SIGNED_PLAIN and CLI_DATA frames with their
//                           ACK CRCs, reference plaintext bytes for the
//                           attempt matrix, and the ACK CRC of the three
//                           synthetic TXT_MSG frames that state none.
//
// For every TXT_MSG frame: decode the frame and check its ground truth,
// decrypt with the pinned shared secret, check every plaintext field the
// JSON states, compute the §14 ACK CRC from the RAW flags byte and
// compare all four bytes, then re-encode the plaintext and re-encrypt it
// (with the pinned secret and from the fixture seeds) to the exact
// on-air payload.
//
// The micro-vectors at the end (limits, malformed plaintexts) are built
// by hand from the rules they test; each says how.
//
// Needs SHA-256 / HMAC / AES / X25519 (not Ed25519): runs on OPENSSL and
// MBEDTLS, not on NULL.

#include "test_main.h"
#include "vector_util.h"
#include "meshy/meshcore/meshcore.h"
#include "payload_vectors.inc"
#include "crosscheck_vectors.inc"

#include <cstdio>
#include <cstring>

namespace {

using namespace meshy::meshcore;
using vu::Buf;
using vu::hex;
using vu::u8;

const char* find_pack_crc(const char* label) {
    for (std::size_t i = 0; i < crosscheck_vectors::kPackAckCrcs_count; ++i) {
        if (std::strcmp(crosscheck_vectors::kPackAckCrcs[i].label, label) == 0) {
            return crosscheck_vectors::kPackAckCrcs[i].ack_crc_hex;
        }
    }
    return nullptr;
}

// SHA-256(parts...)[0..4] assembled here, independently of the helper
// under test, from the §14 formula.
void sha_first4(const std::uint8_t* buf, std::size_t n, std::uint8_t out[4]) {
    std::uint8_t d[32];
    detail::current_backend()->sha256(buf, n, d);
    std::memcpy(out, d, 4);
}

}  // namespace

int main() {
    // The generated tables must hold what this test was written against;
    // a changed pack must be looked at, not silently iterated over.
    MCT_CHECK_EQ(payload_vectors::kTxtVecs_count,            std::size_t{8});
    MCT_CHECK_EQ(payload_vectors::kAckVecs_count,            std::size_t{2});
    MCT_CHECK_EQ(crosscheck_vectors::kTxtVecs_count,         std::size_t{5});
    MCT_CHECK_EQ(crosscheck_vectors::kAttemptVecs_count,     std::size_t{6});
    MCT_CHECK_EQ(crosscheck_vectors::kPackAckCrcs_count,     std::size_t{3});

    // ---- ACK frames: the full 4-byte CRC, and the strict 4-byte codec -----
    for (std::size_t i = 0; i < payload_vectors::kAckVecs_count; ++i) {
        const auto& v = payload_vectors::kAckVecs[i];
        std::printf("[ack]   %s\n", v.frame.label);
        const Buf raw = hex(v.frame.raw_frame_hex);
        Frame f;
        MCT_CHECK_STATUS(decode_frame(raw.span(), f), Status::Ok);
        vu::check_frame(v.frame, raw, f, /*with_crypto=*/true);

        const Buf want = hex(v.ack_crc_hex);
        Ack ack;
        MCT_CHECK_STATUS(decode_ack(f.payload, ack), Status::Ok);
        MCT_CHECK_BYTES_EQ(ack.crc, 4, want.data, want.size);

        std::uint8_t out[8];
        std::size_t  n = 0;
        MCT_CHECK_STATUS(encode_ack(ack, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_BYTES_EQ(out, n, f.payload.data, f.payload.size);

        // decode_ack is the strict exactly-4-bytes form.
        MCT_CHECK_STATUS(decode_ack(const_byte_span{ f.payload.data, 3 }, ack),
                         Status::MalformedFrame);
    }

    // ---- txt_wire_flags: the byte the encoder writes ------------------------
    //
    // Expected values follow from the §11.5 layout and R2.5a by hand:
    // (txt_type << 2) | attempt for attempt 0..3, attempt bits 0 above.
    MCT_CHECK_EQ(static_cast<int>(txt_wire_flags(0, 0)),   0x00);
    MCT_CHECK_EQ(static_cast<int>(txt_wire_flags(1, 3)),   0x07);
    MCT_CHECK_EQ(static_cast<int>(txt_wire_flags(2, 1)),   0x09);
    MCT_CHECK_EQ(static_cast<int>(txt_wire_flags(2, 4)),   0x08);
    MCT_CHECK_EQ(static_cast<int>(txt_wire_flags(0, 255)), 0x00);
    MCT_CHECK_EQ(static_cast<int>(txt_wire_flags(63, 3)),  0xFF);

    // ---- The eight synthetic-pack TXT_MSG frames ----------------------------
    std::size_t crc_from_pack = 0, crc_from_crosscheck = 0;
    for (std::size_t i = 0; i < payload_vectors::kTxtVecs_count; ++i) {
        const auto& v = payload_vectors::kTxtVecs[i];
        std::printf("[txt]   %s\n", v.frame.label);
        const Buf raw    = hex(v.frame.raw_frame_hex);
        const Buf secret = hex(v.shared_secret_hex);
        const auto& snd  = payload_vectors::kIdentities[v.sender];
        const auto& rcp  = payload_vectors::kIdentities[v.recipient];
        const Buf snd_pk = hex(snd.pubkey_hex), snd_seed = hex(snd.seed_hex);
        const Buf rcp_pk = hex(rcp.pubkey_hex);

        Frame f;
        MCT_CHECK_STATUS(decode_frame(raw.span(), f), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type), static_cast<int>(PayloadType::TxtMsg));
        vu::check_frame(v.frame, raw, f, /*with_crypto=*/true);

        PairEncEnvelope env;
        MCT_CHECK_STATUS(decode_pair_enc_envelope(f.payload, env), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(env.dest_hash), v.dest_hash);
        MCT_CHECK_EQ(static_cast<int>(env.src_hash),  v.src_hash);
        MCT_CHECK_EQ(static_cast<int>(snd_pk.data[0]), v.src_hash);
        MCT_CHECK_EQ(static_cast<int>(rcp_pk.data[0]), v.dest_hash);
        if (v.from_pubkey_hex) {
            const Buf pk = hex(v.from_pubkey_hex);
            MCT_CHECK_BYTES_EQ(pk.data, pk.size, snd_pk.data, snd_pk.size);
        }
        if (v.to_pubkey_hex) {
            const Buf pk = hex(v.to_pubkey_hex);
            MCT_CHECK_BYTES_EQ(pk.data, pk.size, rcp_pk.data, rcp_pk.size);
        }
        if (v.ciphertext_len >= 0) {
            MCT_CHECK_EQ(env.ciphertext.size, static_cast<std::size_t>(v.ciphertext_len));
        }

        std::uint8_t padded[256];
        std::size_t  padded_len = 0;
        MCT_CHECK_STATUS(composite_decrypt(secret.data, env.ciphertext, env.mac,
                                           byte_span{ padded, sizeof padded }, &padded_len),
                         Status::Ok);

        TxtMsgPlaintext pt;
        MCT_CHECK_STATUS(decode_txt_msg_plaintext(const_byte_span{ padded, padded_len }, pt),
                         Status::Ok);
        MCT_CHECK_EQ(pt.timestamp, v.timestamp);
        if (v.txt_type >= 0)    MCT_CHECK_EQ(static_cast<int>(pt.txt_type), v.txt_type);
        if (v.attempt_low >= 0) MCT_CHECK_EQ(static_cast<int>(txt_flags_attempt(pt.flags)), v.attempt_low);
        if (v.txt_type >= 0 && v.attempt_low >= 0) {
            MCT_CHECK_EQ(static_cast<int>(pt.flags), (v.txt_type << 2) | v.attempt_low);
        }
        if (v.extended_state == 0) {
            MCT_CHECK(!pt.extended_attempt);
        } else if (v.extended_state == 1) {
            MCT_CHECK(pt.extended_attempt);
            MCT_CHECK_EQ(static_cast<int>(pt.attempt), v.extended_attempt);
        }
        MCT_CHECK_EQ(pt.body.size, std::strlen(v.text));
        MCT_CHECK_BYTES_EQ(pt.body.data, pt.body.size, u8(v.text), std::strlen(v.text));

        // §14 ACK CRC from the raw flags byte, against the pack's stated
        // CRC or (where the pack states none) the cross-check pack's.
        const char* crc_hex = v.expected_ack_crc_hex;
        if (crc_hex) {
            ++crc_from_pack;
        } else {
            crc_hex = find_pack_crc(v.frame.label);
            if (crc_hex) ++crc_from_crosscheck;
        }
        MCT_CHECK(crc_hex != nullptr);
        if (crc_hex) {
            const Buf want = hex(crc_hex);
            std::uint8_t crc[4];
            MCT_CHECK_STATUS(compute_ack_crc_txt_plain(pt.timestamp, pt.flags, pt.body,
                                                       snd_pk.data, crc), Status::Ok);
            MCT_CHECK_BYTES_EQ(crc, 4, want.data, want.size);
            // The flags byte a sender computes up front gives the same CRC.
            MCT_CHECK_EQ(static_cast<int>(txt_wire_flags(pt.txt_type, pt.attempt)),
                         static_cast<int>(pt.flags));
        }

        // Re-encode, then re-encrypt two ways: with the pinned secret, and
        // one-shot from the fixture seed.  Both must give the exact payload.
        std::uint8_t pt_buf[256];
        std::size_t  pt_len = 0;
        MCT_CHECK_STATUS(encode_txt_msg_plaintext(pt, byte_span{ pt_buf, sizeof pt_buf }, &pt_len),
                         Status::Ok);
        MCT_CHECK_EQ(composite_ciphertext_size(pt_len), env.ciphertext.size);
        MCT_CHECK_BYTES_EQ(pt_buf, pt_len, padded, pt_len);   // the rest is zero pad
        for (std::size_t k = pt_len; k < padded_len; ++k) MCT_CHECK_EQ(static_cast<int>(padded[k]), 0);

        std::uint8_t ct[256], mac[2];
        std::size_t  ct_len = 0;
        MCT_CHECK_STATUS(composite_encrypt(secret.data, const_byte_span{ pt_buf, pt_len },
                                           byte_span{ ct, sizeof ct }, mac, &ct_len), Status::Ok);
        PairEncEnvelope re;
        re.dest_hash = env.dest_hash;
        re.src_hash  = env.src_hash;
        re.mac[0] = mac[0];
        re.mac[1] = mac[1];
        re.ciphertext = const_byte_span{ ct, ct_len };
        std::uint8_t wire[256];
        std::size_t  wire_len = 0;
        MCT_CHECK_STATUS(encode_pair_enc_envelope(re, byte_span{ wire, sizeof wire }, &wire_len),
                         Status::Ok);
        MCT_CHECK_BYTES_EQ(wire, wire_len, f.payload.data, f.payload.size);

        MCT_CHECK_STATUS(pair_enc_encrypt(snd_seed.data, rcp_pk.data, rcp_pk.data[0], snd_pk.data[0],
                                          const_byte_span{ pt_buf, pt_len },
                                          byte_span{ wire, sizeof wire }, &wire_len), Status::Ok);
        MCT_CHECK_BYTES_EQ(wire, wire_len, f.payload.data, f.payload.size);
    }
    // Every frame got a CRC from exactly one source.
    MCT_CHECK_EQ(crc_from_pack + crc_from_crosscheck, payload_vectors::kTxtVecs_count);
    MCT_CHECK_EQ(crc_from_crosscheck, crosscheck_vectors::kPackAckCrcs_count);

    // ---- Cross-check pack: SIGNED_PLAIN and CLI_DATA ------------------------
    std::size_t signed_seen = 0, cli_seen = 0;
    for (std::size_t i = 0; i < crosscheck_vectors::kTxtVecs_count; ++i) {
        const auto& v = crosscheck_vectors::kTxtVecs[i];
        std::printf("[xc]    %s\n", v.label);
        const auto& snd = crosscheck_vectors::kIdentities[v.sender];
        const auto& rcp = crosscheck_vectors::kIdentities[v.recipient];
        const Buf snd_pk = hex(snd.pubkey_hex), snd_seed = hex(snd.seed_hex);
        const Buf rcp_pk = hex(rcp.pubkey_hex), rcp_seed = hex(rcp.seed_hex);
        const Buf raw = hex(v.raw_frame_hex);
        const Buf secret = hex(v.shared_secret_hex);
        const Buf unpadded = hex(v.unpadded_plaintext_hex);
        const Buf want_crc = hex(v.ack_crc_hex);

        Frame f;
        MCT_CHECK_STATUS(decode_frame(raw.span(), f), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type), static_cast<int>(PayloadType::TxtMsg));

        // Decrypt from the recipient's seed alone, and compare with the
        // pinned secret's result.
        std::uint8_t padded[256];
        std::size_t  padded_len = 0;
        MCT_CHECK_STATUS(pair_enc_decrypt(rcp_seed.data, snd_pk.data, f.payload,
                                          byte_span{ padded, sizeof padded }, &padded_len),
                         Status::Ok);
        PairEncEnvelope env;
        MCT_CHECK_STATUS(decode_pair_enc_envelope(f.payload, env), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(env.dest_hash), static_cast<int>(rcp_pk.data[0]));
        MCT_CHECK_EQ(static_cast<int>(env.src_hash),  static_cast<int>(snd_pk.data[0]));
        std::uint8_t ref[256];
        std::size_t  ref_len = 0;
        MCT_CHECK_STATUS(composite_decrypt(secret.data, env.ciphertext, env.mac,
                                           byte_span{ ref, sizeof ref }, &ref_len), Status::Ok);
        MCT_CHECK_BYTES_EQ(padded, padded_len, ref, ref_len);

        TxtMsgPlaintext pt;
        MCT_CHECK_STATUS(decode_txt_msg_plaintext(const_byte_span{ padded, padded_len }, pt),
                         Status::Ok);
        MCT_CHECK_EQ(pt.timestamp, v.timestamp);
        MCT_CHECK_EQ(static_cast<int>(pt.txt_type), v.txt_type);
        MCT_CHECK_EQ(static_cast<int>(pt.flags),    v.flags_byte);
        MCT_CHECK_EQ(static_cast<int>(pt.attempt),  v.attempt);
        MCT_CHECK_EQ(pt.extended_attempt, v.attempt > 3);
        MCT_CHECK_EQ(pt.body.size, std::strlen(v.text));
        MCT_CHECK_BYTES_EQ(pt.body.data, pt.body.size, u8(v.text), std::strlen(v.text));

        std::uint8_t crc[4], other[4];
        if (v.txt_type == static_cast<int>(TxtType::SignedPlain)) {
            ++signed_seen;
            MCT_CHECK(v.ack_crc_uses_receiver_pubkey);
            const Buf prefix = hex(v.sender_prefix_hex);
            MCT_CHECK_BYTES_EQ(pt.sender_prefix, 4, prefix.data, prefix.size);
            MCT_CHECK_BYTES_EQ(pt.sender_prefix, 4, snd_pk.data, 4);
            // §14: SIGNED_PLAIN hashes the receiver's pubkey ...
            MCT_CHECK_STATUS(compute_ack_crc_txt_signed(pt.timestamp, pt.flags, pt.sender_prefix,
                                                        pt.body, rcp_pk.data, crc), Status::Ok);
            MCT_CHECK_BYTES_EQ(crc, 4, want_crc.data, want_crc.size);
            // ... and the sender's would give a different value.
            MCT_CHECK_STATUS(compute_ack_crc_txt_signed(pt.timestamp, pt.flags, pt.sender_prefix,
                                                        pt.body, snd_pk.data, other), Status::Ok);
            MCT_CHECK(std::memcmp(other, want_crc.data, 4) != 0);
        } else {
            ++cli_seen;
            MCT_CHECK(!v.ack_crc_uses_receiver_pubkey);
            MCT_CHECK_EQ(v.txt_type, static_cast<int>(TxtType::CliData));
            MCT_CHECK_STATUS(compute_ack_crc_txt_plain(pt.timestamp, pt.flags, pt.body,
                                                       snd_pk.data, crc), Status::Ok);
            MCT_CHECK_BYTES_EQ(crc, 4, want_crc.data, want_crc.size);
            MCT_CHECK_STATUS(compute_ack_crc_txt_plain(pt.timestamp, pt.flags, pt.body,
                                                       rcp_pk.data, other), Status::Ok);
            MCT_CHECK(std::memcmp(other, want_crc.data, 4) != 0);
        }

        // Encoding the same fields gives the reference's exact plaintext,
        // and seed-to-wire encryption gives the reference's exact payload.
        TxtMsgPlaintext in;
        in.timestamp = v.timestamp;
        in.txt_type  = static_cast<std::uint8_t>(v.txt_type);
        in.attempt   = static_cast<std::uint8_t>(v.attempt);
        std::memcpy(in.sender_prefix, snd_pk.data, 4);
        in.body = const_byte_span{ u8(v.text), std::strlen(v.text) };
        std::uint8_t pt_buf[256];
        std::size_t  pt_len = 0;
        MCT_CHECK_STATUS(encode_txt_msg_plaintext(in, byte_span{ pt_buf, sizeof pt_buf }, &pt_len),
                         Status::Ok);
        MCT_CHECK_BYTES_EQ(pt_buf, pt_len, unpadded.data, unpadded.size);
        MCT_CHECK_EQ(static_cast<int>(txt_wire_flags(in.txt_type, in.attempt)), v.flags_byte);

        std::uint8_t wire[256];
        std::size_t  wire_len = 0;
        MCT_CHECK_STATUS(pair_enc_encrypt(snd_seed.data, rcp_pk.data, rcp_pk.data[0], snd_pk.data[0],
                                          const_byte_span{ pt_buf, pt_len },
                                          byte_span{ wire, sizeof wire }, &wire_len), Status::Ok);
        MCT_CHECK_BYTES_EQ(wire, wire_len, f.payload.data, f.payload.size);
    }
    MCT_CHECK(signed_seen >= 2);
    MCT_CHECK(cli_seen >= 2);

    // ---- Attempt matrix 0, 1, 3, 4, 5, 255 ----------------------------------
    //
    // Expected bytes: the reference's build_txt_msg_plaintext, via the
    // cross-check pack.  Then inspect the attempt bits and the tail, and
    // decode the zero-padded form back.
    {
        bool seen[256] = {};
        for (std::size_t i = 0; i < crosscheck_vectors::kAttemptVecs_count; ++i) {
            const auto& v = crosscheck_vectors::kAttemptVecs[i];
            std::printf("[att]   attempt %d\n", v.attempt);
            seen[v.attempt] = true;
            const Buf want = hex(v.plaintext_hex);
            const std::size_t tlen = std::strlen(v.text);

            TxtMsgPlaintext in;
            in.timestamp = v.timestamp;
            in.txt_type  = static_cast<std::uint8_t>(v.txt_type);
            in.attempt   = static_cast<std::uint8_t>(v.attempt);
            // The decode-only fields must not steer the encoder.
            in.extended_attempt = (v.attempt % 2) == 0;
            in.flags = 0xEE;
            in.body = const_byte_span{ u8(v.text), tlen };

            std::uint8_t out[32];
            std::size_t  n = 0;
            MCT_CHECK_STATUS(encode_txt_msg_plaintext(in, byte_span{ out, sizeof out }, &n),
                             Status::Ok);
            MCT_CHECK_BYTES_EQ(out, n, want.data, want.size);

            const bool ext = v.attempt > 3;
            MCT_CHECK_EQ(n, 5 + tlen + 1 + (ext ? 1u : 0u));
            MCT_CHECK_EQ(static_cast<int>(out[4] & 3u), ext ? 0 : v.attempt);
            MCT_CHECK_EQ(static_cast<int>(out[4]), static_cast<int>(txt_wire_flags(in.txt_type, in.attempt)));
            MCT_CHECK_EQ(static_cast<int>(out[5 + tlen]), 0);
            if (ext) MCT_CHECK_EQ(static_cast<int>(out[n - 1]), v.attempt);

            std::uint8_t padded[16] = {};
            std::memcpy(padded, out, n);
            TxtMsgPlaintext rt;
            MCT_CHECK_STATUS(decode_txt_msg_plaintext(const_byte_span{ padded, sizeof padded }, rt),
                             Status::Ok);
            MCT_CHECK_EQ(static_cast<int>(rt.attempt), v.attempt);
            MCT_CHECK_EQ(rt.extended_attempt, ext);
            MCT_CHECK_EQ(static_cast<int>(rt.flags), static_cast<int>(out[4]));
            MCT_CHECK_EQ(rt.body.size, tlen);
        }
        MCT_CHECK(seen[0] && seen[1] && seen[3] && seen[4] && seen[5] && seen[255]);
    }

    // ---- Encoder rejections (hand-built from the rules) ---------------------
    {
        std::uint8_t out[256];
        std::size_t  n = 0;
        TxtMsgPlaintext in;
        in.timestamp = 1;
        const char* t = "x";
        in.body = const_byte_span{ u8(t), 1 };

        // txt_type is 6 bits: 63 is the largest that fits, 64 is refused.
        in.txt_type = 63;
        MCT_CHECK_STATUS(encode_txt_msg_plaintext(in, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(out[4]), 0xFC);
        in.txt_type = 64;
        MCT_CHECK_STATUS(encode_txt_msg_plaintext(in, byte_span{ out, sizeof out }, &n),
                         Status::InvalidArgument);
        in.txt_type = 0;

        // A 0x00 inside the body would end the receiver's strlen walk.
        const std::uint8_t with_nul[3] = { 'a', 0x00, 0x05 };
        in.body = const_byte_span{ with_nul, sizeof with_nul };
        MCT_CHECK_STATUS(encode_txt_msg_plaintext(in, byte_span{ out, sizeof out }, &n),
                         Status::InvalidArgument);

        // Size: 5 + body + 1 (+1 extended) must stay within the 176-byte
        // plaintext that still fits the payload field after encryption.
        std::uint8_t body[200];
        std::memset(body, 'b', sizeof body);
        const std::size_t max_body = kTxtMsgMaxPlaintext - 6;   // 170
        in.body = const_byte_span{ body, max_body };
        MCT_CHECK_STATUS(encode_txt_msg_plaintext(in, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_EQ(n, kTxtMsgMaxPlaintext);
        in.body = const_byte_span{ body, max_body + 1 };
        MCT_CHECK_STATUS(encode_txt_msg_plaintext(in, byte_span{ out, sizeof out }, &n),
                         Status::PayloadTooLong);
        in.body = const_byte_span{ body, max_body };
        in.attempt = 4;                                          // + extended byte
        MCT_CHECK_STATUS(encode_txt_msg_plaintext(in, byte_span{ out, sizeof out }, &n),
                         Status::PayloadTooLong);
        in.attempt = 0;
        // A caller length that would wrap a size computation.
        in.body = const_byte_span{ body, static_cast<std::size_t>(-1) };
        MCT_CHECK_STATUS(encode_txt_msg_plaintext(in, byte_span{ out, sizeof out }, &n),
                         Status::PayloadTooLong);
        // Output one byte short.
        in.body = const_byte_span{ u8(t), 1 };
        MCT_CHECK_STATUS(encode_txt_msg_plaintext(in, byte_span{ out, 6 }, &n), Status::BufferTooSmall);

        // The largest plaintext encrypts into the largest legal payload.
        in.body = const_byte_span{ body, max_body };
        MCT_CHECK_STATUS(encode_txt_msg_plaintext(in, byte_span{ out, sizeof out }, &n), Status::Ok);
        const Buf seed = hex(payload_vectors::kIdentities[0].seed_hex);
        const Buf pk   = hex(payload_vectors::kIdentities[1].pubkey_hex);
        std::uint8_t wire[256];
        std::size_t  wire_len = 0;
        MCT_CHECK_STATUS(pair_enc_encrypt(seed.data, pk.data, pk.data[0], 0xe7,
                                          const_byte_span{ out, n },
                                          byte_span{ wire, sizeof wire }, &wire_len), Status::Ok);
        MCT_CHECK_EQ(wire_len, std::size_t{4 + 176});
    }

    // ---- Decoder: bytes after the NUL, framing errors, stale fields --------
    //
    // Micro-vectors: ts 01 00 00 00, a flags byte, body "A", NUL, then
    // the byte under test, zero-padded to 16 as composite_decrypt yields.
    {
        std::uint8_t p[16] = { 0x01, 0, 0, 0, 0x00, 'A', 0x00, 0x07 };
        TxtMsgPlaintext rt;
        MCT_CHECK_STATUS(decode_txt_msg_plaintext(const_byte_span{ p, sizeof p }, rt), Status::Ok);
        // Inline attempt bits 0 and a non-zero byte after the NUL: read as
        // the (extended) attempt, best-effort per R2.5b.
        MCT_CHECK(rt.extended_attempt);
        MCT_CHECK_EQ(static_cast<int>(rt.attempt), 7);
        MCT_CHECK_EQ(static_cast<int>(rt.flags), 0x00);
        MCT_CHECK_EQ(rt.body.size, std::size_t{1});

        // Inline attempt bits set: the inline value wins, the byte after
        // the NUL is not an attempt.
        p[4] = 0x02;
        MCT_CHECK_STATUS(decode_txt_msg_plaintext(const_byte_span{ p, sizeof p }, rt), Status::Ok);
        MCT_CHECK(!rt.extended_attempt);
        MCT_CHECK_EQ(static_cast<int>(rt.attempt), 2);
        MCT_CHECK_EQ(static_cast<int>(rt.flags), 0x02);

        // No NUL anywhere: malformed.
        std::uint8_t nonul[8] = { 1, 0, 0, 0, 0x00, 'a', 'b', 'c' };
        MCT_CHECK_STATUS(decode_txt_msg_plaintext(const_byte_span{ nonul, sizeof nonul }, rt),
                         Status::MalformedFrame);
        // Shorter than the 5-byte header, and an empty span.
        MCT_CHECK_STATUS(decode_txt_msg_plaintext(const_byte_span{ p, 4 }, rt), Status::MalformedFrame);
        MCT_CHECK_STATUS(decode_txt_msg_plaintext(const_byte_span{}, rt), Status::MalformedFrame);
        // SIGNED_PLAIN (flags 0x08) needs 4 prefix bytes after the header.
        std::uint8_t sp[16] = { 1, 0, 0, 0, 0x08, 0xAA, 0xBB, 0xCC, 0xDD, 'z', 0x00 };
        MCT_CHECK_STATUS(decode_txt_msg_plaintext(const_byte_span{ sp, 8 }, rt), Status::MalformedFrame);

        // A reused struct carries nothing over: decode SIGNED, then PLAIN.
        MCT_CHECK_STATUS(decode_txt_msg_plaintext(const_byte_span{ sp, sizeof sp }, rt), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(rt.sender_prefix[0]), 0xAA);
        MCT_CHECK_EQ(rt.body.size, std::size_t{1});
        p[4] = 0x00;
        MCT_CHECK_STATUS(decode_txt_msg_plaintext(const_byte_span{ p, sizeof p }, rt), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(rt.sender_prefix[0]), 0);
        // ... and a failed decode leaves a default struct, not the last one.
        MCT_CHECK_STATUS(decode_txt_msg_plaintext(const_byte_span{ nonul, sizeof nonul }, rt),
                         Status::MalformedFrame);
        MCT_CHECK_EQ(static_cast<int>(rt.attempt), 0);
        MCT_CHECK(!rt.extended_attempt);
        MCT_CHECK_EQ(rt.timestamp, std::uint32_t{0});
        MCT_CHECK(rt.body.data == nullptr);
    }

    // ---- PAIR-ENC size limits ------------------------------------------------
    //
    // 184 - 4 header bytes = 180, rounded down to whole blocks = 176.
    {
        const Buf seed = hex(payload_vectors::kIdentities[0].seed_hex);
        const Buf peer = hex(payload_vectors::kIdentities[1].pubkey_hex);
        std::uint8_t pt[256] = {};
        std::uint8_t wire[256];
        std::size_t  n = 0;
        MCT_CHECK_EQ(kPairEncMaxCiphertext, std::size_t{176});
        MCT_CHECK_STATUS(pair_enc_encrypt(seed.data, peer.data, peer.data[0], 0xe7,
                                          const_byte_span{ pt, 176 }, byte_span{ wire, sizeof wire }, &n),
                         Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{180});
        MCT_CHECK_STATUS(pair_enc_encrypt(seed.data, peer.data, peer.data[0], 0xe7,
                                          const_byte_span{ pt, 177 }, byte_span{ wire, sizeof wire }, &n),
                         Status::PayloadTooLong);
        MCT_CHECK_STATUS(pair_enc_encrypt(seed.data, peer.data, peer.data[0], 0xe7,
                                          const_byte_span{ pt, static_cast<std::size_t>(-1) },
                                          byte_span{ wire, sizeof wire }, &n),
                         Status::PayloadTooLong);
        MCT_CHECK_STATUS(pair_enc_encrypt(seed.data, peer.data, peer.data[0], 0xe7,
                                          const_byte_span{ pt, 16 }, byte_span{ wire, 19 }, &n),
                         Status::BufferTooSmall);

        PairEncEnvelope env;
        env.ciphertext = const_byte_span{ pt, 176 };
        MCT_CHECK_STATUS(encode_pair_enc_envelope(env, byte_span{ wire, sizeof wire }, &n), Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{180});
        env.ciphertext = const_byte_span{ pt, 192 };
        MCT_CHECK_STATUS(encode_pair_enc_envelope(env, byte_span{ wire, sizeof wire }, &n),
                         Status::PayloadTooLong);
        env.ciphertext = const_byte_span{ pt, 20 };
        MCT_CHECK_STATUS(encode_pair_enc_envelope(env, byte_span{ wire, sizeof wire }, &n),
                         Status::InvalidArgument);

        // Decoder: short and ragged payloads; full re-init on failure.
        const std::uint8_t p[20] = { 0x7d, 0xe7, 0xAA, 0xBB };
        MCT_CHECK_STATUS(decode_pair_enc_envelope(const_byte_span{ p, 20 }, env), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(env.mac[1]), 0xBB);
        MCT_CHECK_STATUS(decode_pair_enc_envelope(const_byte_span{ p, 19 }, env), Status::MalformedFrame);
        MCT_CHECK_EQ(static_cast<int>(env.mac[1]), 0);
        MCT_CHECK_EQ(static_cast<int>(env.dest_hash), 0);
        MCT_CHECK_STATUS(decode_pair_enc_envelope(const_byte_span{ p, 3 }, env), Status::MalformedFrame);
    }

    // ---- ACK-CRC helper limits ----------------------------------------------
    //
    // Expected digests are assembled here from the §14 formula and hashed
    // through the backend directly, independently of the helpers.
    {
        std::uint8_t body[200];
        for (std::size_t i = 0; i < sizeof body; ++i) body[i] = static_cast<std::uint8_t>(0x20 + i % 90);
        std::uint8_t pk[32];
        for (std::size_t i = 0; i < 32; ++i) pk[i] = static_cast<std::uint8_t>(0xA0 + i);
        const std::uint8_t prefix[4] = { 1, 2, 3, 4 };
        std::uint8_t crc[4], want[4];
        std::uint8_t buf[4 + 1 + 4 + 200 + 32];

        // plain: 184 bytes of body is the most a payload field can hold.
        std::memcpy(buf, "\x10\x20\x30\x40\x05", 5);
        std::memcpy(buf + 5, body, kMaxPacketPayload);
        std::memcpy(buf + 5 + kMaxPacketPayload, pk, 32);
        sha_first4(buf, 5 + kMaxPacketPayload + 32, want);
        MCT_CHECK_STATUS(compute_ack_crc_txt_plain(0x40302010u, 0x05,
                                                   const_byte_span{ body, kMaxPacketPayload }, pk, crc),
                         Status::Ok);
        MCT_CHECK_BYTES_EQ(crc, 4, want, 4);
        std::memset(crc, 0xAA, 4);
        MCT_CHECK_STATUS(compute_ack_crc_txt_plain(0x40302010u, 0x05,
                                                   const_byte_span{ body, kMaxPacketPayload + 1 }, pk, crc),
                         Status::PayloadTooLong);
        const std::uint8_t zero4[4] = {};
        MCT_CHECK_BYTES_EQ(crc, 4, zero4, 4);
        MCT_CHECK_STATUS(compute_ack_crc_txt_plain(1, 0, const_byte_span{ nullptr, 3 }, pk, crc),
                         Status::InvalidArgument);
        // An empty body is a legal (empty) message.
        std::memcpy(buf + 5, pk, 32);
        sha_first4(buf, 5 + 32, want);
        MCT_CHECK_STATUS(compute_ack_crc_txt_plain(0x40302010u, 0x05, const_byte_span{}, pk, crc),
                         Status::Ok);
        MCT_CHECK_BYTES_EQ(crc, 4, want, 4);

        // signed: prefix(4) between flags and body, same body limit.
        std::memcpy(buf, "\x10\x20\x30\x40\x09", 5);
        std::memcpy(buf + 5, prefix, 4);
        std::memcpy(buf + 9, body, kMaxPacketPayload);
        std::memcpy(buf + 9 + kMaxPacketPayload, pk, 32);
        sha_first4(buf, 9 + kMaxPacketPayload + 32, want);
        MCT_CHECK_STATUS(compute_ack_crc_txt_signed(0x40302010u, 0x09, prefix,
                                                    const_byte_span{ body, kMaxPacketPayload }, pk, crc),
                         Status::Ok);
        MCT_CHECK_BYTES_EQ(crc, 4, want, 4);
        std::memset(crc, 0xAA, 4);
        MCT_CHECK_STATUS(compute_ack_crc_txt_signed(0x40302010u, 0x09, prefix,
                                                    const_byte_span{ body, kMaxPacketPayload + 1 }, pk, crc),
                         Status::PayloadTooLong);
        MCT_CHECK_BYTES_EQ(crc, 4, zero4, 4);

        // keepalive: needs 9 bytes, hashes exactly the first 9.
        std::memcpy(buf, body, 9);
        std::memcpy(buf + 9, pk, 32);
        sha_first4(buf, 9 + 32, want);
        std::memset(crc, 0xAA, 4);
        MCT_CHECK_STATUS(compute_ack_crc_keepalive(const_byte_span{ body, 8 }, pk, crc),
                         Status::InvalidArgument);
        MCT_CHECK_BYTES_EQ(crc, 4, zero4, 4);
        MCT_CHECK_STATUS(compute_ack_crc_keepalive(const_byte_span{}, pk, crc),
                         Status::InvalidArgument);
        MCT_CHECK_STATUS(compute_ack_crc_keepalive(const_byte_span{ body, 9 }, pk, crc), Status::Ok);
        MCT_CHECK_BYTES_EQ(crc, 4, want, 4);
        MCT_CHECK_STATUS(compute_ack_crc_keepalive(const_byte_span{ body, 16 }, pk, crc), Status::Ok);
        MCT_CHECK_BYTES_EQ(crc, 4, want, 4);
        // Hashing 16 bytes instead of 9 would give a different value.
        std::memcpy(buf, body, 16);
        std::memcpy(buf + 16, pk, 32);
        sha_first4(buf, 16 + 32, want);
        MCT_CHECK(std::memcmp(crc, want, 4) != 0);
    }
    return mctest::report();
}
