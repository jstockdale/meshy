// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_multipart.cpp
//
// §11.13 MULTIPART codec and the synthetic single ACK
// (decode_multipart_ack).
//
// The pack's MULTIPART vector comes from
// tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json through
// tests/meshcore/scripts/gen_pipeline_vectors_inc.py.  The 5-byte, 3-byte,
// 6-byte and non-ACK inner payloads are hand-built micro-vectors derived
// from it, as each case says.
//
// Purely structural; runs under every backend including NULL.

#include "test_main.h"
#include "meshy/meshcore/meshcore.h"
#include "pipeline_vectors.inc"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using namespace meshy::meshcore;
namespace pv = pipeline_vectors;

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
    MCT_CHECK_EQ(pv::kMultiparts_count, std::size_t{5});   // pack v1.2.1: one, and four on the inner-ACK ring key

    // ---- sub-header pack/unpack (arithmetic micro-tests) ---------------
    {
        MCT_CHECK_EQ(static_cast<int>(pack_multipart_sub_header(2, 3)), 0x23);
        MCT_CHECK_EQ(static_cast<int>(multipart_remaining(0x23)),       2);
        MCT_CHECK_EQ(static_cast<int>(multipart_inner_type(0x23)),      3);
        MCT_CHECK_EQ(static_cast<int>(pack_multipart_sub_header(15, 15)), 0xFF);
        MCT_CHECK_EQ(static_cast<int>(multipart_remaining(0xFF)),         15);
        MCT_CHECK_EQ(static_cast<int>(multipart_inner_type(0xFF)),        15);
        MCT_CHECK_EQ(static_cast<int>(pack_multipart_sub_header(0, 0)), 0x00);
        // The low-level packer masks; encode_multipart refuses instead.
        MCT_CHECK_EQ(static_cast<int>(pack_multipart_sub_header(0x12, 0x34)), 0x24);
    }

    // ---- the pack's vectors -------------------------------------------
    //
    // Every MULTIPART vector: the frame, the sub-header, the inner ACK (4
    // bytes, or the 6-byte form of §11.6), and re-encoding to the payload.
    std::size_t six_byte_inner = 0;
    for (std::size_t i = 0; i < pv::kMultiparts_count; ++i) {
        const pv::MultipartVec& mv = pv::kMultiparts[i];
        std::printf("[mp]    %s\n", mv.label);
        const Buf mraw = hex(mv.raw_frame_hex);
        Frame mf;
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ mraw.data, mraw.size }, mf), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(mf.payload_type), static_cast<int>(PayloadType::Multipart));
        const Buf path = hex(mv.path_hex);
        MCT_CHECK_BYTES_EQ(mf.path.data, mf.path.size, path.data, path.size);
        MCT_CHECK_EQ(unsigned{mf.payload.data[0]}, mv.sub_header);

        MultipartHeader mh;
        MCT_CHECK_STATUS(decode_multipart(mf.payload, mh), Status::Ok);
        MCT_CHECK_EQ(unsigned{mh.remaining}, mv.remaining);
        MCT_CHECK_EQ(unsigned{mh.inner_payload_type}, mv.inner_payload_type);
        const Buf inner = hex(mv.inner_payload_hex);
        MCT_CHECK_BYTES_EQ(mh.inner_payload.data, mh.inner_payload.size, inner.data, inner.size);
        MCT_CHECK(inner.size == 4 || inner.size == 6);
        if (inner.size == 6) ++six_byte_inner;

        // §11.13 synthetic single ACK: all four CRC bytes.
        const Buf crc = hex(mv.inner_ack_crc_hex);
        AckDecoded a;
        MCT_CHECK_STATUS(decode_multipart_ack(mh, a), Status::Ok);
        MCT_CHECK_BYTES_EQ(a.crc, 4, crc.data, crc.size);
        if (inner.size == 4) {
            MCT_CHECK(!a.has_unsynced_count);
            MCT_CHECK_EQ(a.unsynced_count, std::uint8_t{0});
        }

        // Re-encode to the exact payload bytes.
        std::uint8_t out[16];
        std::size_t  out_len = 0;
        MCT_CHECK_STATUS(encode_multipart(mh, byte_span{ out, sizeof out }, &out_len), Status::Ok);
        MCT_CHECK_BYTES_EQ(out, out_len, mf.payload.data, mf.payload.size);
    }
    MCT_CHECK_EQ(six_byte_inner, std::size_t{1});

    // ---- §7.2 (v1.2.1): the ring key of an ACK inside a MULTIPART ---------
    //
    // sha256(0x0A || payload without its first byte)[0..8]: the MULTIPART
    // type, and the payload less the sub-header byte, so the count of
    // remaining parts is not in the key.  The library does not compute this
    // key: its dedup still puts the inner checksum in the ACK-checksum ring
    // (CORRECTIONS.md, R8.4a, not landed).  The pack's values are checked
    // here against the formula, worked with the backend's SHA-256, so that
    // the vectors are understood before the code is written.
    std::uint8_t probe[32];
    const bool have_sha256 = detail::current_backend()->sha256(probe, 0, probe);
    if (!have_sha256) {
        std::printf("[note]  no SHA-256 on this backend: the inner-ACK ring key is not checked here\n");
    } else {
        std::size_t pairs = 0;
        for (std::size_t i = 0; i < pv::kMultiparts_count; ++i) {
            const pv::MultipartVec& mv = pv::kMultiparts[i];
            const Buf mraw = hex(mv.raw_frame_hex);
            Frame mf;
            MCT_CHECK_STATUS(decode_frame(const_byte_span{ mraw.data, mraw.size }, mf), Status::Ok);
            const Buf want = hex(mv.inner_ack_ring_key_hex);
            std::uint8_t in[1 + 16], digest[32];
            in[0] = static_cast<std::uint8_t>(PayloadType::Multipart);
            MCT_CHECK(mf.payload.size >= 1 && mf.payload.size <= 17);
            std::memcpy(in + 1, mf.payload.data + 1, mf.payload.size - 1);
            MCT_CHECK(detail::current_backend()->sha256(in, mf.payload.size, digest));
            MCT_CHECK_BYTES_EQ(digest, 8, want.data, want.size);

            // It is not the frame's own packet hash ...
            std::uint8_t ph[8];
            MCT_CHECK_STATUS(packet_hash(mf, ph), Status::Ok);
            MCT_CHECK(std::memcmp(ph, digest, 8) != 0);
            // ... and not the packet hash of a standalone ACK with the same
            // bytes (type 0x03 where this has 0x0A).
            in[0] = static_cast<std::uint8_t>(PayloadType::Ack);
            std::uint8_t as_ack[32];
            MCT_CHECK(detail::current_backend()->sha256(in, mf.payload.size, as_ack));
            MCT_CHECK(std::memcmp(as_ack, digest, 8) != 0);

            // A vector the pack pairs this one with: another count of
            // remaining parts, another frame, the same key.
            if (mv.pair_label) {
                bool found = false;
                for (std::size_t k = 0; k < pv::kMultiparts_count; ++k) {
                    if (std::strcmp(pv::kMultiparts[k].label, mv.pair_label) != 0) continue;
                    found = true;
                    ++pairs;
                    MCT_CHECK(std::strcmp(pv::kMultiparts[k].inner_ack_ring_key_hex,
                                          mv.inner_ack_ring_key_hex) == 0);
                    MCT_CHECK(pv::kMultiparts[k].remaining != mv.remaining);
                    MCT_CHECK(std::strcmp(pv::kMultiparts[k].raw_frame_hex, mv.raw_frame_hex) != 0);
                }
                MCT_CHECK(found);
            }
        }
        MCT_CHECK_EQ(pairs, std::size_t{2});
        std::printf("[note]  the MULTIPART inner-ACK ring key is checked against its formula; the library does not compute it\n");
    }

    // The first vector is the one the micro-vectors below are built from.
    const pv::MultipartVec& v = pv::kMultiparts[0];
    const Buf raw = hex(v.raw_frame_hex);
    Frame f;
    {
        MCT_CHECK_STATUS(decode_frame(const_byte_span{ raw.data, raw.size }, f), Status::Ok);
        // Same CRC as the standalone ACK vectors that carry it: the 4-byte
        // flood and direct ones and the two 6-byte ones.
        std::size_t same = 0;
        for (std::size_t i = 0; i < pv::kFrames_count; ++i) {
            if (pv::kFrames[i].payload_type != 3) continue;
            if (std::strcmp(pv::kFrames[i].ack_crc_hex, v.inner_ack_crc_hex) == 0) ++same;
        }
        MCT_CHECK_EQ(same, std::size_t{4});
    }

    // ---- inner ACK forms (micro-vectors from the pack's payload) -------
    {
        // 5-byte inner ACK: the vector's payload with 0x07 appended.
        std::uint8_t p5[16];
        std::memcpy(p5, f.payload.data, f.payload.size);
        p5[f.payload.size] = 0x07;
        MultipartHeader mh;
        MCT_CHECK_STATUS(decode_multipart(const_byte_span{ p5, f.payload.size + 1 }, mh), Status::Ok);
        AckDecoded a;
        MCT_CHECK_STATUS(decode_multipart_ack(mh, a), Status::Ok);
        MCT_CHECK_BYTES_EQ(a.crc, 4, f.payload.data + 1, 4);
        MCT_CHECK(a.has_unsynced_count);
        MCT_CHECK_EQ(a.unsynced_count, std::uint8_t{0x07});

        // 6-byte inner (one more byte, 0xEE): accepted, the extra ignored
        // (R4.Q3).
        p5[f.payload.size + 1] = 0xEE;
        MCT_CHECK_STATUS(decode_multipart(const_byte_span{ p5, f.payload.size + 2 }, mh), Status::Ok);
        MCT_CHECK_STATUS(decode_multipart_ack(mh, a), Status::Ok);
        MCT_CHECK_BYTES_EQ(a.crc, 4, f.payload.data + 1, 4);
        MCT_CHECK_EQ(a.unsynced_count, std::uint8_t{0x07});

        // 3-byte inner: the vector's payload less its last byte.
        MCT_CHECK_STATUS(decode_multipart(const_byte_span{ f.payload.data, f.payload.size - 1 }, mh),
                         Status::Ok);
        MCT_CHECK_EQ(mh.inner_payload.size, std::size_t{3});
        MCT_CHECK_STATUS(decode_multipart_ack(mh, a), Status::MalformedFrame);
        MCT_CHECK(!a.has_unsynced_count);
        const std::uint8_t zero4[4] = {};
        MCT_CHECK_BYTES_EQ(a.crc, 4, zero4, 4);
        // Sub-header only: empty inner.
        MCT_CHECK_STATUS(decode_multipart(const_byte_span{ f.payload.data, 1 }, mh), Status::Ok);
        MCT_CHECK_STATUS(decode_multipart_ack(mh, a), Status::MalformedFrame);

        // Non-ACK inner type: every type but 3, same 4 body bytes.
        for (unsigned t = 0; t < 16; ++t) {
            std::uint8_t p[5];
            std::memcpy(p, f.payload.data, 5);
            p[0] = pack_multipart_sub_header(2, static_cast<std::uint8_t>(t));
            MCT_CHECK_STATUS(decode_multipart(const_byte_span{ p, 5 }, mh), Status::Ok);
            const Status s = decode_multipart_ack(mh, a);
            if (t == 3) MCT_CHECK_STATUS(s, Status::Ok);
            else        MCT_CHECK_STATUS(s, Status::InvalidArgument);
        }
        // Output is reset on a refusal after a success.
        MCT_CHECK_STATUS(decode_multipart(const_byte_span{ p5, f.payload.size + 1 }, mh), Status::Ok);
        MCT_CHECK_STATUS(decode_multipart_ack(mh, a), Status::Ok);
        mh.inner_payload_type = 0x05;
        MCT_CHECK_STATUS(decode_multipart_ack(mh, a), Status::InvalidArgument);
        MCT_CHECK(!a.has_unsynced_count);
        MCT_CHECK_BYTES_EQ(a.crc, 4, zero4, 4);
    }

    // ---- decode_multipart: empty, reset --------------------------------
    {
        MultipartHeader mh;
        MCT_CHECK_STATUS(decode_multipart(f.payload, mh), Status::Ok);
        std::uint8_t empty[1] = { 0 };
        MCT_CHECK_STATUS(decode_multipart(const_byte_span{ empty, 0 }, mh), Status::MalformedFrame);
        MCT_CHECK_EQ(mh.remaining, std::uint8_t{0});
        MCT_CHECK_EQ(mh.inner_payload_type, std::uint8_t{0});
        MCT_CHECK(mh.inner_payload.data == nullptr && mh.inner_payload.size == 0);
        MCT_CHECK_STATUS(decode_multipart(const_byte_span{}, mh), Status::MalformedFrame);
    }

    // ---- encode_multipart refusals -------------------------------------
    {
        MultipartHeader mh;
        MCT_CHECK_STATUS(decode_multipart(f.payload, mh), Status::Ok);
        std::uint8_t out[200];
        std::size_t  out_len = 77;

        MultipartHeader bad = mh;
        bad.remaining = 16;           // would be masked to 0 on the wire
        MCT_CHECK_STATUS(encode_multipart(bad, byte_span{ out, sizeof out }, &out_len),
                         Status::InvalidArgument);
        bad = mh;
        bad.inner_payload_type = 0x13;
        MCT_CHECK_STATUS(encode_multipart(bad, byte_span{ out, sizeof out }, &out_len),
                         Status::InvalidArgument);
        bad = mh;
        bad.inner_payload.data = nullptr;
        MCT_CHECK_STATUS(encode_multipart(bad, byte_span{ out, sizeof out }, &out_len),
                         Status::InvalidArgument);
        // An inner size that would wrap 1 + size, and the 183-byte limit.
        bad = mh;
        bad.inner_payload.size = static_cast<std::size_t>(-1);
        MCT_CHECK_STATUS(encode_multipart(bad, byte_span{ out, sizeof out }, &out_len),
                         Status::PayloadTooLong);
        std::uint8_t big[184] = {};
        bad.inner_payload = const_byte_span{ big, 184 };
        MCT_CHECK_STATUS(encode_multipart(bad, byte_span{ out, sizeof out }, &out_len),
                         Status::PayloadTooLong);
        bad.inner_payload = const_byte_span{ big, 183 };
        MCT_CHECK_STATUS(encode_multipart(bad, byte_span{ out, sizeof out }, &out_len), Status::Ok);
        MCT_CHECK_EQ(out_len, std::size_t{184});
        out_len = 77;
        MCT_CHECK_STATUS(encode_multipart(mh, byte_span{ out, 4 }, &out_len), Status::BufferTooSmall);
        MCT_CHECK_STATUS(encode_multipart(mh, byte_span{ nullptr, 5 }, &out_len), Status::InvalidArgument);
        MCT_CHECK_EQ(out_len, std::size_t{77});
        // Empty inner payload with a null pointer is fine.
        MultipartHeader e;
        e.remaining = 1;
        e.inner_payload_type = 3;
        MCT_CHECK_STATUS(encode_multipart(e, byte_span{ out, 1 }, &out_len), Status::Ok);
        MCT_CHECK_EQ(out_len, std::size_t{1});
        MCT_CHECK_EQ(out[0], std::uint8_t{0x13});
    }

    return mctest::report();
}
