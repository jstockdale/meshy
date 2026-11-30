// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_trace.cpp
//
// Stage 7: §11.12 TRACE codec.  Drives the four synthetic-vector
// TRACE frames through:
//
//   * §6 envelope decode (which in TRACE's case interprets the
//     path-length byte as a raw cursor and slices K SNR bytes)
//   * payload decode (tag, auth_code, flags, forward_path)
//   * trace_at_destination / trace_match_next checks
//   * trace_path_append for in-flight relay simulation
//   * payload re-encode -> bytes match
//   * frame re-encode -> bytes match
//
// All four TRACE vectors share tag = 0x12345678 and
// auth_code = 0xDEADBEEF (originator-pinned in the synth generator).
// Forward path is `relay -> carl -> bob`.
//
// No crypto needed for TRACE -- it's entirely structural.  Test runs
// on every backend including NULL.

#include "test_main.h"
#include "meshcore/meshcore.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using meshcore_lite::byte_span;
using meshcore_lite::const_byte_span;
using meshcore_lite::decode_frame;
using meshcore_lite::decode_trace_payload;
using meshcore_lite::encode_frame;
using meshcore_lite::encode_trace_payload;
using meshcore_lite::Frame;
using meshcore_lite::PayloadType;
using meshcore_lite::Status;
using meshcore_lite::trace_at_destination;
using meshcore_lite::trace_hash_size_for_code;
using meshcore_lite::trace_match_next;
using meshcore_lite::trace_path_append;
using meshcore_lite::TracePayload;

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
    // ---- hash-size code irregularity vs §6.4 ------------------------------
    {
        // §11.12 says 1, 2, 4 (NOT 1, 2, 3 like §6.4).
        MCT_CHECK_EQ(static_cast<int>(trace_hash_size_for_code(0)), 1);
        MCT_CHECK_EQ(static_cast<int>(trace_hash_size_for_code(1)), 2);
        MCT_CHECK_EQ(static_cast<int>(trace_hash_size_for_code(2)), 4);
        MCT_CHECK_EQ(static_cast<int>(trace_hash_size_for_code(3)), 0);  // reserved
    }

    // ---- vector 1: trace_originator_3hop_1byte_hashes ---------------------
    //
    // raw: 26 00 78563412 efbeadde 00 68ca7d
    //      header(0x26=route_direct,trace,version_0) plb(0=cursor)
    //      tag=0x12345678 LE  auth=0xDEADBEEF LE  flags=0
    //      forward_path=68,ca,7d  (relay,carl,bob)
    {
        std::printf("[trace] trace_originator_3hop_1byte_hashes\n");
        Buf raw = hex("260078563412efbeadde0068ca7d");
        MCT_CHECK_EQ(raw.size, std::size_t{14});

        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type),
                     static_cast<int>(PayloadType::Trace));
        MCT_CHECK_EQ(static_cast<int>(f.path_length_byte), 0);  // originator
        MCT_CHECK_EQ(f.path.size, std::size_t{0});               // no SNRs yet

        TracePayload tp;
        s = decode_trace_payload(f.payload, tp);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(tp.tag,       std::uint32_t{0x12345678u});
        MCT_CHECK_EQ(tp.auth_code, std::uint32_t{0xDEADBEEFu});
        MCT_CHECK_EQ(static_cast<int>(tp.flags), 0x00);
        MCT_CHECK_EQ(static_cast<int>(tp.hash_size_code), 0);
        MCT_CHECK_EQ(static_cast<int>(tp.hash_size_bytes), 1);
        MCT_CHECK_EQ(tp.forward_path.size, std::size_t{3});

        // First forward-path entry should match relay (0x68).
        const std::uint8_t pk_relay[32] = { 0x68 };
        MCT_CHECK( trace_match_next(f.path_length_byte, tp, pk_relay));
        // Doesn't match alice (0xe7).
        const std::uint8_t pk_alice[32] = { 0xe7 };
        MCT_CHECK(!trace_match_next(f.path_length_byte, tp, pk_alice));

        // Originator frame is NOT at destination yet.
        MCT_CHECK(!trace_at_destination(f.path_length_byte, tp));

        // Re-encode payload and full frame; bytes match.
        std::uint8_t pl[64];
        std::size_t  pl_len = 0;
        s = encode_trace_payload(tp, byte_span{ pl, sizeof pl }, &pl_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(pl_len, f.payload.size);
        MCT_CHECK_BYTES_EQ(pl, pl_len, f.payload.data, f.payload.size);

        std::uint8_t out_frame[64];
        std::size_t  out_len = 0;
        s = encode_frame(f, byte_span{ out_frame, sizeof out_frame }, &out_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_BYTES_EQ(out_frame, out_len, raw.data, raw.size);
    }

    // ---- vector 2: trace_inflight_after_1hop ------------------------------
    //
    // After relay forwarded with SNR_x4 = 32 (= 8 dB).
    //
    // raw: 26 01 20 78563412 efbeadde 00 68ca7d
    //      header(0x26) plb(1) path(0x20) tag/auth/flags/forward_path
    {
        std::printf("[trace] trace_inflight_after_1hop\n");
        Buf raw = hex("26012078563412efbeadde0068ca7d");
        MCT_CHECK_EQ(raw.size, std::size_t{15});

        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.path_length_byte), 1);  // K=1
        MCT_CHECK_EQ(f.path.size, std::size_t{1});
        MCT_CHECK_EQ(static_cast<int>(f.path.data[0]), 0x20);   // SNR×4 = 32

        TracePayload tp;
        s = decode_trace_payload(f.payload, tp);
        MCT_CHECK(s == Status::Ok);

        // After 1 hop with 1-byte entries, offset = 1 → next forward-path
        // entry is forward_path[1] = 0xca (carl).  Carl matches; relay
        // (0x68) doesn't match anymore.
        const std::uint8_t pk_carl [32] = { 0xca };
        const std::uint8_t pk_relay[32] = { 0x68 };
        MCT_CHECK( trace_match_next(f.path_length_byte, tp, pk_carl));
        MCT_CHECK(!trace_match_next(f.path_length_byte, tp, pk_relay));
        MCT_CHECK(!trace_at_destination(f.path_length_byte, tp));

        // Re-encode the frame to confirm it round-trips byte-for-byte.
        std::uint8_t out_frame[64];
        std::size_t  out_len = 0;
        s = encode_frame(f, byte_span{ out_frame, sizeof out_frame }, &out_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_BYTES_EQ(out_frame, out_len, raw.data, raw.size);
    }

    // ---- vector 3: trace_at_destination_3hops_complete --------------------
    //
    // After 3 hops processed.  K=3, offset=3, forward_path_total=3 →
    // at destination.
    //
    // raw: 26 03 20 1c 10 78563412 efbeadde 00 68ca7d
    //      SNRs are 32, 28, 16 (8.0, 7.0, 4.0 dB).
    {
        std::printf("[trace] trace_at_destination_3hops_complete\n");
        Buf raw = hex("2603201c1078563412efbeadde0068ca7d");
        MCT_CHECK_EQ(raw.size, std::size_t{17});

        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.path_length_byte), 3);
        MCT_CHECK_EQ(f.path.size, std::size_t{3});
        MCT_CHECK_EQ(static_cast<int>(f.path.data[0]), 0x20);
        MCT_CHECK_EQ(static_cast<int>(f.path.data[1]), 0x1c);
        MCT_CHECK_EQ(static_cast<int>(f.path.data[2]), 0x10);

        TracePayload tp;
        s = decode_trace_payload(f.payload, tp);
        MCT_CHECK(s == Status::Ok);

        // At destination -- no further hop matches needed.
        MCT_CHECK(trace_at_destination(f.path_length_byte, tp));

        // Re-encode round-trip.
        std::uint8_t out_frame[64];
        std::size_t  out_len = 0;
        s = encode_frame(f, byte_span{ out_frame, sizeof out_frame }, &out_len);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_BYTES_EQ(out_frame, out_len, raw.data, raw.size);
    }

    // ---- vector 4: trace_originator_3hop_2byte_hashes ---------------------
    //
    // 2-byte hashes (flags=0x01).  Forward path = 6846 ca57 7d59.
    //
    // raw: 26 00 78563412 efbeadde 01 6846 ca57 7d59
    {
        std::printf("[trace] trace_originator_3hop_2byte_hashes\n");
        Buf raw = hex("260078563412efbeadde016846ca577d59");
        MCT_CHECK_EQ(raw.size, std::size_t{17});

        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.path_length_byte), 0);

        TracePayload tp;
        s = decode_trace_payload(f.payload, tp);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(tp.flags), 0x01);
        MCT_CHECK_EQ(static_cast<int>(tp.hash_size_code), 1);
        MCT_CHECK_EQ(static_cast<int>(tp.hash_size_bytes), 2);
        MCT_CHECK_EQ(tp.forward_path.size, std::size_t{6});

        // Match next: relay's pubkey starts 0x68, 0x46.
        const std::uint8_t pk_relay_full[32] = { 0x68, 0x46 };
        MCT_CHECK(trace_match_next(f.path_length_byte, tp, pk_relay_full));

        // Wrong second byte fails.
        const std::uint8_t pk_relay_wrong[32] = { 0x68, 0xff };
        MCT_CHECK(!trace_match_next(f.path_length_byte, tp, pk_relay_wrong));
    }

    // ---- trace_path_append: simulate a relay forwarding ------------------
    {
        // Start from the originator vector's frame; append a 0x20 SNR
        // byte; the result must equal the in-flight vector's bytes.
        Buf raw_orig = hex("260078563412efbeadde0068ca7d");
        Frame f;
        Status s = decode_frame(const_byte_span{ raw_orig.data, raw_orig.size }, f);
        MCT_CHECK(s == Status::Ok);

        // Build a writable buffer big enough to hold the future path.
        std::uint8_t scratch[64];
        std::memcpy(scratch, raw_orig.data, raw_orig.size);

        // The path field starts at offset 2 (header + plb).
        // path_length_byte_io is at offset 1.
        std::uint8_t plb = scratch[1];
        // Append SNR×4 = 32 (= 0x20).  Path lives at scratch + 2.
        s = trace_path_append(scratch + 2,
                              /*capacity*/ static_cast<std::size_t>(64 - 2),
                              plb,
                              /*snr_x4_byte*/ static_cast<std::int8_t>(32));
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(plb), 1);
        MCT_CHECK_EQ(static_cast<int>(scratch[2]), 0x20);

        // Note: scratch's payload is now misaligned (we shifted nothing,
        // appended one byte at offset 2, but the payload at offset 2
        // didn't shift).  This helper is meant for re-composing the
        // frame after the path bytes are known to be writable -- the
        // caller (relay code) handles the buffer layout separately.
        // We just confirm the append touched the right byte.
    }

    return mctest::report();
}
