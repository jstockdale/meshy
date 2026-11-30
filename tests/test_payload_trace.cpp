// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_payload_trace.cpp
//
// §11.12 TRACE codec.  Drives the four synthetic-pack TRACE frames, taken
// from payload_vectors.inc (generated from the JSON; no hex typed here),
// and asserts every field the JSON states:
//
//   * the raw path-length cursor and the SNR log in the path field,
//     against path_field_hex, snr_log_hex, snr_log_db_x4 and
//     snr_log_db (times four), and hops_processed;
//   * tag, auth_code, flags, hash_size_code, hash_size_bytes and the full
//     forward_path bytes from the payload;
//   * is_at_destination, and which fixture matches the next entry;
//   * the §7 packet hash (it covers the cursor byte for TRACE), where a
//     crypto backend is available;
//   * payload and frame re-encode to the exact bytes.
//
// Then the encoder's rejections, the decoder's negatives, and the
// standalone-path append helper, with hand-built micro-vectors.
//
// Structural only, so it runs on every backend; the packet hash is
// skipped under NULL (MESHY_MESHCORE_TEST_NULL_BACKEND), where SHA-256 aborts.

#include "test_main.h"
#include "vector_util.h"
#include "meshy/meshcore/meshcore.h"
#include "payload_vectors.inc"

#include <cstdio>
#include <cstring>

namespace {

using namespace meshy::meshcore;
using vu::Buf;
using vu::hex;

#if defined(MESHY_MESHCORE_TEST_NULL_BACKEND)
constexpr bool kWithCrypto = false;
#else
constexpr bool kWithCrypto = true;
#endif

void check_int8_list(const Frame& f, const int* list, long count) {
    if (count < 0) return;                          // not stated
    MCT_CHECK_EQ(static_cast<long>(f.path.size), count);
    if (static_cast<long>(f.path.size) != count) return;
    for (long i = 0; i < count; ++i) {
        const auto b = static_cast<std::int8_t>(f.path.data[static_cast<std::size_t>(i)]);
        MCT_CHECK_EQ(static_cast<int>(b), list[i]);
    }
}

}  // namespace

int main() {
    // ---- hash-size code irregularity vs §6.4 ------------------------------
    // §11.12 says 1, 2, 4 (NOT 1, 2, 3 like §6.4); code 3 is reserved.
    MCT_CHECK_EQ(static_cast<int>(trace_hash_size_for_code(0)), 1);
    MCT_CHECK_EQ(static_cast<int>(trace_hash_size_for_code(1)), 2);
    MCT_CHECK_EQ(static_cast<int>(trace_hash_size_for_code(2)), 4);
    MCT_CHECK_EQ(static_cast<int>(trace_hash_size_for_code(3)), 0);

    // ---- The four synthetic-pack TRACE frames ------------------------------
    MCT_CHECK_EQ(payload_vectors::kTraceVecs_count, std::size_t{4});
    std::size_t snr_lists_checked = 0, at_dest_checked = 0, next_hop_checked = 0;
    for (std::size_t i = 0; i < payload_vectors::kTraceVecs_count; ++i) {
        const auto& v = payload_vectors::kTraceVecs[i];
        std::printf("[trace] %s\n", v.label);
        const Buf raw = hex(v.raw_frame_hex);
        MCT_CHECK_EQ(raw.size, v.frame_len);

        Frame f;
        MCT_CHECK_STATUS(decode_frame(raw.span(), f), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.route_type),   v.route_type);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type), v.payload_type);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type), static_cast<int>(PayloadType::Trace));

        // Path side: raw cursor K, and K SNR bytes in the path field.
        MCT_CHECK_EQ(static_cast<int>(f.path_length_byte), v.path_length_byte_raw);
        MCT_CHECK_EQ(f.path.size, static_cast<std::size_t>(v.path_length_byte_raw));
        if (v.path_field_hex) {
            const Buf want = hex(v.path_field_hex);
            MCT_CHECK_EQ(f.path.size, want.size);
            if (want.size == f.path.size && want.size > 0) {
                MCT_CHECK_BYTES_EQ(f.path.data, f.path.size, want.data, want.size);
            }
        }
        if (v.snr_log_hex) {
            const Buf want = hex(v.snr_log_hex);
            MCT_CHECK_EQ(f.path.size, want.size);
            if (want.size == f.path.size && want.size > 0) {
                MCT_CHECK_BYTES_EQ(f.path.data, f.path.size, want.data, want.size);
            }
        }
        check_int8_list(f, v.snr_log_db_x4,  v.snr_log_db_x4_count);
        check_int8_list(f, v.snr_from_db_x4, v.snr_from_db_x4_count);
        if (v.snr_log_db_x4_count >= 0)  ++snr_lists_checked;
        if (v.snr_from_db_x4_count >= 0) ++snr_lists_checked;
        if (v.hops_processed >= 0) {
            MCT_CHECK_EQ(static_cast<int>(f.path_length_byte), v.hops_processed);
        }

        if (kWithCrypto) {
            std::uint8_t h[8];
            MCT_CHECK_STATUS(packet_hash(f, h), Status::Ok);
            const Buf want = hex(v.packet_hash_hex);
            MCT_CHECK_BYTES_EQ(h, sizeof h, want.data, want.size);
        }

        // Payload side.
        TracePayload tp;
        MCT_CHECK_STATUS(decode_trace_payload(f.payload, tp), Status::Ok);
        MCT_CHECK_EQ(tp.tag,       v.tag);
        MCT_CHECK_EQ(tp.auth_code, v.auth_code);
        if (v.flags_byte >= 0) MCT_CHECK_EQ(static_cast<int>(tp.flags), v.flags_byte);
        MCT_CHECK_EQ(static_cast<int>(tp.hash_size_code), v.hash_size_code);
        MCT_CHECK_EQ(static_cast<int>(tp.flags & 0x03u), v.hash_size_code);
        if (v.hash_size_bytes >= 0) MCT_CHECK_EQ(static_cast<int>(tp.hash_size_bytes), v.hash_size_bytes);
        MCT_CHECK_EQ(static_cast<int>(tp.hash_size_bytes), 1 << v.hash_size_code);
        const Buf fwd = hex(v.forward_path_hex);
        MCT_CHECK_EQ(tp.forward_path.size, fwd.size);
        if (tp.forward_path.size == fwd.size && fwd.size > 0) {
            MCT_CHECK_BYTES_EQ(tp.forward_path.data, tp.forward_path.size, fwd.data, fwd.size);
        }

        const bool at_dest = trace_at_destination(f.path_length_byte, tp);
        if (v.is_at_destination >= 0) {
            MCT_CHECK_EQ(at_dest, v.is_at_destination == 1);
            ++at_dest_checked;
        }

        // The next forward-path entry names exactly one fixture; it, and
        // no other fixture, matches.
        if (!at_dest) {
            const std::size_t off =
                static_cast<std::size_t>(f.path_length_byte) * tp.hash_size_bytes;
            std::size_t matches = 0;
            for (std::size_t k = 0; k < payload_vectors::kIdentities_count; ++k) {
                const Buf pk = hex(payload_vectors::kIdentities[k].pubkey_hex);
                const bool names_it =
                    std::memcmp(fwd.data + off, pk.data, tp.hash_size_bytes) == 0;
                MCT_CHECK_EQ(trace_match_next(f.path_length_byte, tp, pk.data), names_it);
                if (names_it) ++matches;
            }
            MCT_CHECK_EQ(matches, std::size_t{1});
            ++next_hop_checked;
        } else {
            const Buf pk = hex(payload_vectors::kIdentities[0].pubkey_hex);
            MCT_CHECK(!trace_match_next(f.path_length_byte, tp, pk.data));
        }

        // Re-encode payload and frame byte-for-byte.
        std::uint8_t pl[kMaxPacketPayload];
        std::size_t  pl_len = 0;
        MCT_CHECK_STATUS(encode_trace_payload(tp, byte_span{ pl, sizeof pl }, &pl_len), Status::Ok);
        MCT_CHECK_BYTES_EQ(pl, pl_len, f.payload.data, f.payload.size);
        std::uint8_t out[kMaxFrameSize];
        std::size_t  out_len = 0;
        MCT_CHECK_STATUS(encode_frame(f, byte_span{ out, sizeof out }, &out_len), Status::Ok);
        MCT_CHECK_BYTES_EQ(out, out_len, raw.data, raw.size);
    }
    MCT_CHECK(snr_lists_checked >= 2);
    MCT_CHECK(at_dest_checked >= 1);
    MCT_CHECK(next_hop_checked >= 2);

    // ---- Encoder rejections ------------------------------------------------
    //
    // Hand-built TracePayloads; each case changes one field of a valid
    // 1-byte-hash payload.
    {
        std::uint8_t fp[256];
        for (std::size_t i = 0; i < sizeof fp; ++i) fp[i] = static_cast<std::uint8_t>(i + 1);
        std::uint8_t out[256];
        std::size_t  n = 0;

        TracePayload ok;
        ok.tag = 0x01020304u;
        ok.auth_code = 0x05060708u;
        ok.flags = 0x00;
        ok.hash_size_code = 0;
        ok.hash_size_bytes = 1;
        ok.forward_path = const_byte_span{ fp, 3 };
        MCT_CHECK_STATUS(encode_trace_payload(ok, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{12});

        TracePayload t = ok;
        t.flags = 0x04;                       // reserved bit 2 set
        MCT_CHECK_STATUS(encode_trace_payload(t, byte_span{ out, sizeof out }, &n), Status::InvalidArgument);
        t = ok; t.flags = 0x80;               // reserved bit 7 set
        MCT_CHECK_STATUS(encode_trace_payload(t, byte_span{ out, sizeof out }, &n), Status::InvalidArgument);
        t = ok; t.flags = 0x01;               // flags code 1, field code 0
        MCT_CHECK_STATUS(encode_trace_payload(t, byte_span{ out, sizeof out }, &n), Status::InvalidArgument);
        // Reserved code 3 gets the same status on encode as on decode,
        // whatever hash_size_bytes claims.
        t = ok; t.flags = 0x03; t.hash_size_code = 3; t.hash_size_bytes = 8;
        MCT_CHECK_STATUS(encode_trace_payload(t, byte_span{ out, sizeof out }, &n), Status::ReservedSizeCode);
        t.hash_size_bytes = 0;
        MCT_CHECK_STATUS(encode_trace_payload(t, byte_span{ out, sizeof out }, &n), Status::ReservedSizeCode);
        t = ok; t.flags = 0x01; t.hash_size_code = 1; t.hash_size_bytes = 1;   // 1 << 1 is 2
        MCT_CHECK_STATUS(encode_trace_payload(t, byte_span{ out, sizeof out }, &n), Status::InvalidArgument);
        t.hash_size_bytes = 2; t.forward_path = const_byte_span{ fp, 3 };       // ragged: 1.5 entries
        MCT_CHECK_STATUS(encode_trace_payload(t, byte_span{ out, sizeof out }, &n), Status::InvalidArgument);
        t.forward_path = const_byte_span{ fp, 4 };
        MCT_CHECK_STATUS(encode_trace_payload(t, byte_span{ out, sizeof out }, &n), Status::Ok);

        // At most 63 entries ("at most 63 hops"), at every entry size.
        t = ok; t.forward_path = const_byte_span{ fp, 63 };
        MCT_CHECK_STATUS(encode_trace_payload(t, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{9 + 63});
        t.forward_path = const_byte_span{ fp, 64 };
        MCT_CHECK_STATUS(encode_trace_payload(t, byte_span{ out, sizeof out }, &n), Status::InvalidArgument);
        t.flags = 0x01; t.hash_size_code = 1; t.hash_size_bytes = 2;
        t.forward_path = const_byte_span{ fp, 126 };
        MCT_CHECK_STATUS(encode_trace_payload(t, byte_span{ out, sizeof out }, &n), Status::Ok);
        t.forward_path = const_byte_span{ fp, 128 };
        MCT_CHECK_STATUS(encode_trace_payload(t, byte_span{ out, sizeof out }, &n), Status::InvalidArgument);

        // With 4-byte entries the 184-byte payload field binds first:
        // 9 + 43 * 4 = 181 fits, 9 + 44 * 4 = 185 does not.
        t.flags = 0x02; t.hash_size_code = 2; t.hash_size_bytes = 4;
        t.forward_path = const_byte_span{ fp, 172 };
        MCT_CHECK_STATUS(encode_trace_payload(t, byte_span{ out, sizeof out }, &n), Status::Ok);
        MCT_CHECK_EQ(n, std::size_t{181});
        t.forward_path = const_byte_span{ fp, 176 };
        MCT_CHECK_STATUS(encode_trace_payload(t, byte_span{ out, sizeof out }, &n), Status::PayloadTooLong);

        // Output one byte short.
        MCT_CHECK_STATUS(encode_trace_payload(ok, byte_span{ out, 11 }, &n), Status::BufferTooSmall);
    }

    // ---- Decoder: strict framing, lenient reserved bits, full re-init ------
    {
        // 9-byte header + forward path; flags at offset 8.
        std::uint8_t p[16] = { 0x78, 0x56, 0x34, 0x12, 0xef, 0xbe, 0xad, 0xde, 0x01,
                               0x68, 0x46, 0xca };
        TracePayload tp;
        // Ragged: 3 forward-path bytes with 2-byte entries.
        MCT_CHECK_STATUS(decode_trace_payload(const_byte_span{ p, 12 }, tp), Status::MalformedFrame);
        // Reserved size code 3.
        p[8] = 0x03;
        MCT_CHECK_STATUS(decode_trace_payload(const_byte_span{ p, 12 }, tp), Status::ReservedSizeCode);
        // 8 bytes: shorter than tag + auth + flags.
        p[8] = 0x00;
        MCT_CHECK_STATUS(decode_trace_payload(const_byte_span{ p, 8 }, tp), Status::MalformedFrame);
        MCT_CHECK_STATUS(decode_trace_payload(const_byte_span{}, tp), Status::MalformedFrame);
        // Exactly 9 bytes: a trace with an empty forward path is well formed.
        MCT_CHECK_STATUS(decode_trace_payload(const_byte_span{ p, 9 }, tp), Status::Ok);
        MCT_CHECK_EQ(tp.forward_path.size, std::size_t{0});

        // Reserved bits are accepted on receive and reported as received.
        p[8] = 0xF4;   // reserved bits set, code 0
        MCT_CHECK_STATUS(decode_trace_payload(const_byte_span{ p, 12 }, tp), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(tp.flags), 0xF4);
        MCT_CHECK_EQ(static_cast<int>(tp.hash_size_code), 0);
        MCT_CHECK_EQ(tp.forward_path.size, std::size_t{3});
        // ... but the encoder will not send them.
        std::uint8_t out[32];
        std::size_t  n = 0;
        MCT_CHECK_STATUS(encode_trace_payload(tp, byte_span{ out, sizeof out }, &n),
                         Status::InvalidArgument);

        // A failed decode leaves a default struct, not the previous one.
        p[8] = 0x03;
        MCT_CHECK_STATUS(decode_trace_payload(const_byte_span{ p, 12 }, tp), Status::ReservedSizeCode);
        MCT_CHECK_EQ(tp.tag, std::uint32_t{0});
        MCT_CHECK_EQ(static_cast<int>(tp.flags), 0);
        MCT_CHECK_EQ(static_cast<int>(tp.hash_size_bytes), 0);
        MCT_CHECK(tp.forward_path.data == nullptr);
    }

    // ---- trace_path_append on a standalone path buffer ---------------------
    {
        std::uint8_t path[kMaxPath] = {};
        std::uint8_t cursor = 0;
        MCT_CHECK_STATUS(trace_path_append(path, sizeof path, cursor, static_cast<std::int8_t>(32)),
                         Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(cursor), 1);
        MCT_CHECK_EQ(static_cast<int>(path[0]), 0x20);
        MCT_CHECK_STATUS(trace_path_append(path, sizeof path, cursor, static_cast<std::int8_t>(-8)),
                         Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(path[1]), 0xF8);
        MCT_CHECK_EQ(static_cast<int>(cursor), 2);

        // The 64th SNR byte fits (§6.5), a 65th does not.
        cursor = 63;
        MCT_CHECK_STATUS(trace_path_append(path, sizeof path, cursor, 1), Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(cursor), 64);
        MCT_CHECK_STATUS(trace_path_append(path, sizeof path, cursor, 1), Status::PathTooLong);
        MCT_CHECK_EQ(static_cast<int>(cursor), 64);
        // A buffer too small for the next byte.
        cursor = 4;
        MCT_CHECK_STATUS(trace_path_append(path, 4, cursor, 1), Status::BufferTooSmall);
        MCT_CHECK_EQ(static_cast<int>(cursor), 4);
    }

    return mctest::report();
}
