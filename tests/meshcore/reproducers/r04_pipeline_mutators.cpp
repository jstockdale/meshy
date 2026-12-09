// SPDX-License-Identifier: BSD-3-Clause
// R04: in-place frame mutators (pipeline.h) and path helpers (wire.h,
// payload_trace.h).
//
// usage: ./r04 <case>
//   flood_underflow     prepare_flood_forward on a buffer whose path-length
//                       byte claims more path than *frame_len_io holds
//                       -> tail_bytes = frame_len - tail_off underflows,
//                       memmove(SIZE_MAX-ish).
//   flood_tcflag        same defect reached with a frame that decode_frame
//                       accepted, when the caller passes the wrong
//                       has_transport_codes flag (plb_off lands on an
//                       attacker-chosen payload byte).
//   direct_len_gt_buf   prepare_direct_forward with *frame_len_io > frame_buf.size
//   flood_len_gt_buf    prepare_flood_forward with *frame_len_io > frame_buf.size
//   pop_overlong        path_pop_first with a path-length byte whose
//                       hop*size exceeds kMaxPath (64) on a 64-byte buffer
//   trace_direct        prepare_direct_forward on a valid direct TRACE:
//                       silently drops an SNR byte (wrong result, no crash)
//   trace_flood         prepare_flood_forward on TRACE K=64: produces a
//                       frame decode_frame then rejects
//   trace_append_inframe trace_path_append with the in-frame path pointer:
//                       overwrites the first payload byte (TRACE tag)
//   limits              63-hop / 64-byte / 255-byte boundaries (must be clean
//                       and return the right Status)
#define MESHY_MESHCORE_IMPLEMENTATION
#include <meshy/meshcore/meshcore.h>
#include <cstdio>
#include <cstring>
#include <string>

using namespace meshy::meshcore;

static void hexdump(const char* l, const std::uint8_t* p, std::size_t n) {
    std::printf("%s (%zu): ", l, n);
    for (std::size_t i = 0; i < n; ++i) std::printf("%02x", p[i]);
    std::printf("\n");
}

int main(int argc, char** argv) {
    std::string c = argc > 1 ? argv[1] : "";
    std::uint8_t pk[32]; std::memset(pk, 0x68, 32);

    if (c == "flood_underflow") {
        std::uint8_t buf[255] = {};
        buf[0] = pack_header(1, 2);   // flood TXT_MSG
        buf[1] = 0x3E;                // 62 hops x 1 byte claimed
        std::size_t len = 10;         // but only 10 bytes in the frame
        Status s = prepare_flood_forward({buf, sizeof buf}, &len, pk);
        std::printf("returned %s len=%zu\n", to_string(s), len);
    } else if (c == "flood_tcflag") {
        // Valid Flood (route 1) frame, 0 hops; payload chosen by attacker so
        // that byte 5 (where plb would be if transport codes were present)
        // is 0x3E.
        std::uint8_t buf[255] = {};
        std::uint8_t frame[] = { pack_header(1, 2), 0x00, 0xAA, 0xBB, 0xCC, 0x3E, 0x01, 0x02 };
        std::memcpy(buf, frame, sizeof frame);
        Frame f; std::printf("decode_frame: %s\n", to_string(decode_frame({buf, sizeof frame}, f)));
        std::size_t len = sizeof frame;
        // Caller bug: passes `true` (e.g. derived from a stale Frame or from
        // the route_type of a different packet).
        Status s = prepare_flood_forward({buf, sizeof buf}, &len, pk);
        std::printf("returned %s len=%zu\n", to_string(s), len);
    } else if (c == "direct_len_gt_buf") {
        std::uint8_t* heap = new std::uint8_t[8];
        heap[0] = pack_header(2, 2); heap[1] = 0x02; heap[2] = 0x68; heap[3] = 0x11;
        std::size_t len = 40;         // claims 40 bytes, buffer is 8
        Status s = prepare_direct_forward({heap, 8}, &len);
        std::printf("returned %s len=%zu\n", to_string(s), len);
        delete[] heap;
    } else if (c == "flood_len_gt_buf") {
        std::uint8_t* heap = new std::uint8_t[8];
        heap[0] = pack_header(1, 2); heap[1] = 0x00;
        std::size_t len = 7;          // fine...
        // ...but frame_buf.size (8) < len after a caller miscount; here len=8 and size=8
        len = 8;
        Status s = prepare_flood_forward({heap, 8}, &len, pk);
        std::printf("len==size: %s (expect BufferTooSmall)\n", to_string(s));
        len = 20;                     // > size: check new_frame_len > size catches it
        s = prepare_flood_forward({heap, 8}, &len, pk);
        std::printf("len>size: %s\n", to_string(s));
        delete[] heap;
    } else if (c == "pop_overlong") {
        std::uint8_t* path = new std::uint8_t[64];
        std::memset(path, 0x11, 64);
        std::uint8_t plb = pack_path_length_byte(63, 2);   // 63 x 3 = 189 bytes
        Status s = path_pop_first(path, plb);
        std::printf("returned %s\n", to_string(s));
        delete[] path;
    } else if (c == "trace_direct") {
        // Direct TRACE: plb K=3 (3 SNR bytes), payload tag|auth|flags|fwd(4x1)
        std::uint8_t buf[64] = {};
        std::uint8_t frame[] = { pack_header(2, 9), 0x03, 0xF1, 0xF2, 0xF3,
                                 0x78,0x56,0x34,0x12, 0xEF,0xBE,0xAD,0xDE, 0x00,
                                 0x68, 0xCA, 0x7D, 0xE7 };
        std::memcpy(buf, frame, sizeof frame);
        std::size_t len = sizeof frame;
        Frame f; decode_frame({buf, len}, f);
        std::printf("before: K=%u snr_path=", f.path_length_byte); hexdump("", f.path.data, f.path.size);
        std::printf("direct_route_role says %d (3=NotDirect)\n", (int)direct_route_role(f, pk));
        Status s = prepare_direct_forward({buf, sizeof buf}, &len);
        decode_frame({buf, len}, f);
        std::printf("prepare_direct_forward on TRACE: %s; after: K=%u snr_path=", to_string(s), f.path_length_byte);
        hexdump("", f.path.data, f.path.size);
    } else if (c == "trace_flood") {
        std::uint8_t buf[255] = {};
        std::size_t len = 0;
        buf[len++] = pack_header(2, 9);
        buf[len++] = 64;                              // K = 64 SNR bytes (max)
        for (int i = 0; i < 64; ++i) buf[len++] = 0x10;
        const std::uint8_t pl[] = {0x78,0x56,0x34,0x12, 0xEF,0xBE,0xAD,0xDE, 0x00, 0x68};
        std::memcpy(buf + len, pl, sizeof pl); len += sizeof pl;
        Frame f; std::printf("decode before: %s\n", to_string(decode_frame({buf, len}, f)));
        Status s = prepare_flood_forward({buf, sizeof buf}, &len, pk);
        std::printf("prepare_flood_forward on TRACE K=64: %s, new plb=0x%02x\n", to_string(s), buf[1]);
        std::printf("decode after: %s\n", to_string(decode_frame({buf, len}, f)));
    } else if (c == "trace_append_inframe") {
        std::uint8_t buf[64] = {};
        std::uint8_t frame[] = { pack_header(2, 9), 0x00,
                                 0x78,0x56,0x34,0x12, 0xEF,0xBE,0xAD,0xDE, 0x00, 0x68, 0xCA };
        std::memcpy(buf, frame, sizeof frame);
        std::uint8_t plb = buf[1];
        // Natural call: path starts at buf+2, capacity = room left in buffer.
        Status s = trace_path_append(buf + 2, sizeof buf - 2, plb, static_cast<std::int8_t>(-20));
        buf[1] = plb;
        Frame f; decode_frame({buf, sizeof frame + 0}, f);
        TracePayload tp; decode_trace_payload(f.payload, tp);
        std::printf("trace_path_append: %s; tag now 0x%08x (was 0x12345678), payload shrank to %zu\n",
                    to_string(s), tp.tag, f.payload.size);
    } else if (c == "limits") {
        // 63 hops: flood append must give HopCountOverflow.
        std::uint8_t buf[255] = {};
        buf[0] = pack_header(1, 2); buf[1] = pack_path_length_byte(63, 0);
        std::size_t len = 2 + 63 + 10;
        std::printf("63 hops x1: %s\n", to_string(prepare_flood_forward({buf, sizeof buf}, &len, pk)));
        // 21 hops x3 = 63 -> +3 = 66 > 64 -> PathTooLong
        buf[1] = pack_path_length_byte(21, 2); len = 2 + 63 + 10;
        std::printf("21 hops x3: %s\n", to_string(prepare_flood_forward({buf, sizeof buf}, &len, pk)));
        // 31 hops x2 = 62 -> 64 OK
        buf[1] = pack_path_length_byte(31, 1); len = 2 + 62 + 10;
        std::printf("31 hops x2: %s len=%zu\n", to_string(prepare_flood_forward({buf, sizeof buf}, &len, pk)), len);
        // largest legal frame: tc + 63 path + 184 payload = 253 -> flood -> 254
        std::memset(buf, 0, sizeof buf);
        buf[0] = pack_header(0, 2); buf[5] = pack_path_length_byte(63, 0); len = 1 + 4 + 1 + 63 + 184;
        Frame f; std::printf("decode 253: %s\n", to_string(decode_frame({buf, len}, f)));
        std::printf("flood 253->: %s len=%zu\n", to_string(prepare_flood_forward({buf, sizeof buf}, &len, pk)), len);
        std::printf("decode after: %s\n", to_string(decode_frame({buf, len}, f)));
        // direct forward at exactly 1 hop
        std::uint8_t d[] = { pack_header(2, 2), 0x01, 0x68 };
        len = sizeof d;
        std::printf("direct 1hop no payload: %s len=%zu plb=%02x\n", to_string(prepare_direct_forward({d, sizeof d}, &len)), len, d[1]);
    } else {
        std::puts("unknown case"); return 2;
    }
    return 0;
}
