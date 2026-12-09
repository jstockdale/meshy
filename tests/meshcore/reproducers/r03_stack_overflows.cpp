// SPDX-License-Identifier: BSD-3-Clause
// R03: fixed-size stack buffers filled from a caller-supplied span with
// no size check.  Each case passes a span one byte (or a few) past the
// internal buffer.
//
// usage: ./r03 <case>
//   packet_hash      Frame.payload.size = 185 (buf is 1+1+184; non-TRACE uses 1+185 = 186 OK, so use TRACE: 2+185)
//   packet_hash_big  Frame.payload.size = 255 (non-TRACE)
//   transport        compute_transport_code payload 185 (buf 185)
//   scope            matches_any_transport_scope with Frame.payload 200
//   ack_plain        compute_ack_crc_txt_plain body 257 (buf 4+1+256+32; body>256 writes pk past end)
//   ack_signed       compute_ack_crc_txt_signed body 257
//   boundary         all of the above at their exact maximum (must be clean)
#define MESHY_MESHCORE_IMPLEMENTATION
#include <meshy/meshcore/meshcore.h>
#include <cstdio>
#include <cstring>
#include <string>

using namespace meshy::meshcore;

static std::uint8_t big[1024];

int main(int argc, char** argv) {
    std::string c = argc > 1 ? argv[1] : "";
    std::memset(big, 0x41, sizeof big);
    std::uint8_t pk[32] = {1};
    std::uint8_t out8[8], out4[4];
    std::uint8_t key[16] = {};

    if (c == "packet_hash") {
        Frame f; f.payload_type = 0x09; f.payload = {big, 185};
        packet_hash(f, out8);
    } else if (c == "packet_hash_big") {
        Frame f; f.payload_type = 0x02; f.payload = {big, 255};
        packet_hash(f, out8);
    } else if (c == "transport") {
        compute_transport_code(key, 0x02, {big, 185});
    } else if (c == "scope") {
        Frame f; f.has_transport_codes = true; f.payload_type = 2; f.payload = {big, 200};
        matches_any_transport_scope(f, key, 1);
    } else if (c == "ack_plain") {
        compute_ack_crc_txt_plain(1, 0, {big, 257}, pk, out4);
    } else if (c == "ack_signed") {
        compute_ack_crc_txt_signed(1, 0, pk, {big, 257}, pk, out4);
    } else if (c == "boundary") {
        Frame f; f.payload_type = 0x09; f.payload = {big, 184}; packet_hash(f, out8);
        compute_transport_code(key, 2, {big, 184});
        compute_ack_crc_txt_plain(1, 0, {big, 256}, pk, out4);
        compute_ack_crc_txt_signed(1, 0, pk, {big, 256}, pk, out4);
        std::puts("boundary clean");
    } else {
        std::puts("unknown case"); return 2;
    }
    std::puts("returned without sanitizer report");
    return 0;
}
