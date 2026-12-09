// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_hex.cpp
//
// Hex codec correctness.  The QR-provisioning path (§16.1) is
// "32 lowercase hex characters" for a 16-byte PSK; we test that case
// with both fixture PSKs from the synthetic pack (through
// tests/meshcore/scripts/gen_synthetic_envelope_inc.py), plus general
// round-trips, mixed-case decode, and the error paths (odd length,
// invalid character, output buffer too small, null pointers).  Every
// error path must leave the output untouched and *written at 0.

#include "test_main.h"
#include "meshy/meshcore/meshcore.h"
#include "synthetic_envelope.inc"

#include <cstdio>
#include <cstring>

namespace {
const std::uint8_t* as_b(const char* s) {
    return reinterpret_cast<const std::uint8_t*>(s);
}
std::uint8_t* as_mb(char* s) {
    return reinterpret_cast<std::uint8_t*>(s);
}
meshy::meshcore::const_byte_span text(const char* s) {
    return meshy::meshcore::const_byte_span{ as_b(s), std::strlen(s) };
}

// Decode `s` into a sentinel-filled buffer of `out_size` bytes and check
// the refusal: status `want`, nothing written, *written reset to 0.
void expect_refused(const char* s, meshy::meshcore::Status want, std::size_t out_size = 16) {
    std::printf("[refuse] \"%s\" into %zu bytes\n", s, out_size);
    std::uint8_t out[16];
    std::memset(out, 0xEE, sizeof out);
    std::size_t written = 99;
    MCT_CHECK_STATUS(meshy::meshcore::hex_decode(text(s), meshy::meshcore::byte_span{ out, out_size },
                                               &written),
                     want);
    MCT_CHECK_EQ(written, std::size_t{0});
    bool untouched = true;
    for (std::uint8_t b : out) untouched = untouched && b == 0xEE;
    MCT_CHECK(untouched);
}
}  // namespace

int main() {
    using meshy::meshcore::byte_span;
    using meshy::meshcore::const_byte_span;
    using meshy::meshcore::Status;
    using meshy::meshcore::hex_encode;
    using meshy::meshcore::hex_decode;

    // ---- empty round-trip --------------------------------------------------
    {
        char     out_hex[1] = {'X'};   // sentinel
        std::size_t written = 99;
        Status s = hex_encode(const_byte_span{}, byte_span{as_mb(out_hex), 0}, &written);
        MCT_CHECK_STATUS(s, Status::Ok);
        MCT_CHECK_EQ(written, std::size_t{0});
        MCT_CHECK_EQ(out_hex[0], 'X');  // not touched

        written = 99;
        MCT_CHECK_STATUS(hex_decode(const_byte_span{}, byte_span{}, &written), Status::Ok);
        MCT_CHECK_EQ(written, std::size_t{0});
    }

    // ---- known short value: "abc" is 61 62 63 in ASCII ---------------------
    {
        const std::uint8_t bytes[3] = {0x61, 0x62, 0x63};  // "abc"
        char   out_hex[6];
        std::size_t written = 0;
        Status s = hex_encode(const_byte_span{bytes, 3},
                              byte_span{as_mb(out_hex), 6},
                              &written);
        MCT_CHECK_STATUS(s, Status::Ok);
        MCT_CHECK_EQ(written, std::size_t{6});
        MCT_CHECK_BYTES_EQ(as_b(out_hex), 6, as_b("616263"), 6);
    }

    // ---- Every byte value encodes lowercase and decodes back ---------------
    {
        std::uint8_t all[256];
        for (int i = 0; i < 256; ++i) all[i] = static_cast<std::uint8_t>(i);
        char enc[512];
        std::size_t w = 0;
        MCT_CHECK_STATUS(hex_encode(const_byte_span{ all, 256 }, byte_span{ as_mb(enc), 512 }, &w),
                         Status::Ok);
        MCT_CHECK_EQ(w, std::size_t{512});
        bool lower = true;
        for (char c : enc) lower = lower && ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
        MCT_CHECK(lower);
        MCT_CHECK_BYTES_EQ(as_b(enc) + 2 * 0xAB, 2, as_b("ab"), 2);
        std::uint8_t dec[256];
        std::size_t w2 = 0;
        MCT_CHECK_STATUS(hex_decode(const_byte_span{ as_b(enc), w }, byte_span{ dec, 256 }, &w2),
                         Status::Ok);
        MCT_CHECK_EQ(w2, std::size_t{256});
        MCT_CHECK_BYTES_EQ(dec, w2, all, 256);
    }

    // ---- QR-style PSK round-trip (§16.1), both fixture PSKs ----------------
    MCT_CHECK_EQ(synthetic_envelope::kChannelPsks_count, std::size_t{2});
    for (std::size_t i = 0; i < synthetic_envelope::kChannelPsks_count; ++i) {
        const auto& c = synthetic_envelope::kChannelPsks[i];
        std::printf("[psk]   %s\n", c.name);
        const std::size_t hex_len = std::strlen(c.psk_hex);
        MCT_CHECK_EQ(hex_len, 2 * c.psk_len);

        std::uint8_t dec[32];
        std::size_t dec_written = 0;
        MCT_CHECK_STATUS(hex_decode(text(c.psk_hex), byte_span{dec, sizeof dec}, &dec_written),
                         Status::Ok);
        MCT_CHECK_EQ(dec_written, c.psk_len);

        // Re-encoding gives the pack's lowercase spelling back.
        char enc[64];
        std::size_t written = 0;
        MCT_CHECK_STATUS(hex_encode(const_byte_span{dec, dec_written},
                                    byte_span{as_mb(enc), sizeof enc}, &written),
                         Status::Ok);
        MCT_CHECK_EQ(written, hex_len);
        MCT_CHECK_BYTES_EQ(as_b(enc), written, as_b(c.psk_hex), hex_len);
    }

    // ---- mixed case decode -------------------------------------------------
    {
        std::uint8_t out[4];
        std::size_t  written = 0;
        MCT_CHECK_STATUS(hex_decode(const_byte_span{as_b("DeAdBeEf"), 8},
                                    byte_span{out, 4}, &written),
                         Status::Ok);
        MCT_CHECK_EQ(written, std::size_t{4});
        const std::uint8_t expected[4] = {0xDE, 0xAD, 0xBE, 0xEF};
        MCT_CHECK_BYTES_EQ(out, 4, expected, 4);
    }

    // ---- error paths: refused, nothing written -----------------------------
    expect_refused("abc",      Status::OddLengthHex);
    expect_refused("ag",       Status::InvalidHex);       // 'g' is not hex
    expect_refused("0x12",     Status::InvalidHex);       // no prefix allowed
    expect_refused("12 3",     Status::InvalidHex);
    // A bad character after good pairs: the good pairs are not written.
    expect_refused("aabbccgg", Status::InvalidHex);
    expect_refused("aabbcc\n0", Status::InvalidHex);
    // Validity is checked before size: a bad string is InvalidHex even
    // when the buffer is also too small.
    expect_refused("zz",       Status::InvalidHex, 0);
    expect_refused("aabbccdd", Status::BufferTooSmall, 1);
    expect_refused("aabbccdd", Status::BufferTooSmall, 3);

    {
        std::uint8_t out[4];
        std::size_t w = 99;
        MCT_CHECK_STATUS(hex_decode(const_byte_span{ nullptr, 2 }, byte_span{ out, 4 }, &w),
                         Status::InvalidArgument);
        MCT_CHECK_EQ(w, std::size_t{0});
        MCT_CHECK_STATUS(hex_decode(text("aabb"), byte_span{ nullptr, 4 }, &w),
                         Status::InvalidArgument);

        // Output buffer too small for encode: nothing written.
        const std::uint8_t in[2] = {0x01, 0x02};
        char too_small[3];
        std::memset(too_small, 'x', sizeof too_small);
        w = 99;
        MCT_CHECK_STATUS(hex_encode(const_byte_span{in, 2}, byte_span{as_mb(too_small), 3}, &w),
                         Status::BufferTooSmall);
        MCT_CHECK_EQ(w, std::size_t{0});
        MCT_CHECK_EQ(too_small[0], 'x');

        char enc[8];
        MCT_CHECK_STATUS(hex_encode(const_byte_span{ nullptr, 2 }, byte_span{ as_mb(enc), 8 }, &w),
                         Status::InvalidArgument);
        MCT_CHECK_STATUS(hex_encode(const_byte_span{ in, 2 }, byte_span{ nullptr, 8 }, &w),
                         Status::InvalidArgument);
        // 2 * size would wrap: refused before the span is read.
        MCT_CHECK_STATUS(hex_encode(const_byte_span{ in, static_cast<std::size_t>(-1) / 2 + 1 },
                                    byte_span{ as_mb(enc), 8 }, &w),
                         Status::InvalidArgument);
    }

    return mctest::report();
}
