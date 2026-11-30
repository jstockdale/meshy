// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_hex.cpp
//
// Hex codec correctness.  The QR-provisioning path (§16.1) is
// "32 lowercase hex characters" for a 16-byte PSK; we test that case
// explicitly, plus general round-trips, mixed-case decode, and the
// error paths (odd length, invalid character, output buffer too small).

#include "test_main.h"
#include "meshcore/meshcore.h"

#include <cstring>

namespace {
const std::uint8_t* as_b(const char* s) {
    return reinterpret_cast<const std::uint8_t*>(s);
}
std::uint8_t* as_mb(char* s) {
    return reinterpret_cast<std::uint8_t*>(s);
}
}  // namespace

int main() {
    using meshcore_lite::byte_span;
    using meshcore_lite::const_byte_span;
    using meshcore_lite::Status;
    using meshcore_lite::hex_encode;
    using meshcore_lite::hex_decode;

    // ---- empty round-trip --------------------------------------------------
    {
        char     out_hex[1] = {'X'};   // sentinel
        std::size_t written = 99;
        Status s = hex_encode(const_byte_span{}, byte_span{as_mb(out_hex), 0}, &written);
        MCT_CHECK_STATUS(s, Status::Ok);
        MCT_CHECK_EQ(written, std::size_t{0});
        MCT_CHECK_EQ(out_hex[0], 'X');  // not touched
    }

    // ---- known short value (FIPS-style "abc" prefix) ----------------------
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

    // ---- 32-char QR-style PSK round-trip (§16.1) --------------------------
    {
        // 16-byte PSK from the synthetic vectors' "public" channel fixture.
        const std::uint8_t psk[16] = {
            0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a,
            0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd, 0x72,
        };
        char enc[32];
        std::size_t written = 0;
        MCT_CHECK_STATUS(hex_encode(const_byte_span{psk, 16},
                                    byte_span{as_mb(enc), 32}, &written),
                         Status::Ok);
        MCT_CHECK_EQ(written, std::size_t{32});
        MCT_CHECK_BYTES_EQ(as_b(enc), 32,
                           as_b("8b3387e9c5cdea6ac9e5edbaa115cd72"), 32);

        std::uint8_t dec[16];
        std::size_t dec_written = 0;
        MCT_CHECK_STATUS(hex_decode(const_byte_span{as_b(enc), 32},
                                    byte_span{dec, 16}, &dec_written),
                         Status::Ok);
        MCT_CHECK_EQ(dec_written, std::size_t{16});
        MCT_CHECK_BYTES_EQ(dec, 16, psk, 16);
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

    // ---- error paths -------------------------------------------------------
    {
        std::uint8_t out[8];

        // Odd length input.
        Status s = hex_decode(const_byte_span{as_b("abc"), 3},
                              byte_span{out, 8});
        MCT_CHECK_STATUS(s, Status::OddLengthHex);

        // Invalid character ('g' is not hex).
        s = hex_decode(const_byte_span{as_b("ag"), 2},
                       byte_span{out, 8});
        MCT_CHECK_STATUS(s, Status::InvalidHex);

        // Output buffer too small for decode.
        s = hex_decode(const_byte_span{as_b("aabbccdd"), 8},
                       byte_span{out, 1});
        MCT_CHECK_STATUS(s, Status::BufferTooSmall);

        // Output buffer too small for encode.
        const std::uint8_t in[2] = {0x01, 0x02};
        char too_small[3];
        s = hex_encode(const_byte_span{in, 2},
                       byte_span{as_mb(too_small), 3});
        MCT_CHECK_STATUS(s, Status::BufferTooSmall);
    }

    return mctest::report();
}
