// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_base64.cpp
//
// Base64 codec correctness with RFC 4648 vectors and the meshcore-lite
// rules (encode emits canonical '=' padding; decode accepts both
// padded and unpadded input).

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
    using meshcore_lite::base64_encode;
    using meshcore_lite::base64_decode;
    using meshcore_lite::base64_encoded_size;

    // ---- size helper -------------------------------------------------------
    {
        MCT_CHECK_EQ(base64_encoded_size(0),  std::size_t{0});
        MCT_CHECK_EQ(base64_encoded_size(1),  std::size_t{4});
        MCT_CHECK_EQ(base64_encoded_size(2),  std::size_t{4});
        MCT_CHECK_EQ(base64_encoded_size(3),  std::size_t{4});
        MCT_CHECK_EQ(base64_encoded_size(4),  std::size_t{8});
        MCT_CHECK_EQ(base64_encoded_size(16), std::size_t{24});
    }

    // ---- RFC 4648 §10 test vectors (encode) -------------------------------
    {
        struct Pair { const char* in; const char* out; };
        const Pair table[] = {
            { "",       ""         },
            { "f",      "Zg=="     },
            { "fo",     "Zm8="     },
            { "foo",    "Zm9v"     },
            { "foob",   "Zm9vYg==" },
            { "fooba",  "Zm9vYmE=" },
            { "foobar", "Zm9vYmFy" },
        };
        for (const auto& p : table) {
            const std::size_t in_len  = std::strlen(p.in);
            const std::size_t out_len = std::strlen(p.out);
            char enc[16];
            std::size_t written = 0;
            Status s = base64_encode(const_byte_span{as_b(p.in), in_len},
                                     byte_span{as_mb(enc), sizeof enc},
                                     &written);
            MCT_CHECK_STATUS(s, Status::Ok);
            MCT_CHECK_EQ(written, out_len);
            MCT_CHECK_BYTES_EQ(as_b(enc), written, as_b(p.out), out_len);
        }
    }

    // ---- RFC 4648 §10 test vectors (decode), with and without padding -----
    {
        struct Pair { const char* enc; const char* expected; };
        const Pair table[] = {
            { "",         ""       },
            { "Zg==",     "f"      },
            { "Zm8=",     "fo"     },
            { "Zm9v",     "foo"    },
            { "Zm9vYg==", "foob"   },
            { "Zm9vYmE=", "fooba"  },
            { "Zm9vYmFy", "foobar" },
            // Same inputs without padding — must still decode.
            { "Zg",       "f"      },
            { "Zm8",      "fo"     },
            { "Zm9vYg",   "foob"   },
            { "Zm9vYmE",  "fooba"  },
        };
        for (const auto& p : table) {
            std::uint8_t out[16];
            std::size_t  written = 0;
            Status s = base64_decode(const_byte_span{as_b(p.enc), std::strlen(p.enc)},
                                     byte_span{out, sizeof out},
                                     &written);
            MCT_CHECK_STATUS(s, Status::Ok);
            const std::size_t exp_len = std::strlen(p.expected);
            MCT_CHECK_EQ(written, exp_len);
            MCT_CHECK_BYTES_EQ(out, written, as_b(p.expected), exp_len);
        }
    }

    // ---- 16-byte PSK round-trip (the channel-PSK use case in §12.1) -------
    {
        const std::uint8_t psk[16] = {
            0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a,
            0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd, 0x72,
        };
        char enc[32];
        std::size_t enc_written = 0;
        MCT_CHECK_STATUS(base64_encode(const_byte_span{psk, 16},
                                       byte_span{as_mb(enc), sizeof enc},
                                       &enc_written),
                         Status::Ok);
        MCT_CHECK_EQ(enc_written, std::size_t{24});  // base64_encoded_size(16)

        std::uint8_t dec[16];
        std::size_t  dec_written = 0;
        MCT_CHECK_STATUS(base64_decode(const_byte_span{as_b(enc), enc_written},
                                       byte_span{dec, sizeof dec},
                                       &dec_written),
                         Status::Ok);
        MCT_CHECK_EQ(dec_written, std::size_t{16});
        MCT_CHECK_BYTES_EQ(dec, dec_written, psk, 16);
    }

    // ---- error paths -------------------------------------------------------
    {
        std::uint8_t out[16];

        // Disallowed character.  '!' is not in the standard alphabet.
        MCT_CHECK_STATUS(base64_decode(const_byte_span{as_b("Zm9!"), 4},
                                       byte_span{out, sizeof out}),
                         Status::InvalidBase64);

        // Disallowed character at tail position too.
        MCT_CHECK_STATUS(base64_decode(const_byte_span{as_b("Z!"), 2},
                                       byte_span{out, sizeof out}),
                         Status::InvalidBase64);

        // Too much padding (3 '=' is never valid).
        MCT_CHECK_STATUS(base64_decode(const_byte_span{as_b("Zg==="), 5},
                                       byte_span{out, sizeof out}),
                         Status::InvalidBase64);

        // Length residue 1 (mod 4) is not a real base64 input.
        MCT_CHECK_STATUS(base64_decode(const_byte_span{as_b("Z"), 1},
                                       byte_span{out, sizeof out}),
                         Status::InvalidBase64);

        // Output buffer too small.
        MCT_CHECK_STATUS(base64_decode(const_byte_span{as_b("Zm9vYmFy"), 8},
                                       byte_span{out, 2}),
                         Status::BufferTooSmall);

        // Encode output too small.
        const std::uint8_t in[3] = {1, 2, 3};
        char too_small[3];
        MCT_CHECK_STATUS(base64_encode(const_byte_span{in, 3},
                                       byte_span{as_mb(too_small), 3}),
                         Status::BufferTooSmall);
    }

    return mctest::report();
}
