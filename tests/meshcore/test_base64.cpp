// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_base64.cpp
//
// Base64 codec: RFC 4648 section 10 vectors, and the strict decoder
// rules base64.h documents (channel PSKs are key material, §12.1):
//
//   * input length a multiple of 4, so unpadded input is refused;
//   * '=' only as the last one or two characters;
//   * unused bits before the padding must be zero, so each byte string
//     has exactly one accepted spelling ("QR==" is not "QQ==");
//   * on any error the output buffer is untouched and *written is 0.
//
// The fixture PSK round trip uses the synthetic pack's channel PSKs and
// their base64 spelling computed by Python's base64 module, both from
// tests/meshcore/scripts/gen_synthetic_envelope_inc.py.  The RFC strings and the
// malformed inputs below are hand-written micro-vectors; each comment
// says why the input is (in)valid.

#include "test_main.h"
#include "meshy/meshcore/meshcore.h"
#include "synthetic_envelope.inc"

#include <cstdio>
#include <cstring>

namespace {

using meshy::meshcore::byte_span;
using meshy::meshcore::const_byte_span;
using meshy::meshcore::Status;

const std::uint8_t* as_b(const char* s) {
    return reinterpret_cast<const std::uint8_t*>(s);
}
std::uint8_t* as_mb(char* s) {
    return reinterpret_cast<std::uint8_t*>(s);
}
const_byte_span text(const char* s) {
    return const_byte_span{ as_b(s), std::strlen(s) };
}

constexpr char kAlphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// Decode `s` into a sentinel-filled buffer and check it is refused with
// `want`, with nothing written and *written reset to 0.
void expect_refused(const char* s, Status want, std::size_t out_size = 64) {
    std::printf("[refuse] \"%s\"\n", s);
    std::uint8_t out[64];
    std::memset(out, 0xEE, sizeof out);
    std::size_t written = 99;
    MCT_CHECK_STATUS(meshy::meshcore::base64_decode(text(s), byte_span{ out, out_size }, &written),
                     want);
    MCT_CHECK_EQ(written, std::size_t{0});
    bool untouched = true;
    for (std::uint8_t b : out) untouched = untouched && b == 0xEE;
    MCT_CHECK(untouched);
}

}  // namespace

int main() {
    using meshy::meshcore::base64_encode;
    using meshy::meshcore::base64_decode;
    using meshy::meshcore::base64_encoded_size;

    // ---- size helper -------------------------------------------------------
    {
        MCT_CHECK_EQ(base64_encoded_size(0),  std::size_t{0});
        MCT_CHECK_EQ(base64_encoded_size(1),  std::size_t{4});
        MCT_CHECK_EQ(base64_encoded_size(2),  std::size_t{4});
        MCT_CHECK_EQ(base64_encoded_size(3),  std::size_t{4});
        MCT_CHECK_EQ(base64_encoded_size(4),  std::size_t{8});
        MCT_CHECK_EQ(base64_encoded_size(16), std::size_t{24});
        MCT_CHECK_EQ(base64_encoded_size(32), std::size_t{44});
    }

    // ---- RFC 4648 §10 test vectors, both directions ------------------------
    {
        struct Pair { const char* raw; const char* enc; };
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
            std::printf("[rfc4648] \"%s\" <-> \"%s\"\n", p.raw, p.enc);
            const std::size_t raw_len = std::strlen(p.raw);
            const std::size_t enc_len = std::strlen(p.enc);

            char enc[16];
            std::size_t written = 99;
            MCT_CHECK_STATUS(base64_encode(const_byte_span{ as_b(p.raw), raw_len },
                                           byte_span{ as_mb(enc), sizeof enc }, &written),
                             Status::Ok);
            MCT_CHECK_EQ(written, enc_len);
            MCT_CHECK_BYTES_EQ(as_b(enc), written, as_b(p.enc), enc_len);

            std::uint8_t dec[16];
            written = 99;
            MCT_CHECK_STATUS(base64_decode(text(p.enc), byte_span{ dec, sizeof dec }, &written),
                             Status::Ok);
            MCT_CHECK_EQ(written, raw_len);
            MCT_CHECK_BYTES_EQ(dec, written, as_b(p.raw), raw_len);
        }
    }

    // ---- Unpadded input is refused ------------------------------------------
    //
    // §12.1 imports PSKs from base64 strings and does not ask for the
    // unpadded form, so the decoder accepts only what the encoder emits.
    expect_refused("Zg",      Status::InvalidBase64);
    expect_refused("Zm8",     Status::InvalidBase64);
    expect_refused("Zm9vYg",  Status::InvalidBase64);
    expect_refused("Zm9vYmE", Status::InvalidBase64);

    // ---- Malformed padding (reviewer cases and neighbours) -----------------
    expect_refused("QQ=",      Status::InvalidBase64);   // length 3
    expect_refused("QQQQ==",   Status::InvalidBase64);   // length 6
    expect_refused("QUJD=",    Status::InvalidBase64);   // length 5
    expect_refused("=",        Status::InvalidBase64);   // length 1
    expect_refused("==",       Status::InvalidBase64);   // length 2
    expect_refused("Zg===",    Status::InvalidBase64);   // length 5
    expect_refused("Q===",     Status::InvalidBase64);   // three pad characters
    expect_refused("====",     Status::InvalidBase64);   // nothing but padding
    expect_refused("QQ=Q",     Status::InvalidBase64);   // '=' before a data character
    expect_refused("Q=Q=",     Status::InvalidBase64);
    expect_refused("=QQQ",     Status::InvalidBase64);
    expect_refused("Zg==Zg==", Status::InvalidBase64);   // padding in a non-final quantum
    expect_refused("Zm8=Zm9v", Status::InvalidBase64);

    // ---- Characters outside the alphabet ------------------------------------
    expect_refused("Zm9!",     Status::InvalidBase64);
    expect_refused("Zm9v\n",   Status::InvalidBase64);   // trailing newline (length 5)
    expect_refused("Zm9 ",     Status::InvalidBase64);   // space
    expect_refused("Zm9vYmF\n", Status::InvalidBase64);  // newline in the data
    expect_refused("Zm-_",     Status::InvalidBase64);   // URL-safe alphabet

    // ---- Non-zero unused bits ------------------------------------------------
    //
    // "QQ==" is 0x41.  In "Q?==" the second character carries 2 bits of
    // the byte and 4 unused bits; in "QUJ?=" ... the last character
    // carries 4 bits of the second byte and 2 unused bits.  Exhaustively,
    // over the whole alphabet, a spelling is accepted iff its unused bits
    // are zero, and an accepted spelling re-encodes to itself.
    {
        std::size_t accepted2 = 0, accepted1 = 0;
        for (int i = 0; i < 64; ++i) {
            char two[5]   = { 'Q', kAlphabet[i], '=', '=', 0 };
            char three[5] = { 'Q', 'U', kAlphabet[i], '=', 0 };
            const bool canon2 = (i & 0x0F) == 0;
            const bool canon1 = (i & 0x03) == 0;
            for (int which = 0; which < 2; ++which) {
                const char* s = which == 0 ? two : three;
                const bool canon = which == 0 ? canon2 : canon1;
                std::uint8_t out[4];
                std::memset(out, 0xEE, sizeof out);
                std::size_t w = 99;
                const Status st = base64_decode(text(s), byte_span{ out, sizeof out }, &w);
                if (canon) {
                    MCT_CHECK_STATUS(st, Status::Ok);
                    MCT_CHECK_EQ(w, std::size_t{which == 0 ? 1u : 2u});
                    char again[4];
                    std::size_t w2 = 0;
                    MCT_CHECK_STATUS(base64_encode(const_byte_span{ out, w },
                                                   byte_span{ as_mb(again), sizeof again }, &w2),
                                     Status::Ok);
                    MCT_CHECK_BYTES_EQ(as_b(again), w2, as_b(s), std::size_t{4});
                    if (which == 0) ++accepted2; else ++accepted1;
                } else {
                    MCT_CHECK_STATUS(st, Status::InvalidBase64);
                    MCT_CHECK_EQ(w, std::size_t{0});
                    MCT_CHECK_EQ(static_cast<int>(out[0]), 0xEE);
                }
            }
        }
        MCT_CHECK_EQ(accepted2, std::size_t{4});    // 64 / 16
        MCT_CHECK_EQ(accepted1, std::size_t{16});   // 64 / 4

        // The reviewer's pair: QQ== and QR== no longer both mean 0x41.
        std::uint8_t out[4];
        std::size_t w = 0;
        MCT_CHECK_STATUS(base64_decode(text("QQ=="), byte_span{ out, sizeof out }, &w), Status::Ok);
        MCT_CHECK_EQ(w, std::size_t{1});
        MCT_CHECK_EQ(static_cast<int>(out[0]), 0x41);
        expect_refused("QR==", Status::InvalidBase64);
        expect_refused("AAAAAAAAAAAAAAAAAAAAAB==", Status::InvalidBase64);   // 16-byte PSK shape
    }

    // ---- Every one-byte value has exactly one accepted spelling -------------
    {
        std::size_t ok = 0;
        for (int b = 0; b < 256; ++b) {
            const std::uint8_t in[1] = { static_cast<std::uint8_t>(b) };
            char enc[4];
            std::size_t w = 0;
            MCT_CHECK_STATUS(base64_encode(const_byte_span{ in, 1 },
                                           byte_span{ as_mb(enc), sizeof enc }, &w),
                             Status::Ok);
            std::uint8_t dec[2];
            std::size_t w2 = 0;
            if (base64_decode(const_byte_span{ as_b(enc), w }, byte_span{ dec, sizeof dec }, &w2)
                    == Status::Ok && w2 == 1 && dec[0] == in[0]) {
                ++ok;
            }
        }
        MCT_CHECK_EQ(ok, std::size_t{256});
    }

    // ---- No partial output on error ----------------------------------------
    //
    // The decoder validates everything before writing: a bad character in
    // the last quantum, after two good quanta, leaves the buffer as it was
    // (the reviewer's case wrote 6 bytes first).
    expect_refused("QUJDREVG!!!!", Status::InvalidBase64);
    expect_refused("QUJDREVGRw=A", Status::InvalidBase64);
    expect_refused("QUJDREVGRx==", Status::InvalidBase64);   // unused bits in the last quantum
    expect_refused("QUJDREVG",     Status::BufferTooSmall, 5);   // valid, needs 6 bytes

    // ---- Buffer size boundary and pointer handling ---------------------------
    {
        std::uint8_t out[6];
        std::size_t w = 0;
        MCT_CHECK_STATUS(base64_decode(text("QUJDREVG"), byte_span{ out, 6 }, &w), Status::Ok);
        MCT_CHECK_EQ(w, std::size_t{6});
        MCT_CHECK_BYTES_EQ(out, w, as_b("ABCDEF"), std::size_t{6});

        // Empty text decodes to nothing, even into a null buffer.
        w = 99;
        MCT_CHECK_STATUS(base64_decode(const_byte_span{}, byte_span{}, &w), Status::Ok);
        MCT_CHECK_EQ(w, std::size_t{0});

        // A null pointer with a non-zero size is a caller bug, not text.
        w = 99;
        MCT_CHECK_STATUS(base64_decode(const_byte_span{ nullptr, 4 }, byte_span{ out, 6 }, &w),
                         Status::InvalidArgument);
        MCT_CHECK_EQ(w, std::size_t{0});
        MCT_CHECK_STATUS(base64_decode(text("QUJD"), byte_span{ nullptr, 6 }, &w),
                         Status::InvalidArgument);
        MCT_CHECK_STATUS(base64_decode(text("QUJD"), byte_span{ nullptr, 0 }, &w),
                         Status::BufferTooSmall);

        // `written` is optional.
        MCT_CHECK_STATUS(base64_decode(text("QUJD"), byte_span{ out, 6 }), Status::Ok);
        MCT_CHECK_STATUS(base64_decode(text("QUJ"), byte_span{ out, 6 }), Status::InvalidBase64);
    }

    // ---- Encoder errors ------------------------------------------------------
    {
        const std::uint8_t in[3] = { 1, 2, 3 };
        char too_small[3];
        std::memset(too_small, 'x', sizeof too_small);
        std::size_t w = 99;
        MCT_CHECK_STATUS(base64_encode(const_byte_span{ in, 3 },
                                       byte_span{ as_mb(too_small), 3 }, &w),
                         Status::BufferTooSmall);
        MCT_CHECK_EQ(w, std::size_t{0});
        MCT_CHECK_EQ(too_small[0], 'x');

        char enc[8];
        w = 99;
        MCT_CHECK_STATUS(base64_encode(const_byte_span{ nullptr, 3 },
                                       byte_span{ as_mb(enc), sizeof enc }, &w),
                         Status::InvalidArgument);
        MCT_CHECK_EQ(w, std::size_t{0});
        MCT_CHECK_STATUS(base64_encode(const_byte_span{ in, 3 }, byte_span{ nullptr, 8 }, &w),
                         Status::InvalidArgument);
        // A length whose encoding would not fit size_t is refused before
        // anything is read from the (deliberately tiny) span.
        MCT_CHECK_STATUS(base64_encode(const_byte_span{ in, static_cast<std::size_t>(-1) },
                                       byte_span{ as_mb(enc), sizeof enc }, &w),
                         Status::InvalidArgument);
        w = 99;
        MCT_CHECK_STATUS(base64_encode(const_byte_span{}, byte_span{}, &w), Status::Ok);
        MCT_CHECK_EQ(w, std::size_t{0});
    }

    // ---- Round trip of every length 0..64 ------------------------------------
    {
        std::uint8_t in[64];
        for (std::size_t i = 0; i < sizeof in; ++i) in[i] = static_cast<std::uint8_t>(i * 37u + 11u);
        std::size_t ok = 0;
        for (std::size_t n = 0; n <= sizeof in; ++n) {
            char enc[88];
            std::size_t w = 0;
            if (base64_encode(const_byte_span{ in, n }, byte_span{ as_mb(enc), sizeof enc }, &w)
                    != Status::Ok || w != base64_encoded_size(n)) continue;
            std::uint8_t dec[64];
            std::size_t w2 = 0;
            if (base64_decode(const_byte_span{ as_b(enc), w }, byte_span{ dec, sizeof dec }, &w2)
                    != Status::Ok || w2 != n) continue;
            if (n == 0 || std::memcmp(dec, in, n) == 0) ++ok;
        }
        MCT_CHECK_EQ(ok, std::size_t{65});
    }

    // ---- Both fixture PSKs from the synthetic pack (§12.1) -------------------
    MCT_CHECK_EQ(synthetic_envelope::kChannelPsks_count, std::size_t{2});
    for (std::size_t i = 0; i < synthetic_envelope::kChannelPsks_count; ++i) {
        const auto& c = synthetic_envelope::kChannelPsks[i];
        std::printf("[psk]   %s (%zu bytes) \"%s\"\n", c.name, c.psk_len, c.psk_base64);

        std::uint8_t psk[32];
        std::size_t psk_n = 0;
        MCT_CHECK_STATUS(meshy::meshcore::hex_decode(text(c.psk_hex), byte_span{ psk, sizeof psk },
                                                   &psk_n),
                         Status::Ok);
        MCT_CHECK_EQ(psk_n, c.psk_len);

        // Encode matches Python's base64 module.
        char enc[48];
        std::size_t enc_n = 0;
        MCT_CHECK_STATUS(base64_encode(const_byte_span{ psk, psk_n },
                                       byte_span{ as_mb(enc), sizeof enc }, &enc_n),
                         Status::Ok);
        MCT_CHECK_EQ(enc_n, std::strlen(c.psk_base64));
        MCT_CHECK_BYTES_EQ(as_b(enc), enc_n, as_b(c.psk_base64), std::strlen(c.psk_base64));

        // Decoding Python's string gives the PSK back, at its §12.1 width.
        std::uint8_t dec[32];
        std::size_t dec_n = 0;
        MCT_CHECK_STATUS(base64_decode(text(c.psk_base64), byte_span{ dec, sizeof dec }, &dec_n),
                         Status::Ok);
        MCT_CHECK(dec_n == 16 || dec_n == 32);
        MCT_CHECK_BYTES_EQ(dec, dec_n, psk, psk_n);

        // One byte short of room: refused, nothing written.
        std::uint8_t small[32];
        std::memset(small, 0xEE, sizeof small);
        std::size_t small_n = 99;
        MCT_CHECK_STATUS(base64_decode(text(c.psk_base64), byte_span{ small, psk_n - 1 }, &small_n),
                         Status::BufferTooSmall);
        MCT_CHECK_EQ(small_n, std::size_t{0});
        MCT_CHECK_EQ(static_cast<int>(small[0]), 0xEE);
    }

    return mctest::report();
}
