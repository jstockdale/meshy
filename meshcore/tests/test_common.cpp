// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_common.cpp
//
// Cover the smallest surface: byte_span, const_byte_span, Status codes
// and their strings, the version macros, and secure_zero.  The codec
// core relies on these to be aggregate-initialisable and to convert
// between mutable and immutable views without surprise.
//
// The version macros are compared with literals and, when CMake passes
// them (MESHY_MESHCORE_TEST_PROJECT_VERSION_*), with project(VERSION ...), so
// the header and the build cannot drift apart.

#include "test_main.h"
#include "meshy/meshcore/meshcore.h"

#include <cstdio>
#include <cstring>

int main() {
    using meshy::meshcore::byte_span;
    using meshy::meshcore::const_byte_span;
    using meshy::meshcore::Status;
    using meshy::meshcore::to_string;

    // ---- default construction ---------------------------------------------
    {
        const_byte_span cs;
        MCT_CHECK(cs.data == nullptr);
        MCT_CHECK_EQ(cs.size, std::size_t{0});
        MCT_CHECK(cs.empty());

        byte_span s;
        MCT_CHECK(s.data == nullptr);
        MCT_CHECK_EQ(s.size, std::size_t{0});
        MCT_CHECK(s.empty());
    }

    // ---- pointer + length construction & indexing --------------------------
    {
        std::uint8_t buf[8] = {0, 1, 2, 3, 4, 5, 6, 7};
        byte_span s{buf, 8};

        MCT_CHECK_EQ(s.size, std::size_t{8});
        MCT_CHECK(!s.empty());
        MCT_CHECK_EQ(s[0], std::uint8_t{0});
        MCT_CHECK_EQ(s[7], std::uint8_t{7});
        MCT_CHECK(s.begin() == buf);
        MCT_CHECK(s.end()   == buf + 8);

        // Mutate through the span; the underlying buffer must follow.
        s[3] = 0xAA;
        MCT_CHECK_EQ(buf[3], std::uint8_t{0xAA});

        const_byte_span cs = s;  // implicit conversion
        MCT_CHECK_EQ(cs.size, std::size_t{8});
        MCT_CHECK_EQ(cs[3], std::uint8_t{0xAA});
        MCT_CHECK(cs.begin() == buf);
    }

    // ---- subspan -----------------------------------------------------------
    {
        std::uint8_t buf[16];
        for (int i = 0; i < 16; ++i) buf[i] = static_cast<std::uint8_t>(i);

        const_byte_span all{buf, 16};
        const_byte_span head = all.subspan(0, 4);
        const_byte_span tail = all.subspan(12, 4);

        MCT_CHECK_EQ(head.size, std::size_t{4});
        MCT_CHECK_EQ(tail.size, std::size_t{4});
        MCT_CHECK_EQ(head[0], std::uint8_t{0});
        MCT_CHECK_EQ(head[3], std::uint8_t{3});
        MCT_CHECK_EQ(tail[0], std::uint8_t{12});
        MCT_CHECK_EQ(tail[3], std::uint8_t{15});
    }

    // ---- Status: every code, its stable value and its label --------------
    {
        // Values are part of the ABI and appear in logs (common.h), so
        // they are pinned here alongside the labels.
        struct Row { Status s; int value; const char* label; };
        const Row rows[] = {
            { Status::Ok,                     0,  "Ok" },
            { Status::BufferTooSmall,         1,  "BufferTooSmall" },
            { Status::MalformedFrame,         2,  "MalformedFrame" },
            { Status::UnsupportedVersion,     3,  "UnsupportedVersion" },
            { Status::PathTooLong,            4,  "PathTooLong" },
            { Status::PayloadTooLong,         5,  "PayloadTooLong" },
            { Status::ReservedSizeCode,       6,  "ReservedSizeCode" },
            { Status::HopCountOverflow,       7,  "HopCountOverflow" },
            { Status::InvalidArgument,        8,  "InvalidArgument" },
            { Status::MacMismatch,            20, "MacMismatch" },
            { Status::SignatureInvalid,       21, "SignatureInvalid" },
            { Status::KeyRejected,            22, "KeyRejected" },
            { Status::DecryptionFailed,       23, "DecryptionFailed" },
            { Status::NoPrivateKey,           40, "NoPrivateKey" },
            { Status::BackendNotAvailable,    41, "BackendNotAvailable" },
            { Status::RngExhausted,           42, "RngExhausted" },
            { Status::InvalidHex,             60, "InvalidHex" },
            { Status::OddLengthHex,           61, "OddLengthHex" },
            { Status::InvalidBase64,          62, "InvalidBase64" },
            { Status::DropAsDuplicate,        80, "DropAsDuplicate" },
            { Status::DropAsForeignTransport, 81, "DropAsForeignTransport" },
            { Status::DropAsNotForMe,         82, "DropAsNotForMe" },
        };
        for (const Row& r : rows) {
            MCT_CHECK_EQ(static_cast<int>(r.s), r.value);
            MCT_CHECK(std::strcmp(to_string(r.s), r.label) == 0);
        }
        MCT_CHECK(std::strcmp(to_string(Status::InvalidArgument), "InvalidArgument") == 0);

        // A value with no enumerator falls through to the fallback label.
        MCT_CHECK(std::strcmp(to_string(static_cast<Status>(9)),  "UnknownStatus") == 0);
        MCT_CHECK(std::strcmp(to_string(static_cast<Status>(-1)), "UnknownStatus") == 0);
    }

    // ---- Version macros: 0.9.0 --------------------------------------------
    {
        MCT_CHECK_EQ(MESHY_MESHCORE_VERSION_MAJOR, 0);
        MCT_CHECK_EQ(MESHY_MESHCORE_VERSION_MINOR, 9);
        MCT_CHECK_EQ(MESHY_MESHCORE_VERSION_PATCH, 0);
#if defined(MESHY_MESHCORE_TEST_PROJECT_VERSION_MAJOR)
        MCT_CHECK_EQ(MESHY_MESHCORE_VERSION_MAJOR, MESHY_MESHCORE_TEST_PROJECT_VERSION_MAJOR);
        MCT_CHECK_EQ(MESHY_MESHCORE_VERSION_MINOR, MESHY_MESHCORE_TEST_PROJECT_VERSION_MINOR);
        MCT_CHECK_EQ(MESHY_MESHCORE_VERSION_PATCH, MESHY_MESHCORE_TEST_PROJECT_VERSION_PATCH);
#else
        std::printf("[skip]  version macros not compared with the CMake project version\n");
#endif
    }

    // ---- secure_zero ------------------------------------------------------
    {
        using meshy::meshcore::secure_zero;
        std::uint8_t buf[40];
        std::memset(buf, 0xA5, sizeof buf);

        // Zero the middle 32 bytes only; the guards either side survive.
        secure_zero(buf + 4, 32);
        bool ok = true;
        for (std::size_t i = 0; i < sizeof buf; ++i) {
            const std::uint8_t want = (i >= 4 && i < 36) ? 0x00 : 0xA5;
            ok = ok && buf[i] == want;
        }
        MCT_CHECK(ok);

        // Length 0 touches nothing.
        std::memset(buf, 0xA5, sizeof buf);
        secure_zero(buf, 0);
        MCT_CHECK_EQ(static_cast<int>(buf[0]), 0xA5);

        // Works on any object through void*, here a 64-bit integer.
        std::uint64_t word = 0xFFFFFFFFFFFFFFFFull;
        secure_zero(&word, sizeof word);
        MCT_CHECK(word == 0);

        // A single byte.
        std::uint8_t one = 0x7F;
        secure_zero(&one, 1);
        MCT_CHECK_EQ(static_cast<int>(one), 0);
    }

    return mctest::report();
}
