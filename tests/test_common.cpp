// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_common.cpp
//
// Cover the smallest surface: byte_span, const_byte_span, and Status
// strings.  The codec core relies on these to be aggregate-initialisable
// and to convert between mutable and immutable views without surprise.

#include "test_main.h"
#include "meshcore/meshcore.h"

#include <cstring>

int main() {
    using meshcore_lite::byte_span;
    using meshcore_lite::const_byte_span;
    using meshcore_lite::Status;
    using meshcore_lite::to_string;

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

    // ---- Status::to_string -------------------------------------------------
    {
        // A handful of representative values; the goal is to make sure
        // every code we ship has a label and the lookup never falls
        // through to "UnknownStatus" by mistake.
        MCT_CHECK(std::strcmp(to_string(Status::Ok), "Ok") == 0);
        MCT_CHECK(std::strcmp(to_string(Status::MalformedFrame),
                              "MalformedFrame") == 0);
        MCT_CHECK(std::strcmp(to_string(Status::MacMismatch),
                              "MacMismatch") == 0);
        MCT_CHECK(std::strcmp(to_string(Status::KeyRejected),
                              "KeyRejected") == 0);
        MCT_CHECK(std::strcmp(to_string(Status::InvalidHex),
                              "InvalidHex") == 0);
        MCT_CHECK(std::strcmp(to_string(Status::InvalidBase64),
                              "InvalidBase64") == 0);
    }

    return mctest::report();
}
