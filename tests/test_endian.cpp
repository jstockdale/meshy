// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_endian.cpp
//
// Exercise the byte-by-byte LE helpers across:
//   * known fixed values from the wire (the spec uses LE everywhere)
//   * endpoints of each unsigned range (0, all-ones)
//   * negative ints (sign-extension is the trap case)
//   * round-trip identity for randomly chosen values

#include "test_main.h"
#include "meshy/meshcore/meshcore.h"

#include <cstdint>
#include <initializer_list>

int main() {
    using meshy::meshcore::load_le_u16;
    using meshy::meshcore::load_le_u32;
    using meshy::meshcore::load_le_i32;
    using meshy::meshcore::store_le_u16;
    using meshy::meshcore::store_le_u32;
    using meshy::meshcore::store_le_i32;

    // ---- load: known wire bytes -------------------------------------------
    {
        const std::uint8_t bytes[4] = {0x78, 0x56, 0x34, 0x12};
        // Synthetic-vector: TRACE tag = 0x12345678 stored at payload offset 0.
        MCT_CHECK_EQ(load_le_u32(bytes), std::uint32_t{0x12345678u});
        MCT_CHECK_EQ(load_le_u16(bytes), std::uint16_t{0x5678u});
    }

    // ---- store: known wire bytes ------------------------------------------
    {
        std::uint8_t out[4] = {0, 0, 0, 0};
        store_le_u32(out, 0xDEADBEEFu);
        // Synthetic-vector: TRACE auth_code = 0xDEADBEEF.  Stored LE → ef be ad de.
        MCT_CHECK_EQ(out[0], std::uint8_t{0xEFu});
        MCT_CHECK_EQ(out[1], std::uint8_t{0xBEu});
        MCT_CHECK_EQ(out[2], std::uint8_t{0xADu});
        MCT_CHECK_EQ(out[3], std::uint8_t{0xDEu});
    }

    // ---- u16 endpoints -----------------------------------------------------
    for (std::uint32_t v : {0u, 1u, 0x7FFFu, 0x8000u, 0xFFFEu, 0xFFFFu}) {
        std::uint8_t out[2];
        store_le_u16(out, static_cast<std::uint16_t>(v));
        MCT_CHECK_EQ(load_le_u16(out), static_cast<std::uint16_t>(v));
    }

    // ---- u32 endpoints -----------------------------------------------------
    for (std::uint32_t v : {0u, 1u, 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFEu, 0xFFFFFFFFu}) {
        std::uint8_t out[4];
        store_le_u32(out, v);
        MCT_CHECK_EQ(load_le_u32(out), v);
    }

    // ---- i32 sign extension (advert app_data lat/lon) ---------------------
    //
    // Spec §13: latitude is int32 LE in degrees × 1e6.  Negative coordinates
    // (southern / western hemisphere) are represented as two's-complement.
    {
        // -123.456789 degrees → -123456789 as integer.
        const std::int32_t lat = -123456789;
        std::uint8_t out[4];
        store_le_i32(out, lat);
        MCT_CHECK_EQ(load_le_i32(out), lat);

        // Most-negative int32: traps any signed-overflow assumption.
        const std::int32_t min_i32 = -2147483647 - 1;  // INT32_MIN
        store_le_i32(out, min_i32);
        MCT_CHECK_EQ(load_le_i32(out), min_i32);

        // Positive should also round-trip identically.
        const std::int32_t pos = 2147483647;  // INT32_MAX
        store_le_i32(out, pos);
        MCT_CHECK_EQ(load_le_i32(out), pos);
    }

    // ---- byte order is wire-faithful, not host-faithful -------------------
    //
    // Loading 0xAABBCCDD from {DD, CC, BB, AA} must yield 0xAABBCCDD on
    // every host.  This is the property that makes the helpers safe on
    // big-endian targets and on RISC-V with strict alignment.
    {
        const std::uint8_t in[4] = {0xDD, 0xCC, 0xBB, 0xAA};
        MCT_CHECK_EQ(load_le_u32(in), std::uint32_t{0xAABBCCDDu});
    }

    return mctest::report();
}
