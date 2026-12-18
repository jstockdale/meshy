// SPDX-License-Identifier: BSD-3-Clause
//
// tests/device/common/test_rx_header_crc.cpp
//
// The desktop test of rx_header_crc.h: what the device tests' receive loops
// make of a reception. It runs every combination of the radio's three
// reception flags, the header's CRC setting and the firmware's switch
// against the rule written out below, so that the rule and the code are two
// statements of it and not one.
//
// What it cannot show is that an SX1262 keeps the header's CRC setting
// where the code reads it. That is the vendor driver's word until a board
// has shown it; the firmware's key `h` is there for the day it does not.

#include "rx_header_crc.h"

#include <cstdio>
#include <cstring>

namespace md = meshy_device;

// The register and the bit are a fact about the radio, pinned here so that a
// slip of the hand in the header is noticed. Source: Semtech's sx126x_driver,
// sx126x_regs.h, SX126X_REG_LR_HEADER_CRC and its _POS.
static_assert(md::kRegRxHeaderCrc == 0x076B, "register of the received header's CRC setting");
static_assert(md::kRxHeaderCrcBit == (1u << 4), "its bit");
// Data sheet, the IRQ register: bit 1 RxDone, bit 5 HeaderErr, bit 6 CrcErr.
static_assert(md::kIrqRxDone == (1u << 1) && md::kIrqHeaderError == (1u << 5) && md::kIrqCrcError == (1u << 6), "IRQ bits");
static_assert(md::kIrqReception == 0x0062, "the three flags a reception can raise");

static int g_pass = 0, g_fail = 0;

static void check(bool ok, const char* what) {
    if (ok) { ++g_pass; return; }
    ++g_fail;
    std::printf("FAIL %s\n", what);
}

int main() {
    // The register: only bit 4 counts, and a failed read is not a yes.
    for (unsigned reg = 0; reg < 256; ++reg) {
        const bool bit = (reg & 0x10u) != 0;
        check(md::headerDeclaredCrc(true, static_cast<std::uint8_t>(reg)) == bit, "a read that worked: bit 4 decides");
        check(!md::headerDeclaredCrc(false, static_cast<std::uint8_t>(reg)), "a read that failed declares nothing");
    }

    // The verdict, for every combination. The rule, written out a second
    // time: a header error first, then a CRC error, then, only where the
    // firmware asks for it, a header that declared no CRC.
    int ok = 0, header = 0, crc = 0, no_crc = 0;
    for (unsigned flags = 0; flags < 8; ++flags) {
        const std::uint16_t irq = static_cast<std::uint16_t>(((flags & 1u) ? md::kIrqRxDone : 0u) |
                                                             ((flags & 2u) ? md::kIrqHeaderError : 0u) |
                                                             ((flags & 4u) ? md::kIrqCrcError : 0u) |
                                                             0x0204u);       // flags of other things, which must not matter
        for (int declared = 0; declared < 2; ++declared) {
            for (int required = 0; required < 2; ++required) {
                md::RxVerdict want = md::RxVerdict::Ok;
                if (flags & 2u)                    want = md::RxVerdict::HeaderError;
                else if (flags & 4u)               want = md::RxVerdict::CrcError;
                else if (required && !declared)    want = md::RxVerdict::NoCrc;
                const md::RxVerdict got = md::rxVerdict(irq, declared != 0, required != 0);
                check(got == want, "verdict for one combination of flags, header and switch");
                if (got == md::RxVerdict::Ok) ++ok;
                else if (got == md::RxVerdict::HeaderError) ++header;
                else if (got == md::RxVerdict::CrcError) ++crc;
                else ++no_crc;
            }
        }
    }
    // 32 combinations: 16 with a header error, 8 with a CRC error and none,
    // and of the 8 clean ones the 2 where a CRC is required and was not declared.
    check(header == 16 && crc == 8 && no_crc == 2 && ok == 6, "how the 32 combinations divide");

    // The cases the firmware meets, by name.
    check(md::rxVerdict(md::kIrqRxDone, true, true) == md::RxVerdict::Ok, "a good frame is handed on");
    check(md::rxVerdict(md::kIrqRxDone, false, true) == md::RxVerdict::NoCrc, "RxDone with no CRC declared is refused where one is required");
    check(md::rxVerdict(md::kIrqRxDone, false, false) == md::RxVerdict::Ok, "and handed on where the switch is off");
    check(md::rxVerdict(md::kIrqRxDone | md::kIrqCrcError, true, true) == md::RxVerdict::CrcError, "a CRC error stays a CRC error");
    check(md::rxVerdict(md::kIrqRxDone | md::kIrqCrcError, true, false) == md::RxVerdict::CrcError, "with the switch off too");
    check(md::rxVerdict(md::kIrqHeaderError, false, true) == md::RxVerdict::HeaderError, "a header error is not reported as a missing CRC");

    // The words the firmware prints; host tools look for them.
    check(std::strcmp(md::rxVerdictName(md::RxVerdict::HeaderError), "header_error") == 0, "name: header_error");
    check(std::strcmp(md::rxVerdictName(md::RxVerdict::CrcError), "crc_error") == 0, "name: crc_error");
    check(std::strcmp(md::rxVerdictName(md::RxVerdict::NoCrc), "no_crc") == 0, "name: no_crc");
    check(std::strcmp(md::rxVerdictName(md::RxVerdict::Ok), "ok") == 0, "name: ok");

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
