// SPDX-License-Identifier: BSD-3-Clause
//
// tests/device/common/rx_header_crc.h
//
// What the receive loops of the device tests make of a reception: whether
// the radio reported an error, and whether the frame's LoRa header declared
// a payload CRC at all.
//
// The second question is the reason for this file. A LoRa frame with an
// explicit header says in that header whether a CRC follows the payload,
// and an SX126x in explicit-header mode goes by what the header says. A
// frame whose header says "no CRC" is therefore delivered with RxDone and
// no CrcErr, exactly like a frame whose CRC was checked and found good,
// although nothing was checked.
//
// For MeshCore the rule is written down. The specification fixes the CRC
// as on (section 5), and its author has ruled (R8.5a in
// docs/meshcore/CORRECTIONS.md) that a stock node hands a frame to its mesh
// logic only if the radio reported no error and the header declared a CRC.
// On a MeshCore setting the receive loops hold to the same rule, and print
// the frame they refuse with its bytes, so that it is still evidence.
//
// For the other two protocols no rule for the receiver is written down.
// Kestrel's RFC-0002 section 1.1 has a frame sent with the CRC on, as the
// Kestrel side's radio.h has it, and says nothing of what a receiver does
// with a frame that arrives without one; for Meshtastic nothing has been
// given to us either way. On those settings the frame is handed on as
// before and a line records that its header declared no CRC.
//
// How an SX126x tells: after a reception it holds the CRC setting it read
// from the header in bit 4 of register 0x076B. The data sheet does not
// list that register. Its address and bit are those of the radio vendor's
// own driver (Semtech, sx126x_driver, sx126x_regs.h: SX126X_REG_LR_HEADER_CRC
// with its _POS of 4; read on 2026-12-18 at commit a10c5dfdf897), whose
// documentation adds that the value means something only in explicit-header
// mode. Nothing but the address and the bit position is taken from there.
//
// On a board (T3-S3, 2026-12-19, docs/VALIDATION.md) 151 frames from
// devices of all three protocols, which send a CRC, were all read as
// declaring one. A frame that declares none has not been seen there:
// nothing on the bench sends one. Each firmware that refuses therefore
// keeps a key that turns the refusal off, leaving the record: if a radio
// does not keep the register as its vendor's driver expects, the receiver
// is one key press from working as it did before.
//
// It is test code, not library API, and it has no dependencies, so that the
// firmware and a desktop test (test_rx_header_crc.cpp) share it.

#ifndef MESHY_DEVICE_RX_HEADER_CRC_H
#define MESHY_DEVICE_RX_HEADER_CRC_H

#include <cstdint>

namespace meshy_device {

// SX126x interrupt flags (data sheet 13.3.1, the IRQ register).
constexpr std::uint16_t kIrqRxDone      = 0x0002;
constexpr std::uint16_t kIrqHeaderError = 0x0020;
constexpr std::uint16_t kIrqCrcError    = 0x0040;
constexpr std::uint16_t kIrqReception   = kIrqRxDone | kIrqHeaderError | kIrqCrcError;

// The CRC setting read from the header of the last frame received.
constexpr std::uint16_t kRegRxHeaderCrc = 0x076B;
constexpr std::uint8_t  kRxHeaderCrcBit = 0x10;

// What a read of that register says. A read that failed says nothing, and
// nothing is not "a CRC was declared".
constexpr bool headerDeclaredCrc(bool read_ok, std::uint8_t reg) noexcept {
    return read_ok && (reg & kRxHeaderCrcBit) != 0;
}

enum class RxVerdict : std::uint8_t {
    Ok,             // hand the frame on
    HeaderError,    // the radio could not read the LoRa header; there are no bytes
    CrcError,       // the payload's CRC did not match
    NoCrc,          // the header declared no CRC, so nothing checked the payload
};

// The order matters: with a header error the header's CRC setting is not
// worth reading, and a CRC error can only come from a header that declared
// one. `require_header_crc` is the firmware's switch; with it off a frame
// that declared no CRC is handed on, and the caller records that it was.
constexpr RxVerdict rxVerdict(std::uint16_t irq, bool header_declared_crc, bool require_header_crc) noexcept {
    if ((irq & kIrqHeaderError) != 0) return RxVerdict::HeaderError;
    if ((irq & kIrqCrcError) != 0)    return RxVerdict::CrcError;
    if (require_header_crc && !header_declared_crc) return RxVerdict::NoCrc;
    return RxVerdict::Ok;
}

// The word the firmware prints in its error line. The first two are the
// ones it has always printed.
constexpr const char* rxVerdictName(RxVerdict v) noexcept {
    return v == RxVerdict::HeaderError ? "header_error"
         : v == RxVerdict::CrcError    ? "crc_error"
         : v == RxVerdict::NoCrc       ? "no_crc"
         :                               "ok";
}

} // namespace meshy_device

#endif // MESHY_DEVICE_RX_HEADER_CRC_H
