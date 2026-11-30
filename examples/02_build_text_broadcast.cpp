// SPDX-License-Identifier: BSD-3-Clause
//
// Example 02 — build a text broadcast frame ready to TX over a LoRa radio.
//
// Build:
//   make examples
//   ./examples/build/02_build_text_broadcast
//
// What this shows:
//   * Building a LoRa-ready frame for the well-known LongFast channel.
//   * Inspecting the radio config (frequency, SF, bandwidth) the caller
//     would program into the SX126x/SX127x driver.
//   * Hex-dumping the frame bytes.

#include <meshy/meshy.h>
#include <cstdio>

static void hexdump(const uint8_t* p, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        std::printf("%02x", p[i]);
        if ((i & 15) == 15)      std::printf("\n");
        else if ((i & 7)  ==  7) std::printf("  ");
        else                     std::printf(" ");
    }
    if (n % 16 != 0) std::printf("\n");
}

int main() {
    MeshSession s;
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, /*node_num=*/0xCAFEBABEu);
    s.channels.addDefaultChannel();

    // Inspect the radio configuration for this region/preset/channel.
    MeshRadioConfig rc = s.radioConfig();
    std::printf("Radio config:\n"
                "  frequency      %.3f MHz\n"
                "  bandwidth      %.0f kHz\n"
                "  SF             %u\n"
                "  CR             4/%u\n"
                "  TX power       %d dBm\n"
                "  sync word      0x%02x\n"
                "  preamble       %u sym\n",
                rc.frequency_mhz, rc.bandwidth_khz,
                rc.spreading_factor, rc.coding_rate,
                rc.tx_power_dbm, rc.sync_word, rc.preamble_length);

    // Build the broadcast.
    uint8_t frame[256];
    size_t  n = s.buildTextTx(/*channel_idx=*/0, MESH_ADDR_BROADCAST,
                              "hello mesh",
                              /*want_ack=*/false,
                              /*ok_to_mqtt=*/false, frame);
    if (n == 0) {
        std::printf("buildTextTx failed.\n");
        return 1;
    }

    std::printf("\nFrame (%zu bytes):\n", n);
    hexdump(frame, n);

    // Estimate airtime so the caller can budget channel utilization.
    uint32_t airtime = meshPacketAirtimeMs(MODEM_LONG_FAST, n);
    std::printf("\nEstimated airtime: %u ms\n", airtime);

    return 0;
}
