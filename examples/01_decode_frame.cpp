// SPDX-License-Identifier: BSD-3-Clause
//
// Example 01 — decode a received frame from the LongFast default channel.
//
// Build:
//   make examples
//   ./examples/build/01_decode_frame
//
// What this shows:
//   * Setting up a MeshSession bound to the well-known LongFast channel.
//   * Feeding a raw LoRa frame into processRx.
//   * Reading the decoded portnum + payload + sender address out of the
//     MeshRxResult.

#include <meshy/meshy.h>
#include <cstdio>
#include <cstring>

int main() {
    // A real frame captured (synthetically) from the well-known LongFast
    // channel: text "Hi" sent broadcast from node 0x11223344, encrypted
    // with the default PSK and the standard channel hash.
    //
    // (We construct it on the fly here rather than carrying a hex-string
    // in the example, so the example is self-contained and inspectable.)
    MeshSession sender;
    sender.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, 0x11223344u);
    sender.channels.addDefaultChannel();

    uint8_t frame[256];
    size_t  frame_len = sender.buildTextTx(/*channel_idx=*/0, MESH_ADDR_BROADCAST,
                                           "Hi", /*want_ack=*/false,
                                           /*ok_to_mqtt=*/false, frame);
    std::printf("Sender produced a %zu-byte LoRa frame.\n", frame_len);

    // Receiver:
    MeshSession receiver;
    receiver.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, 0x55667788u);
    receiver.channels.addDefaultChannel();

    MeshRxResult rx{};
    bool ok = receiver.processRx(frame, frame_len, /*rssi=*/-72.5f, /*snr=*/8.0f, &rx);
    if (!ok || !rx.decrypted) {
        std::printf("processRx failed or no channel matched.\n");
        return 1;
    }

    std::printf("Decrypted on channel index %d.\n", rx.channel_idx);
    std::printf("From:  0x%08x\n", rx.packet.from);
    std::printf("To:    0x%08x  (broadcast = 0xFFFFFFFF)\n", rx.packet.to);
    std::printf("ID:    0x%08x\n", rx.packet.id);
    std::printf("Hops:  %u of %u remaining\n", rx.packet.hop_limit, rx.packet.hop_start);
    std::printf("Port:  %u\n", (unsigned)rx.data.portnum);

    if (rx.data.portnum == PORT_TEXT_MESSAGE) {
        // payload is bytes, not a NUL-terminated string. Print safely.
        char text[256];
        size_t n = rx.data.payload_len < sizeof(text) - 1
                 ? rx.data.payload_len : sizeof(text) - 1;
        std::memcpy(text, rx.data.payload, n);
        text[n] = '\0';
        std::printf("Text:  \"%s\"\n", text);
    }

    return 0;
}
