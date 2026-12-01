// SPDX-License-Identifier: BSD-3-Clause
//
// ESP-IDF smoke application for meshy. The point of this file is to be
// compiled and linked by the ESP-IDF toolchain against ESP-IDF's mbedtls,
// with the warning flags ESP-IDF applies. It touches every header and both
// crypto paths so a symbol that is missing or private on the target shows up
// as a build failure in CI. If it is ever flashed, it also runs a
// self-check and logs the result.

#include <meshy/meshy.h>

#include <cinttypes>
#include <cstdio>
#include <cstring>

namespace {

uint32_t fixedRand() { return 0x5EEDF00Du; }

bool selfCheck() {
    constexpr uint32_t kAlice = 0xA11CE001u, kBob = 0x0B0B0002u;

    // Static: a MeshSession is a few kilobytes and the main task stack is small.
    static MeshSession alice, bob;
    alice.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, kAlice);
    bob.init(REGION_US, MODEM_LONG_FAST, ROLE_ROUTER_LATE, kBob);
    if (alice.channels.addDefaultChannel() < 0 || bob.channels.addDefaultChannel() < 0) return false;

    static uint8_t frame[MESH_MAX_PAYLOAD];
    static MeshRxResult rx;

    // Channel path: AES-CTR broadcast, decoded by the other node, then relayed.
    size_t n = alice.buildTextTx(0, MESH_ADDR_BROADCAST, "hello", false, false, frame);
    if (n == 0 || !bob.processRx(frame, n, -70.0f, 6.0f, &rx) || !rx.decrypted) return false;
    if (rx.data.payload_len != 5 || std::memcmp(rx.data.payload, "hello", 5) != 0) return false;
    if (!rx.should_rebroadcast) return false;
    static uint8_t relay[MESH_MAX_PAYLOAD];
    if (bob.buildRelay(relay, frame, n) != n || relay[15] != static_cast<uint8_t>(kBob & 0xFFu)) return false;
    MeshDelayWindow w = meshRebroadcastWindowMs(bob.preset, bob.role, rx.packet.snr);
    uint32_t delay = meshRebroadcastDelayMs(bob.preset, bob.role, rx.packet.snr);
    if (delay < w.min_ms || delay > w.max_ms) return false;

    // PKI path: x25519 + SHA-256 + AES-256-CCM direct message and its ACK.
    if (!alice.pki.generate() || !bob.pki.generate()) return false;
    if (!alice.node_keys.setKey(kBob, bob.pki.public_key)) return false;
    if (!bob.node_keys.setKey(kAlice, alice.pki.public_key)) return false;
    n = alice.buildTextDm(kBob, "secret", /*want_ack=*/true, frame, fixedRand);
    if (n == 0 || !bob.processRx(frame, n, -70.0f, 6.0f, &rx)) return false;
    if (!rx.decrypted || !rx.is_pki || rx.is_duplicate) return false;
    const uint8_t* ack = bob.pendingAckBytes();
    size_t ack_len = bob.pendingAckLen();
    if (ack == nullptr || ack_len == 0) return false;
    static MeshRxResult ack_rx;
    if (!alice.processRx(ack, ack_len, -70.0f, 6.0f, &ack_rx)) return false;
    if (!ack_rx.decrypted || !ack_rx.is_ack_or_nak) return false;

    // Radio math.
    MeshRadioConfig cfg = alice.radioConfig();
    return cfg.sync_word == MESH_SYNC_WORD && meshPacketAirtimeMs(alice.preset, n) > 0;
}

} // namespace

extern "C" void app_main(void) {
    bool ok = selfCheck();
    std::printf("meshy smoke: %s (slot %" PRIu32 " ms)\n", ok ? "PASS" : "FAIL",
                meshSlotTimeMs(MODEM_LONG_FAST));
}
