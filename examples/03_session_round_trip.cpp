// SPDX-License-Identifier: BSD-3-Clause
//
// Example 03 — two MeshSessions exchange a want_ack message over the
// LongFast default channel; the receiver auto-builds the ACK.
//
// Build:
//   make examples
//   ./examples/build/03_session_round_trip
//
// What this shows:
//   * Two distinct sessions (different node_num) on the same channel.
//   * The originator sets want_ack on a unicast message addressed to the
//     receiver.
//   * The receiver's processRx detects want_ack, queues a Routing(NONE)
//     ACK with request_id == original.id.
//   * The originator's processRx of the ACK surfaces ack_for_packet_id,
//     which the application can use to cancel a retransmit timer.

#include <meshy/meshy.h>
#include <cstdio>

int main() {
    constexpr uint32_t kAlice = 0xAAAAAAAAu;
    constexpr uint32_t kBob   = 0xBBBBBBBBu;

    MeshSession alice;
    alice.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, kAlice);
    alice.channels.addDefaultChannel();

    MeshSession bob;
    bob.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, kBob);
    bob.channels.addDefaultChannel();

    // Alice → Bob: unicast text with want_ack.
    uint8_t tx[256];
    size_t  tx_len = alice.buildTextTx(/*channel_idx=*/0, /*to=*/kBob,
                                       "ping",
                                       /*want_ack=*/true,
                                       /*ok_to_mqtt=*/false, tx);
    std::printf("alice → bob: %zu-byte frame, want_ack=true\n", tx_len);

    // Bob receives.
    MeshRxResult bob_rx{};
    if (!bob.processRx(tx, tx_len, -65, 9, &bob_rx) || !bob_rx.decrypted) {
        std::printf("bob: failed to decrypt\n");
        return 1;
    }
    std::printf("bob received from 0x%08x: portnum=%u, payload_len=%zu, want_ack=%d\n",
                bob_rx.packet.from, (unsigned)bob_rx.data.portnum,
                bob_rx.data.payload_len, bob_rx.packet.want_ack);

    // Bob's session has queued an ACK because want_ack was set and the
    // packet was addressed to bob's node_num.
    const uint8_t* ack_bytes = bob.pendingAckBytes();
    size_t         ack_len   = bob.pendingAckLen();
    if (!ack_bytes || ack_len == 0) {
        std::printf("bob: no pending ACK (unexpected)\n");
        return 1;
    }
    std::printf("bob queued a %zu-byte ACK to TX back to alice\n", ack_len);

    // Alice receives the ACK.
    MeshRxResult alice_rx{};
    if (!alice.processRx(ack_bytes, ack_len, -68, 7, &alice_rx) || !alice_rx.decrypted) {
        std::printf("alice: failed to decrypt ACK\n");
        return 1;
    }
    std::printf("alice received ACK: is_ack_or_nak=%d  ack_for_packet_id=0x%08x\n",
                alice_rx.is_ack_or_nak, alice_rx.ack_for_packet_id);
    std::printf("                    routing_error=%d  has_routing_error=%d\n",
                (int)alice_rx.routing_error, alice_rx.has_routing_error);

    // The ack_for_packet_id matches the original message's id, so an
    // application's outbound queue would now cancel its retransmit timer.
    std::printf("\nDone.\n");
    return 0;
}
