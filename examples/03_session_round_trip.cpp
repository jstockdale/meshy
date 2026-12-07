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
//     which the application can use to cancel a retransmit timer. Before
//     it does, it checks that the ACK came from the node the message was
//     sent to and names the id that was sent.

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
    if (tx_len == 0) {
        // 0 means nothing was built: the message does not fit in a frame,
        // the channel is not usable, or there is no source for packet ids.
        std::printf("alice: could not build the message\n");
        return 1;
    }
    // The id is in the frame header; remember it to match the ACK against.
    const uint32_t sent_id = meshReadU32LE(tx + 8);
    std::printf("alice → bob: %zu-byte frame, want_ack=true, id=0x%08x\n", tx_len, sent_id);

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

    // Alice receives the ACK. In a real program bob would hand the bytes to
    // his radio here and then empty the slot: it is a single slot, and his
    // next processRx call would discard whatever is still in it.
    MeshRxResult alice_rx{};
    bool heard = alice.processRx(ack_bytes, ack_len, -68, 7, &alice_rx);
    bob.clearPendingAck();
    if (!heard || !alice_rx.decrypted) {
        std::printf("alice: failed to decrypt ACK\n");
        return 1;
    }
    std::printf("alice received ACK: is_ack_or_nak=%d  ack_for_packet_id=0x%08x\n",
                alice_rx.is_ack_or_nak, alice_rx.ack_for_packet_id);
    std::printf("                    routing_error=%d  has_routing_error=%d\n",
                (int)alice_rx.routing_error, alice_rx.has_routing_error);

    // An ACK settles a message only if it is the right ACK: from the node
    // the message went to, an ACK and not a NAK, and for the id that was
    // sent. On a shared channel anyone holding the channel key can send
    // something shaped like an ACK, so for a message that matters use a PKI
    // DM and also require alice_rx.is_pki here.
    bool settles = alice_rx.packet.from == kBob
                && alice_rx.is_ack_or_nak
                && alice_rx.routing_error == MESH_ROUTING_NONE
                && alice_rx.ack_for_packet_id == sent_id;
    if (!settles) {
        std::printf("alice: that is not the ACK for the message she sent\n");
        return 1;
    }
    // An application's outbound queue would now cancel its retransmit timer.
    std::printf("\nDone.\n");
    return 0;
}
