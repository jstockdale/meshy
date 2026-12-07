// SPDX-License-Identifier: BSD-3-Clause
//
// Example 04 – relaying a frame this node cannot read.
//
// Build:
//   make examples
//   ./examples/build/04_relay
//
// What this shows:
//   * processRx returns true for any frame that parses, including one on a
//     channel this node has no key for. result.decrypted says whether the
//     payload was readable; result.should_rebroadcast says whether to relay
//     it. The two are independent.
//   * MeshSession::buildRelay produces the frame to retransmit: the same
//     bytes with hop_limit reduced by one and this node's low byte written
//     into the relay_node header field.
//   * meshRebroadcastWindowMs gives the earliest and latest moment a relay
//     may go out for a role; meshRebroadcastDelayMs draws one delay from
//     that window. ROLE_ROUTER_LATE always waits until after ROLE_CLIENT.
//   * A second copy of the same packet is flagged is_duplicate and is not
//     relayed again. If it arrives while our own relay of that packet is
//     still waiting out its delay, someone else has relayed it already and
//     ours is cancelled.

#include <meshy/meshy.h>
#include <cstdio>

static void printHeader(const char* label, const uint8_t* f) {
    std::printf("%-9s flags=0x%02x hop_limit=%u hop_start=%u relay_node=0x%02x\n",
                label, f[12], f[12] & MESH_FLAGS_HOP_LIMIT_MASK,
                (f[12] & MESH_FLAGS_HOP_START_MASK) >> MESH_FLAGS_HOP_START_SHIFT, f[15]);
}

int main() {
    constexpr uint32_t kUs = 0x12345678u;

    MeshSession node;
    node.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, kUs);
    node.channels.addDefaultChannel();

    // A broadcast from another node on a channel we do not hold: channel
    // byte 0x99 matches nothing in our table. hop_limit 3 of hop_start 3.
    const uint8_t rx[] = {
        0xff, 0xff, 0xff, 0xff,              // to   = broadcast
        0x21, 0x43, 0x65, 0x87,              // from = 0x87654321
        0x44, 0x33, 0x22, 0x11,              // id   = 0x11223344
        0x63, 0x99, 0x00, 0x55,              // flags, channel, next_hop, relay_node
        0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe,   // payload we cannot decrypt
    };
    const float rssi = -97.0f, snr = -4.5f;

    MeshRxResult r{};
    if (!node.processRx(rx, sizeof(rx), rssi, snr, &r)) {
        std::printf("frame did not parse\n");
        return 1;
    }
    std::printf("decrypted=%d should_rebroadcast=%d is_duplicate=%d\n",
                r.decrypted, r.should_rebroadcast, r.is_duplicate);
    if (r.decrypted || !r.should_rebroadcast) {
        std::printf("unexpected: this frame should be unreadable and relayable\n");
        return 1;
    }

    // Build the relay frame. MESH_MAX_PAYLOAD bytes always suffice.
    uint8_t relay[MESH_MAX_PAYLOAD];
    size_t  n = node.buildRelay(relay, rx, sizeof(rx));
    if (n != sizeof(rx)) {
        std::printf("buildRelay refused the frame\n");
        return 1;
    }
    printHeader("received", rx);
    printHeader("relayed", relay);

    // When to send it. A node waits this long before transmitting the
    // relay; the wait is what lets nodes hear each other's relays first.
    const MeshRole roles[] = { ROLE_CLIENT, ROLE_ROUTER_LATE };
    for (MeshRole role : roles) {
        MeshDelayWindow w = meshRebroadcastWindowMs(node.preset, role, snr);
        uint32_t d = meshRebroadcastDelayMs(node.preset, role, snr);
        std::printf("%-16s relay window %5u..%5u ms, this draw %5u ms\n",
                    role == ROLE_CLIENT ? "ROLE_CLIENT" : "ROLE_ROUTER_LATE",
                    w.min_ms, w.max_ms, d);
        if (d < w.min_ms || d > w.max_ms) return 1;
    }

    // What an application keeps while a relay waits out its delay: the
    // frame, and whose packet it is.
    struct PendingRelay {
        bool     waiting;
        uint32_t from, id;
        uint8_t  frame[MESH_MAX_PAYLOAD];
        size_t   len;
    } pending{};
    pending.waiting = true;
    pending.from    = r.packet.from;
    pending.id      = r.packet.id;
    pending.len     = n;
    for (size_t i = 0; i < n; ++i) pending.frame[i] = relay[i];

    // The same packet heard again before the delay has run out: a
    // neighbour's relay of it, one hop further on.
    uint8_t neighbour[MESH_MAX_PAYLOAD];
    size_t  nn = meshBuildRelay(neighbour, rx, sizeof(rx), 0x000000C7u);
    MeshRxResult again{};
    node.processRx(neighbour, nn, rssi, snr, &again);
    std::printf("second copy: is_duplicate=%d should_rebroadcast=%d\n",
                again.is_duplicate, again.should_rebroadcast);
    if (!again.is_duplicate || again.should_rebroadcast) return 1;

    // It is the packet we were about to relay, so the mesh already has it
    // from a node that drew a shorter delay. For a ROLE_CLIENT node, which
    // this is, sending ours as well is how a busy mesh drowns in its own
    // relays.
    if (pending.waiting && again.is_duplicate
        && again.packet.from == pending.from && again.packet.id == pending.id) {
        pending.waiting = false;
        std::printf("our relay of 0x%08x was cancelled: a neighbour sent it first\n", pending.id);
    }
    if (pending.waiting) return 1;

    std::printf("\nDone.\n");
    return 0;
}
