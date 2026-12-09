// SPDX-License-Identifier: BSD-3-Clause
// MESHY-MIGRATE-IGNORE (names the Meshtastic-compatible side on purpose)
//
// Example 05 – one receive routine for two mesh protocols.
//
// Build:
//   make examples
//   ./examples/build/05_two_protocols
//
// What this shows:
//   * meshy::identify(raw, len, sync_word) says which protocol a frame
//     belongs to. The sync word is what the radio was set to when it
//     received the frame, and it is the reliable answer: the two networks
//     use different ones (0x2B and 0x12), and a radio hears only its own.
//   * meshy::dispatch hands the frame to one handler, tagged with its
//     protocol. The tag is what each side's entry points accept, so the
//     MeshCore decoder cannot be given a Meshtastic frame by mistake: that
//     does not compile.
//   * meshy::identify(raw, len), without a sync word, is for bytes with no
//     history: a log, a capture file. It names a protocol only when one
//     and not the other can parse the bytes, and says so when it cannot
//     tell.
//
// Nothing here needs the MeshCore side's compiled library: identifying a
// frame and decoding its envelope use header-only code. Decrypting MeshCore
// payloads does need it; see examples/meshcore/.

#include <meshy/protocols.h>

#include <cstdio>

namespace {

MeshSession g_session;          // the Meshtastic-compatible side keeps a session
int         g_handled_meshtastic = 0;
int         g_handled_meshcore   = 0;
int         g_handled_neither    = 0;

// What an application's radio callback looks like when it serves both
// networks: the driver reports the bytes and the sync word of the radio
// (or radio configuration) they arrived on.
void onFrame(const uint8_t* raw, size_t len, uint8_t sync_word, float rssi, float snr) {
    meshy::Identified frame = meshy::identify(raw, len, sync_word);

    meshy::dispatch(frame,
        [&](meshy::MeshtasticBytes bytes) {
            ++g_handled_meshtastic;
            MeshRxResult rx{};
            if (!g_session.processRx(bytes, rssi, snr, &rx)) {
                std::printf("  Meshtastic: not a frame\n");
                return;
            }
            if (rx.decrypted && rx.data.portnum == PORT_TEXT_MESSAGE) {
                std::printf("  Meshtastic: text from 0x%08x: \"%.*s\"\n", rx.packet.from,
                            static_cast<int>(rx.data.payload_len),
                            reinterpret_cast<const char*>(rx.data.payload));
            } else {
                std::printf("  Meshtastic: frame from 0x%08x, decrypted=%d\n", rx.packet.from, rx.decrypted);
            }
        },
        [&](meshy::MeshCoreBytes bytes) {
            ++g_handled_meshcore;
            meshy::meshcore::Frame f;
            if (meshy::meshcore::decode_frame(bytes, f) != meshy::meshcore::Status::Ok) {
                std::printf("  MeshCore: not a frame\n");
                return;
            }
            if (f.payload_type == static_cast<uint8_t>(meshy::meshcore::PayloadType::Ack)) {
                meshy::meshcore::AckDecoded ack;
                if (meshy::meshcore::decode_ack_lenient(f.payload, ack) == meshy::meshcore::Status::Ok) {
                    std::printf("  MeshCore: ACK for CRC %02x%02x%02x%02x\n",
                                ack.crc[0], ack.crc[1], ack.crc[2], ack.crc[3]);
                    return;
                }
            }
            std::printf("  MeshCore: frame, payload type %u, %u payload bytes\n",
                        static_cast<unsigned>(f.payload_type), static_cast<unsigned>(f.payload.size));
        },
        [&](const meshy::Identified& unknown) {
            ++g_handled_neither;
            std::printf("  neither protocol: %u bytes, sync word 0x%02x\n",
                        static_cast<unsigned>(unknown.size()), static_cast<unsigned>(sync_word));
        });
}

} // namespace

int main() {
    // A Meshtastic-compatible node and a text broadcast from another one.
    g_session.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, 0x12345678u);
    g_session.channels.addDefaultChannel();

    MeshSession other;
    other.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, 0x0000CAFEu);
    other.channels.addDefaultChannel();
    uint8_t meshtastic_frame[MESH_MAX_PAYLOAD];
    size_t  meshtastic_len = other.buildTextTx(0, MESH_ADDR_BROADCAST, "hello from the other mesh",
                                               /*want_ack=*/false, /*ok_to_mqtt=*/false, meshtastic_frame);
    if (meshtastic_len == 0) return 1;

    // A MeshCore frame: a directly routed ACK. Building its envelope is
    // header-only code too.
    const uint8_t crc[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    meshy::meshcore::Frame ack_frame;
    ack_frame.route_type   = static_cast<uint8_t>(meshy::meshcore::RouteType::Direct);
    ack_frame.payload_type = static_cast<uint8_t>(meshy::meshcore::PayloadType::Ack);
    ack_frame.payload      = meshy::meshcore::const_byte_span{ crc, sizeof(crc) };
    uint8_t meshcore_frame[meshy::meshcore::kMaxFrameSize];
    size_t  meshcore_len = 0;
    if (meshy::meshcore::encode_frame(ack_frame, meshy::meshcore::byte_span{ meshcore_frame, sizeof(meshcore_frame) },
                                      &meshcore_len) != meshy::meshcore::Status::Ok) return 1;

    std::printf("From the radio tuned to a Meshtastic network (sync word 0x%02x):\n", meshy::kSyncWordMeshtastic);
    onFrame(meshtastic_frame, meshtastic_len, meshy::kSyncWordMeshtastic, -80.0f, 6.5f);

    std::printf("From the radio tuned to a MeshCore network (sync word 0x%02x):\n", meshy::kSyncWordMeshCore);
    onFrame(meshcore_frame, meshcore_len, meshy::kSyncWordMeshCore, -92.0f, 3.0f);

    std::printf("From a radio set to some other sync word:\n");
    onFrame(meshtastic_frame, meshtastic_len, 0x34, -80.0f, 6.5f);

    if (g_handled_meshtastic != 1 || g_handled_meshcore != 1 || g_handled_neither != 1) return 1;

    // Bytes with no sync word to go by.
    std::printf("\nFrom the bytes alone:\n");
    struct { const char* what; const uint8_t* raw; size_t len; } samples[] = {
        { "the Meshtastic broadcast", meshtastic_frame, meshtastic_len },
        { "the MeshCore ACK",         meshcore_frame,   meshcore_len   },
    };
    for (const auto& s : samples) {
        meshy::Identified id = meshy::identify(s.raw, s.len);
        std::printf("  %-26s %-10s (basis: %s; fits Meshtastic=%d, fits MeshCore=%d)\n", s.what,
                    meshy::to_string(id.protocol()), meshy::to_string(id.basis()),
                    id.fits_meshtastic(), id.fits_meshcore());
        if (id.basis() != meshy::Basis::Structure) return 1;
    }
    // The broadcast is unmistakable because it begins 0xFF; the ACK because
    // it is shorter than a Meshtastic header. A longer MeshCore frame fits
    // both, and identify() then says it cannot tell:
    uint8_t long_payload[40] = { 0 };
    meshy::meshcore::Frame long_frame;
    long_frame.route_type   = static_cast<uint8_t>(meshy::meshcore::RouteType::Flood);
    long_frame.payload_type = static_cast<uint8_t>(meshy::meshcore::PayloadType::RawCustom);
    long_frame.payload      = meshy::meshcore::const_byte_span{ long_payload, sizeof(long_payload) };
    uint8_t long_raw[meshy::meshcore::kMaxFrameSize];
    size_t  long_len = 0;
    if (meshy::meshcore::encode_frame(long_frame, meshy::meshcore::byte_span{ long_raw, sizeof(long_raw) },
                                      &long_len) != meshy::meshcore::Status::Ok) return 1;
    meshy::Identified unsure = meshy::identify(long_raw, long_len);
    std::printf("  %-26s %-10s (ambiguous=%d: ask the radio which network it was on)\n",
                "a 42-byte MeshCore frame", meshy::to_string(unsure.protocol()), unsure.ambiguous());
    if (!unsure.ambiguous()) return 1;

    std::printf("\nDone.\n");
    return 0;
}
