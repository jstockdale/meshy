// SPDX-License-Identifier: BSD-3-Clause
// MESHY-MIGRATE-IGNORE (names Meshtastic, MeshCore, and Kestrel on purpose)
//
// Example 06 – one receive routine for all three mesh protocols:
// Meshtastic (0x2B), MeshCore (0x12), and Kestrel v1 (0x56).
//
// Build:
//   make examples
//   ./examples/build/06_three_protocols

#include <meshy/protocols.h>

#include <cstdio>
#include <cstring>

namespace {

MeshSession g_mt_session;
int g_mt = 0;
int g_mc = 0;
int g_ks = 0;
int g_un = 0;

void onFrame(const uint8_t* raw, size_t len, uint8_t sync_word, float rssi, float snr) {
    meshy::Identified id = meshy::identify(raw, len, sync_word);

    meshy::dispatch(id,
        [&](meshy::MeshtasticBytes bytes) {
            ++g_mt;
            MeshRxResult rx{};
            if (g_mt_session.processRx(bytes, rssi, snr, &rx) && rx.decrypted &&
                rx.data.portnum == PORT_TEXT_MESSAGE) {
                std::printf("  Meshtastic: \"%.*s\"\n",
                            static_cast<int>(rx.data.payload_len),
                            reinterpret_cast<const char*>(rx.data.payload));
            }
        },
        [&](meshy::MeshCoreBytes bytes) {
            ++g_mc;
            meshy::meshcore::Frame f;
            if (meshy::meshcore::decode_frame(bytes, f) == meshy::meshcore::Status::Ok) {
                std::printf("  MeshCore: payload_type=%u, %u payload bytes\n",
                            static_cast<unsigned>(f.payload_type),
                            static_cast<unsigned>(f.payload.size));
            }
        },
        [&](meshy::KestrelBytes bytes) {
            ++g_ks;
            meshy::kestrel::Frame f{};
            if (meshy::kestrel::decode_frame(bytes, f) == meshy::kestrel::Status::Ok) {
                std::printf("  Kestrel v1: frame_type=%u, epoch=%u, seq=%u, hops=%u/%u\n",
                            static_cast<unsigned>(f.header.frame_type),
                            static_cast<unsigned>(f.header.epoch),
                            static_cast<unsigned>(f.header.seq),
                            static_cast<unsigned>(f.header.hop_limit),
                            static_cast<unsigned>(f.header.hop_start));
            }
        },
        [&](const meshy::Identified& unknown) {
            ++g_un;
            std::printf("  Unknown: %u bytes, sync_word=0x%02x\n",
                        static_cast<unsigned>(unknown.size()),
                        static_cast<unsigned>(sync_word));
        });
}

}  // namespace

int main() {
    g_mt_session.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, 0x12345678u);
    g_mt_session.channels.addDefaultChannel();

    MeshSession sender;
    sender.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, 0x0000CAFEu);
    sender.channels.addDefaultChannel();
    uint8_t mt_buf[MESH_MAX_PAYLOAD];
    size_t  mt_len = sender.buildTextTx(0, MESH_ADDR_BROADCAST, "hello meshtastic", false, false, mt_buf);
    if (mt_len == 0) return 1;

    const uint8_t crc[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    meshy::meshcore::Frame mc_frame;
    mc_frame.route_type   = static_cast<uint8_t>(meshy::meshcore::RouteType::Direct);
    mc_frame.payload_type = static_cast<uint8_t>(meshy::meshcore::PayloadType::Ack);
    mc_frame.payload      = meshy::meshcore::const_byte_span{ crc, sizeof crc };
    uint8_t mc_buf[meshy::meshcore::kMaxFrameSize];
    size_t  mc_len = 0;
    if (meshy::meshcore::encode_frame(mc_frame, meshy::meshcore::byte_span{ mc_buf, sizeof mc_buf },
                                      &mc_len) != meshy::meshcore::Status::Ok) return 1;

    // Build a valid Kestrel v1 DM_DATA header (header-only).
    meshy::kestrel::FrameHeader ks_hdr{};
    ks_hdr.hop_limit    = 3u;
    ks_hdr.hop_start    = 3u;
    ks_hdr.frame_type   = meshy::kestrel::FrameType::DmData;
    ks_hdr.want_ack     = true;
    ks_hdr.ok_to_bridge = true;
    ks_hdr.qos_class    = 2u;
    const uint8_t src[8] = { 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08 };
    const uint8_t dst[4] = { 0xAA,0xBB,0xCC,0xDD };
    std::memcpy(ks_hdr.src_id,  src, 8);
    std::memcpy(ks_hdr.dst_tag, dst, 4);
    ks_hdr.epoch = 1u;
    ks_hdr.seq   = 42u;
    uint8_t ks_buf[meshy::kestrel::kHeaderLen];
    if (meshy::kestrel::encode_header(ks_hdr, meshy::kestrel::byte_span{ ks_buf, sizeof ks_buf })
        != meshy::kestrel::Status::Ok) return 1;

    std::printf("Dispatching three LoRa mesh protocols:\n");
    onFrame(mt_buf, mt_len, meshy::kSyncWordMeshtastic, -80.0f, 6.0f);
    onFrame(mc_buf, mc_len, meshy::kSyncWordMeshCore,   -90.0f, 3.0f);
    onFrame(ks_buf, sizeof ks_buf, meshy::kSyncWordKestrel, -72.0f, 9.5f);
    onFrame(ks_buf, sizeof ks_buf, 0x34u,               -72.0f, 9.5f);

    if (g_mt != 1 || g_mc != 1 || g_ks != 1 || g_un != 1) return 1;
    std::printf("Done.\n");
    return 0;
}
