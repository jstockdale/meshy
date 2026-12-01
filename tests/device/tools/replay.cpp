// SPDX-License-Identifier: BSD-3-Clause
//
// Host replay of frames captured by the on-device listener.
//
// Reads the listener's serial log, takes every "RX ... hex=" line, and feeds
// the frame to a desktop MeshSession configured exactly like the device's.
// Prints MESH/APP lines in the device's format (minus the timing field) so
// the two can be compared line for line, plus a PLAIN line with the decrypted
// Data bytes for protobuf structure analysis.
//
// Usage: replay <capture.log> <node_hex> <preset: m|l|s>
//
// Build (from the repository root), all on one line:
//   g++ -std=c++17 -O1 -I include tests/device/tools/replay.cpp -o replay -lmbedtls -lmbedcrypto -lmbedx509
#include <meshy/meshy.h>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

static void printHex(const uint8_t* p, size_t n) { for (size_t i = 0; i < n; ++i) std::printf("%02x", p[i]); }
static void printText(const uint8_t* p, size_t n) {
    for (size_t i = 0; i < n; ++i) { char ch = (char)p[i]; std::putchar((ch >= 32 && ch < 127 && ch != '"') ? ch : '.'); }
}
static bool field(const std::string& line, const char* key, std::string* out) {
    size_t p = line.find(key);
    if (p == std::string::npos) return false;
    p += std::strlen(key);
    size_t e = line.find(' ', p);
    *out = line.substr(p, e == std::string::npos ? std::string::npos : e - p);
    return true;
}

int main(int argc, char** argv) {
    if (argc < 4) { std::fprintf(stderr, "usage: replay <log> <node_hex> <m|l|s>\n"); return 2; }
    uint32_t node = (uint32_t)std::strtoul(argv[2], nullptr, 16);
    MeshModemPreset preset = argv[3][0] == 'l' ? MODEM_LONG_FAST : argv[3][0] == 's' ? MODEM_SHORT_FAST : MODEM_MEDIUM_FAST;

    static MeshSession s;
    s.init(REGION_US, preset, ROLE_CLIENT, node);
    s.channels.addDefaultChannel();
    s.pki.generate();

    std::ifstream in(argv[1]);
    std::string line;
    static MeshRxResult rx;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.rfind("TX msg=", 0) == 0) {
            // The device built and sent this packet. Tell the desktop session, as
            // the device's own TX builder did, so echoes of it are recognized.
            std::string sid, ssent;
            if (field(line, " id=", &sid) && field(line, " sent=", &ssent) && ssent == "1") {
                s.noteOutboundPacket((uint32_t)std::strtoul(sid.c_str(), nullptr, 16), 0);
            }
            continue;
        }
        if (line.rfind("RX n=", 0) != 0) continue;
        std::string sn, slen, srssi, ssnr, shex;
        if (!field(line, "n=", &sn) || !field(line, "len=", &slen) || !field(line, "rssi=", &srssi)
            || !field(line, "snr=", &ssnr) || !field(line, "hex=", &shex)) continue;
        uint32_t seq = (uint32_t)std::strtoul(sn.c_str(), nullptr, 10);
        size_t len = std::strtoul(slen.c_str(), nullptr, 10);
        if (shex.size() != len * 2) { std::printf("BAD n=%" PRIu32 " hex length %zu != 2*%zu (serial corruption)\n", seq, shex.size(), len); continue; }
        std::vector<uint8_t> f(len);
        bool hex_ok = true;
        for (size_t i = 0; i < len; ++i) {
            char b[3] = { shex[2 * i], shex[2 * i + 1], 0 }; char* end = nullptr;
            f[i] = (uint8_t)std::strtoul(b, &end, 16);
            if (end != b + 2) hex_ok = false;
        }
        if (!hex_ok) { std::printf("BAD n=%" PRIu32 " non-hex characters (serial corruption)\n", seq); continue; }
        float rssi = std::strtof(srssi.c_str(), nullptr), snr = std::strtof(ssnr.c_str(), nullptr);

        bool parsed = s.processRx(f.data(), len, rssi, snr, &rx);
        size_t ack_len = s.pendingAckLen();
        s.clearPendingAck();
        static uint8_t relay[MESH_MAX_PAYLOAD];
        size_t relay_len = (parsed && rx.should_rebroadcast) ? s.buildRelay(relay, f.data(), len) : 0;
        const MeshRxPacket& p = rx.packet;
        std::printf("MESH n=%" PRIu32 " parsed=%d to=%08" PRIx32 " from=%08" PRIx32 " id=%08" PRIx32
                    " hl=%u hs=%u wa=%d mq=%d ch=%02x nh=%02x rn=%02x dup=%d own=%d relay=%d relay_len=%u dec=%d pki=%d chidx=%d port=%u plen=%u bitfield=%" PRIu32
                    " req=%08" PRIx32 " ack_len=%u keymis=%d\n",
                    seq, parsed, p.to, p.from, p.id, p.hop_limit, p.hop_start, p.want_ack, p.via_mqtt, p.channel_hash,
                    p.next_hop, p.relay_node, rx.is_duplicate, rx.is_own_echo, rx.should_rebroadcast, (unsigned)relay_len, rx.decrypted, rx.is_pki,
                    rx.channel_idx, (unsigned)rx.data.portnum, (unsigned)rx.data.payload_len, rx.data.bitfield,
                    rx.data.request_id, (unsigned)ack_len, rx.key_mismatch);
        if (relay_len) {
            // The relay frame must be the input with hop_limit - 1 and our low byte in relay_node, nothing else changed.
            bool good = relay_len == len && relay[15] == (uint8_t)(node & 0xFF)
                     && (relay[12] & 0x07) == (f[12] & 0x07) - 1 && (relay[12] & 0xF8) == (f[12] & 0xF8)
                     && std::memcmp(relay, f.data(), 12) == 0 && relay[13] == f[13] && relay[14] == f[14]
                     && (len == 16 || std::memcmp(relay + 16, f.data() + 16, len - 16) == 0);
            if (!good) std::printf("RELAYBAD n=%" PRIu32 "\n", seq);
        }
        if (parsed && rx.decrypted) {
            const MeshData& d = rx.data;
            // Decrypted Data bytes, recovered independently of processRx's own decode.
            static uint8_t plain[256];
            MeshCryptoKey k{};
            int ci = s.channels.tryDecrypt(p.payload, p.payload_len, p.channel_hash, p.from, p.id, plain, &k, meshValidateData);
            if (ci >= 0) { std::printf("PLAIN n=%" PRIu32 " port=%u hex=", seq, (unsigned)d.portnum); printHex(plain, p.payload_len); std::printf("\n"); }
            if (d.portnum == PORT_TEXT_MESSAGE) {
                std::printf("APP n=%" PRIu32 " text=\"", seq); printText(d.payload, d.payload_len); std::printf("\"\n");
            } else if (d.portnum == PORT_NODEINFO) {
                MeshUser u{};
                bool okd = meshDecodeUser(d.payload, d.payload_len, &u);
                std::printf("APP n=%" PRIu32 " user ok=%d id=\"", seq, okd); printText((const uint8_t*)u.id, std::strlen(u.id));
                std::printf("\" long=\""); printText((const uint8_t*)u.long_name, std::strlen(u.long_name));
                std::printf("\" short=\""); printText((const uint8_t*)u.short_name, std::strlen(u.short_name));
                std::printf("\" hw=%u role=%u licensed=%d keylen=%u unmsg=%d stored_keys=%u\n", u.hw_model, u.role, u.is_licensed,
                            u.public_key_len, u.is_unmessagable, (unsigned)s.node_keys.count);
            } else if (d.portnum == PORT_POSITION) {
                MeshPosition pos{};
                bool okd = meshDecodePosition(d.payload, d.payload_len, &pos);
                std::printf("APP n=%" PRIu32 " position ok=%d lat_i=%" PRId32 " lon_i=%" PRId32 " alt=%" PRId32 " time=%" PRIu32 " prec=%" PRIu32 "\n",
                            seq, okd, pos.latitude_i, pos.longitude_i, pos.altitude, pos.time, pos.precision_bits);
            } else if (d.portnum == PORT_TELEMETRY) {
                MeshTelemetry tm{};
                bool okd = meshDecodeTelemetry(d.payload, d.payload_len, &tm);
                std::printf("APP n=%" PRIu32 " telemetry ok=%d time=%" PRIu32 " has_dm=%d batt=%" PRIu32 " volt=%.3f chutil=%.2f airtx=%.2f up=%" PRIu32 "\n",
                            seq, okd, tm.time, tm.has_device_metrics, tm.device_metrics.battery_level, (double)tm.device_metrics.voltage,
                            (double)tm.device_metrics.channel_utilization, (double)tm.device_metrics.air_util_tx, tm.device_metrics.uptime_seconds);
            } else if (d.portnum == PORT_ROUTING) {
                std::printf("APP n=%" PRIu32 " routing is_ack_or_nak=%d has_err=%d err=%u for=%08" PRIx32 "\n", seq, rx.is_ack_or_nak,
                            rx.has_routing_error, (unsigned)rx.routing_error, rx.ack_for_packet_id);
            } else {
                std::printf("APP n=%" PRIu32 " other port=%u\n", seq, (unsigned)d.portnum);
            }
        }
    }
    return 0;
}
