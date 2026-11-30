// SPDX-License-Identifier: BSD-3-Clause
//
// meshy_radio.h — radio config, airtime/CSMA, packet history,
// and the MeshSession that ties RX/TX state together.

#ifndef MESHTASTIC_LITE_RADIO_H
#define MESHTASTIC_LITE_RADIO_H

#include "meshy_config.h"
#include "meshy_packet.h"
#include "meshy_pb.h"
#include "meshy_crypto.h"
#include "meshy_channel.h"
#include "meshy_pki.h"

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cmath>
#include <chrono>
#include <cstdlib>

#ifndef MESH_CHANNELS_MAX_HISTORY
#define MESH_CHANNELS_MAX_HISTORY 100
#endif

// ---------- Time source (overridable) ---------------------------------------

namespace meshy_detail {

static inline uint32_t now_ms_default() {
#ifdef MESH_NOW_MS_OVERRIDE
    return MESH_NOW_MS_OVERRIDE();
#else
    using clock = std::chrono::steady_clock;
    auto since_epoch = clock::now().time_since_epoch();
    return static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(since_epoch).count());
#endif
}

#if MESH_CRYPTO_USE_MBEDTLS
// Default rand_fn for PKI encrypt: pulls 4 bytes from the lazily-initialized
// CTR-DRBG. Returns 0 if the DRBG is uninitialized — caller should treat 0
// as a failure trigger.
static inline uint32_t pki_drbg_rand4() {
    auto& rng = pkiRngState();
    if (!rng.initialized) return 0;
    uint32_t v = 0;
    if (mbedtls_ctr_drbg_random(&rng.drbg,
                                reinterpret_cast<unsigned char*>(&v), 4) != 0) return 0;
    return v;
}
#else
static inline uint32_t pki_drbg_rand4() { return 0; }
#endif

} // namespace meshy_detail

// ---------- DJB2 hash --------------------------------------------------------

static inline uint32_t meshDjb2Hash(const char* s) {
    uint32_t h = 5381u;
    if (s == nullptr) return h;
    for (const unsigned char* p = reinterpret_cast<const unsigned char*>(s); *p != 0; ++p) {
        h = (h * 33u) + static_cast<uint32_t>(*p);
    }
    return h;
}

// ---------- Frequency-slot math ---------------------------------------------

struct MeshFreqConfig {
    float    frequency_mhz;
    uint32_t channel_num;
    uint32_t num_channels;
};

static inline MeshFreqConfig meshCalcFrequency(const RegionDef* region,
                                               MeshModemPreset preset,
                                               const char* channel_name,
                                               int32_t slot_override = -1) {
    MeshFreqConfig out{};
    if (region == nullptr) return out;
    ModemParams pp = meshPresetParams(preset);
    float bw_mhz = pp.bw_khz / 1000.0f;

    uint32_t num_channels = static_cast<uint32_t>((region->freq_end - region->freq_start) / bw_mhz);
    if (num_channels == 0) num_channels = 1;

    uint32_t channel_num;
    if (slot_override >= 0 && static_cast<uint32_t>(slot_override) < num_channels) {
        channel_num = static_cast<uint32_t>(slot_override);
    } else {
        channel_num = meshDjb2Hash(channel_name) % num_channels;
    }

    out.frequency_mhz = region->freq_start + (bw_mhz / 2.0f) + (channel_num * bw_mhz);
    out.channel_num   = channel_num;
    out.num_channels  = num_channels;
    return out;
}

// ---------- Radio config -----------------------------------------------------

struct MeshRadioConfig {
    float    frequency_mhz;
    float    bandwidth_khz;
    uint8_t  spreading_factor;
    uint8_t  coding_rate;
    uint8_t  sync_word;
    int8_t   tx_power_dbm;
    uint16_t preamble_length;
};

static inline MeshRadioConfig meshBuildRadioConfig(MeshRegion region_id,
                                                   MeshModemPreset preset,
                                                   const char* channel_name,
                                                   int8_t tx_power = 0,
                                                   int32_t slot_override = -1) {
    const RegionDef* region = meshGetRegion(region_id);
    MeshFreqConfig freq = meshCalcFrequency(region, preset, channel_name, slot_override);
    ModemParams pp = meshPresetParams(preset);

    MeshRadioConfig cfg{};
    cfg.frequency_mhz    = freq.frequency_mhz;
    cfg.bandwidth_khz    = pp.bw_khz;
    cfg.spreading_factor = pp.sf;
    cfg.coding_rate      = pp.cr;
    cfg.sync_word        = MESH_SYNC_WORD;
    cfg.tx_power_dbm     = meshResolveTxPower(tx_power, region);
    cfg.preamble_length  = MESH_PREAMBLE_LENGTH;
    return cfg;
}

// ---------- Airtime / CSMA / rebroadcast delay ------------------------------

static inline uint32_t meshSlotTimeMs(MeshModemPreset preset) {
    ModemParams pp = meshPresetParams(preset);
    float t_sym_ms = static_cast<float>(1u << pp.sf) / pp.bw_khz;
    float cad_syms = static_cast<float>(MESH_NUM_SYM_CAD) + 0.5f;
    if (cad_syms < 2.25f) cad_syms = 2.25f;
    float slot = cad_syms * t_sym_ms + 7.6f;
    return static_cast<uint32_t>(slot + 0.5f);
}

static inline uint32_t meshTxDelayMs(MeshModemPreset preset, float channel_util_pct = 0.0f) {
    if (channel_util_pct < 0.0f)   channel_util_pct = 0.0f;
    if (channel_util_pct > 100.0f) channel_util_pct = 100.0f;

    float cw_f = static_cast<float>(MESH_CW_MIN)
               + static_cast<float>(MESH_CW_MAX - MESH_CW_MIN) * (channel_util_pct / 100.0f);
    if (cw_f < MESH_CW_MIN) cw_f = MESH_CW_MIN;
    if (cw_f > MESH_CW_MAX) cw_f = MESH_CW_MAX;
    uint32_t cw = static_cast<uint32_t>(cw_f);

    uint32_t max_slots = 1u << cw;
    uint32_t r = static_cast<uint32_t>(std::rand()) % (max_slots == 0 ? 1u : max_slots);
    return r * meshSlotTimeMs(preset);
}

static inline uint32_t meshRebroadcastDelayMs(MeshModemPreset preset, MeshRole role, float snr) {
    if (role == ROLE_CLIENT_MUTE) return UINT32_MAX;

    float clamped = snr;
    if (clamped < -20.0f) clamped = -20.0f;
    if (clamped >  10.0f) clamped =  10.0f;

    float cw_f = static_cast<float>(MESH_CW_MIN)
               + static_cast<float>(MESH_CW_MAX - MESH_CW_MIN) * ((clamped + 20.0f) / 30.0f);
    if (cw_f < MESH_CW_MIN) cw_f = MESH_CW_MIN;
    if (cw_f > MESH_CW_MAX) cw_f = MESH_CW_MAX;
    uint32_t cw = static_cast<uint32_t>(cw_f);

    uint32_t slot_ms = meshSlotTimeMs(preset);
    uint32_t offset  = 2u * MESH_CW_MAX * slot_ms;
    uint32_t max_slots = 1u << cw;
    uint32_t r = static_cast<uint32_t>(std::rand()) % (max_slots == 0 ? 1u : max_slots);
    return offset + r * slot_ms;
}

// Standard Semtech LoRa airtime formula (AN1200.13), explicit-header + CRC.
// PL = total LoRa-frame bytes (16-byte mesh header + payload).
static inline uint32_t meshPacketAirtimeMs(MeshModemPreset preset, size_t total_bytes) {
    ModemParams pp = meshPresetParams(preset);
    float t_sym_ms = static_cast<float>(1u << pp.sf) / pp.bw_khz;

    float preamble_syms = static_cast<float>(MESH_PREAMBLE_LENGTH) + 4.25f;
    int de = (pp.bw_khz <= 125.0f && pp.sf >= 11) ? 1 : 0;
    int PL = static_cast<int>(total_bytes);
    int num   = 8 * PL - 4 * static_cast<int>(pp.sf) + 28 + 16;   // +16 = CRC
    int denom = 4 * (static_cast<int>(pp.sf) - 2 * de);

    int payload_syms;
    if (num <= 0) {
        payload_syms = 8;
    } else {
        int ceil_div = (num + denom - 1) / denom;
        int term = ceil_div * static_cast<int>(pp.cr);
        if (term < 0) term = 0;
        payload_syms = 8 + term;
    }

    float airtime = (preamble_syms + static_cast<float>(payload_syms)) * t_sym_ms;
    return static_cast<uint32_t>(airtime + 0.5f);
}

// ---------- Packet ID generator ----------------------------------------------
//
// next() guarantees a non-zero return: id == 0 has special meaning (disables
// dedup tracking and request_id matching), so producing 0 from this generator
// would silently bypass both.

struct MeshPacketIdGen {
    uint32_t counter;
    uint32_t random_base;

    void init() {
        counter = 0;
        random_base = static_cast<uint32_t>(std::rand());
        if (random_base == 0) random_base = 1;
    }

    uint32_t next() {
        uint32_t id;
        do {
            id = random_base + (counter++);
        } while (id == 0);
        return id;
    }
};

// ---------- Packet history (dedup) -------------------------------------------

struct MeshPacketHistoryRecord {
    uint32_t sender;
    uint32_t id;
    uint32_t rx_time_ms;
    uint8_t  highest_hop_limit;
};

struct MeshPacketHistory {
    MeshPacketHistoryRecord entries[MESH_CHANNELS_MAX_HISTORY];
    uint16_t count;
    uint16_t cursor;

    void init() {
        std::memset(entries, 0, sizeof(entries));
        count  = 0;
        cursor = 0;
    }
    void clear() { init(); }

    // id == 0 is "not deduplicable"; always returns false without updating.
    bool wasSeenRecently(uint32_t sender, uint32_t id, uint8_t hop_limit, bool with_update) {
        if (id == 0) return false;

        int found_index = -1;
        for (uint16_t i = 0; i < count; ++i) {
            if (entries[i].sender == sender && entries[i].id == id) {
                found_index = static_cast<int>(i);
                break;
            }
        }
        bool was_seen = (found_index >= 0);

        if (with_update) {
            uint32_t now = meshy_detail::now_ms_default();
            if (was_seen) {
                if (hop_limit > entries[found_index].highest_hop_limit) {
                    entries[found_index].highest_hop_limit = hop_limit;
                }
                entries[found_index].rx_time_ms = now;
            } else {
                entries[cursor].sender             = sender;
                entries[cursor].id                 = id;
                entries[cursor].highest_hop_limit  = hop_limit;
                entries[cursor].rx_time_ms         = now;
                cursor = (cursor + 1) % MESH_CHANNELS_MAX_HISTORY;
                if (count < MESH_CHANNELS_MAX_HISTORY) ++count;
            }
        }
        return was_seen;
    }
};

// Header-and-role-only relay gate; dedup is layered on top at the session level.
static inline bool shouldRebroadcast(const MeshRxPacket* p, MeshRole role, uint32_t our_node) {
    if (p == nullptr) return false;
    if (role == ROLE_CLIENT_MUTE) return false;
    if (p->from == our_node) return false;
    if (p->to   == our_node) return false;
    if (p->hop_limit == 0)   return false;
    if (p->id == 0)          return false;
    return true;
}

// Build a relay frame from a received raw frame: copy verbatim, decrement
// hop_limit by 1.
static inline size_t meshBuildRelay(uint8_t* out_buf,
                                    const uint8_t* received_raw, size_t received_len) {
    if (out_buf == nullptr || received_raw == nullptr) return 0;
    if (received_len < MESH_HEADER_LEN) return 0;
    uint8_t old_flags = received_raw[12];
    uint8_t old_hop   = old_flags & MESH_FLAGS_HOP_LIMIT_MASK;
    if (old_hop == 0) return 0;

    std::memcpy(out_buf, received_raw, received_len);
    out_buf[12] = static_cast<uint8_t>(
        (old_flags & ~MESH_FLAGS_HOP_LIMIT_MASK) | ((old_hop - 1) & MESH_FLAGS_HOP_LIMIT_MASK));
    return received_len;
}

// ---------- MeshRxResult -----------------------------------------------------

struct MeshRxResult {
    MeshRxPacket     packet;
    MeshData         data;
    int8_t           channel_idx;
    bool             decrypted;
    bool             is_pki;

    // Routing/ACK (§09)
    bool             is_ack_or_nak;
    bool             has_routing_error;
    MeshRoutingError routing_error;
    uint32_t         ack_for_packet_id;

    // Flooding/dedup (§10)
    bool             should_rebroadcast;
};

// ---------- MeshSession ------------------------------------------------------

struct MeshSession {
    MeshRegion        region;
    MeshModemPreset   preset;
    MeshRole          role;
    uint32_t          node_num;
    int32_t           freq_slot;
    MeshChannelTable  channels;
    MeshPacketIdGen   id_gen;
    MeshPkiIdentity   pki;
    MeshNodeKeyStore  node_keys;
    MeshPacketHistory packet_history;

    // Pull-model auto-ACK output buffer
    uint8_t pending_ack_buf[MESH_MAX_PAYLOAD];
    size_t  pending_ack_len;

    void init(MeshRegion r, MeshModemPreset p, MeshRole rl, uint32_t node, int32_t slot = -1) {
        region    = r;
        preset    = p;
        role      = rl;
        node_num  = node;
        freq_slot = slot;
        channels.init(p);
        id_gen.init();
        pki.init();
        node_keys.init();
        packet_history.init();
        pending_ack_len = 0;
        std::memset(pending_ack_buf, 0, sizeof(pending_ack_buf));
    }

    MeshRadioConfig radioConfig(int8_t tx_power = 0) const {
        const char* name = (channels.count > 0)
                         ? channels.effectiveName(0)
                         : meshPresetName(preset);
        return meshBuildRadioConfig(region, preset, name, tx_power, freq_slot);
    }

    // ---- TX builders -------------------------------------------------------

    size_t buildTx(uint8_t channel_idx, uint32_t to,
                   MeshPortNum portnum, const uint8_t* payload, size_t plen,
                   bool want_ack, bool ok_to_mqtt, uint8_t* out,
                   uint8_t tx_hop_limit = MESH_HOP_RELIABLE) {
        if (channel_idx >= channels.count || out == nullptr) return 0;
        const MeshChannel& ch = channels.channels[channel_idx];

        uint8_t data_buf[240];
        size_t data_len = meshEncodeData(data_buf, sizeof(data_buf),
                                         portnum, payload, plen,
                                         /*want_response=*/false,
                                         ok_to_mqtt,
                                         /*request_id=*/0);
        if (data_len == 0) return 0;

        uint32_t pkt_id = id_gen.next();
        if (ch.key.length > 0) {
            if (!meshEncrypt(&ch.key, node_num, pkt_id, data_buf, data_len)) return 0;
        }

        uint8_t hop = static_cast<uint8_t>(tx_hop_limit & MESH_FLAGS_HOP_LIMIT_MASK);
        return meshBuildPacket(out, to, node_num, pkt_id,
                               hop, hop, want_ack, /*via_mqtt=*/false,
                               ch.hash, /*next_hop=*/0, /*relay_node=*/0,
                               data_buf, data_len);
    }

    size_t buildDmTx(uint32_t to_node, MeshPortNum portnum,
                     const uint8_t* payload, size_t plen,
                     bool want_ack, uint8_t* out,
                     uint32_t (*rand_fn)(void),
                     uint8_t tx_hop_limit = MESH_HOP_RELIABLE) {
        if (out == nullptr || rand_fn == nullptr) return 0;
        if (!pki.initialized) return 0;
        const uint8_t* their_pub = node_keys.getKey(to_node);
        if (their_pub == nullptr) return 0;

        uint8_t data_buf[240];
        size_t data_len = meshEncodeData(data_buf, sizeof(data_buf),
                                         portnum, payload, plen,
                                         /*want_response=*/false,
                                         /*ok_to_mqtt=*/false,
                                         /*request_id=*/0);
        if (data_len == 0) return 0;

        uint8_t enc_buf[256];
        uint32_t pkt_id = id_gen.next();
        size_t enc_len = meshPkiEncrypt(pki.private_key, their_pub,
                                        node_num, pkt_id,
                                        data_buf, data_len,
                                        enc_buf, rand_fn);
        if (enc_len == 0) return 0;

        uint8_t hop = static_cast<uint8_t>(tx_hop_limit & MESH_FLAGS_HOP_LIMIT_MASK);
        return meshBuildPacket(out, to_node, node_num, pkt_id,
                               hop, hop, want_ack, /*via_mqtt=*/false,
                               /*channel_hash=*/0, 0, 0,
                               enc_buf, enc_len);
    }

    size_t buildTextTx(uint8_t channel_idx, uint32_t to,
                       const char* text, bool want_ack, bool ok_to_mqtt,
                       uint8_t* out, uint8_t tx_hop_limit = MESH_HOP_RELIABLE) {
        if (text == nullptr) return 0;
        return buildTx(channel_idx, to, PORT_TEXT_MESSAGE,
                       reinterpret_cast<const uint8_t*>(text), std::strlen(text),
                       want_ack, ok_to_mqtt, out, tx_hop_limit);
    }

    size_t buildTextDm(uint32_t to_node, const char* text,
                       bool want_ack, uint8_t* out, uint32_t (*rand_fn)(void),
                       uint8_t tx_hop_limit = MESH_HOP_RELIABLE) {
        if (text == nullptr) return 0;
        return buildDmTx(to_node, PORT_TEXT_MESSAGE,
                         reinterpret_cast<const uint8_t*>(text), std::strlen(text),
                         want_ack, out, rand_fn, tx_hop_limit);
    }

    size_t buildNodeInfoTx(uint8_t channel_idx, uint32_t to,
                           const char* id, const char* long_name,
                           const char* short_name, uint16_t hw_model,
                           bool want_ack, bool ok_to_mqtt, uint8_t* out,
                           const uint8_t* public_key = nullptr,
                           uint8_t public_key_len = 0,
                           uint8_t tx_hop_limit = MESH_HOP_RELIABLE) {
        uint8_t inner[240];
        size_t ilen = meshEncodeUser(inner, sizeof(inner),
                                     id, long_name, short_name, hw_model,
                                     public_key, public_key_len);
        if (ilen == 0) return 0;
        return buildTx(channel_idx, to, PORT_NODEINFO,
                       inner, ilen, want_ack, ok_to_mqtt, out, tx_hop_limit);
    }

    // ---- RX path -----------------------------------------------------------

    bool processRx(const uint8_t* raw, size_t raw_len, float rssi, float snr,
                   MeshRxResult* result) {
        if (result == nullptr) return false;
        std::memset(result, 0, sizeof(*result));
        result->channel_idx = -1;

        // Discard any previously-queued ACK.
        pending_ack_len = 0;

        // 1. Parse header.
        if (!meshParsePacket(raw, raw_len, &result->packet)) return false;
        result->packet.rssi = rssi;
        result->packet.snr  = snr;

        // 2. Dedup with update.
        bool seen = packet_history.wasSeenRecently(result->packet.from,
                                                   result->packet.id,
                                                   result->packet.hop_limit,
                                                   /*with_update=*/true);

        // 3. Decrypt — try PKI when the addressing pattern fits, else channel-PSK probe.
        uint8_t plaintext_buf[240];

        if (pki.initialized && meshIsPkiCandidate(&result->packet, node_num)) {
            size_t pn = meshTryPkiDecrypt(&result->packet, &pki, &node_keys, plaintext_buf);
            if (pn > 0 && meshDecodeData(plaintext_buf, pn, &result->data)) {
                result->decrypted   = true;
                result->is_pki      = true;
                result->channel_idx = -1;
            }
        }

        if (!result->decrypted) {
            MeshCryptoKey matched_key{};
            int ch_idx = channels.tryDecrypt(result->packet.payload,
                                             result->packet.payload_len,
                                             result->packet.channel_hash,
                                             result->packet.from,
                                             result->packet.id,
                                             plaintext_buf,
                                             &matched_key,
                                             meshValidateData);
            if (ch_idx >= 0) {
                if (meshDecodeData(plaintext_buf, result->packet.payload_len,
                                   &result->data)) {
                    result->decrypted              = true;
                    result->channel_idx            = static_cast<int8_t>(ch_idx);
                    result->packet.channel_index   = static_cast<int8_t>(ch_idx);
                }
            }
        }

        if (!result->decrypted) return false;

        // 4. Auto-learn keys from NODEINFO broadcasts.
        meshLearnNodeKey(&result->packet, &result->data, &node_keys);

        // 5. Surface ACK/NAK info.
        if (result->data.portnum == PORT_ROUTING) {
            MeshRouting r{};
            if (meshDecodeRouting(result->data.payload, result->data.payload_len, &r)) {
                result->is_ack_or_nak     = true;
                result->has_routing_error = r.has_error;
                result->routing_error     = r.error;
            }
            result->ack_for_packet_id = result->data.request_id;
        }

        // 6. Rebroadcast eligibility.
        result->should_rebroadcast =
            !seen
            && shouldRebroadcast(&result->packet, role, node_num);

        // 7. Auto-ACK if asked.
        if (result->packet.to       == node_num
         && result->packet.want_ack
         && !result->packet.via_mqtt) {
            buildAckFrame(*result);
        }
        return true;
    }

    // ---- Pending-ACK accessors --------------------------------------------

    const uint8_t* pendingAckBytes() const {
        return pending_ack_len > 0 ? pending_ack_buf : nullptr;
    }
    size_t pendingAckLen() const { return pending_ack_len; }
    void   clearPendingAck()    { pending_ack_len = 0; }

private:
    // Build the auto-ACK frame for a successfully-decrypted want_ack packet
    // addressed to us. Writes into pending_ack_buf / pending_ack_len.
    bool buildAckFrame(const MeshRxResult& result) {
        // Inner Routing(NONE) → 0x18 0x00.
        MeshRouting r{ true, MESH_ROUTING_NONE };
        uint8_t routing_buf[8];
        size_t routing_len = meshEncodeRouting(routing_buf, sizeof(routing_buf), &r);
        if (routing_len == 0) return false;

        uint8_t data_buf[240];
        bool ok_to_mqtt = (result.data.bitfield & 1u) != 0u;
        size_t data_len = meshEncodeData(data_buf, sizeof(data_buf),
                                         PORT_ROUTING,
                                         routing_buf, routing_len,
                                         /*want_response=*/false,
                                         ok_to_mqtt,
                                         /*request_id=*/result.packet.id);
        if (data_len == 0) return false;

        uint32_t ack_id = id_gen.next();

        if (result.is_pki) {
            const uint8_t* their_pub = node_keys.getKey(result.packet.from);
            if (their_pub == nullptr || !pki.initialized) return false;

            uint8_t enc_buf[256];
            size_t enc_len = meshPkiEncrypt(pki.private_key, their_pub,
                                            node_num, ack_id,
                                            data_buf, data_len,
                                            enc_buf,
                                            meshy_detail::pki_drbg_rand4);
            if (enc_len == 0) return false;

            pending_ack_len = meshBuildPacket(pending_ack_buf,
                                              result.packet.from, node_num, ack_id,
                                              /*hop_limit=*/0, /*hop_start=*/0,
                                              /*want_ack=*/false, /*via_mqtt=*/false,
                                              /*channel_hash=*/0,
                                              0, 0,
                                              enc_buf, enc_len);
            return pending_ack_len != 0;
        } else {
            // Channel-PSK path.
            int8_t ci = result.channel_idx;
            if (ci < 0 || static_cast<uint8_t>(ci) >= channels.count) return false;
            const MeshChannel& ch = channels.channels[ci];

            if (ch.key.length > 0) {
                if (!meshEncrypt(&ch.key, node_num, ack_id, data_buf, data_len)) return false;
            }

            pending_ack_len = meshBuildPacket(pending_ack_buf,
                                              result.packet.from, node_num, ack_id,
                                              /*hop_limit=*/0, /*hop_start=*/0,
                                              /*want_ack=*/false, /*via_mqtt=*/false,
                                              ch.hash,
                                              0, 0,
                                              data_buf, data_len);
            return pending_ack_len != 0;
        }
    }
};

#endif // MESHTASTIC_LITE_RADIO_H
