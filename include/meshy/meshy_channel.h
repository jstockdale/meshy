// SPDX-License-Identifier: BSD-3-Clause
//
// meshy_channel.h — channel table, PSK expansion, channel hash.
//
// A "channel" is a (name, key) pair plus configuration. The on-wire
// `channel` byte is a one-byte hash of the effective name XOR'd with the
// key bytes (when present). Multiple channels can collide on the same hash
// byte; receivers disambiguate by attempting decryption + protobuf-validity
// against each match in turn (tryDecrypt below).
//
// [FIX-4]: when the channel has no key (length 0), the hash is the XOR of
// the name bytes alone — key bytes do not contribute.

#ifndef MESHTASTIC_LITE_CHANNEL_H
#define MESHTASTIC_LITE_CHANNEL_H

#include "meshy_config.h"
#include "meshy_crypto.h"
#include "meshy_pb.h"        // for meshValidateData (default validate_fn user)
#include <cstdint>
#include <cstddef>
#include <cstring>

#define MESH_MAX_CHANNELS 8

// Wire-locked default PSK: AES-128 key for the well-known LongFast channel
// every node ships with. Public by design — no confidentiality on this
// channel is intended.
inline constexpr uint8_t MESH_DEFAULT_PSK[16] = {
    0xd4, 0xf1, 0xbb, 0x3a, 0x20, 0x29, 0x07, 0x59,
    0xf0, 0xbc, 0xff, 0xab, 0xcf, 0x4e, 0x69, 0x01,
};

// ---------- XOR primitive + channel hash -------------------------------------

static inline uint8_t meshXorHash(const uint8_t* p, size_t len) {
    uint8_t h = 0;
    if (p == nullptr) return 0;
    for (size_t i = 0; i < len; ++i) h ^= p[i];
    return h;
}

static inline uint8_t meshComputeChannelHash(const char* effective_name,
                                             const MeshCryptoKey* key) {
    size_t name_len = (effective_name == nullptr) ? 0 : std::strlen(effective_name);
    uint8_t h = meshXorHash(reinterpret_cast<const uint8_t*>(effective_name), name_len);
    // [FIX-4]: skip the key contribution when the channel has no key.
    if (key != nullptr && key->length > 0) {
        h ^= meshXorHash(key->bytes, static_cast<size_t>(key->length));
    }
    return h;
}

// ---------- PSK expansion ----------------------------------------------------
//
// raw_len semantics (table from spec §04):
//   0       : key.length = 0 (plaintext channel)
//   1       : "short PSK index"
//             - idx == 0: key.length = 0 (encryption explicitly disabled)
//             - idx >= 1: MESH_DEFAULT_PSK with last byte += (idx - 1)
//   2..16   : copy verbatim, zero-pad through index 15, key.length = 16
//   17..31  : copy verbatim, zero-pad through index 31, key.length = 32
//   32      : copy verbatim, key.length = 32
//   33+     : truncate to first 32 bytes, key.length = 32 (defensive)

static inline MeshCryptoKey meshExpandPsk(const uint8_t* raw, uint8_t raw_len) {
    MeshCryptoKey key{};   // zeroed
    key.length = 0;

    if (raw == nullptr || raw_len == 0) {
        return key;
    }

    if (raw_len == 1) {
        uint8_t idx = raw[0];
        if (idx == 0) {
            return key;   // explicit "no encryption"
        }
        std::memcpy(key.bytes, MESH_DEFAULT_PSK, 16);
        key.bytes[15] = static_cast<uint8_t>(MESH_DEFAULT_PSK[15] + (idx - 1));
        key.length = 16;
        return key;
    }

    if (raw_len <= 16) {
        std::memcpy(key.bytes, raw, raw_len);
        // bytes [raw_len..15] are zero from value-init
        key.length = 16;
        return key;
    }

    if (raw_len <= 31) {
        std::memcpy(key.bytes, raw, raw_len);
        // bytes [raw_len..31] are zero from value-init
        key.length = 32;
        return key;
    }

    // raw_len >= 32: take exactly 32.
    std::memcpy(key.bytes, raw, 32);
    key.length = 32;
    return key;
}

// ---------- Channel record ---------------------------------------------------

struct MeshChannel {
    char          name[32];
    uint8_t       psk_raw[34];
    uint8_t       psk_raw_len;
    bool          enabled;
    bool          is_primary;
    MeshCryptoKey key;
    uint8_t       hash;
};

// ---------- Channel table ----------------------------------------------------

struct MeshChannelTable {
    MeshChannel     channels[MESH_MAX_CHANNELS];
    uint8_t         count;
    MeshModemPreset preset;

    void init(MeshModemPreset p) {
        std::memset(channels, 0, sizeof(channels));
        count  = 0;
        preset = p;
    }

    // Returns the channel's user-set name if non-empty, else the modem
    // preset's canonical name. The returned pointer remains valid for the
    // lifetime of the table.
    const char* effectiveName(uint8_t idx) const {
        if (idx >= count) return "";
        if (channels[idx].name[0] == '\0') {
            return meshPresetName(preset);
        }
        return channels[idx].name;
    }

    // Add a new channel. Returns the index (0..count-1) or -1 on overflow.
    //
    // Inheritance: a secondary channel with no PSK takes the first primary's
    // key automatically — matches upstream's "secondary channels share the
    // primary key unless they specify their own."
    int addChannel(const char* name, const uint8_t* psk, uint8_t psk_len, bool primary) {
        if (count >= MESH_MAX_CHANNELS) return -1;
        MeshChannel& ch = channels[count];
        std::memset(&ch, 0, sizeof(ch));

        if (name != nullptr) {
            // Truncate to 31 chars + NUL.
            size_t copy = std::strlen(name);
            if (copy > sizeof(ch.name) - 1) copy = sizeof(ch.name) - 1;
            std::memcpy(ch.name, name, copy);
            ch.name[copy] = '\0';
        }

        if (psk != nullptr && psk_len > 0 && psk_len <= sizeof(ch.psk_raw)) {
            std::memcpy(ch.psk_raw, psk, psk_len);
            ch.psk_raw_len = psk_len;
        } else {
            ch.psk_raw_len = 0;
        }

        ch.enabled    = true;
        ch.is_primary = primary;
        ch.key        = meshExpandPsk(ch.psk_raw, ch.psk_raw_len);

        // Secondary-with-no-PSK inheritance.
        if (!primary && ch.key.length <= 0) {
            for (uint8_t i = 0; i < count; ++i) {
                if (channels[i].enabled && channels[i].is_primary) {
                    ch.key = channels[i].key;
                    break;
                }
            }
        }

        // Effective name: user-set name if present, else preset canonical.
        const char* effective = (ch.name[0] == '\0')
                              ? meshPresetName(preset)
                              : ch.name;
        ch.hash = meshComputeChannelHash(effective, &ch.key);

        return static_cast<int>(count++);
    }

    // Convenience: add the well-known default channel — empty name (effective
    // name is the preset canonical, e.g. "LongFast"), short-PSK index 1
    // (which expands to MESH_DEFAULT_PSK exactly), primary=true.
    int addDefaultChannel() {
        const uint8_t one = 0x01;
        return addChannel("", &one, 1, true);
    }

    // First-match channel lookup by wire hash byte. On hit, fills out_key
    // (if non-null) with the channel's key and returns the index. On miss,
    // returns -1. Note: a hash collision can mean "first match" is not the
    // right channel; tryDecrypt is the proper RX path.
    int findByHash(uint8_t wire_hash, MeshCryptoKey* out_key) const {
        for (uint8_t i = 0; i < count; ++i) {
            if (!channels[i].enabled) continue;
            if (channels[i].hash != wire_hash) continue;
            if (out_key) *out_key = channels[i].key;
            return static_cast<int>(i);
        }
        return -1;
    }

    // Multi-channel decryption probe. Tries each enabled channel whose hash
    // matches the wire byte, decrypting a fresh copy of the payload into
    // out_plaintext for each attempt. The fresh copy is required because
    // AES-CTR is symmetric — a failed decrypt with channel A would leave
    // the buffer XORed with A's keystream, breaking subsequent attempts.
    //
    // validate_fn (optional): returns true iff the candidate plaintext is a
    // valid Data protobuf with non-zero portnum. The session passes
    // meshValidateData as a defense against false-positive decrypts of
    // garbage ciphertext.
    int tryDecrypt(const uint8_t* payload, size_t payload_len,
                   uint8_t wire_hash,
                   uint32_t from_node, uint32_t packet_id,
                   uint8_t* out_plaintext,
                   MeshCryptoKey* out_key,
                   bool (*validate_fn)(const uint8_t*, size_t) = nullptr) const {
        if (out_plaintext == nullptr) return -1;
        for (uint8_t i = 0; i < count; ++i) {
            if (!channels[i].enabled) continue;
            if (channels[i].hash != wire_hash) continue;

            if (payload_len > 0) {
                std::memcpy(out_plaintext, payload, payload_len);
            }
            if (!meshDecrypt(&channels[i].key, from_node, packet_id,
                             out_plaintext, payload_len)) {
                continue;
            }
            if (validate_fn != nullptr && !validate_fn(out_plaintext, payload_len)) {
                continue;
            }
            if (out_key) *out_key = channels[i].key;
            return static_cast<int>(i);
        }
        return -1;
    }
};

#endif // MESHTASTIC_LITE_CHANNEL_H
