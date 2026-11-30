<!-- MESHY-MIGRATE-IGNORE -->
# API reference

Public symbols of meshy, organized by header. All symbols are
in the global namespace (no `meshy::` wrapper). Internal helpers
live in `meshy_detail::` and are not part of the API.

## `meshy.h`

The umbrella include. Pulls in every public header in dependency order.
This is what you should `#include` in application code.

```cpp
#include <meshy/meshy.h>
```

---

## `meshy_config.h`

Radio constants, modem presets, regions, roles, TX-power resolution.

| Symbol | Purpose |
|---|---|
| `enum MeshModemPreset` | The 9 canonical LoRa presets (`MODEM_LONG_FAST`, etc.) |
| `enum MeshRegion`      | The 14 regulatory regions plus `REGION_UNSET` |
| `enum MeshRole`        | `ROLE_CLIENT`, `ROLE_CLIENT_MUTE`, `ROLE_ROUTER_LATE` |
| `struct ModemParams`   | `bw_khz`, `sf`, `cr` for a preset |
| `struct RegionDef`     | `freq_start`, `freq_end`, `duty_cycle`, `power_limit`, `name` |
| `meshPresetParams(preset)` | Returns the `ModemParams` for a preset |
| `meshPresetName(preset)`   | Returns the canonical name string (e.g. `"LongFast"`) |
| `meshGetRegion(region)`    | Returns the `RegionDef*`; falls back to `REGION_UNSET` on lookup failure |
| `meshResolveTxPower(caller_dbm, region)` | Two-clamp resolution: caller→cap→17 dBm fallback |
| `MESH_SYNC_WORD = 0x2B`    | LoRa sync word — distinguishes Meshtastic from generic LoRaWAN |
| `MESH_HOP_RELIABLE = 3`    | Default initial hop_limit for outbound packets |
| `MESH_MAX_PAYLOAD = 255`   | LoRa frame total byte limit |
| `MESH_HEADER_LEN = 16`     | Wire-fixed header length |

`tx_power = 0` is a sentinel meaning "use the region's `power_limit`".
A caller that wants literal 0 dBm output cannot get it through this
API — set it on the radio driver directly.

---

## `meshy_packet.h`

The 16-byte LoRa frame header, parse and build.

| Symbol | Purpose |
|---|---|
| `struct MeshPacketHeader` | Wire-normative packed layout, `sizeof == 16` |
| `struct MeshRxPacket`     | Parsed/decoded packet with payload buffer + RSSI/SNR |
| `meshParsePacket(raw, len, &pkt)` | Parse a raw frame into a `MeshRxPacket` |
| `meshBuildPacket(...)`            | Build a raw frame from header fields + payload |
| `meshReadU32LE` / `meshWriteU32LE`| LE u32 helpers; safe for unaligned access |
| `MESH_ADDR_BROADCAST`             | `0xFFFFFFFF` — send-to-all destination |
| `MESH_FLAGS_*`                    | Bit masks for the flags byte |

Flags layout: `[hop_start:3][via_mqtt:1][want_ack:1][hop_limit:3]`.

---

## `meshy_pb.h`

Protobuf wire-format primitives plus all message types.

### Primitives

| Symbol | Purpose |
|---|---|
| `struct PbCursor`                | Read cursor: `readVarint`, `readFixed32`, `readTag`, `readBytes`, `skipField` |
| `struct PbWriter`                | Write cursor: `writeVarint`, `writeTag`, `writeBytes`, `writeVarintField`, `writeFixed32Field` |
| `pbZigzagEncode32` / `pbZigzagDecode32` | Zigzag for sint32 |

Wire types 0 (varint), 1 (64-bit), 2 (length-delimited), 5 (32-bit) are
supported. Wire types 3/4 (deprecated groups) cause `skipField` to
return false.

### Messages

| Type | Encode | Decode | Notes |
|---|---|---|---|
| `MeshData`            | `meshEncodeData(...)`         | `meshDecodeData(...)`        | Decoder rejects portnum 0 |
| `MeshPosition`        | (1.1.0 roadmap)               | `meshDecodePosition(...)`    | `[FIX-1]` and `[FIX-2]` applied |
| `MeshUser`            | `meshEncodeUser(...)`         | `meshDecodeUser(...)`        | `[FIX-5]` applied |
| `MeshDeviceMetrics`   | (1.1.0 roadmap)               | `meshDecodeDeviceMetrics(...)` | |
| `MeshTelemetry`       | (1.1.0 roadmap)               | `meshDecodeTelemetry(...)`   | DeviceMetrics oneof variant only in 1.0.0 |
| `MeshRouting`         | `meshEncodeRouting(...)`      | `meshDecodeRouting(...)`     | error_reason field; route_request/reply skipped on RX |

| Symbol | Purpose |
|---|---|
| `enum MeshPortNum`        | Wire-fixed port numbers (`PORT_TEXT_MESSAGE`, `PORT_ROUTING`, etc.) |
| `enum MeshRoutingError`   | `MESH_ROUTING_NONE`, `_NO_ROUTE`, `_BAD_REQUEST`, `_PKI_FAILED`, ... |
| `meshValidateData(buf, len)` | Returns true iff buf decodes as a valid `MeshData` with non-zero portnum. Used as a defense against false-positive decrypts in multi-channel probing. |

`meshEncodeData(...)` carries an optional `request_id` parameter. Pass
the original packet's id to emit a Routing(NONE) ACK that the originator
can match.

---

## `meshy_crypto.h`

AES-CTR for channel-PSK encryption.

| Symbol | Purpose |
|---|---|
| `struct MeshCryptoKey`              | `{bytes[32], length}` where length is 0/16/32 |
| `meshBuildNonce(out, from, id)`     | Build the 16-byte counter block |
| `meshCryptCtr(key, nonce, data, len)` | In-place CTR encrypt/decrypt with the explicit 4-byte counter discipline `[FIX-3]` |
| `meshEncrypt(key, from, id, data, len)` | Convenience: build nonce + crypt |
| `meshDecrypt(...)`                  | Same as encrypt (CTR is symmetric) |

CTR counter increments only bytes [12..15] of the 16-byte block,
big-endian, per `[FIX-3]`. Stays correct for payloads beyond the
current LoRa frame size limit.

---

## `meshy_channel.h`

Channel table, PSK expansion, channel hash, multi-channel decrypt probe.

| Symbol | Purpose |
|---|---|
| `MESH_DEFAULT_PSK[16]`              | Wire-locked default PSK for the well-known LongFast channel |
| `MESH_MAX_CHANNELS = 8`             | Maximum channels per session |
| `meshXorHash(p, len)`               | XOR-byte primitive |
| `meshComputeChannelHash(name, key)` | One-byte channel hash; skips key contribution when key length is 0 `[FIX-4]` |
| `meshExpandPsk(raw, raw_len)`       | Six-case PSK expansion: empty, short-index, AES-128, AES-256 |
| `struct MeshChannel`                | One channel entry (name, expanded key, hash, primary flag) |
| `struct MeshChannelTable`           | Collection of `MeshChannel`s with `addChannel`, `addDefaultChannel`, `findByHash`, `tryDecrypt` |

`MeshChannelTable::tryDecrypt` is the multi-channel decrypt probe — for
each channel whose hash matches the wire byte, copy ciphertext, decrypt,
validate as `MeshData`. Required for hash-collision disambiguation.

---

## `meshy_pki.h`

x25519 + SHA-256 + AES-256-CCM for unicast direct-message PKI.

| Symbol | Purpose |
|---|---|
| `MESH_PKI_OVERHEAD = 12`             | Bytes added per encryption (8 tag + 4 extra_nonce) |
| `meshSHA256(in, len, out[32])`       | One-shot SHA-256 |
| `meshX25519DH(our_priv, their_pub, shared)` | x25519 with explicit RFC 7748 clamp |
| `meshDeriveSharedKey(...)`           | x25519 followed by SHA-256 |
| `meshGenerateKeyPair(pub, priv)`     | Fresh keypair from CTR-DRBG |
| `meshBuildPkiNonce(out, from, id, extra)` | 16-byte nonce buffer for CCM (CCM consumes 13) |
| `meshCcmEncrypt` / `meshCcmDecrypt`  | AES-256-CCM (M=8) primitives |
| `meshPkiEncrypt(...)`                | Full encrypt: derive key + build nonce + CCM + emit `[ciphertext][tag][extra_nonce]` |
| `meshPkiDecrypt(...)`                | Full decrypt mirror |
| `struct MeshPkiIdentity`             | Our keypair |
| `struct MeshNodeKeyStore`            | NodeNum → public key cache with FIFO eviction |
| `meshIsPkiCandidate(p, our_node)`    | True iff packet shape matches PKI: addressed to us, channel_hash 0, payload > overhead |
| `meshTryPkiDecrypt(...)`             | Attempt PKI decrypt using cached peer key |
| `meshLearnNodeKey(p, data, store)`   | If RX is NODEINFO with a 32-byte public_key, cache it |

`meshPkiEncrypt` takes a `uint32_t (*rand_fn)(void)` for the
extra_nonce — pass an RNG that won't repeat values for the same
(node, packet_id, peer) tuple.

---

## `meshy_radio.h`

DJB2 hash, frequency math, airtime, CSMA, packet history, and
`MeshSession`.

### Math

| Symbol | Purpose |
|---|---|
| `meshDjb2Hash(s)`                            | Classic DJB2 over a NUL-terminated string |
| `struct MeshFreqConfig`                      | `{frequency_mhz, channel_num, num_channels}` |
| `meshCalcFrequency(region, preset, name, slot)` | Slot-aware channel frequency math |
| `struct MeshRadioConfig`                     | Full SX126x/SX127x driver inputs |
| `meshBuildRadioConfig(region, preset, name, tx_power, slot)` | One-shot radio-config builder |
| `meshSlotTimeMs(preset)`                     | CAD slot duration |
| `meshTxDelayMs(preset, util_pct)`            | CSMA pre-TX backoff |
| `meshRebroadcastDelayMs(preset, role, snr)`  | SNR-weighted relay delay; `UINT32_MAX` for `ROLE_CLIENT_MUTE` |
| `meshPacketAirtimeMs(preset, total_bytes)`   | Semtech AN1200.13 airtime |

### Dedup

| Symbol | Purpose |
|---|---|
| `MESH_CHANNELS_MAX_HISTORY = 100`         | Default packet-history capacity |
| `struct MeshPacketHistory`                | Ring buffer keyed by `(sender, id)` with id=0 sentinel |
| `wasSeenRecently(sender, id, hop, with_update)` | Lookup with optional update |
| `shouldRebroadcast(p, role, our_node)`    | Header+role gate; dedup is layered on top |
| `meshBuildRelay(out, raw, len)`           | Copy verbatim, decrement hop_limit by 1 |
| `struct MeshPacketIdGen`                  | Counter + random base, never returns 0 |

### MeshSession

| Symbol | Purpose |
|---|---|
| `MeshSession::init(region, preset, role, node_num, slot=-1)` | Initialize. After this, call `channels.addDefaultChannel()` (or build channels manually) before TX/RX. |
| `MeshSession::radioConfig(tx_power=0)`                       | Build a `MeshRadioConfig` for the current channel-0 effective name |
| `MeshSession::buildTx(channel_idx, to, portnum, payload, plen, want_ack, ok_to_mqtt, out, hop_limit=MESH_HOP_RELIABLE)` | Generic TX builder |
| `MeshSession::buildDmTx(...)`                                | PKI-encrypted DM (requires `pki.initialized` and a cached peer key) |
| `MeshSession::buildTextTx(...)` / `buildTextDm(...)`         | Text-message convenience wrappers |
| `MeshSession::buildNodeInfoTx(...)`                          | Encode + send a `MeshUser` over a channel |
| `MeshSession::processRx(raw, len, rssi, snr, *result)`       | Full RX pipeline: parse, dedup, decrypt (PKI then channel-PSK), surface ACK info, queue auto-ACK if applicable |
| `MeshSession::pendingAckBytes()` / `pendingAckLen()` / `clearPendingAck()` | Pull-model auto-ACK accessors |
| `struct MeshRxResult`                                        | Output of `processRx`: `packet`, `data`, `decrypted`, `is_pki`, `is_ack_or_nak`, `ack_for_packet_id`, `should_rebroadcast`, ... |

### Threading

`MeshSession` is **not** reentrant. Caller serializes all calls
(`processRx`, `buildTx`, etc.) externally.

---

## What's not exposed

These are upstream features the library does not expose in 1.0.0:

- ROUTER, REPEATER, TRACKER roles (only CLIENT, CLIENT_MUTE, ROUTER_LATE)
- `RouteDiscovery` decode (Routing fields 1 and 2 are skipped on RX)
- Position / DeviceMetrics encoders
- ReliableRouter retransmit queue
- NextHopRouter directed-routing tables
- Admin port, MQTT bridge, Store-and-Forward, traceroute, NeighborInfo
- Telemetry submessages other than DeviceMetrics
- Implicit-ACK detection
- Hop-aware ACK destination

See [../ROADMAP.md](../ROADMAP.md) for tier and effort estimates.
