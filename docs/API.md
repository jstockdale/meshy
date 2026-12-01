<!-- MESHY-MIGRATE-IGNORE -->
# API reference

Public symbols of meshy, organized by header. All symbols are
in the global namespace (no `meshy::` wrapper). Internal helpers
live in `meshy_detail::` and are not part of the API.

Symbols marked **Deprecated** still compile and warn; the row names the
replacement. Symbols marked *new* were added after 1.0.1: they are on
`main` and not in a tagged release yet. For what changed since 1.0.1 and
how to update calling code, see part 3 of [MIGRATION.md](MIGRATION.md);
parts 1 and 2 cover the rename from the pre-release name and the step from
1.0.0 to 1.0.1.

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
| `MESHY_DEPRECATED(msg)`    | *New.* Marks a deprecated symbol. Define `MESHY_NO_DEPRECATION_WARNINGS` before including meshy to silence the warnings. |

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
| `meshParsePacket(raw, len, &pkt)` | Parse a raw frame into a `MeshRxPacket`. Returns false if it is shorter than 16 bytes or longer than 255. |
| `meshBuildPacket(...)`            | Build a raw frame from header fields + payload. Returns 0 and writes nothing if the payload is longer than `MESH_MAX_FRAME_PAYLOAD`, or is null with a non-zero length. |
| `MESH_RX_PAYLOAD_CAPACITY = 239`  | Payload bytes that fit behind the header in one frame |
| `MESH_MAX_FRAME_PAYLOAD = 239`    | *New.* The same bound, named for the TX side |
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
| `struct PbCursor`                | Read cursor: `readVarint`, `readFixed32`, `readTag`, `readBytes`, `readBytesStrict`, `readString`, `readLengthDelimited`, `skipField` |
| `struct PbWriter`                | Write cursor: `writeVarint`, `writeTag`, `writeBytes`, `writeVarintField`, `writeFixed32Field` |
| `pbZigzagEncode32` / `pbZigzagDecode32` | Zigzag for sint32 |

Wire types 0 (varint), 1 (64-bit), 2 (length-delimited), 5 (32-bit) are
supported. Wire types 3/4 (deprecated groups) cause `skipField` to
return false.

Every length-delimited read fails if the encoded length is larger than the
bytes left in the buffer. `readBytes` truncates a field longer than the
destination and still succeeds; `readBytesStrict` (*new*) fails instead.

### Messages

| Type | Encode | Decode | Notes |
|---|---|---|---|
| `MeshData`            | `meshEncodeData(...)`         | `meshDecodeData(...)`        | Decoder rejects portnum 0 and a `payload` longer than 240 bytes |
| `MeshPosition`        | (none yet; see ROADMAP.md)    | `meshDecodePosition(...)`    | `[FIX-1]` and `[FIX-2]` applied. `precision_bits` is protobuf field 23. |
| `MeshUser`            | `meshEncodeUser(...)`         | `meshDecodeUser(...)`        | `[FIX-5]` applied. Decoder rejects a `public_key` longer than 32 bytes |
| `MeshDeviceMetrics`   | (none yet; see ROADMAP.md)    | `meshDecodeDeviceMetrics(...)` | |
| `MeshTelemetry`       | (none yet; see ROADMAP.md)    | `meshDecodeTelemetry(...)`   | DeviceMetrics oneof variant only |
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
| `meshKeyLengthValid(length)`        | *New.* True for 0, 16 and 32 |
| `meshCryptCtr(key, nonce, data, len)` | In-place CTR encrypt/decrypt with the explicit 4-byte counter discipline `[FIX-3]` |
| `meshEncrypt(key, from, id, data, len)` | Convenience: build nonce + crypt |
| `meshDecrypt(...)`                  | Same as encrypt (CTR is symmetric) |

All three crypt functions return false and leave `data` untouched when
`key->length` is not 0, 16 or 32. Length 0 means no encryption and is a
no-op that returns true.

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
| `struct MeshChannel`                | One channel entry (name, expanded key, hash, primary flag, `inherits_primary`) |
| `struct MeshChannelTable`           | Collection of `MeshChannel`s with `addChannel`, `addDefaultChannel`, `findByHash`, `tryDecrypt`, `resolveInheritedKeys` |

`addChannel` returns the new index, or -1 if the table is full or the PSK
cannot be stored (longer than 34 bytes, or a null pointer with a non-zero
length).

A secondary channel added with an empty PSK (`psk_len == 0`) uses the first
primary channel's key, whichever of the two is added first. A secondary
added with the one-byte PSK `0x00` is unencrypted and does not inherit.
Call `resolveInheritedKeys()` (*new*) after changing a primary's key in
place.

`MeshChannelTable::tryDecrypt` is the multi-channel decrypt probe — for
each channel whose hash matches the wire byte, copy ciphertext, decrypt,
validate as `MeshData`. Required for hash-collision disambiguation.

---

## `meshy_pki.h`

x25519 + SHA-256 + AES-256-CCM for unicast direct-message PKI.

| Symbol | Purpose |
|---|---|
| `MESH_PKI_OVERHEAD = 12`             | Bytes added per encryption (8 tag + 4 extra_nonce) |
| `MESH_PKI_MAX_PLAINTEXT = 227`       | *New.* Largest plaintext `meshPkiEncrypt` accepts (239 - 12) |
| `meshSHA256(in, len, out[32])`       | One-shot SHA-256 |
| `meshX25519DH(our_priv, their_pub, shared)` | x25519 with explicit RFC 7748 clamp |
| `meshDeriveSharedKey(...)`           | x25519 followed by SHA-256 |
| `meshGenerateKeyPair(pub, priv)`     | Fresh keypair from CTR-DRBG |
| `meshBuildPkiNonce(out, from, id, extra)` | 16-byte nonce buffer for CCM (CCM consumes 13) |
| `meshCcmEncrypt` / `meshCcmDecrypt`  | AES-256-CCM (M=8) primitives |
| `meshPkiEncrypt(...)`                | Full encrypt: derive key + build nonce + CCM + emit `[ciphertext][tag][extra_nonce]`. Returns 0 for a plaintext longer than `MESH_PKI_MAX_PLAINTEXT`. |
| `meshPkiDecrypt(...)`                | Full decrypt mirror. Returns 0 for an input longer than one frame's payload. |
| `struct MeshPkiIdentity`             | Our keypair |
| `struct MeshNodeKeyStore`            | NodeNum → public key store, trust on first use. Verified keys are never evicted. |
| `enum MeshKeyPinResult`              | *New.* `MESH_KEY_PIN_STORED`, `_UNCHANGED`, `_CONFLICT`, `_INVALID`, `_FULL` |
| `meshIsPkiCandidate(p, our_node)`    | True iff packet shape matches PKI: addressed to us, channel_hash 0, payload > overhead |
| `meshTryPkiDecrypt(...)`             | Attempt PKI decrypt using cached peer key |
| `meshLearnNodeKey(p, data, store, *key_mismatch = nullptr)` | If RX is NODEINFO with a 32-byte public_key, pin it as an unverified key. Sets `*key_mismatch` when a different key is already pinned. |

`MeshNodeKeyStore` methods:

| Method | Purpose |
|---|---|
| `setKey(node, key)`     | Pin `key` if the node has none, as a verified key. Returns true if `key` is now, or already was, the pinned key; false (store unchanged) if a different key is pinned, or the node is new and the store is full of verified keys. **Changed after 1.0.1:** it used to overwrite. |
| `pinKey(node, key)`     | *New.* Same operation, returning a `MeshKeyPinResult` |
| `learnKey(node, key)`   | *New.* Same rules, but the key is stored unverified. For keys from an unauthenticated source such as a NODEINFO. |
| `replaceKey(node, key)` | *New.* Deliberate overwrite, for a peer the application has re-verified. Stored as verified. |
| `removeKey(node)`       | *New.* Forget a node's key |
| `markVerified(node)`    | *New.* Record that the node's key has been proven. `processRx` calls it when a PKI packet from the node passes authentication. |
| `isVerified(node)`      | *New.* True if the node's key is verified |
| `getKey(node)`          | Pointer to the 32-byte key, or null |
| `hasKey(node)`          | *New.* True if a key is pinned |

The store holds `MESH_MAX_NODE_KEYS` (64) keys. A verified key is one the
application stored, or a learned key that has since authenticated a PKI
packet. When the store is full a new key evicts the oldest unverified one;
if every key is verified, the new key is refused with `MESH_KEY_PIN_FULL`.
An unverified key has only been heard, never proven, so a flood of forged
NODEINFO broadcasts can still push it out. Exchange a PKI message with a
peer, or store its key yourself, to make it permanent.

`meshPkiEncrypt` takes a `uint32_t (*rand_fn)(void)` for the
extra_nonce — pass an RNG that won't repeat values for the same
(node, packet_id, peer) tuple. The callback has no way to report failure:
every value it returns, 0 included, is used as drawn.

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
| `meshRebroadcastCw(snr)`                     | *New.* Contention-window exponent for a reception at `snr` dB |
| `struct MeshDelayWindow`                     | *New.* `{min_ms, max_ms}`, both inclusive |
| `meshRebroadcastWindowMs(preset, role, snr)` | *New.* Earliest and latest relay delay for a role |
| `meshRebroadcastDelayMs(preset, role, snr)`  | One SNR-weighted draw from that window; `UINT32_MAX` for `ROLE_CLIENT_MUTE` |
| `meshPacketAirtimeMs(preset, total_bytes)`   | Semtech AN1200.13 airtime |

Relay delay tiers, in slots of `meshSlotTimeMs(preset)`, with
`cw = meshRebroadcastCw(snr)`:

| Role | Delay |
|---|---|
| `ROLE_CLIENT`      | `2*MESH_CW_MAX + random[0, 2^cw)` |
| `ROLE_ROUTER_LATE` | `2*MESH_CW_MAX + 2^MESH_CW_MAX + random[0, 2^cw)`, which is later than any `ROLE_CLIENT` delay at any SNR |
| `ROLE_CLIENT_MUTE` | never relays |

### Dedup

| Symbol | Purpose |
|---|---|
| `MESH_CHANNELS_MAX_HISTORY = 100`         | Default packet-history capacity |
| `struct MeshPacketHistory`                | Ring buffer keyed by `(sender, id)` with id=0 sentinel |
| `wasSeenRecently(sender, id, hop, with_update)` | Lookup with optional update |
| `shouldRebroadcast(p, role, our_node)`    | Header+role gate; dedup is layered on top |
| `meshBuildRelay(out, raw, len, our_node_num)` | *New.* Relay frame: verbatim copy, `hop_limit` decremented by 1, `relay_node` (byte 15) set to the low byte of `our_node_num`. Returns 0 if the frame has no hops left or is not 16 to 255 bytes long. |
| `meshBuildRelay(out, raw, len)`           | **Deprecated** (after 1.0.1). Leaves `relay_node` as received. Use the four-argument form or `MeshSession::buildRelay`. |
| `meshAckHopBudget(hop_start, hop_limit)`  | *New.* Hop budget for the ACK to a packet that arrived with these hop fields: hops taken, 0 if heard direct, `MESH_HOP_RELIABLE` if `hop_start` is 0 or less than `hop_limit` |
| `noteOutbound(node, id, hop)` / `isOutbound(sender, id)` | *New.* Record a packet this node originated; ask whether a packet is one of those |
| `struct MeshPacketIdGen`                  | Sequential ids from a random starting value, never 0. `init()` draws the start from the library's random source; `reseed(base)` (*new*) sets it. |

### MeshSession

| Symbol | Purpose |
|---|---|
| `MeshSession::init(region, preset, role, node_num, slot=-1)` | Initialize. After this, call `channels.addDefaultChannel()` (or build channels manually) before TX/RX. |
| `MeshSession::radioConfig(tx_power=0)`                       | Build a `MeshRadioConfig` for the current channel-0 effective name |
| `MeshSession::buildTx(channel_idx, to, portnum, payload, plen, want_ack, ok_to_mqtt, out, hop_limit=MESH_HOP_RELIABLE)` | Generic TX builder |
| `MeshSession::buildDmTx(...)`                                | PKI-encrypted DM (requires `pki.initialized` and a cached peer key) |
| `MeshSession::buildTextTx(...)` / `buildTextDm(...)`         | Text-message convenience wrappers |
| `MeshSession::buildNodeInfoTx(...)`                          | Encode + send a `MeshUser` over a channel |
| `MeshSession::buildRelay(out, raw, len)`                     | *New.* `meshBuildRelay` with this node's number. Call it when `processRx` set `should_rebroadcast`. |
| `MeshSession::noteOutboundPacket(id, hop_limit = 0)`         | *New.* Tell the session this node originated a packet. The TX builders and the auto-ACK do it themselves; call it for frames built with `meshBuildPacket`. |
| `MeshSession::processRx(raw, len, rssi, snr, *result)`       | Full RX pipeline: parse, dedup, relay decision, decrypt (PKI then channel-PSK), key learning, ACK info, auto-ACK. Returns true if the frame parsed. |
| `MeshSession::pendingAckBytes()` / `pendingAckLen()` / `clearPendingAck()` | Pull-model auto-ACK accessors |
| `struct MeshRxResult`                                        | Output of `processRx`; see below |

Every TX builder writes at most `MESH_MAX_PAYLOAD` (255) bytes and returns
0 if the message does not fit in one frame. The largest text that fits is
234 bytes on a channel and 222 bytes in a PKI DM.

`processRx` returns true for any frame that parses, whether or not it could
be decrypted. `MeshRxResult` fields:

| Field | Valid when | Meaning |
|---|---|---|
| `packet`             | always | Parsed header, raw payload, RSSI/SNR |
| `should_rebroadcast` | always | Relay this frame. Decided from the header, the role and the packet history, not from decryption. |
| `is_duplicate`       | always | *New.* This `(from, id)` was seen before, or is a packet this node sent. Do not deliver it to the user again. |
| `is_own_echo`        | always | *New.* A packet this session built, heard back from another node. It means at least one node received it and relayed it. |
| `decrypted`          | always | The payload was decrypted and decoded into `data` |
| `data`, `channel_idx`, `is_pki` | `decrypted` | The decoded `MeshData` and how it arrived |
| `is_ack_or_nak`, `has_routing_error`, `routing_error`, `ack_for_packet_id` | `decrypted` | Routing-port details |
| `key_mismatch`       | `decrypted` | *New.* A NODEINFO carried a key that differs from the one pinned for its sender. The pinned key was kept. |

The auto-ACK is one slot. Every `processRx` call empties it on entry, so
read `pendingAckBytes()` and transmit after each call. A repeated
`want_ack` packet is ACKed again: a sender retransmits under the same
packet id when it missed the first ACK. The ACK's `hop_limit` and
`hop_start` are both set to `meshAckHopBudget(...)` of the packet it
answers.

### Random numbers

Packet ids start from, and backoff slots are drawn from, one source: the
library's CTR-DRBG, seeded from the mbedtls entropy source (the hardware RNG
on ESP-IDF). To supply your own, define `MESH_RANDOM_U32_OVERRIDE` before
including meshy as the name of a function returning `uint32_t`. Without
mbedtls and without the override the library falls back to `std::rand()`
stirred with the clock, which is not guaranteed to differ between boots.

Ids are sequential from the random start. An application that keeps state
across reboots can save the last id used and call
`session.id_gen.reseed(saved + 1)` after `init`, which rules out reuse
altogether.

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
- An ACK queue (the pending ACK is a single slot)

See [../ROADMAP.md](../ROADMAP.md) for tier and effort estimates.
