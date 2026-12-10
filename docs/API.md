<!-- MESHY-MIGRATE-IGNORE -->
# API reference

Public symbols of meshy, organized by header. This file covers the
Meshtastic-compatible side, whose symbols are in the global namespace (no
`meshy::` wrapper) with internal helpers in `meshy_detail::`, and the
protocol front door at the end ([Telling protocols apart](#telling-protocols-apart)),
which is in `meshy::`. The MeshCore side, `meshy::meshcore`, has its own
reference: [meshcore/API.md](meshcore/API.md).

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
| `meshParsePacket(frame, &pkt)`    | *New.* The same for a frame tagged `meshy::MeshtasticBytes` by `meshy::identify`. See [Telling protocols apart](#telling-protocols-apart). |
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

The readers are strict about what a tag and a varint may be. `readTag`
fails on field number 0 and on a tag wider than 32 bits; `readVarint` fails
on a ten-byte varint whose last byte carries more than bit 63. Up to 1.0.1
the first was skipped as an unknown field, the second was cut to 32 bits
(so field 2^32 + 1 read as field 1), and the third had its extra bits
dropped. Every read fails when handed a null output pointer, and a cursor
or writer made over a null buffer is empty.

The message decoders return false for a null buffer with a non-zero length.
`meshDecodeData` fails on a port number above 65535 and `meshDecodeRouting`
on an error code above 255; both used to be cut to size, which turned error
256 into `MESH_ROUTING_NONE`, the code an ACK carries. `MeshUser::role` and
`hw_model`, which are informational, saturate at 255 and 65535.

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
| `struct MeshChannel`                | One channel entry (name, expanded key, hash, primary flag, `inherits_primary`, `key_pending`) |
| `struct MeshChannelTable`           | Collection of `MeshChannel`s with `addChannel`, `addDefaultChannel`, `findByHash`, `tryDecrypt`, `resolveInheritedKeys`, `usable` (*new*), `wipe` (*new*) |

`addChannel` returns the new index, or -1 if the table is full or the PSK
cannot be stored (longer than 34 bytes, or a null pointer with a non-zero
length).

A secondary channel added with an empty PSK (`psk_len == 0`) uses the first
primary channel's key, whichever of the two is added first. A secondary
added with the one-byte PSK `0x00` is unencrypted and does not inherit.
Call `resolveInheritedKeys()` (*new*) after changing a primary's key in
place.

While an inheriting channel has no primary to inherit from, its
`key_pending` flag (*new*) is set and `usable(idx)` is false. Such a
channel has no key, which is not the same as being unencrypted: the TX
builders return 0 for it, and `findByHash` and `tryDecrypt` pass over it.
Up to 1.0.1 it was treated as unencrypted, so a message meant to go out
under the primary's key went out in plaintext.

`MeshChannelTable::tryDecrypt` is the multi-channel decrypt probe — for
each channel whose hash matches the wire byte, copy ciphertext, decrypt,
validate as `MeshData`. Required for hash-collision disambiguation. When no
channel matches it returns -1 and zeroes the output buffer over the payload
length. `wipe()` erases every channel, keys included.

---

## `meshy_pki.h`

x25519 + SHA-256 + AES-256-CCM for unicast direct-message PKI.

| Symbol | Purpose |
|---|---|
| `MESH_PKI_OVERHEAD = 12`             | Bytes added per encryption (8 tag + 4 extra_nonce) |
| `MESH_PKI_MAX_PLAINTEXT = 227`       | *New.* Largest plaintext `meshPkiEncrypt` accepts (239 - 12) |
| `meshSHA256(in, len, out[32])`       | One-shot SHA-256. Returns true on success; on failure `out` is zeroed. (Returned void up to 1.0.1.) |
| `meshX25519DH(our_priv, their_pub, shared)` | x25519 with explicit RFC 7748 clamp. Returns false, with `shared` zeroed, for a public key of small order or an all-zero result (RFC 7748 section 6.1). |
| `meshDeriveSharedKey(...)`           | x25519 followed by SHA-256. Returns false, with the key buffer zeroed, if either step fails. |
| `meshGenerateKeyPair(pub, priv)`     | Fresh keypair from CTR-DRBG. Both buffers are zeroed on failure. |
| `meshBuildPkiNonce(out, from, id, extra)` | 16-byte nonce buffer for CCM (CCM consumes 13) |
| `meshCcmEncrypt` / `meshCcmDecrypt`  | AES-256-CCM (M=8) primitives |
| `meshPkiEncrypt(..., out, rand_fn)`  | Full encrypt: derive key + build nonce + CCM + emit `[ciphertext][tag][extra_nonce]`. Returns 0 for a plaintext longer than `MESH_PKI_MAX_PLAINTEXT`. The extra nonce comes from `rand_fn`. |
| `meshPkiEncrypt(..., out)`           | *New.* The same with the extra nonce drawn from the library DRBG. Returns 0 if the draw fails. Prefer it. |
| `meshPkiDecrypt(...)`                | Full decrypt mirror. Returns 0 for an input longer than one frame's payload. On failure the output buffer is zeroed over the plaintext length. |
| `struct MeshPkiIdentity`             | Our keypair. `load(pub, priv)` returns false for a null pointer (it returned void up to 1.0.1); `wipe()` (*new*) erases it. |
| `struct MeshNodeKeyStore`            | NodeNum → public key store, trust on first use. Keys the application stores are never evicted. |
| `enum MeshKeyPinResult`              | *New.* `MESH_KEY_PIN_STORED`, `_UNCHANGED`, `_CONFLICT`, `_INVALID`, `_FULL` |
| `meshIsPkiCandidate(p, our_node)`    | True iff packet shape matches PKI: addressed to us, channel_hash 0, payload > overhead |
| `meshTryPkiDecrypt(...)`             | Attempt PKI decrypt using cached peer key |
| `meshLearnNodeKey(p, data, store, *key_mismatch = nullptr)` | If RX is NODEINFO with a 32-byte public_key, pin it as an unverified key. Sets `*key_mismatch` when a different key is already pinned. |

`MeshNodeKeyStore` methods:

| Method | Purpose |
|---|---|
| `setKey(node, key)`     | Pin `key` if the node has none. Returns true if `key` is now, or already was, the pinned key; false (store unchanged) if a different key is held, the key or node is not acceptable, or the node is new and the store is full of pinned keys. **Changed after 1.0.1:** it used to overwrite. |
| `pinKey(node, key)`     | *New.* Same operation, returning a `MeshKeyPinResult` |
| `learnKey(node, key)`   | *New.* Same rules, but the key is stored as learned. For keys from an unauthenticated source such as a NODEINFO. |
| `replaceKey(node, key)` | *New.* Deliberate overwrite, for a peer the application has re-verified. Stored as pinned. |
| `removeKey(node)`       | *New.* Forget a node's key |
| `markVerified(node)`    | *New.* Record that the node's key has been proven, and that it was just used. `processRx` calls it when a PKI packet from the node passes authentication. |
| `isVerified(node)`      | *New.* True if the node's key is proven or pinned |
| `isPinned(node)`        | *New.* True if the application stored the node's key |
| `getKey(node)`          | Pointer to the 32-byte key, or null |
| `hasKey(node)`          | *New.* True if a key is held |

The store holds `MESH_MAX_NODE_KEYS` (64) keys, in three strengths. When it
is full, a new key takes the place of the weakest one present.

| Strength | How a key gets it | When it is evicted |
|---|---|---|
| learned | heard in a NODEINFO (`learnKey`) | first, oldest first |
| proven  | learned, then a PKI packet from the node authenticated under it (`markVerified`) | only when no learned key is left, least recently proven first |
| pinned  | stored by the application (`setKey`, `pinKey`, `replaceKey`) | never; if every key is pinned a new one is refused with `MESH_KEY_PIN_FULL` |

Proven keys rank above learned ones, so a flood of forged NODEINFO
broadcasts cannot push out a peer the node has exchanged a PKI message
with. They are not permanent, because "proven" says only that the sender
holds the private half of the key the store has for that node, and the
sender may be the one who announced that key. Someone willing to send a
NODEINFO and a valid PKI message for each of 64 invented nodes can push
proven keys out. Only pinned keys are safe from that: store the keys of
the peers that matter yourself.

A key is refused with `MESH_KEY_PIN_INVALID` if the pointer is null, if the
node number is the broadcast address, or if the key is one of the
Curve25519 points of small order, for which x25519 gives every private key
the same all-zero result.

The `meshPkiEncrypt` overload that takes a `uint32_t (*rand_fn)(void)` uses
it for the extra nonce: pass an RNG that will not repeat values for the
same (node, packet_id, peer) tuple. The callback has no way to report
failure, and every value it returns, 0 included, is used as drawn. The
overload without it draws the nonce from the library DRBG and returns 0 if
that fails.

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
| `meshPacketAirtimeMs(preset, total_bytes)`   | Semtech AN1200.13 airtime. A length above 255 is counted as 255. |

Relay delay tiers, in slots of `meshSlotTimeMs(preset)`, with
`cw = meshRebroadcastCw(snr)`:

| Role | Delay |
|---|---|
| `ROLE_CLIENT`      | `2*MESH_CW_MAX + random[0, 2^cw)` |
| `ROLE_ROUTER_LATE` | `2*MESH_CW_MAX + 2^MESH_CW_MAX + random[0, 2^cw)`, which is later than any `ROLE_CLIENT` delay at any SNR |
| `ROLE_CLIENT_MUTE` | never relays |

These functions take numbers that come from a radio driver, and tolerate
ones that are not numbers. An SNR of NaN gets the widest window, as a
strong reception would; a channel utilisation of NaN counts as 100 percent;
`meshCalcFrequency` returns a zeroed result for a region whose band is
empty, backwards or NaN. Up to 1.0.1 each of these reached a float to
integer conversion that C++ leaves undefined.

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
| `MESH_MAX_OUTBOUND_HISTORY = 32`          | *New.* How many of its own packet ids a session remembers |
| `struct MeshOutboundHistory`              | *New.* The ids this node issued: `note(id)`, `contains(id)`. Nothing received is written to it. |
| `struct MeshPacketIdGen`                  | Packet ids, never 0, never repeating within 2^32. See "Packet ids" below. |

`meshBuildRelay` and `MeshSession::buildRelay` accept the same buffer for
input and output.

### MeshSession

| Symbol | Purpose |
|---|---|
| `MeshSession::init(region, preset, role, node_num, slot=-1)` | Initialize. After this, call `channels.addDefaultChannel()` (or build channels manually) before TX/RX. |
| `MeshSession::radioConfig(tx_power=0)`                       | Build a `MeshRadioConfig` for the current channel-0 effective name |
| `MeshSession::buildTx(channel_idx, to, portnum, payload, plen, want_ack, ok_to_mqtt, out, hop_limit=MESH_HOP_RELIABLE)` | Generic TX builder |
| `MeshSession::buildDmTx(..., out, rand_fn, hop_limit)`       | PKI-encrypted DM (requires `pki.initialized` and a cached peer key). The extra nonce comes from `rand_fn`. |
| `MeshSession::buildDmTx(..., out, hop_limit)`                | *New.* The same with the extra nonce drawn from the library DRBG; returns 0 if the draw fails. Prefer it. |
| `MeshSession::buildTextTx(...)` / `buildTextDm(...)`         | Text-message convenience wrappers. `buildTextDm` has the same two forms as `buildDmTx`. |
| `MeshSession::txReady()`                                     | *New.* False if there is no source for packet ids; the TX builders then return 0. See "Random numbers". |
| `MeshSession::buildNodeInfoTx(...)`                          | Encode + send a `MeshUser` over a channel |
| `MeshSession::buildRelay(out, raw, len)`                     | *New.* `meshBuildRelay` with this node's number. Call it when `processRx` set `should_rebroadcast`. |
| `MeshSession::noteOutboundPacket(id, hop_limit = 0)`         | *New.* Tell the session this node originated a packet. The TX builders and the auto-ACK do it themselves; call it for frames built with `meshBuildPacket`. |
| `MeshSession::processRx(raw, len, rssi, snr, *result)`       | Full RX pipeline: parse, dedup, relay decision, decrypt (PKI then channel-PSK), key learning, ACK info, auto-ACK. Returns true if the frame parsed. |
| `MeshSession::processRx(frame, rssi, snr, *result)` / `buildRelay(out, frame)` | *New.* The same two calls for a frame tagged `meshy::MeshtasticBytes`. A frame tagged for another protocol does not compile here. |
| `MeshSession::pendingAckBytes()` / `pendingAckLen()` / `clearPendingAck()` | Pull-model auto-ACK accessors |
| `struct MeshRxResult`                                        | Output of `processRx`; see below |

Every TX builder writes at most `MESH_MAX_PAYLOAD` (255) bytes and returns
0 if the message does not fit in one frame. The largest text that fits is
234 bytes on a channel and 222 bytes in a PKI DM. A builder also returns 0
for a channel whose key is pending (see `meshy_channel.h`) and when
`txReady()` is false. A `hop_limit` above 7 is sent as 7; up to 1.0.1 it
was cut to three bits, so 8 went out as 0.

A session keeps three histories, so that what an outsider can write into
one cannot disturb the others. `packet_history` holds every `(from, id)`
heard, readable or not, and decides `should_rebroadcast`. `rx_history`
(*new*) holds every `(from, id)` the session decoded and decides
`is_duplicate` for a packet it can read. `outbound_history` (*new*) holds
the ids the session issued and decides `is_own_echo`. Up to 1.0.1 there
was one, written by every frame: a bare 16-byte header with a guessed id
made the real message a duplicate, and 100 junk frames emptied it.

`processRx` returns true for any frame that parses, whether or not it could
be decrypted. `MeshRxResult` fields:

| Field | Valid when | Meaning |
|---|---|---|
| `packet`             | always | Parsed header, raw payload, RSSI/SNR |
| `should_rebroadcast` | always | Relay this frame. Decided from the header, the role and the packet history, not from decryption. |
| `is_duplicate`       | always | *New.* This packet has been here before, or is one this node sent. Do not deliver it to the user again. For a packet the session can read, "before" means it read this `(from, id)` before; a frame it could not read does not count. For one it cannot read, any earlier frame with the same `(from, id)` does. |
| `is_own_echo`        | always | *New.* A packet this session built, heard back from another node. It means at least one node received it and relayed it. |
| `decrypted`          | always | The payload was decrypted and decoded into `data` |
| `data`, `channel_idx`, `is_pki` | `decrypted` | The decoded `MeshData` and how it arrived |
| `is_ack_or_nak`, `has_routing_error`, `routing_error`, `ack_for_packet_id` | `decrypted` | Routing-port details |
| `key_mismatch`       | `decrypted` | *New.* A NODEINFO carried a key that differs from the one pinned for its sender. The pinned key was kept. |
| `pki_downgraded`     | `decrypted` | *New.* A message addressed to this node that was readable with a channel key, from a sender whose key is verified. That sender could have used PKI, and a channel key proves only that the author is on the channel. The message is delivered and ACKed as usual; whether to trust it is the application's decision. |

The auto-ACK is one slot. Every `processRx` call empties it on entry, so
read `pendingAckBytes()` and transmit after each call. A repeated
`want_ack` packet is ACKed again: a sender retransmits under the same
packet id when it missed the first ACK. The ACK's `hop_limit` and
`hop_start` are both set to `meshAckHopBudget(...)` of the packet it
answers.

Three kinds of packet are never ACKed, whatever their `want_ack` bit says:
one with packet id 0, because an ACK names the packet it answers by id and
0 means none; one whose sender is this node's own number; and one that is
itself an ACK or a NAK, meaning a routing packet that answers a request id.

A frame addressed to this node with channel byte 0 is tried as a PKI
message first and, if that fails, against the channels. A channel whose
hash happens to be 0 carries unicast frames with exactly a PKI message's
header, and this is how they are delivered.

### Packet ids

A packet id is, with the sender's node number, the AES-CTR nonce, so it
must not be used twice under one key. Every node also drops a
`(sender, id)` pair it has seen, so an id that can be guessed in advance
can be used up by someone else before the real packet is sent.

`MeshPacketIdGen::init()` draws a 128-bit key and a starting point from the
random source, and `next()` runs a counter through a keyed permutation of
the 32-bit values (an 8-round Feistel network with AES-128 as its round
function). A permutation gives each input its own output, so ids do not
repeat until 2^32 have been issued, and without the key the next id cannot
be worked out from earlier ones. Up to 1.0.1 ids counted up from a random
start, which gave the next one away.

| Member | Purpose |
|---|---|
| `init()`              | Seed from the random source. Returns false, leaving `ready` false, if there is none fit for nonces. (Returned void up to 1.0.1.) |
| `next()`              | The next id, never 0 |
| `reseed(base)`        | *New.* Count up from `base` instead: `base`, `base + 1`, ... For tests, which need to know the ids. Predictable by design. |
| `restore(key, pos)`   | *New.* Continue a permuted sequence saved from an earlier run |
| `position()`          | *New.* Where the sequence stands; save it with `perm_key` |
| `ready`, `permuted`   | *New.* Whether ids can be issued; whether they come from the permutation |

Assigning `counter` and `random_base` directly, which was the only way to
choose ids in 1.0.x, no longer chooses them after `init()`: call
`reseed(base)`.

An application that keeps state across reboots can rule out id reuse
altogether: save `id_gen.perm_key` and `id_gen.position()` now and then,
and after the next `init` call `id_gen.restore(key, saved_position + n)`
with `n` at least the number of ids that may have been issued since the
save.

### Random numbers

The library has one source of random numbers: its CTR-DRBG, seeded from the
mbedtls entropy source (the hardware RNG on ESP-IDF). To supply your own,
define `MESH_RANDOM_U32_OVERRIDE` before including meshy as the name of a
function returning `uint32_t`.

Packet ids are seeded from that source or not at all. If it cannot supply
a number, `id_gen.init()` returns false, `session.txReady()` is false, and
the TX builders and the auto-ACK build nothing until the application calls
`id_gen.reseed()` or `id_gen.restore()` with values of its own. Up to 1.0.1
the library fell back to `std::rand()`, which starts from the same state on
every boot.

The crypto library is chosen at compile time. mbedtls is the default.
Defining `MESH_CRYPTO_USE_OPENSSL=1` (*new*) before the first include of
meshy, or on the command line, uses OpenSSL 3's libcrypto for everything
instead (AES, CCM, X25519, SHA-256 and random numbers) and turns the
mbedtls path off; defining both to 1 is a compile error. There the random
numbers come from OpenSSL's own generator, which seeds itself and is safe
across threads, so `MESHY_RNG_LOCK` is not taken and is not needed.

A build with no mbedtls crypto (`MESH_CRYPTO_USE_MBEDTLS=0`) and no
override has no such source and does not compile. Define the override, or
define `MESHY_ALLOW_WEAK_RANDOM` to accept `std::rand()` stirred with the
clock, which is fit for a test build and nothing else.

Backoff delays are not nonces, and fall back to that weak source on their
own when the DRBG is unavailable.

### Threading

`MeshSession` is **not** reentrant. Caller serializes all calls
(`processRx`, `buildTx`, etc.) externally.

The DRBG is one object for the whole program, shared by every session and
every source file that includes meshy. Two sessions on two threads
therefore share it even though they share nothing else. If that can happen
in your application, define `MESHY_RNG_LOCK()` and `MESHY_RNG_UNLOCK()`
before including meshy, as statements that take and release a mutex of
yours. The library never holds the lock across a call back into itself, so
an ordinary non-recursive mutex will do. Up to 1.0.1 each source file had
its own DRBG, about 1.3 kB apiece.

---

## Telling protocols apart

*New: everything in this section was added after 1.0.1.* It is the part of
meshy that is not specific to one protocol, and it lives in namespace
`meshy`. Include `<meshy/protocols.h>` for all of it and both sides, or the
headers below one by one.

### `protocol.h`

No dependencies; safe to include anywhere.

| Symbol | Purpose |
|---|---|
| `enum class meshy::Protocol`            | `Unknown`, `Meshtastic`, `MeshCore`, `Kestrel`. `to_string(Protocol)` gives the name. |
| `meshy::kSyncWordMeshtastic = 0x2B`     | The LoRa sync word of Meshtastic networks; equal to `MESH_SYNC_WORD` |
| `meshy::kSyncWordMeshCore = 0x12`       | The LoRa sync word of MeshCore networks; equal to `meshy::meshcore::kLoRaSyncWord` |
| `meshy::kSyncWordKestrel = 0x56`        | The LoRa sync word of Kestrel v1 networks (SX126x register `0x5464`); equal to `meshy::kestrel::kLoRaSyncWord` |
| `meshy::protocol_for_sync_word(sw)`     | The protocol whose networks use that sync word, or `Unknown` |
| `meshy::sync_word_for(protocol, &out)`  | The reverse; false for `Unknown` |
| `meshy::TaggedBytes<P>`                 | A view (pointer and length, no copy) of one frame's bytes, with the protocol in the type. `data()`, `size()`, `empty()`. |
| `meshy::MeshtasticBytes`, `meshy::MeshCoreBytes`, `meshy::KestrelBytes` | The three tags. None converts to another, to a pointer, or from a pointer and length. |
| `TaggedBytes<P>::assume(data, size)`    | Make a tag yourself, for bytes whose protocol you know some other way (a frame you built, a test fixture). The name is the point: it is what to search for when a frame reached the wrong decoder. |

### `identify.h`

| Symbol | Purpose |
|---|---|
| `meshy::identify(raw, len, sync_word)` | Identify a frame that came off a radio set to `sync_word`. The answer is the sync word's. Use this whenever the bytes came from a radio. |
| `meshy::identify(raw, len)`            | Identify from the bytes alone. Names a protocol only when exactly one protocol's framing accepts them. |
| `class meshy::Identified`              | The result. Holds a view of the bytes, not a copy. |
| `Identified::protocol()`               | `Meshtastic`, `MeshCore`, `Kestrel`, or `Unknown` (nothing fits, multiple fit and no sync word decided, or the sync word belongs to none) |
| `Identified::basis()`                  | `Basis::SyncWord`, `Basis::Structure` or `Basis::None`: what the answer rests on |
| `Identified::fits_meshtastic()`, `fits_meshcore()`, `fits_kestrel()` | Whether each protocol's frame parser accepts the bytes, whatever `protocol()` says |
| `Identified::ambiguous()`              | Two or more protocols fit and nothing decided between them |
| `Identified::well_formed()`            | The frame parser of `protocol()` accepts the bytes. Can be false with a sync word: a damaged frame, or another system on the same sync word. |
| `Identified::meshtastic()`, `meshcore()`, `kestrel()` | Pointer to the frame tagged for that protocol, or null if it was identified as anything else |
| `meshy::dispatch(identified, on_meshtastic, on_meshcore, on_kestrel, on_unknown)` | Calls exactly one of the four, with `MeshtasticBytes`, `MeshCoreBytes`, `KestrelBytes`, or the `Identified` itself (a 3-handler overload without `on_kestrel` also remains for existing callers) |

How sure the answer is. Neither protocol puts its name in a frame; the LoRa
sync word is what separates them on the air, and a radio delivers only
frames sent with the one it is set to. So the form that takes a sync word
is as reliable as the caller's knowledge of how the radio was set, and is
the one to use for received frames.

The form without a sync word is for bytes that arrive with no such context:
a log, a capture file. It often cannot tell, and says so. A
Meshtastic-compatible frame is a 16-byte header and a payload with no fixed
values, so any 16 to 255 bytes satisfy its framing, every MeshCore frame
that long included. It is decisive in two directions only: a frame shorter
than 16 bytes can only be MeshCore, and a frame whose first byte has either
of its top two bits set cannot be MeshCore (those bits are its payload
version, which must be zero), which covers every Meshtastic broadcast,
since a broadcast begins with 0xFF. Otherwise `protocol()` is `Unknown` and
`ambiguous()` is true: ask the radio, or try each protocol's receive path
and see which one's authentication succeeds.

"Fits" is not "valid". It means the frame parser accepts the bytes. Whether
the payload decrypts and authenticates is for that protocol's receive path
to say.

The tag follows `protocol()`, not `well_formed()`: a frame the radio says is
MeshCore goes to the MeshCore decoder even if it is malformed, and the
decoder rejects it. A sync word that belongs to neither protocol gives
`Unknown`, and the bytes are not consulted for a second opinion.

### `meshtastic/meshtastic.h`

The Meshtastic-compatible API under a second set of names, for code that
handles both protocols and wants each call to say which it is for. The
types are aliases, not copies: `meshy::meshtastic::Session` and
`MeshSession` are one type.

| Symbol | Is |
|---|---|
| `meshy::meshtastic::Session`, `RxResult`, `RadioConfig`, `FreqConfig`, `DelayWindow`, `PacketIdGen`, `PacketHistory`, `OutboundHistory` | `MeshSession`, `MeshRxResult`, ... from `meshy_radio.h` |
| `RxPacket`, `PacketHeader` | `MeshRxPacket`, `MeshPacketHeader` |
| `Data`, `User`, `Position`, `Telemetry`, `DeviceMetrics`, `Routing`, `RoutingError`, `PortNum` | the `Mesh...` types of `meshy_pb.h` |
| `Channel`, `ChannelTable`, `CryptoKey`, `PkiIdentity`, `NodeKey`, `NodeKeyStore`, `KeyPinResult` | the `Mesh...` types of the channel, crypto and PKI headers |
| `Region`, `ModemPreset`, `Role` | `MeshRegion`, `MeshModemPreset`, `MeshRole` |
| `meshy::meshtastic::meshParsePacket`, `meshBuildPacket`, ... | the free functions, by using-declaration, under the names they already have |
| `meshy::meshtastic::parse(frame, &pkt)` | `meshParsePacket` for a tagged frame |
| `meshy::meshtastic::process_rx(session, frame, rssi, snr, &result)` | `MeshSession::processRx` for a tagged frame |
| `meshy::meshtastic::kProtocol`, `kLoRaSyncWord` | `Protocol::Meshtastic`, `MESH_SYNC_WORD` |

Enumerators (`REGION_US`, `PORT_TEXT_MESSAGE`) and macros
(`MESH_ADDR_BROADCAST`) keep their global names.

### `protocols.h`

Includes `protocol.h`, `meshtastic/meshtastic.h`, `meshcore/meshcore.h`,
`kestrel/kestrel.h`, and `identify.h`. Identifying frames and decoding any
protocol's wire envelope needs no compiled library. Anything on the MeshCore
or Kestrel side that touches crypto needs that side's implementation linked
in (`meshy::meshcore`, `meshy::kestrel`). For Kestrel v1 wire and crypto
specifications see <https://github.com/kitchensinklabs/kestrel>
(RFC-0001..RFC-0006).

### `kestrel/kestrel.h` (API notes)

Key signatures and state-lifetime contracts on the `meshy::kestrel` side:

| Symbol | Notes |
|---|---|
| `build_relay(inbound, my_relay_id, next_hop, add_transit_flags, out, out_len, max_mtu = kMaxLoraFrameLen)` | Rejects `kTransitViaBridge` when `ok_to_bridge` is unset (Axiom G3). `max_mtu` defaults to `kMaxLoraFrameLen` (255); pass `kMaxBleFrameLen` (512) when relaying BLE piconet frames. |
| `verify_link_probe(frame, ks, hdr_out, role_out)` (mutable `KeyStore&`) | Preferred overload. Verifies the Ed25519 signature and enforces strict monotonic `(epoch, seq)` freshness against `PeerRecord::last_link_epoch` / `last_link_seq`, returning `Status::ReplayOrMissingKey` on replay. A `const KeyStore&` overload remains for stateless signature checks. |
| `PeerRecord::last_link_epoch`, `PeerRecord::last_link_seq` | Per-peer `LINK_CONTROL` replay watermark updated by the mutable `verify_link_probe` overload. Carried over when an observed peer is promoted via `pin_peer` and zeroed on FIFO eviction. `restore_pinned` restores beacon counters only; link-probe replay state does not survive a restart unless persisted separately by the caller. |
| `NoiseHandshake::write_msg1(...)` | Single-use phase guard (`Phase::Ready` -> `Phase::Msg1Done`). Calling `write_msg1` a second time on the same handshake instance returns `Status::InvalidHandshakeState` to prevent nonce reuse. |
| `NoiseHandshake::read_msg1(...)` / `read_msg2(...)` | Stage transcript and cipher updates into a candidate `SymmetricState` and commit only after AEAD verification succeeds; forged frames do not corrupt an in-flight handshake. |
| `NoiseHandshake::write_msg1_bound(...)` / `read_msg1_bound(...)` / `write_msg2_bound(...)` / `read_msg2_bound(...)` | RFC-0003 §3.1 immutable-header binding: mixes the 20-byte `frame[6..26]` header (including `epoch` and `seq`) into the Noise handshake hash before processing `e`, preventing header-rewrite replay of Msg1/Msg2. |
| `DmSession::encrypt_dm(..., max_mtu = kMaxLoraFrameLen)` / `decrypt_dm(..., max_mtu = kMaxLoraFrameLen)` | Accepts `kMaxBleFrameLen` (512) for RFC-0006 BLE piconet frames while defaulting to `kMaxLoraFrameLen` (255) on LoRa. |
| `DmSession::verify_ack_receipt(...)` | Tracks inbound `(epoch, seq)` with a 64-bit sliding replay bitmap and rejects replayed `ACK_RECEIPT` frames with `Status::ReplayOrMissingKey`. Preserves `prev_dh_priv_` / `prev_root_key_` so crossing DH ratchets still reconcile if an ACK arrives before the peer's stepped frame. |
| `GroupChannel` (Mode A epoch root, skipped keys & allowlist; Mode B hardening) | Mode A advances a one-way forward `epoch_root` across sender reboots (`set_sender_chain_for_epoch`, `set_sender_chain_with_epoch`, `bind_sender_epoch`, `get_sender_chain_full`), caches up to 8 out-of-order skipped keys, returns `Status::SkipLimitExceeded` on post-Ed25519 ratchet miss, and supports optional strict member allowlisting (`set_require_allowlist`, `allow_member`, `revoke_member`, `Status::UnauthorizedMember`). Mode B rejects `kAppPortGatewayEnvelope` (port 6) and exposes `restore_last_tx(epoch, seq)`. |
| `frame_relay_digest(frame, out[12])`, `lora_should_enable_ldro(sf, bw_khz)`, `family_transit_bit(family)` | RFC-0004 §2.1 full-frame `BLAKE2s-256(frame[6..])[0..12]` relay dedup digest, SX126x/AN1200.13 `t_sym >= 16.38 ms` LDRO threshold, and RFC-0006 §5.2 private-family transit bit (`1u << min(family, 31)`). |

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
