<!-- MESHY-MIGRATE-IGNORE -->
# Roadmap

What's deferred from this release. Priorities are based on what
materially affects interop or usefulness on a real Meshtastic mesh.

## Tier 1 — Next minor release (high value, well-scoped)

### Implicit-ACK detection

When a node hears its own packet rebroadcast by a neighbor, that's an
implicit ACK ("someone heard me, kept going"). Without this, a node
that sent a `want_ack` packet keeps waiting for an explicit ACK even
when the message actually got through. Adds an outbound-queue
abstraction that's also a prerequisite for full ReliableRouter.

### Routing decode for `route_request` / `route_reply`

Routing fields 1 and 2 are `RouteDiscovery` submessages used by
traceroute. This release skips them. Add decode + a small struct
exposing `route[]`, `snr_towards[]`, `route_back[]`, `snr_back[]` so
callers can participate in traceroute (sniff, log, or originate).

### Position encoder

The library decodes `Position` but cannot build one. Add
`meshEncodePosition()` so a node can broadcast its own location.

### DeviceMetrics encoder

Same shape as the Position encoder. Adds the ability to broadcast
battery/voltage/uptime telemetry.

### Recording who relayed a packet

Relayed frames now carry the relayer's low byte in `relay_node`
(done in 1.1). What is still missing is the receiving side: nothing
records the `relay_node` values seen for a packet, which traceroute
and next-hop routing will need.

### ACK queue

The pending auto-ACK is a single slot that the next `processRx` call
empties. A caller that drains it after every call loses nothing, but
a small queue would remove the requirement.

### Key store that survives a flood

`MeshNodeKeyStore` pins the first key it sees for a node, and evicts
the oldest entry when its 64 slots are full. Someone who broadcasts
64 NODEINFO packets from made-up node numbers can push a pinned key
out and then pin their own for that node. Options: never evict an
entry the application marked as verified, or evict by least recent
use with a cap on unverified entries.

### `Position.precision_bits` field number

On a live mesh every position packet carries its precision in protobuf
field 23; none uses field 12, which is what `meshDecodePosition` reads
(130 of 130 packets in the run recorded in `docs/VALIDATION.md`). meshy
reports `precision_bits = 0` for all of them. The vectors lock field 12,
so confirm the field number against the wire specification, then change
the decoder and the vectors together.

### Recognize our own packets when they come back

`buildTx` does not enter the packets it builds into the packet history,
so the first rebroadcast heard of one's own message looks like a new
message from oneself (`is_duplicate` false). Recording outbound ids
fixes that and is the first half of implicit-ACK detection.

### Seed packet ids from the DRBG

Confirmed on an ESP32-P4: three resets gave the same packet ids and a
byte-identical first frame each time. `MeshPacketIdGen` takes its starting
value from `std::rand()`, which
returns the same sequence on every boot unless the application calls
`srand`. Packet ids then repeat across reboots, and the AES-CTR nonce
is built from the packet id and the sender, so the same keystream is
reused under the same channel key. Seed from the library's CTR-DRBG
instead. The relay and TX backoff draws use `std::rand()` too.

### Hop-limit upgrade optimization

If we hear a duplicate of a packet we have queued for relay but the
new copy has a *higher* `hop_limit` (someone heard it fresher), drop
the queued copy in favor of the new one. Reduces stale relays.

## Tier 2 — Worth building (substantial features)

### Full ReliableRouter

Outbound retransmit queue with `nextTxMsec`, exponential backoff,
implicit-ACK cancellation, explicit-ACK matching by `request_id`,
airtime-aware retransmit timers. ~300 lines plus vectors.

### NextHopRouter (directed routing)

Make `relay_node` and `next_hop` bytes meaningful. Maintain a
neighbor table (last-byte → full NodeNum, RSSI, last-heard) and a
routing table (NodeNum → preferred next-hop). Suppress relay when
`next_hop != us` and `next_hop != NO_PREFERENCE`. Dramatically
reduces airtime on mature meshes; large effort.

### Traceroute (PORT_TRACEROUTE)

Originate a `Routing.route_request`, hops accumulate routes,
destination echoes a `Routing.route_reply` with the full path.
Depends on Routing decode (Tier 1) and `relay_node` machinery.

### NeighborInfo (PORT_NEIGHBORINFO)

Periodic broadcast of a node's known neighbors with SNR. Trivial
protobuf; only useful with NextHopRouter.

### Admin port (PORT_ADMIN)

Configuration over the air with a session-key challenge.
Security-critical and requires careful spec review.

### MQTT bridge support

Detect `via_mqtt`, set `ok_to_mqtt`, format outbound MQTT topics
(`msh/REGION/2/e/CHANNELHASH/!nodeid`), serialize `ServiceEnvelope`
messages. Useful for gateway nodes only.

### Duty-cycle enforcement

The `duty_cycle` field in `RegionDef` is exposed but never enforced.
Required for legal operation in EU 868 / EU 433.

## Tier 3 — Probably not worth it for this library's scope

- Full Telemetry submessage tree (`EnvironmentMetrics`,
  `AirQualityMetrics`, `PowerMetrics`, etc.). Add specific metrics
  on demand rather than 100-field structs nobody reads.
- Store-and-Forward (PORT_STORE_FORWARD). A history-server pattern;
  a lot of machinery for a niche use case.
- Range Test (PORT_RANGE_TEST). Implementable in user code on top of
  `buildTextTx`.
- ATAK ports (`PORT_ATAK_PLUGIN`, `PORT_ATAK_FORWARDER`). Tactical
  integration, out of scope.
- Compressed text messages (PORT_TEXT_MESSAGE_COMPRESSED). Decompression
  needs unishox2; library decodes the raw bytes and lets the caller
  feed them to its own unishox.
- Module configuration messages. Admin-channel only.
- Key verification (PORT_KEY_VERIFICATION). Useful for security UX,
  rare in practice.
- Niche tunnels (Paxcounter, Cayenne, Reticulum, LoRaWAN bridge, IP).

## Explicit non-goals

- **Bluetooth peripheral / phone API**: out of scope. This is a radio
  library, not a phone-app gateway.
- **GPS driver**: out of scope. Caller provides coordinates.
- **Display drivers**: out of scope.
- **Web UI / serial console**: out of scope.
- **Audio (codec2 voice)**: out of scope.

## Suggested test vectors for next pass

- PKI auto-ACK byte-locked vector. The PKI ACK path is now locked by
  header fields and decrypted body, but not byte for byte: the extra
  nonce is random and the session cannot be handed a fixed one.
- Session-level integration vector covering
  `buildTx → meshParsePacket → processRx` on a single message with
  bytes pinned at every step.
- ReliableRouter retransmit-queue state-machine vectors (when that
  feature lands).
- AES-CTR overflow-into-byte-11 vector (currently no vector exercises
  payloads big enough to force the 4-byte counter discipline to
  matter).
