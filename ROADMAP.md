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

### Hop-aware ACK destination

Auto-ACK currently goes back with `hop_limit = 0` (direct only). If
the original packet arrived multi-hop, the originator never gets the
ACK. Pick the ACK's `hop_limit` based on `hop_start - hop_limit`
("hops away") of the original packet.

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

### `relay_node` byte management

Set `relay_node` to the last byte of the relayer's NodeNum on each
hop. PacketHistory uses this to build relayed-by chains for
traceroute. This release leaves `relay_node` at whatever the
originator set (usually 0).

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

- PKI auto-ACK byte-locked vector (currently only the channel-PSK
  ACK path is byte-locked end-to-end).
- Session-level integration vector covering
  `buildTx → meshParsePacket → processRx` on a single message with
  bytes pinned at every step.
- ReliableRouter retransmit-queue state-machine vectors (when that
  feature lands).
- AES-CTR overflow-into-byte-11 vector (currently no vector exercises
  payloads big enough to force the 4-byte counter discipline to
  matter).
