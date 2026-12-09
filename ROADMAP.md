<!-- MESHY-MIGRATE-IGNORE -->
# Roadmap

What's deferred from this release. Priorities are based on what
materially affects interop or usefulness on a real Meshtastic mesh.

This file is the Meshtastic-compatible side's roadmap, plus the items
below that belong to the library as a whole or to the Kestrel side, which
has no documents of its own yet. The MeshCore side's own roadmap,
including what stands between it and its 1.0, is
[docs/meshcore/ROADMAP.md](docs/meshcore/ROADMAP.md).

## The library as a whole

### One crypto seam for both sides

Each side can now use OpenSSL 3 or mbedtls, by different means: the
MeshCore side through a table of function pointers, the
Meshtastic-compatible side through `#if` branches in its headers
(`MESH_CRYPTO_USE_OPENSSL`). A single internal layer under both would
remove the duplication and give one place to add a third library. It
means restructuring the released side's crypto calls, so it should come
with a device re-validation.

### mbedTLS 2.28 for the MeshCore side

Its mbedTLS backend uses the PSA API and refuses to compile on 2.x, so a
desktop with only mbedtls 2.28 builds the MeshCore side on OpenSSL or not
at all.

### A session type for the MeshCore side, and a common receive loop

The Meshtastic-compatible side has `MeshSession`. The MeshCore side has
the codecs and the per-packet decisions and leaves the node (identity,
contacts, channels, timing, retransmission) to the application. A node
layer there, and then a small type that owns one session of each and one
receive entry point, is what "multi-protocol" should come to mean for an
application. It follows hardware verification of the MeshCore side.

### One radio, several networks

A single LoRa radio hears one sync word, frequency and spreading factor at
a time. A helper that plans the retuning between two networks' settings,
and says what is missed while away, belongs here. All three sides now run
on one device (`tests/device/t3_s3_radio`), which is retuned by hand.

The other arrangement, a radio for each network in one box, has a trap
that was measured on 2026-12-09: an SX1262 in continuous receive goes
deaf each time a transmitter a few metres away sends on another channel,
megahertz off, and stays deaf until reception is restarted through
standby ([docs/VALIDATION.md](docs/VALIDATION.md)). A gateway's own
transmitters are closer than that. meshy has no radio driver, so the
remedy is the application's, but a helper for several radios should say
so and the examples should not leave a receiver to itself.

### A fourth side

Reticulum is planned next. Before any of it is written, `CLAUDE.md` gets
its rule: what may be read for it, whether there is a wall as there is
for MeshCore, and the licence of each source. The front door's shape
allows for it: a fourth `Protocol` value, a tag type, a sync word or a
structural test, and one more handler in `dispatch`, with the existing
overloads kept.

## The Kestrel side

It is a pre-release at 0.1.0. Six of the specification's nine vector
packs pass on every backend and, since 2026-12-09, 18 known-answer checks
drawn from them pass on an ESP32-S3.

### On the air, and against another implementation

No Kestrel frame has been transmitted or received by this code, and it
has not been exchanged with another implementation of the specification.
The T3-S3 firmware can listen on the default radio setting; a transmit
test off any network's frequency, received by a second radio, is the
first step, and needs the owner's go like every transmission.

### The parts of Kestrel v1 that are not here

Routing and the medium-access rules of RFC-0004 beyond the link probe,
encrypted key envelopes and signed firmware updates, and the Noise_XX
link to a companion app. The specification's packs 06, 07 and 08 cover
them and come into `tests/kestrel/vectors/` whole, with their hashes
recorded, when the code they test does.

### Documents of its own

The MeshCore side has a README, an API reference, a status file and a
changelog under `docs/meshcore/`. The Kestrel side has a section of
`README.md` and of `docs/API.md`. It should have the same set before its
1.0.

### A mutation for every check

The eight Kestrel mutations cover the checks a review asked for. The
rule that a failed send must leave a session unchanged is tested and has
no mutation that removes it. The fuzzer's Kestrel mode covers the frame,
CBOR, piconet and gateway decoders with two seeds; the beacon, session
and group paths are not fuzzed.

## Tier 1 — Next minor release (high value, well-scoped)

### Implicit-ACK detection

When a node hears its own packet rebroadcast by a neighbor, that's an
implicit ACK ("someone heard me, kept going"). Without this, a node
that sent a `want_ack` packet keeps waiting for an explicit ACK even
when the message actually got through. Adds an outbound-queue
abstraction that's also a prerequisite for full ReliableRouter.

The detection half exists on `main`, after 1.0.1: `processRx` sets `is_own_echo`
when it hears a packet this session built. What is missing is the
queue that would act on it, cancelling a pending retransmission.

### A time window for the packet history

`MeshPacketHistory` records when each packet was heard and never looks at
it: an entry lasts until 100 newer ones push it out, however long that
takes. A window would let a sender's id come round again after a known
time. Its length should come from the wire specification, not from a
guess. (SEC-03)

### A cache of derived PKI keys

Every PKI packet from a known sender costs an x25519 multiplication, about
67 ms on an ESP32-P4, and its ACK costs a second. Keeping the derived key
per peer, wiped when the peer's key or our identity changes, would bring
both under a millisecond. (SEC-08)

### `relay_node` for a node whose low byte is 0

Such a node stamps 0 into relayed frames, which is also what an unset
field holds. Whether the protocol remaps it needs the specification.
(SEC-16)

### Unverified keys can still be flushed

Keys the application stores are never evicted, and proven keys go after
learned ones (after 1.0.1). But a key that was only learned from a NODEINFO
can be pushed out by 64 newer ones and re-learned from a forged NODEINFO,
and a proven key can be pushed out by a flood whose sender sends a valid
PKI message for each invented node. That is the limit of trust on first
use. Ways to narrow it: have the application persist and pin the keys of
its contacts, or rate-limit learning per time window.

### Cheaper backoff draws

Backoff slots come from the CTR-DRBG, which costs about 0.4 ms per draw
on an ESP32-P4. That is one draw per transmission, so it does not
matter in use, but a small generator seeded once from the DRBG would do
the same job for less.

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
(done after 1.0.1). What is still missing is the receiving side: nothing
records the `relay_node` values seen for a packet, which traceroute
and next-hop routing will need.

### ACK queue

The pending auto-ACK is a single slot that the next `processRx` call
empties. A caller that drains it after every call loses nothing, but
a small queue would remove the requirement.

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
