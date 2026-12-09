# Roadmap

Where the MeshCore module stands and what is next. Items are ordered by
what blocks a release, not by size.

## Before 1.0.0

1.0.0 means "tested against real MeshCore devices". Nothing below is
optional for it.

### On-air verification

Receive real traffic with the SDR listener in `tools/meshcore/` (built,
self-tested, and shown on an RTL-SDR to receive live LoRa frames
correctly; it has heard no MeshCore traffic yet, see
[../VALIDATION.md](../VALIDATION.md)) or with the sniffer firmware in
`tests/device/t_display_p4_meshcore`, decode it with this library, and
compare against the Python reference. Then transmit:
have a stock device accept an ADVERT, a text message and an ACK produced
by this code, and route through a stock repeater. Every disagreement
becomes a vector and a question for the specification's author.

### Ed25519 on ESP-IDF

Stock mbedTLS 3.6 has no Ed25519, so an ESP32 build cannot create an
identity, sign an ADVERT or verify one. Add a small Ed25519
implementation with a compatible licence behind the existing backend
interface (ruling R4.Q8), selected when PSA reports the algorithm
missing. The backend interface and `ed25519_available()` are already
shaped for this; the bootstrap vectors will cover it.

### ESP32-P4 build and run

Build the component under ESP-IDF v5.4.1, run the test suite's
structural and crypto halves on the target, and measure stack use of the
largest call paths (the library allocates nothing, but several functions
keep 200 to 300 bytes of stack buffers).

### Round 5 answers

Fold in the specification author's answers to the open questions (PATH
plaintext limit, TRACE size budget, DISCOVER_REQ lengths, MULTIPART ACK
dedup key, and the rest listed in the Round 5 document), and replace the
cross-check pack with official vectors when they arrive.

## After 1.0.0

### Node layer

The codec decides per packet; a node also needs state and time. Planned
as a separate layer on top of this module, sharing meshy's radio
abstraction with the Meshtastic-compatible module:

- contact table (public key, cached return path, last advert timestamp)
- retry and ACK-wait policy; direct-route timeout surfaced to the
  application (no automatic flood fallback, per R4.Q5)
- ADVERT scheduling (zero-hop and flood intervals per role, R4.Q7)
- flood retransmit delay and jitter
- channel table with the 4-candidate collision rule (R2.4)
- optional multipart ACKs (off by default, R4.Q6)

### QR-code provisioning (specification §16)

Contact and channel sharing by QR payload. Deferred until there is a
device or app to scan and generate against.

### 64-byte private-key import

Blocked on the layout question to the specification's author.

### Install and package targets

`cmake --install`, an exported `meshy::meshcore` package config, and an
ESP-IDF component registry entry.

### Wider build coverage

MSVC, macOS, and a big-endian target in CI. The code uses explicit
little-endian load/store helpers throughout, but that is untested off
little-endian hosts.

## Explicit non-goals

- The companion protocol (BLE, serial, TCP framing between a device and
  a phone app). It is a different protocol layer.
- Radio drivers. The module takes and returns byte buffers.
- Compatibility with behaviour that contradicts the written
  specification, unless the specification is corrected first. The
  cleanroom record depends on every rule having a documented source.

## Suggested vectors for the next pass

Requested from the specification's author in Round 5: SIGNED_PLAIN and
CLI_DATA text with ACK CRCs; ADVERT with each app-data flag combination;
packet hashes for REQ, RESPONSE and RAW_CUSTOM; negative vectors (bad
MAC, truncation at each field boundary, bad ADVERT signature, reserved
size code, 185-byte payload); edge vectors (184-byte payload, 64-byte
paths at each hash size, TRACE at its last hop, extended attempt 255);
and a validator for the KEEP_ALIVE pack.
