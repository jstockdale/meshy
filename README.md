# meshy-meshcore

A clean-room, header-only C++17 implementation of the MeshCore air-side
protocol. Designed to send and receive every payload type interoperably
with stock MeshCore devices on the wire, byte-for-byte.

**Status:** under active development. See [STATUS.md](#status-table) below.

## Targets

| Environment | Backend | Purpose |
|---|---|---|
| ESP-IDF v5.4.1 on ESP32-P4 | mbedTLS (3.x via IDF) | Primary embedded target |
| Linux / macOS desktop | OpenSSL 3.x | Development, CI, byte-exact cross-validation |

The crypto backend is selected at compile time via a single macro. Public
headers do not transitively include `<openssl/...>` or `<mbedtls/...>`; the
backend is reached through an opaque vtable.

## Library shape

Two layers, in increasing order of opt-in:

1. **Codec core** — POD-shaped types, allocation-free, no hidden state. The
   caller owns radio I/O, threading, contact tables, and dedup ring buffers.
   This is the cleanroom-tested, interop-critical surface.

2. **Optional node layer** (planned, separate header) — a batteries-included
   convenience layer for users who want a working node out of the box. May
   allocate. Built on top of the codec core; not a precondition for using
   it.

## Building (desktop)

```
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure
```

Default crypto backend is the **null backend** (every primitive aborts on
call) until Stage 2 wires up OpenSSL. Selecting a backend explicitly:

```
cmake -S . -B build -G Ninja -DMESHY_MESHCORE_CRYPTO_BACKEND=NULL    # default in stage 1
cmake -S . -B build -G Ninja -DMESHY_MESHCORE_CRYPTO_BACKEND=OPENSSL # stage 2
cmake -S . -B build -G Ninja -DMESHY_MESHCORE_CRYPTO_BACKEND=MBEDTLS # stage 2
```

## Building (ESP-IDF)

`components/meshy-meshcore/` is an ESP-IDF component manifest. Add it to
your project's `EXTRA_COMPONENT_DIRS` or vendor it under your project's
`components/` directory. The component defaults to the mbedTLS backend.

## Cleanroom posture

This implementation was written exclusively from:

- The MeshCore protocol specification authored by the spec team, which
  was itself derived from MeshCore's published protocol documentation
  and observed on-the-wire behavior.
- Two rounds of cleanroom Q&A with the spec team.
- Standard-algorithm references: RFC 8032 (Ed25519), RFC 7748 (X25519),
  RFC 2104 (HMAC), FIPS 197 (AES), FIPS 180-4 (SHA-256).
- A Python reference implementation (`meshcore_synth.py`) written by the
  spec team from the same specification, used for byte-exact comparison.

No code, comments, identifiers, or copyrightable expression from the
MeshCore source tree has been inspected during development of
meshy-meshcore. See `CORRECTIONS.md` for the full audit trail of
specification corrections that emerged from cleanroom Q&A.

## Status table

All 8 stages complete. Codec layer locked after Round 4. Verified against
the synthetic-vector pack (29 frames), the bootstrap crypto-vector pack (27
vectors), and the KEEP_ALIVE pack (5 vectors covering both 4-byte and
5-byte ACK forms).

| Backend | Tests | Build warnings | Total assertions |
|---|---|---|---|
| NULL    | 22 / 22 ✅ | 0 | (panic-on-call coverage) |
| OPENSSL | 30 / 30 ✅ | 0 | **1,896** |
| MBEDTLS | 30 / 30 ✅ | 0 | (Ed25519 sign/verify skipped pending stock IDF mbedTLS PSA EdDSA implementation; ECDH / SHA / HMAC / AES all verified) |

| # | Stage | Coverage | Status |
|---|---|---|---|
| 1 | Skeleton & foundations | repo layout, byte_span, Status, endian, hex, base64, crypto-backend abstraction with null backend, test harness | ✅ complete |
| 2 | Crypto primitives | SHA-256, HMAC-SHA-256, AES-128-ECB, Ed25519 sign/verify, X25519 ECDH via Ed25519 transposition; OpenSSL 3.x and mbedTLS 3.x backends | ✅ complete — all four fixture identities verified byte-for-byte |
| 3 | §3 encrypt-then-MAC composite | block-by-block AES with zero-pad final, 2-byte HMAC truncation, no-extra-block-when-aligned; constant-time MAC compare on decrypt | ✅ complete |
| 4 | Identity | keypair generation, `pubkey[0] ∈ [0x01, 0xFE]` rejection rule, hash extraction, bounded-retry `generate_identity`, mock-backend coverage of rejection loop | ✅ complete |
| 5 | §6 wire format + §7 packet hash | header byte / route_type / payload_type / payload_version, transport codes, path-length byte, frame decode + encode round-trip, packet hash for dedup (incl. TRACE special case) | ✅ complete — 29/29 synthetic frames round-trip byte-for-byte |
| 6 | Path operations + simple payloads | §9 append/pop-first/match-first; ADVERT signing & verify, ACK + §14 CRC, TXT_MSG via PAIR-ENC (incl. extended-attempt), PAIR-ENC envelope helpers shared by REQ/RESPONSE/PATH | ✅ complete |
| 7 | Complex payloads | GRP_TXT/GRP_DATA via CHAN-ENC, ANON_REQ via ANON-ENC, PATH (dummy random padding), TRACE (one-way mutation, irregular hash sizing per §11.12), CONTROL (DISCOVER_REQ/RESP, length-based since detection), MULTIPART | ✅ complete |
| 8 | Routing pipelines | §10 transport-code derivation, §7 packet-hash and ACK CRC dedup tables, §11.7 strict-per-pubkey monotonicity, §18 receive-pipeline decision helpers (`direct_route_role`, `matches_any_transport_scope`, `should_forward_flood`, `prepare_direct_forward`, `prepare_flood_forward`, `is_flood_trace_drop`). Radio-timing policy intentionally left to the integrator's optional node layer. | ✅ complete |

### Round-by-round corrections (see `CORRECTIONS.md` for full audit trail)

| Round | Substantive corrections | Forward-looking guidance |
|---|---|---|
| 1 | §11.11 PATH dummy `0xFF` masking; §11.12 TRACE wire format (cursor-based path-length, irregular hash sizing 1/2/4); §11.14 DISCOVER_REQ length-based optional `since`; §18 step 5 ACK direct early-delivery NOT dedup-gated; §18 step 8 flood-only | — |
| 2 | §11.10 ANON_REQ sender_pubkey is long-term Ed25519; §11.7 strict per-pubkey monotonicity; §12.2 channel collision insertion-order, max 4 candidates; §21 MAX_GROUP_CHANNELS=40; §17.6 RNG split | — |
| 3 | (No spec errors.) §11.12 explicit flood-TRACE drop sentence; §14 KEEP_ALIVE byte layout pinned | ADVERT timestamp callback shape; PATH lenient-parse semantics; §11.7 no-future-window confirmed; §11.3.1 REQ sub-types are app-layer |
| 4 | §11.6 ACK payload is **4 OR 5 bytes** — 5-byte form (`crc \|\| unsynced_count`) is room-server KEEP_ALIVE response; receivers distinguish by `payload_len` | ESP-IDF Ed25519 path (vendor rweather/Crypto subset, not mbedTLS PSA); contact-table model; multipart-ACK opt-in default; ADVERT scheduling per-role |

## License

BSD 3-Clause. See `LICENSE`.
