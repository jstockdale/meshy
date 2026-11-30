# Changelog

All notable changes to meshy are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

<!-- MESHY-MIGRATE-IGNORE -->
## [1.0.0] — 2026-11-29

First public release.

Project was developed under the working name **m‑lite** (`m‑e‑s‑h‑t‑a‑s‑t‑i‑c-lite`,
spelled out in text to protect this file from the migration script); at
release it was renamed to **meshy** to respect the "Meshtastic" trademark.
Any pre-release code against an earlier **m‑lite** checkout can be migrated
with the included script:

```sh
scripts/migrate_from_meshtastic_lite.sh <path-to-your-source-tree>
```

The migration is a global `s/m-e-s-h-t-a-s-t-i-c/meshy/g` (without the
hyphens) across source files, with three special fixups:

- namespace `<old>_lite_detail` → `meshy_detail`
- CMake target `<old>::lite` → `meshy::meshy`
- package name `<old>-lite` → `meshy`

Public API symbols (`MeshSession`, `meshBuildPacket`, `MESH_SYNC_WORD`,
etc.) are **unchanged** — "Mesh" alone is a generic networking term.

Files you want the migration script to skip can be marked with a
`MESHY-MIGRATE-IGNORE` comment anywhere in the file; this CHANGELOG uses
that marker to preserve its own historical references.

Targets ESP-IDF v5.4.1 on ESP32-P4. Implements a wire-compatible subset
of the Meshtastic® protocol needed for CLIENT, CLIENT_MUTE, and
ROUTER_LATE participation on a sub-GHz mesh.

### Added

- **Wire framing**: 16-byte LoRa frame header parse + build, all flag
  combinations (`MeshPacketHeader`, `meshParsePacket`, `meshBuildPacket`).
- **Channel-PSK encryption**: AES-128 / AES-256 CTR with explicit 4-byte
  counter discipline (`meshEncrypt`, `meshDecrypt`, `meshBuildNonce`).
  PSK expansion handles all six length cases including the short-index
  default-PSK shortcut (`meshExpandPsk`).
- **PKI for unicast DMs**: x25519 ECDH + SHA-256 key derivation +
  AES-256-CCM (M=8, L=2) with the
  `[ciphertext][tag(8)][extra_nonce(4 LE)]` wire layout (`meshPkiEncrypt`,
  `meshPkiDecrypt`, `MeshPkiIdentity`, `MeshNodeKeyStore`).
- **Channel hash and table**: XOR-byte channel hash with name-only
  computation when no PSK is set, multi-channel decrypt probe with
  `meshValidateData` filter to reject false-positive decrypts
  (`MeshChannelTable::tryDecrypt`).
- **Protobuf wire format**: varint, zigzag-32, tag, fixed32/64,
  length-delimited primitives (`PbCursor`, `PbWriter`).
- **Application messages**: encode/decode for `Data`, `User`, `Position`,
  `Telemetry`/`DeviceMetrics`, `Routing`. `request_id` field plumbed
  through `meshEncodeData` for the routing-ACK path.
- **Flooding / dedup**: `MeshPacketHistory` with id=0 sentinel + ring
  eviction. `shouldRebroadcast` predicate gates on role and header.
  `meshBuildRelay` decrements `hop_limit` for relay frames.
- **Frequency math and airtime**: DJB2 hash, region/preset/slot resolution
  (`meshCalcFrequency`), Semtech AN1200.13 airtime formula
  (`meshPacketAirtimeMs`), SNR-weighted CSMA backoff
  (`meshTxDelayMs`, `meshRebroadcastDelayMs`).
- **MeshSession integration**: full RX path with channel-PSK and PKI
  decrypt branches, automatic NodeInfo key learning, ACK/NAK surfacing,
  pull-model auto-ACK that PKI-encrypts the response when the original
  was PKI-arrived (`MeshSession::processRx`,
  `MeshSession::pendingAckBytes`).
- **TX builders**: text broadcast, text DM, NodeInfo, generic Data
  (`buildTx`, `buildDmTx`, `buildTextTx`, `buildTextDm`,
  `buildNodeInfoTx`).
- **Conformance test suite**: 136 vectors covering every normative
  behavior. Runner is structurally strong — every `[FIX-N]`-locking
  field is required, not optional, and tamper-tests confirm precise
  failure messages.

### Fixed (relative to the prior `meshy` implementation)

- **[FIX-1]**: `Position.altitude` is now decoded as plain int32 varint,
  not zigzag-encoded sint32. Locked by `protobuf_position` vectors and
  tamper-verified.
- **[FIX-2]**: `Position.altitude_hae` is now read from field 9 as sint32
  (zigzag), not field 13 as uint32. Locked by `protobuf_position` and
  tamper-verified.
- **[FIX-3]**: AES-CTR counter increment is restricted to bytes [12..15]
  (4 big-endian bytes), not the full 16-byte block. Forward-compatible
  with future larger payloads. Locked by 15-block keystream vector.
- **[FIX-4]**: Channel hash for plaintext channels (`key.length == 0`) is
  computed from the channel name only — key bytes do not contribute.
  Locked by no-PSK vector cases.
- **[FIX-5]**: `User` decoder now reads field 4 (`macaddr`, 6 bytes),
  field 6 (`is_licensed`, bool), field 7 (`role`, varint enum), and
  field 9 (`is_unmessagable`, bool). Previously skipped. Locked by
  `decode_full_upstream_user` and tamper-verified.

### Notes

- Single-threaded by contract. Caller serializes externally.
- Memory: zero heap allocation in any hot path. All buffers are inline
  or caller-owned.
- mbedtls 2.28 (off-target validation) requires explicit RFC 7748
  scalar clamping before x25519; mbedtls 3.x (ESP-IDF) handles this
  internally. The clamp is idempotent on already-clamped scalars, so
  the same code is correct on both versions.

## Unreleased

Tier-1 roadmap items: implicit-ACK detection, hop-aware ACK destination,
RouteDiscovery decode for traceroute participation, Position and
DeviceMetrics encoders, `relay_node` byte management, hop-limit upgrade
optimization. See [ROADMAP.md](ROADMAP.md).

[1.0.0]: #100--2026-11-29
