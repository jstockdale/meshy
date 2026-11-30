<!-- MESHY-MIGRATE-IGNORE -->
# meshy cleanroom — Agent B status

## Result

**136 of 136 conformance vectors pass.** Zero failures, zero skips.

```
$ make test
g++ -std=c++17 -Wall -Wextra -Wpedantic -O1 -g tests/run_vectors.cpp -o run_vectors -lmbedtls -lmbedcrypto -lmbedx509
./run_vectors tests/test_vectors
... (136 OKs) ...
136 passed, 0 failed, 0 skipped
```

Compiler is clean. No warnings. No upstream symbol leakage (`grep` for
`meshy/`, `nanopb`, `RadioInterface`, `FloodingRouter`,
`ReliableRouter`, `NextHopRouter`, `MeshService`, `generated/` returns
nothing).

### Structural integrity

The runner uses `v.at()` for required fields (loud failure on missing
field) and `v.contains()` only as a vector-shape selector (e.g.
`encoded_hex` vs encode-input keys, or `parse_should_succeed` for the
truncated-frame branch). Every `[FIX-N]`-locking field has been
tamper-verified: mutating the expected value in the JSON makes the
runner fail with a precise diagnostic citing the FIX number, not a
silent pass. The position, user, and telemetry handlers were
strengthened in this pass after Agent A's review caught FIX-1/FIX-2
silently passing under the prior `if (v.contains(X)) CHECK(...)`
pattern.

## File layout

```
src/
  meshy.h                              umbrella include (17 lines)
  meshy_config.h                       presets, regions, roles, tx_power
  meshy_packet.h                       16-byte wire header
  meshy_pb.h                           protobuf primitives + messages
  meshy_crypto.h                       AES-CTR with 4-byte counter [FIX-3]
  meshy_channel.h                      PSK expansion, channel hash [FIX-4]
  meshy_pki.h                          x25519 + AES-256-CCM PKI
  meshy_radio.h                        DJB2, freq, airtime, MeshSession
  meshy_internal_mbedtls_compat.h      mbedtls 2.x↔3.x SHA-256 shim
tests/
  run_vectors.cpp                           1,000-line conformance runner
  test_vectors/*.json                       19 mandatory vector files
Makefile                                    off-target build; ESP-IDF builds unchanged
```

Library: ~2,573 lines, header-only, C++17.

## [FIX-N] items: all five locked (tamper-verified)

Each of these is verified by required-not-optional field assertions in the
runner. Tampering with the expected value in the JSON produces a loud,
FIX-cited failure.

| Fix | What it locks | Vector(s) that prove it |
|---|---|---|
| FIX-1 | `Position.altitude` plain int32 varint | `protobuf_position:san_francisco_pos`, `negative_altitude`, `northpole_zero_alt` |
| FIX-2 | `Position.altitude_hae` is field 9, sint32 zigzag | `protobuf_position:san_francisco_pos`, `northpole_zero_alt` |
| FIX-3 | AES-CTR counter increment on bytes [12..15] only | `aes_ctr:default_psk_full_payload_239` (15 keystream blocks) |
| FIX-4 | Plaintext channel hash skips key contribution | `channel_hash:default_LongFast_no_psk`, `custom_admin_no_psk` |
| FIX-5 | User decoder reads fields 4, 6, 7, 9 | `protobuf_user:decode_full_upstream_user` |

## Decisions made (per spec §00 latitude) and worth flagging

These are the implementation-defined choices — none affect wire interop.

1. **Auto-ACK plumbing**: pull-model. After `MeshSession::processRx`,
   `pendingAckBytes()` / `pendingAckLen()` expose the queued ACK bytes
   for the caller to TX. A subsequent `processRx` discards an unsent ACK.
2. **`now_ms` source**: `std::chrono::steady_clock` by default. Override
   with `#define MESH_NOW_MS_OVERRIDE my_function` before include. ESP-IDF
   callers will likely use `esp_timer_get_time() / 1000`.
3. **`MeshPacketIdGen::next()`**: counter + random base, with explicit
   guarantee of never returning 0 (id=0 has special meaning in dedup
   tracking and in `request_id`). Random base is `std::rand()`-seeded.
4. **`MeshChannelTable::init(preset)`**: zeros count, sets preset, does
   *not* auto-add a default channel. Caller calls `addDefaultChannel()`
   explicitly if they want LongFast with the well-known PSK.
5. **PKI rand_fn**: a private adapter pulls 4 bytes from an internally-
   managed CTR-DRBG seeded from mbedtls entropy. Caller still passes a
   `rand_fn` to `meshPkiEncrypt` for explicit-injection use cases.
6. **Multi-channel decrypt probe**: `MeshChannelTable::tryDecrypt` makes
   a fresh copy of the ciphertext per attempt (since AES-CTR is symmetric
   and a failed attempt would XOR the buffer with the wrong keystream).
   Validation is via `meshValidateData` to reject false-positive decrypts.
7. **Auto-ACK direction matches RX direction**: PKI-arrived → PKI-encrypted
   ACK back; channel-PSK-arrived → same-channel-PSK-encrypted ACK back.
   ACK frames go out with `hop_limit=0` (direct only — multi-hop ACK
   awaits Tier-1 roadmap work).
8. **Channel-name effective resolution**: empty user-set name falls back
   to the preset's canonical name (`LongFast`, etc.) for both wire-hash
   and DJB2 channel-num computation.

## Spec-amendment dependencies confirmed

- Q1 (ack_round_trip direction): the corrected vector matches my reading
  — original frame is they→us, ACK frame is us→them. The session's auto-
  ACK path produces byte-identical output to `ack.frame_no_encrypt_hex`.
- Q2 (tx_power=0 sentinel): `meshResolveTxPower` matches the spec's
  two-clamp algorithm (caller>cap→cap; cap==0→17 dBm fallback). All five
  `tx_power.json` cases pass.

## Off-target build notes

- Local toolchain: g++ 13.3 + libmbedtls-dev 2.28.8 (Ubuntu 24).
- mbedtls 2.x doesn't auto-clamp x25519 scalars; `meshy_pki.h`
  applies the RFC 7748 clamp explicitly. The clamp is idempotent on
  already-clamped scalars (which mbedtls 3.x in ESP-IDF v5.4.1 may
  produce internally), so the same code path is correct on both.
- `meshy_internal_mbedtls_compat.h` aliases `mbedtls_sha256_ret`
  (2.x) ↔ `mbedtls_sha256` (3.x) behind `mesh_sha256_oneshot`.

## Roadmap items deferred (per ROADMAP.md)

Not implemented in this pass; structurally compatible with future passes:
implicit-ACK detection, hop-aware ACK destination, RouteDiscovery decode,
Position/Telemetry encoders, `relay_node` byte management, hop-limit
upgrade optimization, full ReliableRouter, NextHopRouter, traceroute,
NeighborInfo, admin port, MQTT bridge, duty-cycle enforcement.

The library exposes the hooks (auto-ACK pull buffer, dedup history,
public RX result fields like `should_rebroadcast` and `ack_for_packet_id`)
that those higher-level features will compose against.
