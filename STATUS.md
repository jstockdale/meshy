<!-- MESHY-MIGRATE-IGNORE -->
# meshy cleanroom — Agent B status

The first part of this file is the status of the 1.0.0 implementation pass
and is kept as written, apart from two decisions that the audit pass
superseded (marked below). The audit pass has its own section at the end:
[Audit pass (after 1.0.1)](#audit-pass-after-101).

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
   (Kept by the audit pass, now stated in the header and locked by
   `aud05_pending_ack_is_a_single_slot`.)
2. **`now_ms` source**: `std::chrono::steady_clock` by default. Override
   with `#define MESH_NOW_MS_OVERRIDE my_function` before include. ESP-IDF
   callers will likely use `esp_timer_get_time() / 1000`.
3. **`MeshPacketIdGen::next()`**: counter + random base, with explicit
   guarantee of never returning 0 (id=0 has special meaning in dedup
   tracking and in `request_id`). Random base is `std::rand()`-seeded.
   **Superseded after 1.0.1 by VAL-3:** `std::rand()` is never seeded, so the
   base was the same on every boot. It now comes from the library DRBG.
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
   awaits Tier-1 roadmap work). **Superseded after 1.0.1 by AUD-01:** the ACK
   carries a hop budget; see the audit section.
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
(Hop-aware ACK destination and `relay_node` stamping were done after
1.0.1, in the audit pass.)

The library exposes the hooks (auto-ACK pull buffer, dedup history,
public RX result fields like `should_rebroadcast` and `ack_for_packet_id`)
that those higher-level features will compose against.

## Audit pass (after 1.0.1)

**243 of 243 conformance vectors pass**: the original 136 plus 107 that lock
this pass. Zero failures, zero skips, on gcc and clang with `-Werror`,
under ASan and UBSan, and as C++17, C++20 and C++23.

The input was a protocol and wire-compatibility audit of 1.0.1 with eleven
findings, AUD-01 to AUD-11, and a set of test vectors. Each finding was
reproduced against the unmodified 1.0.1 headers before anything was
changed. All eleven reproduced as observations. Nine recommendations were
implemented as written or with the adjustments noted below; two were
changed after validation (AUD-05, AUD-06), and one more bug was found on
the way (VAL-1).

Cleanroom: nothing upstream was consulted. Validation used this repository,
the audit and vectors supplied in the session, RFC 7748, and the mbedtls and
ESP-IDF documentation. Expected bytes in the new vectors were computed with
an independent implementation (hand-assembled frames and protobuf, Python
`cryptography` for x25519, SHA-256, AES-CTR and AES-CCM), not by running
the library.

### [AUD-N] items

| Item | What it locks | Vectors that prove it |
|---|---|---|
| AUD-01 | Auto-ACK `hop_limit` = `hop_start` = hops the packet took; 0 if heard direct; `MESH_HOP_RELIABLE` if `hop_start` is 0 or inconsistent. Channel and PKI paths. | `aud01_multihop_ack_preserves_hop_budget`, `aud01_direct_ack_stays_zero_hop`, `aud01_unknown_hop_start_uses_default`, `aud01_ack_hop_budget_*`, `aud01_pki_ack_carries_hop_budget`, and the unchanged `ack_round_trip` |
| AUD-02 | `should_rebroadcast` is decided before decryption; `processRx` returns true for any parsed frame | `aud02_rebroadcast_undecrypted_foreign_channel`, `aud02_rebroadcast_third_party_pki_dm`, six more `aud02_*` |
| AUD-03 | Key store trusts on first use; a different key is refused and flagged | `aud03_tofu_rejects_conflicting_node_key`, `aud03_spoofed_nodeinfo_does_not_replace_pinned_key` |
| AUD-04 | A relayed frame carries the relayer's low byte in `relay_node` | `aud04_relay_updates_relay_node_byte`, `aud04_relay_preserves_everything_else`, `aud04_relay_refused_*` |
| AUD-05 | A repeated `want_ack` packet is flagged `is_duplicate` and ACKed again; the pending ACK is one slot | `aud05_duplicate_want_ack_is_reacked`, `aud05_duplicate_broadcast_is_flagged`, `aud05_pending_ack_is_a_single_slot` |
| AUD-06 | `ROLE_ROUTER_LATE` relays strictly after every `ROLE_CLIENT`, at any SNR on either side | `aud06_router_late_strictly_after_worst_case_client`, three more `aud06_router_late_*`, `aud06_window_*` |
| AUD-07 | No builder produces more than a 255-byte frame; oversized input returns 0 and writes nothing | `aud07_build_packet_*`, `aud07_buildtx_*`, `aud07_builddmtx_*`, `aud07_pki_encrypt_plaintext_*` |
| AUD-08 | Oversized `Data.payload` and `User.public_key` are rejected, not truncated | `aud08_decode_data_*`, `aud08_decode_user_*` |
| AUD-09 | Secondary PSK: empty inherits, `{0x00}` does not, order of registration is irrelevant | `aud09_secondary_*` |
| AUD-10 | Key length must be 0, 16 or 32; the channel hash never reads past the key | `aud10_crypt_ctr_rejects_*` |
| AUD-11 | An extra nonce of 0 is a valid draw, not an error value | `pki_end_to_end:aud11_extra_nonce_zero_is_a_valid_draw` |
| VAL-1 | Every protobuf length is checked against the bytes remaining | `val1_cursor_*`, `val1_data_*`, `val1_user_*`, `val1_telemetry_*`, `val1_routing_*`, `val1_position_*`, `val1_hostile_frame_on_default_channel_is_rejected_not_hung` |

Tamper-verified: `tests/tamper_sweep.py` changes each of the 376
`expected...` values across all vector files, one at a time, and the runner
fails for every one. Mutation-verified: `tests/mutation_check.py` puts 23
bugs back into a copy of the headers, one at a time, and a vector fails for
every one. The zeroization half of AUD-11 has no vector; a wiped stack
buffer is not observable from a test.

### Decisions made in this pass

Decided with the user:

1. **AUD-01, packet heard directly.** The audit's code sample falls back to
   `MESH_HOP_RELIABLE` whenever the hop count is zero, which would send a
   3-hop ACK to a direct neighbour and change the locked `ack_round_trip`
   vector. Kept at 0/0 for a known-direct packet (`hop_start == hop_limit`,
   non-zero). `MESH_HOP_RELIABLE` is used only when `hop_start` is 0 or
   less than `hop_limit`.
2. **AUD-05, repeated `want_ack` packet.** The audit and its vector
   suppress the second ACK. Declined: a sender that missed the ACK
   retransmits under the same packet id, and a receiver that stays silent
   leaves it reporting a delivered message as failed. Repeats are ACKed
   again and flagged `is_duplicate`. The supplied vector was replaced by
   `aud05_duplicate_want_ack_is_reacked`. The cost is extra ACK airtime
   when several relays deliver the same packet.
3. **AUD-06, the delay itself.** Neither the audit's example offset
   (24 slots) nor a later suggested one (25 slots) is past the `ROLE_CLIENT`
   window: that window is `2^cw` slots wide, so it runs to 271 slots, and a
   25-slot `ROLE_ROUTER_LATE` beat a `ROLE_CLIENT` in only 4.3% of 200,000
   draws. Both sources agree on the requirement, strictly after the
   worst-case `ROLE_CLIENT`, and that is what was implemented: an offset
   of `2*CW_MAX + 2^CW_MAX` slots plus the same SNR-weighted draw
   `ROLE_CLIENT` uses. On LongFast that is 7616 to 14756 ms. **This number
   did not come from a specification.** If the wire spec gives a formula,
   it is a one-line change in `meshRebroadcastWindowMs` and the `aud06_*`
   vectors carry explicit numbers to update.
4. **Public API.** Additive. Old calls compile; `meshBuildRelay(out, raw,
   len)` is deprecated; `rand_fn` keeps its signature. The audit suggested
   `bool (*)(void*, uint8_t*, size_t)` for the RNG callback; instead the
   one internal caller that can fail (the auto-ACK) draws from the DRBG
   through a function that reports failure, and a public `rand_fn`
   returning 0 is an ordinary value.

Decided here, reversible:

5. **AUD-02 return value.** `processRx` returns true for any frame that
   parses. Returning false while setting `should_rebroadcast` would have
   kept the old return contract, but callers that bail out on false would
   then never relay. The 1.0 README and examples already test
   `rx.decrypted` separately.
6. **AUD-03 API shape.** `setKey` keeps its signature and becomes the
   trust-on-first-use insert, as the supplied vector requires.
   `replaceKey` and `removeKey` are the explicit ways to change a pinned
   key. Eviction when the store is full is unchanged (FIFO); see known
   issues.
7. **AUD-07 guards are layered.** The frame limit is enforced in
   `meshBuildPacket`, the PKI limit in `meshPkiEncrypt` and again in the
   shared encrypt core, and the session builders size their `Data` buffers
   to match. Removing any single layer changes nothing observable; the
   mutation check removes the PKI ones together.
8. **AUD-08 scope.** Strict for `Data.payload` and `User.public_key`, as
   the audit asks. `User.macaddr` and the display strings still truncate.
9. **AUD-10 extended to two neighbours of `meshCryptCtr`:** the channel
   hash clamps its read to the key buffer, and the TX builders test
   `key.length != 0` rather than `> 0` so a negative length fails closed
   instead of sending plaintext.
10. **Runner.** A vector file with no handler, an empty run, and an
    unrecognized region, preset or role string are failures. These were
    found by the tamper sweep and each was a way for a vector to pass
    without being tested.

### Audit statements that did not hold

- AUD-06's example offset, as above.
- AUD-08's impact for `Data.payload`: a payload over 240 bytes cannot
  arrive through `processRx`, because a frame carries at most 239 bytes.
  The truncation was reachable only by calling `meshDecodeData` directly.
  The `public_key` half is reachable over the air and is the real issue.
- AUD-11's first half is close to unreachable. `meshPkiEncrypt` derives the
  shared key before it draws the nonce, and derivation already fails when
  the DRBG is unavailable. The suggested `if (extra_nonce == 0) return 0`
  would reject one legitimate draw in 2^32, so it was not adopted.
- Names: the audit refers to `MeshChannelSet` and `MESH_DATA_MAX_PAYLOAD`,
  which do not exist (`MeshChannelTable`; a literal 240), and recommends
  tiers for `ROLE_ROUTER` and `ROLE_REPEATER`, which this library does not
  have.

### Known issues found in this pass and not fixed

These are outside the eleven findings. The first was later confirmed on
hardware, and the on-device run added two more (`Position.precision_bits`
read from the wrong field, and a node not recognizing its own packets when
they are relayed back). **All of them are fixed as of the section "Fixes
for the validation findings" below.**

- **Packet ids repeat across reboots.** `MeshPacketIdGen::init` seeds from
  `std::rand()`, which is deterministic unless the application calls
  `srand`. The AES-CTR nonce is the packet id plus the sender, so a
  rebooted node reuses keystream under the same channel key. Two runs of
  the same binary produced the same first id.
- **The key store can be flushed.** 64 NODEINFO packets from invented node
  numbers evict a pinned key (FIFO), after which a forged NODEINFO for that
  node is a first use.
- `MeshChannelTable::addChannel` treats a PSK longer than 34 bytes as no
  PSK at all, so a primary channel given one is silently unencrypted.
- `meshParsePacket` truncates a frame longer than 255 bytes instead of
  rejecting it.
- If seeding the DRBG fails, `pkiRngState()` re-initializes its contexts on
  every call without freeing them.

## On-device and on-air validation (2026-11-30)

The code as the audit pass left it (`main` at `14278d6`) was run on a LilyGO
T-Display-P4 (ESP32-P4, SX1262) and against
Bay Mesh on US Medium Fast. All 243 vectors pass on the device. 363 live
frames from 108 nodes were decoded on the device with no decoder failure and
identically to the desktop build. Four text broadcasts built by
`buildTextTx` were transmitted and each was rebroadcast by other stations
with its payload intact. Details, findings and what was not tested are in
`docs/VALIDATION.md`; the harnesses are in `tests/device/`.

Decisions made for that work, all reversible:

1. **The radio driver is test code.** `tests/device/t_display_p4_radio`
   contains a minimal SX1262 driver written from the Semtech datasheet. It
   stays out of `include/`; meshy remains a protocol library with no
   hardware dependency.
2. **Transmit is off unless built in.** The radio firmware cannot key the
   transmitter without `-DMESHY_DEVICE_ALLOW_TX=1`, and with it sends only
   fixed text broadcasts. It never sends the ACKs or relay frames meshy
   builds.
3. **The runner is reused, not copied.** The device build compiles
   `tests/run_vectors.cpp` itself with `RUN_VECTORS_NO_MAIN`, and its
   name-to-handler table moved into `dispatchVectors()` so there is one
   copy.
4. **Captures stay out of the repository.** They hold other people's names,
   messages and positions. Only aggregate results are recorded.
5. **The test firmware seeds `std::rand()` from the hardware RNG.** That
   works around the repeating packet ids for the test; the library defect
   is still open.

## Fixes for the validation findings (2026-11-30)

**274 of 274 conformance vectors pass**, on gcc and clang with `-Werror`,
under ASan and UBSan, and on the ESP32-P4. This pass fixes what the
on-device run found and the known issues left open by the audit pass.

| Item | What it locks | Vectors that prove it |
|---|---|---|
| VAL-2 | `Position.precision_bits` is protobuf field 23; field 12 is not read | `protobuf_position`: all six, in particular `precision_is_field_23_not_field_12` and `field_12_alone_is_not_precision` |
| VAL-3 | Packet ids and backoff delays do not come from `std::rand()` | `val3_packet_id_base_does_not_follow_std_rand`, `val3_relay_backoff_*`, `val3_tx_backoff_*`, `val3_packet_id_sequence_*` |
| VAL-4 | A packet this session built is recognized when relayed back; a frame that merely carries our address is not | `val4_own_broadcast_heard_back_is_an_echo`, `val4_frame_claiming_our_address_with_unknown_id_is_not_an_echo`, `val4_own_dm_and_note_outbound` |
| VAL-5 | Verified keys survive a flood; a full store of them refuses new keys; only an authenticated PKI packet verifies a learned key | `val5_*` |
| VAL-6 | A channel PSK that cannot be stored is refused | `val6_add_channel_psk_len_*` |
| VAL-7 | A frame longer than 255 bytes is refused, not truncated | `packet_header:oversize_256_bytes`, `val7_process_rx_*` |
| VAL-8 | A failed DRBG seed is reported and can be retried | `val8_rng_seed_failure_is_reported_and_retried` |

Tamper-verified by `tests/tamper_sweep.py` and mutation-verified by
`tests/mutation_check.py` (37 mutations, 14 of them for this pass). VAL-8
has no mutation entry: its fix frees a context on a failure path, and
putting the leak back changes nothing a desktop test can observe.

Verified on the device before commit: all 274 vectors pass on the P4; five
boots gave five different starting packet ids and five different backoff
samples; and in a live capture all 41 position packets decoded a non-zero
precision on the device, with the desktop build agreeing on all 72 frames.
Replaying the earlier transmit captures through the fixed build recognizes
all 10 relayed copies of our own packets as echoes, and a live check on
2026-12-01 saw the device do the same for 4 of 4 relayed copies of two new
broadcasts. Details are in `docs/VALIDATION.md`.

Decisions made in this pass:

1. **VAL-2 rests on observation, not on the specification.** Field 23 was
   chosen because 171 of 171 live position packets carry a plausible
   precision there (values 12 to 32) and none carries field 12. The three
   original position vectors, which encoded the precision in field 12, were
   re-encoded with field 23; every other byte and every expected value is
   unchanged, so FIX-1 and FIX-2 are still locked by them. Field 12 is not
   read at all, rather than kept as a fallback, because nothing observed
   says what it is. If the wire specification disagrees, this is the place
   to revisit.
2. **Ids are sequential from a random start, not random per packet.**
   (**Superseded by SEC-03:** ids are now a keyed permutation of a counter,
   which keeps the property argued for here and removes the predictability.
   See the security review section.) A sequence never collides with itself. Independent 32-bit draws would be
   expected to collide after tens of thousands of packets, and a collision
   is a repeated AES-CTR nonce. The chance that a new boot's range overlaps
   an old one is about the number of packets ever sent divided by 2^32.
   `reseed()` lets an application that keeps state remove even that.
3. **One random source, with an override.** (**Superseded in part by
   SEC-05:** packet ids no longer take the `std::rand()` fallback.) Packet
   ids and backoff slots both draw from `meshy_detail::randomU32()`: the application's
   `MESH_RANDOM_U32_OVERRIDE` if defined, else the CTR-DRBG, else
   `std::rand()` stirred with the clock as a last resort for builds
   without mbedtls. Nonces for PKI still come straight from the DRBG and
   fail closed.
4. **Own packets are flagged as duplicates as well as echoes.** That way an
   application following the documented rule, deliver when decrypted and
   not a duplicate, stops showing a user their own messages without any
   change. `is_own_echo` requires the id to be one this session issued, so
   a frame that only carries our address is not taken for ours.
5. **Two strengths of key, one bit.** (**Superseded by SEC-02:** three
   strengths, and only keys the application stores are never evicted.)
   Keys the application stores and keys
   proven by an authenticated PKI packet are verified and never evicted;
   keys learned from NODEINFO are not, until proven. A full store of
   verified keys refuses new ones rather than evict. This closes the flood
   attack for every peer the node has actually exchanged a PKI message
   with. It does not close it for a key that was only ever heard; that is
   what trust on first use means, and it is written down in `ROADMAP.md`.
6. **A NODEINFO with our own address is ignored for key learning.** We hold
   our own key; such a packet is our echo or a forgery.
7. **The radio test firmware no longer seeds `std::rand()`.** The
   workaround is gone, so the device tests now exercise the library fix.


## Security review (2026-12-07, after 1.0.1)

**366 of 366 conformance vectors pass**: the 274 from the passes above and
92 that lock this one. The input was a security and hardening review of
`main` with eighteen items, SEC-01 to SEC-18, written from this repository
and public standards. As with the audit, each claim was reproduced against
the unmodified headers before anything was changed, with a probe program
and under ASan and UBSan. Most held. Some did not, and some of the
proposed fixes would have done harm; those are listed after the table.

| Item | Reproduced? | What was done | Vectors |
|---|---|---|---|
| SEC-01 small-order x25519 keys | The exploit, no: mbedtls 3.6 refuses all seven points, so the forged DM fails. The keys were stored, though. | Refused by value in the key store and in `meshX25519DH`; an all-zero result is a failure | `sec01_*` |
| SEC-02 key store locked by proven keys | Yes: 128 frames, then `pinKey` and `learnKey` return FULL | Three strengths; only keys the application stores are permanent | `sec02_*` |
| SEC-03 dedup before decrypt, flushable history, consecutive ids | Yes, all three | Three histories; ids are a keyed permutation | `sec03_*` |
| SEC-04 SHA-256 status dropped | Yes, and the "key" was all zeros | Checked; failure zeroes the key and fails the call | `tests/test_headers.sh` |
| SEC-05 `std::rand()` fallback for ids | Yes, as documented | No fallback for ids; builders refuse; a build with no source does not compile | `sec05_*`, `tests/test_headers.sh` |
| SEC-06 plaintext on a channel waiting for its primary | Yes | `key_pending`: no TX, no RX match | `sec06_*` |
| SEC-07 PKI falling back to a channel | Part 1 is not a flaw (see below). Part 2 yes, though `is_pki` already said so | `pki_downgraded` flag; fallthrough kept and locked | `sec07_*` |
| SEC-08, SEC-15 auto-ACK | Yes for id 0, own address, ACK of an ACK | Three guards | `sec08_*`, `sec15_*` |
| SEC-09 one DRBG per source file | Yes: two, 1,296 bytes each | `inline`; lock hooks | `tests/test_headers.sh` |
| SEC-10 zeroization gaps | By reading | Wipes added; `matched_key` removed | `sec10_*` |
| SEC-11 `rand_fn` cannot report failure | By reading | Overloads that draw from the DRBG | `sec11_*` |
| SEC-12 protobuf leniency | Yes, including error 256 reading as an ACK | Strict tags, varints and enums | `sec12_*` |
| SEC-13 null pointers | By reading | Guards | `sec13_*` |
| SEC-14 NaN, overflow, in-place relay | Yes under UBSan | Clamps, guard, `memmove` | `sec14_*` |
| SEC-16 odds and ends | Hop limit 8 becoming 0: yes | Clamp; packet struct cleared on parse | `sec16_*` |
| SEC-17 test gaps | Yes: one fresh session per fuzz input | Stateful and numeric fuzz modes; examples; header checks | |
| SEC-18 spec-gated features | Not applicable | Nothing: they need a wire specification | |

Mutation-verified by 51 new entries in `tests/mutation_check.py` (88 in
all) and tamper-verified over all 1,309 expected values. Four fixes have no
mutation entry, each for a stated reason: the two checks inside
`meshX25519DH` (mbedtls 3.x refuses the points first), the stack wipes and
the wipe in `meshPkiDecrypt` (not observable; mbedtls clears a failed CCM
output itself), and `memmove` in the relay builder (`memcpy` over the same
buffer gives the same bytes wherever this runs).

What was not done as the review proposed, and why:

1. **SEC-01 is hardening, not a P0.** The forged DM under SHA-256 of 32
   zero bytes does not open on mbedtls 3.6.5: the library rejects all seven
   small-order encodings before or during the multiplication. The checks
   were added anyway so that the outcome does not depend on which mbedtls
   is underneath.
2. **SEC-02, rejecting a public key already held under another node
   number: declined.** It does not limit a flood, since key pairs cost an
   attacker nothing, and it adds a way to keep a real node out: announce
   its public key under an invented number first.
3. **SEC-02, node number 0: left accepted.** Nothing in this repository
   says 0 is reserved. The broadcast address is refused.
4. **SEC-03, a time window for the packet history: not added.** The
   history records `rx_time_ms` and nothing reads it, which suggests the
   specification has a window, but its length is not something to guess.
   On the roadmap, pending the number.
5. **SEC-07 part 1, not trying a failed PKI candidate against the
   channels: declined.** A channel whose hash byte is 0 carries unicast
   frames with exactly a PKI DM's header, and that fallthrough is the only
   way they are delivered. `sec07_unicast_on_a_channel_with_hash_zero_is_still_delivered`
   locks it. The reject policy for part 2 was not added either: the flag
   is there and the policy is the application's.
6. **SEC-08, a cache of derived keys: on the roadmap, not done.** 67 ms per
   x25519 on the P4 is less than the airtime of the frame that triggers it,
   so it is a performance matter. **A cooldown on repeated ACKs: declined**,
   as AUD-05 was, and for the same reason.
7. **SEC-15, a cap on the ACK hop budget and dropping relays with
   inconsistent hop fields: declined.** A sender that wants a seven-hop
   flood can send one directly, so the ACK amplifies nothing, and what a
   relay does with odd hop fields is protocol behavior that needs the
   specification.
8. **SEC-16:** a 33 or 34 byte PSK is still accepted and cut to 32, because
   the PSK expansion table in `meshy_channel.h`, which comes from the
   specification, says so. A negative TX power is a valid setting on an
   SX126x and is still passed through. A length cap on `meshCryptCtr` was
   not added: the counter wraps after 64 GiB and a frame is 255 bytes. What
   `relay_node` should be for a node whose low byte is 0 needs the
   specification.

Decisions made in this pass, the first three by the user:

1. **Proven keys are evicted last, never locked in.** Only keys the
   application stores are permanent. A NODEINFO-only flood still cannot
   push out a peer the node has exchanged a PKI message with. A flood whose
   sender goes to the trouble of a valid PKI message per invented node can,
   and cannot touch a pinned key. That is the limit of what a store with no
   authenticated binding between a node number and a key can do.
2. **Packet ids are a keyed permutation of a counter.** Eight Feistel
   rounds over 16-bit halves with AES-128 as the round function, keyed from
   the DRBG at `init()`. A permutation cannot collide with itself, which
   was the argument for sequential ids in the validation pass, and without
   the key the next id cannot be predicted. `reseed(base)` still counts up,
   for tests. Assigning the generator's fields directly no longer selects
   ids, which three handlers in the runner relied on; they call `reseed`.
3. **Three auto-ACK guards**, including not acknowledging an ACK. That one
   changes what goes on the air and rests on first principles, not on the
   specification: a routing packet that answers a request id is not
   answered. A routing packet with no request id is still acknowledged.
4. **`is_duplicate` has two meanings by necessity.** For a packet the
   session can read it comes from the history of packets read; for one it
   cannot, from the history of headers heard. The second is all a relay
   has, so relaying can still be suppressed by a frame carrying a guessed
   id. Unpredictable ids are what answer that for meshy's own packets.
5. **NaN is read as the cautious extreme.** An unknown SNR gets the widest
   relay window, an unknown channel utilisation the widest TX window.
6. **Informational enums saturate; semantic ones reject.** `role` and
   `hw_model` clamp to their field's maximum so that a NODEINFO from newer
   firmware still yields its key. A port number or routing error that does
   not fit fails the decode.
7. **Four functions changed from void to bool** (`meshSHA256`,
   `meshSHA256InPlace`, `MeshPkiIdentity::load`, `MeshPacketIdGen::init`).
   Callers that ignore the result are unaffected.
8. **`MeshSession` grew by about 2 kB**, to 7.4 kB on a 64-bit build, for
   the read history (1.6 kB) and the outbound history.
9. **`-fsanitize=float-cast-overflow` was added to the fuzz and sanitizer
   builds.** It is not part of `-fsanitize=undefined`, which is how the
   NaN conversions went unnoticed.

## A second protocol and the front door (2026-12-08, after 1.0.1)

meshy became a library for more than one mesh protocol. The MeshCore
module, developed outside this repository under the same cleanroom rule,
was brought in with its history, and a front door was added that says
which protocol a frame belongs to. **425 of 425 conformance vectors pass**
(the 366 above and 59 for identification); the MeshCore side's own suite
is counted in [docs/meshcore/STATUS.md](docs/meshcore/STATUS.md).

### Decisions made in this pass

1. **The Meshtastic-compatible headers did not move.** A layout with
   `include/meshy/meshtastic/*.h` beside `include/meshy/meshcore/*.h`
   would be more regular, and would break every fork's includes for no
   gain in behaviour. `meshy_*.h` and the global `Mesh*` API stay where
   they are. `<meshy/meshtastic/meshtastic.h>` gives the same types
   `meshy::meshtastic` names, as aliases, for code that wants each call to
   name its protocol.
2. **The two sides keep their own styles.** Global `Mesh*`, `bool` returns
   and header-only on one side; `meshy::meshcore`, snake_case, `Status`
   returns and one compiled file on the other. Restyling either would be a
   public API change with nothing behind it.
3. **The tag follows the radio.** `identify(raw, len, sync_word)` names
   the protocol of the sync word and nothing else, even when the bytes are
   not a well-formed frame of that protocol: `well_formed()` reports that,
   and the frame still goes to that protocol's decoder, whose job it is to
   reject it. A sync word that belongs to neither protocol gives
   `Unknown`; the bytes are not consulted for a second opinion.
4. **Identification from bytes alone is honest about what it cannot
   know.** A Meshtastic-compatible frame has no fixed values, so every 16
   to 255 bytes "fit" it, MeshCore frames of that length included.
   `identify(raw, len)` names a protocol only when exactly one framing
   accepts the bytes (a frame under 16 bytes can only be MeshCore; one
   whose first byte has either top bit set cannot be) and otherwise
   returns `Unknown` with `ambiguous()` set. It does not guess from
   likelihoods. "Fits" is the frame parser's verdict, not authentication.
5. **A tagged frame can only be made by `identify()` or by `assume()`.**
   `TaggedBytes` has a private constructor. `assume()` is the visible,
   greppable way to say "I know what this is" (a frame just built, a test
   fixture). The two tags do not convert to each other or to and from
   untagged spans, and the old untagged entry points remain.
6. **`MESHY_BUILD_MESHCORE` defaults to `AUTO`.** A build that worked
   before this pass, on a machine with only mbedtls 2.28, configures and
   builds exactly what it did: the MeshCore side needs OpenSSL 3 or
   mbedTLS 3.x and is left out, with a message, when neither is found.
   Identifying frames still works there, because the two frame parsers are
   header-only.
7. **The MeshCore side has its own support level**, in
   `MESHY_MESHCORE_VERSION_*`, 0.9.1 at the time of writing. `VERSION` and
   the tags describe meshy; the macro says how far that side has come
   towards its own 1.0 (verification against real devices).
8. **Crypto failures on the MeshCore side are return values, not aborts.**
   Up to its 0.9.0 a failure inside the crypto library called `abort()`,
   and a build with no crypto aborted on any call. On a device that is a
   reboot. Every primitive now returns `bool`, every call site checks it,
   and the caller gets `Status::BackendNotAvailable` and no output. One
   status covers "no crypto in this build", "this backend lacks the
   algorithm" and "the library failed just now": the backend table has
   one bit to say it with, and the caller's remedy is the same. A failed
   key agreement is `KeyRejected` only when the backend can still hash.
   Two functions changed signature (`transport_key_from_name`,
   `channel_hash_from_psk`); that side is a pre-release and has no users
   to break.
9. **The MeshCore sniffer firmware contains no transmit code.** The
   Meshtastic listener compiles its transmitter out unless asked; the
   sniffer has none to compile, and CI greps for the radio's transmit
   opcodes to keep it so. Its bandwidth code for 62.5 kHz, the image
   calibration values and the low-data-rate rule were read from the
   SX1261/2 data sheet (Rev. 1.2) for this pass, and the sync-word
   registers are read back at every tune. The listener's driver was
   copied, not shared: refactoring validated firmware while its board is
   in use elsewhere would have left the validation describing different
   code.
10. **Files that say `meshtastic` in lowercase on purpose carry
    `MESHY-MIGRATE-IGNORE`.** The rename codemod for the old project name
    rewrites that word, and CI checks the codemod is a no-op on this
    tree.
11. **An ESP-IDF component directory without `src/` is still a
    header-only component.** People vendor meshy by copying `include/`,
    `CMakeLists.txt` and `idf_component.yml`; CI's own smoke test did.
    Listing a source file unconditionally would have made every such copy
    fail to configure on its next update. The component registers
    `src/meshcore_impl.cpp` when it is there and is header-only when it
    is not. Both forms were built for esp32p4; the smoke program is the
    same size either way, and the same size as before this pass.
12. **A tagged frame is never made from a braced `{pointer, length}`.**
    The tag's only byte-taking constructor is private and takes a private
    key type first, so `decode_frame({buf, len}, frame)` means the
    untagged span, as it did before the tagged overload existed. The
    first version had a private two-argument constructor, which made that
    call ambiguous (access is checked after overload resolution); the
    MeshCore reproducers caught it.

13. **OpenSSL for the Meshtastic-compatible side went in as added
    branches, not as a rewrite.** That side calls mbedtls directly, in
    thirteen `#if MESH_CRYPTO_USE_MBEDTLS` blocks. Eleven gained an
    OpenSSL branch beside the mbedtls one (the other two only include or
    free mbedtls objects), the include of the SHA-256 shim became
    conditional, and the no-random-source guard in `meshy_radio.h` gained
    a term. No mbedtls line was edited,
    so the released path can be shown unchanged: `g++ -E` of
    `meshy_crypto.h`, `meshy_pki.h` and `meshy_radio.h` gives the same
    text before and after. A backend table like the MeshCore side's would
    be tidier and would have meant restructuring validated code with its
    board unavailable for a re-run. The macro follows the one that
    exists: `MESH_CRYPTO_USE_OPENSSL` beside `MESH_CRYPTO_USE_MBEDTLS`.
    On OpenSSL the random numbers come from `RAND_bytes`; there is no
    DRBG of ours to seed, so the VAL-8 vector (a failed seed can be
    retried) has nothing to test there and passes without checking
    anything, as it already did in a build with no mbedtls.

14. **Test frames for made-up nodes are transmitted only where no network
    listens.** The T3-S3 firmware's transmitter sends the specification
    author's synthetic frames and frames built with that pack's test keys.
    Those name identities that do not exist, and some are flood-routed, so
    a repeater that heard them would pass them on. The transmit routine
    therefore works on one tuning only, a frequency that is in no listing
    of MeshCore settings, at the radio's lowest power, and refuses
    everywhere else. What goes onto a real network is a separate decision,
    with real frames.
15. **One T3-S3 firmware serves both protocols.** A radio hears one sync
    word at a time, so the firmware retunes on a key and passes that
    tuning's sync word to `meshy::identify`. It is the front door's first
    use on hardware, and it meant the Meshtastic-compatible side could be
    checked on the same board straight after the MeshCore tests.

16. **Monocypher for Ed25519 on mbedTLS, used as released.** The owner
    chose it (2-clause BSD) from the options on 2026-12-08;
    `docs/meshcore/CORRECTIONS.md` has the licence of each candidate as
    read at its source. Its four files are in `src/monocypher/`
    unchanged, held to their hashes by `tests/check_third_party.sh`, and
    the functions called are its RFC 8032 ones
    (`crypto_ed25519_*`, SHA-512), not its `crypto_eddsa_*` (BLAKE2b). It
    is compiled as C++ into namespace `meshy_meshcore_monocypher`, a
    switch Monocypher provides, so an application's own Monocypher does
    not collide. No signature logic of ours surrounds it: the glue turns
    a seed into Monocypher's key form, calls it and wipes. The price is a
    second SHA-512 in such builds and two more source files for the
    mbedTLS backend. PSA is not tried first, so there is one path and it
    is the tested one.

17. **The default CMake build does not need Python.** The MeshCore tests
    generate their vector headers with it, and at first their
    `CMakeLists.txt` stopped the configure when it was missing. With
    `MESHY_BUILD_MESHCORE=AUTO` that turned a missing Python into a failed
    build for anyone with mbedTLS 3.x or OpenSSL 3 installed, including
    people who only want the Meshtastic-compatible side and had built it
    with CMake before. CI's `mbedtls3` job, a container with no Python in
    it, found this on the first run of the workflow on this work; every
    desktop used during development had Python. Now, under `AUTO`, the
    configure warns, leaves those tests out, and still builds the library
    and its example; under `ON` it stops as before, so the build matrix
    cannot lose its tests quietly. This follows decision 6: `AUTO` means
    the plain build never asks for more than it used to.
    `tests/test_cmake_deps.sh` (`make cmake-deps`) holds the three cases
    on any machine, and the `mbedtls3` job checks the real one.

18. **The first frame on a real network is an ADVERT, sent once, behind a
    gate.** The owner agreed the run on 2026-12-08: one signed ADVERT for
    a chat node named `meshy-test` on the US MeshCore setting at +22 dBm.
    The firmware option for it (`MESHY_DEVICE_ALLOW_NET_ADVERT`) is
    separate from the test transmitter's, sends one frame per boot, wants
    a real clock, and wipes the identity's seed once the frame is signed;
    `tests/device/tools/net_advert.py` checks the built bytes on the
    desktop three independent ways before it lets them go. An ADVERT was
    chosen because it is what a node sends unasked, it needs no key from
    anyone, and a repeater passing it on can be recognised by its
    unchanged payload. Sending anything else there, or this again, is a
    new decision each time.

19. **The receiver watchdog is in the test firmware, not in meshy.** An
    SX1262 in continuous receive on a busy band goes deaf every few
    seconds until reception is restarted through standby
    (`docs/VALIDATION.md`, "The receiver that went deaf"; "a busy band"
    was a guess, corrected in the 2026-12-09 section below). meshy has no
    radio driver, so there is nowhere in the library for the cure to go;
    it is in `tests/device/t3_s3_radio` and described in
    `tests/device/README.md` for anyone writing a driver. The first
    listening results of that day, 4 frames in an hour, were this defect
    and were recorded as a quiet band; the notes now say so.

### What was run

| | Result |
|---|---|
| Ed25519 on both MeshCore backends | RFC 8032's five vectors; 128 OpenSSL-made key pairs and signatures reproduced byte for byte by the mbedTLS build; 255 broken signatures refused by both; 12 of 12 mutations of the glue caught. Matrix 31 / 31 / 20 / 31 / 31 with nothing skipped, 8,142 assertions on each real backend. |
| LilyGO T3-S3 (ESP32-S3, SX1262), first run of either side on that chip | MeshCore side: backend known-answer checks 5 of 5 on the device; 32 frames transmitted off-network and received byte for byte by an SDR, with the decoders agreeing on every one. Meshtastic-compatible side: 34 live frames, device and desktop agree on all of them. Details in [docs/VALIDATION.md](docs/VALIDATION.md). |
| A live MeshCore network, received on the T3-S3 | 217 frames, each a different packet: 216 decode and meshy and the reference parser agree on all of them, one with an undefined header is refused by both. 17 ADVERTs from 14 keys, every signature valid on the desktop, by an independent library, and (9 of them) on the board. Nothing decrypted: no keys. |
| One ADVERT sent on that network | sent once at +22 dBm after three desktop checks; an SDR decoded it off the air byte for byte with a valid signature. Not known to have been received by any device: no repeater was heard passing it on, and the board's receiver was deaf for most of that listen. |
| The Meshtastic-compatible side on OpenSSL 3.5 | 425 of 425 vectors with gcc and clang and under ASan + UBSan; fuzz corpus replay clean; 12 header checks; 13 of 13 mutations of the OpenSSL branches caught; against mbedtls 3.6, 2,859 generated cases and 400 CCM round trips in each direction with no disagreement; CMake build, install and `find_package` consumer with `MESHY_CRYPTO_BACKEND=OPENSSL` |
| `make check` parts for the Meshtastic-compatible side | 425 vectors; 48 header checks on gcc and clang; tamper sweep 0 unchecked expectations; 103 of 103 mutations caught; fuzz corpus replay clean; 85,111 libFuzzer runs over eleven modes, no findings |
| MeshCore matrix | OpenSSL, OpenSSL + ASan + UBSan, no crypto, clang, mbedTLS 3.6: 0 warnings, 0 failures on each |
| ESP-IDF v5.4.1, esp32p4 | the smoke project, the on-device vector runner, the radio listener and the new sniffer all build with no warnings. Nothing was flashed: the board was in use. |
| SDR instrument, no radio | loopback self-test 6 of 6 configurations; its suite 78 passed, 3 skipped; the author's 29 synthetic frames all decode and agree |
| SDR instrument, RTL-SDR, receive only | see [docs/VALIDATION.md](docs/VALIDATION.md) |

### Not done, and why

- **The OpenSSL build of the Meshtastic-compatible side has not run on a
  device or on the air**, and does not need to: devices use mbedtls. It
  has also only been compared with mbedtls 3.6 here; CI compares it with
  2.28.
- **mbedTLS 2.28 for the MeshCore backend.** It uses the PSA API and
  refuses to compile on 2.x.
- **Nothing has been exchanged with a real MeshCore device.** meshy reads
  a live network's frames as the reference parser does (216 of them) and
  verifies the signatures on its ADVERTs, and it has sent one ADVERT
  there. No device is known to have received that, nothing encrypted from
  a real device has been decrypted, for want of keys, and the other
  frames meshy sends have been received only by meshy's own tools.
- **The on-network ADVERT test needs running again**, now that the
  receiver stays awake, to see whether a repeater passes the frame on.
  Each transmission needs the owner's go.
- **The T-Display-P4 firmware has no receiver watchdog.** It uses the same
  radio and should be assumed to go deaf the same way.

## Three sides, after the merges (2026-12-09, after 1.0.1)

A third side came in: Kestrel v1, written by another agent, reviewed here
before it was merged (ten findings, all fixed first) and merged together
with a change to the T3-S3 firmware's radio handling and public-channel
tooling for the MeshCore side. This pass checked the merged tree, ran it
on hardware and tidied what the merges left. **429 of 429 conformance
vectors pass.** What ran and what it showed is in
[docs/VALIDATION.md](docs/VALIDATION.md).

### What the merges left to tidy

- **None of it is on `main`.** The three pull requests were merged into
  the integration branch, `claude/multi-protocol`, which has no pull
  request into `main` yet. `main` is where it was on 2026-12-07.
- **The README rework was stranded.** Its pull request was based on the
  Kestrel branch and was merged into that branch half a minute after the
  Kestrel branch had itself been merged, so it reached nothing. It is
  re-landed here unchanged, and then edited.
- **The firmware gained a compiler warning**, an unused function in its
  receive-only build. ESP-IDF does not make that one an error, so CI
  passed; the device builds had been free of warnings and are again.
- **Documents that did not know of a third side**: this file, the
  roadmap, `CLAUDE.md`, `CONTRIBUTING.md`, the third-party notices, the
  device README, and a build command in the MeshCore status file whose
  test count the Kestrel tests had changed.

### Decisions made in this pass

1. **The Kestrel vector packs are third-party files and are recorded as
   such.** They were in the tree with a README that named their source.
   They now have what vendored code has: the commit they were compared
   with, the SHA-256 of each, a check in `tests/check_third_party.sh`
   that fails on any difference, and an entry in
   `THIRD_PARTY_NOTICES.md` with their licence (Apache-2.0 or MIT). The
   six in the tree are byte for byte the specification repository's. That
   repository has nine; the three not here test parts the Kestrel side
   does not implement, and the documents now say "six of nine" where they
   said "the six".

2. **The Kestrel mutations run.** Eight entries in
   `tests/mutation_check.py` take one security check each out of the
   Kestrel side. Nothing ran them: not `make check`, not CI. `make
   kestrel-check` and the `kestrel` job now do, after the build matrix.
   All eight are caught.

3. **The MeshCore matrix builds without the Kestrel side.** With Kestrel
   built by default, every MeshCore configuration also built it and ran
   its two tests, so the matrix's counts (31, 31, 20, 31, 31) became 33,
   33, 22, 33, 33 and no longer meant what `docs/meshcore/STATUS.md` says
   they mean. The matrix and the MeshCore mutation check pass
   `-DMESHY_BUILD_KESTREL=OFF`; the Kestrel matrix is where that side is
   built every way. The two documented commands say the same.

4. **A rule for Kestrel's sources, and for the next protocol's, in
   `CLAUDE.md`.** Kestrel's specification is public and permissively
   licensed, so there is no wall as there is for Meshtastic and MeshCore;
   what holds is that its packs are kept as received and that code from
   its repository is not retyped into meshy. The paragraph is this pass's
   reading of the situation and is the owner's to confirm. A second
   paragraph says that a further protocol gets its rule before any work
   starts, because Reticulum is planned and the rule of an existing side
   should not be assumed to carry over.

5. **One T3-S3 firmware carries all three sides.** It compiles the
   Kestrel side with Monocypher, runs 18 known-answer checks at start-up,
   and has a Kestrel tuning (key `k`) on which it decodes frames and
   verifies beacons. The expected values are generated from the
   specification's packs when the firmware is built
   (`make_kestrel_kat.py`), as the MeshCore test frames already were;
   none is typed in. It has no code that sends a Kestrel frame. Two of
   the checks say something the packs do not spell out: offered again,
   the first direct message is refused as `UnknownDhGeneration`, because
   a DH step has since retired its generation, and the third as
   `ReplayOrMissingKey`. Both are refusals; the firmware pins which.

6. **The public channel's key comes from the specification author's pack,
   not from a typed constant.** The merged change typed the 16 bytes into
   both device firmwares and `mc-inspect`, with a note that they came
   from MeshCore's user documentation. The same key is the `public`
   fixture channel of the author's synthetic pack, which the T3-S3 build
   already reads. Both firmwares now take it from the pack at build time
   (the sniffer through `make_public_channel.py`, which also hands the
   firmware the hash byte the pack states, to check on the device), and a
   test holds `mc-inspect`'s copy to the pack and fails if one byte of it
   changes. The outside-sources row in `docs/meshcore/CORRECTIONS.md`
   stays, as the record of what was read.

7. **Seven frames of the wrong length are an observation, not a change.**
   Reading the 2026-12-08 capture with that key showed four group
   messages that decrypt and parse as specified, and seven frames (of 198
   that carry ciphertext) whose payload length the specification does not
   allow for their type. They are tabulated in
   `docs/meshcore/CORRECTIONS.md` with what was checked and the question
   for the specification's author, which has not been sent. The decoders
   still refuse them. Guessing at a layout that would read them is what
   the cleanroom rule exists to prevent.

8. **The radio's regulator is left as merged, with a switch to compare.**
   The merged firmware runs the SX1262 from its DC-DC converter, where it
   had run from its LDO. Its first listen showed the receiver going deaf
   more than twice as often as the day before, so the firmware got a key
   (`g`) that switches the regulator while it runs, and the two were
   compared in alternating two-minute segments: over nine pairs, 29.1
   restarts a segment on DC-DC and 25.4 on LDO, with frames received and
   their SNR alike. The regulator is not the cause of the rise, which is
   there on both; the difference against DC-DC is small and inside the
   spread between segments. That does not justify undoing another
   author's choice, whose purpose (the turn-round after a transmission)
   was not tested here. Two cautions are recorded for whoever runs it
   next: the same setting was copied into the T-Display-P4 sniffer, where
   it has never run and where the firmware that has run leaves the
   regulator alone; and the merged "high floor" restart uses a fixed
   -82 dBm, which is 4 dB above this board's floor at 250 kHz and would
   be about 1 dB above it at 500 kHz, so a wider setting or a louder
   band would trip it continually.

9. **The deaf receiver has a cause, and the earlier account of it is
   corrected.** The 2026-12-08 pass found that the T3-S3's SX1262 goes
   deaf in continuous receive, wrote a watchdog, and recorded the cause
   as unknown and the conditions as "a busy band". The rate of deaf
   events turned out to match the rate at which the Kestrel nodes on the
   same bench transmit, so the firmware got a key (`x`) that logs every
   restart with its time and the SDR timed the neighbours: 24 of 25
   Kestrel transmissions, 3.65 MHz from the receiver's channel, and 24
   of 24 transmissions of a Meshtastic relay 2.6 MHz from it and
   arriving at only -33 dBm, were each followed by a deaf event, and the
   floor stays up after the transmission has ended. The device README,
   `CLAUDE.md` and the changelog said "busy band" and now say what was
   measured; the dated entry in the validation record is left as written
   with a pointer forward. Why the chip does not recover is still not
   known, and one board is all that has been tried. It matters beyond the
   test bench: a gateway with a radio for each network has its own
   transmitters closer than these were, which the roadmap now says.

10. **numpy is accepted as a dependency of the SDR test tool.** The
    pull request that brings this work to `main` is the first to show
    `main` the tool's Python dependencies, and a dependency scanner
    listed them: numpy, setuptools, pytest, pynacl and cryptography, with
    no alerts. Four are MIT or Apache-2.0. numpy is BSD-3-Clause and
    bundles small parts under CC0 and Zlib, which the style rule says
    need the owner's explicit yes. The owner gave it on 2026-12-09
    ("numpy is fine"). It covers numpy as a dependency of host-side test
    tooling, where it has been since the MeshCore module came in. It is
    not vendored and nothing of it is in the library, so
    `THIRD_PARTY_NOTICES.md`, which covers what is in the tree, does not
    list it; `tools/meshcore/README.md` records the licences beside the
    install command.

### What was run

| | Result |
|---|---|
| `make check` with clang and mbedTLS 3 as well | exit 0. 429 vectors on mbedtls and on OpenSSL; 66 header checks; tamper sweep 0 unchecked expectations; 103 of 103 mutations and 13 of 13 of the OpenSSL branches caught; fuzz corpus replay clean; third-party files as released; the Python-free CMake build 9 of 9; the two crypto libraries disagreeing on none of 2,859 cases; MeshCore matrix 31, 31, 20, 31, 31 with no warnings and its 29 reproducers; Kestrel matrix seven configurations, then 8 of 8 mutations caught |
| `make meshcore-mutation` with the mbedTLS glue | every rule and crypto-result check removed in turn, and the 12 Ed25519 glue mutations: none survives that is not on the documented list |
| CI's hygiene steps, run here | no upstream identifiers; an SPDX line on every source file; the rename codemod a no-op and its 23 fixture tests passing; 41 cleanroom-hook tests passing; third-party files as released |
| The specification's Kestrel packs against the tree's copies | six of six identical; the other three of the nine are not in the tree |
| A build on OpenSSL alone (all three backend options `OPENSSL`) | no Monocypher compiled, 34 of 34 tests, only libcrypto linked |
| ESP-IDF v5.4.1 | eight builds for esp32p4 and esp32s3, no warnings |
| The SDR tool's suite | 79 passed, 3 skipped; self-test 6 of 6 |
| On the T3-S3 and the RTL-SDR, receive only | Kestrel known answers 18 of 18 on the device; 101 Kestrel beacons from three nearby nodes received and every one verified, with a second receiver agreeing byte for byte; 21 live Meshtastic frames with device and desktop agreeing; 12 MeshCore ADVERTs verified on the board; the regulator compared over nine pairs of segments; the receiver's deaf events timed against its neighbours' transmissions in three runs. [docs/VALIDATION.md](docs/VALIDATION.md). |

### Not done, and why

- **Nothing was transmitted.** Each transmission needs the owner's go, and
  none was asked for in this pass. The Kestrel side has therefore been
  shown to read real beacons and has sent nothing; the on-network ADVERT
  of 2026-12-08 has not been repeated.
- **What the three Kestrel nodes run is not known here.** The claim that
  can be made from receiving them depends on it; see the validation
  entry.
- **The T-Display-P4 was not used.** Its sniffer builds. The additions it
  received in the merge (watchdog, ADVERT and public-channel checks, the
  DC-DC setting) have never run on that board, and the firmware that has
  run there leaves the regulator alone.
- **PAIR-ENC and ANON-ENC against a real device**: no keys.
- **The questions for the MeshCore specification's author are unsent**:
  Round 5, the frame with header byte 0xF8, and now the seven frames of
  the wrong length. They go through the owner.
- **The Kestrel side has no documents of its own**, no mutation for the
  rule that a failed send leaves a session unchanged, and no fuzzing of
  its beacon, session or group paths. These are in the roadmap.

## Bench session (2026-12-19, after 1.0.1)

The header CRC read and the conversation firmware ran on a T3-S3 for the
first time, with an RTL-SDR as the second receiver. The results are in
[docs/VALIDATION.md](docs/VALIDATION.md#bench-session-2026-12-19). The
library did not change. No stock MeshCore device was on the bench, so the
exchange with one is still to do.

### Decisions made in this pass

1. **The T3-S3 firmware has a second Kestrel tuning, key `K`, receive
   only.** The Kestrel nodes on the bench send on the US profile the RFCs
   now give for use over the air (917.250 MHz, 500 kHz, SF9, preamble 16),
   not on the profile in the Kestrel side's `radio.h` (906.875 MHz,
   250 kHz, preamble 8), which the RFCs now call a bench profile. The
   firmware's table is test code, so it got the tuning. `radio.h` is
   public API and was left alone: whether its constants follow the
   specification is the owner's decision.
2. **Decision 10 of the pass below said nobody had given us a CRC rule for
   Kestrel. That was half right.** RFC-0002 section 1.1 has a Kestrel
   frame sent with the CRC on, and `kLoRaCrcEnabled` already said so. What
   it does not give is what a receiver does with a frame that arrives
   without one. The firmware's behaviour on the Kestrel tunings is
   unchanged (hand on, and mark); the comment in `rx_header_crc.h` and the
   README now say which half is known. Refusing there too would be a
   change to make with the owner.
3. **The addressed frames of the conversation build were sent with no
   device to receive them.** The stock devices were not on the bench. The
   SDR tool holds the pack's test keys, so it can open what the node
   sends to `alice` and `relay` and compare it with the reference parser.
   That checks what the node builds, on the air; it checks nothing the
   node does on receiving.
4. **A transmit run now checks its listener first.** The first pack run
   went out with the SDR tool not running. The runs after it keyed the
   board only once the listener was seen running and recording. That
   check was made by hand; neither `capture.py` nor `converse.py` makes
   it.

5. **The T3-S3 firmware drives the board's display.** The owner asked for
   it from the bench the same evening: a board running the test firmware
   had a dark screen, and was taken for a dead one. It now shows the
   build, the tuning and moving counts, and a build that can transmit has
   its first line on a lit bar. Choices made: the font is drawn for the
   purpose, three dots by five and shown double, so that no font file
   with a licence of its own comes into the tree; the display's commands
   are from its controller's data sheet and its wiring from the board
   maker's hardware page, both named in `status_screen.h`; the receive
   loop sends at most one changed page of the display each time round,
   so the radio waits about 4 ms at most on its account; and key `o`
   turns the display off, because a lit panel and its bus beside a
   receiver are a thing a test may want to rule out. Whether the display
   costs the receiver anything was not measured. The panel's size (128
   by 64) and which way up it sits are not on the maker's page; key `f`
   turns the picture if it is the wrong way.

### Not done, and why

- Whether the display costs the receiver anything. That it reads well and
  sits the right way up was reported from a bench photograph the same
  evening (`docs/VALIDATION.md`), so keys `f` and `d` were not needed.
- Everything that needs a stock MeshCore device, because none was there.
- A frame that declares no CRC on a board, because nothing on the bench
  sends one. The refusal is covered by the desktop test only.

## Where a MeshCore text ends, and specification v1.2.1 (2026-12-18, after 1.0.1)

The questions from the first round went to the specification's author and
came back answered the same day, in three sets, and with them version 1.2
of the specification, a new vector pack and reference, and then an errata,
v1.2.1. All of it is in `docs/meshcore/CORRECTIONS.md` under "Rounds 6 and
7", "Specification v1.2 and its pack" and "The v1.2.1 errata". One ruling
is implemented; the v1.2.1 pack is in the tree; the rest is recorded as
not landed.

### What changed

A MeshCore text now ends at the first zero byte or at the end of the
plaintext, and the encoder writes no zero byte after it for attempt 0 to
3. `decode_txt_msg_plaintext` used to refuse a plaintext with no zero
byte; `encode_txt_msg_plaintext` used to write one always. On the air one
case differs: a text that fills its last block goes out in that block, 16
bytes shorter than before, as stock devices send it.

The author's synthetic pack, reference and validator replace the v1.0
ones in `tests/meshcore/vectors/`, as received: v1.2 first, and within the
hour its errata, v1.2.1, twice reissued. The tests read 45 packet vectors where they read
29.

429 of 429 vectors on the Meshtastic-compatible side, which is untouched.

### Decisions made in this pass

1. **The go-ahead for the text change was the owner's "continue".** It had
   been put to the owner twice as a question, with the author's statement
   that it is safe to make now. It changes bytes on the air in the one
   case above.
2. **The change was made from the ruling, hours before the author's
   vectors for it existed.** Expected values came from our cross-check
   pack, which took the old reference's plaintext and removed the zero
   byte. When the v1.2 pack arrived, the library matched every one of its
   12 text vectors byte for byte before any test was touched, and the new
   reference built exactly our derived plaintexts. The derivation was then
   removed: the text vectors are the reference's own bytes again.
3. **A rule of ours stayed in the cross-check pack for two vectors, for
   about an hour.** The v1.2 reference still wrote a zero byte after a
   channel text, against section 11.8 of v1.2 and against what stock
   devices send, and the author's pack had no channel text that fills its
   block to show it. Ours had two, built without the byte. Reported to the
   author, who fixed the reference and added exactly those two shapes to
   the pack; ours were then removed, and nothing in the cross-check pack
   is derived by a rule of ours.
4. **The old form of a text is still tested although no pack has it.**
   The v1.0 pack's frames carried the zero byte; v1.2's do not. A receiver
   must read both, so the test builds the old form from every pack vector
   by adding the byte.
5. **New vectors for things the library does not do are checked as far as
   it goes, and the test output names the rest.** The 6-byte ACK is read
   and not built. The anonymous sub-type requests are opened and their
   layout checked on the bytes; there is no decoder, and what the login
   decoder makes of one today is pinned. Text type 3 passes through the
   codec by number. Each of those, and the single dedup ring, alters what
   this side sends or accepts or its API, and waits for its own yes.
6. **The device tests' node keeps a form v1.2 rules out, for now.** It
   still takes a direct frame whose last hop is its own hash. The pack no
   longer has such a frame, so its test builds one and says the behaviour
   is pinned, not endorsed. Changing the node changes what the
   conversation firmware accepts, which is the owner's call.
7. **The seven odd-length frames of 2026-12-08 are damaged copies of
   ordinary frames.** Comparing each with its neighbours showed it; the
   record of 2026-12-09 looked at each alone and drew a question from
   them that the bytes answer. The correction is appended to that record
   and the old text is left as it was written.
8. **A file from the author was not taken.** The owner's file-checking
   desk found two function names from the MeshCore source in the author's
   answers to our third note. The file was not fetched; the owner has
   asked for a copy without them. The two names, seen in the desk's
   message, are recorded in the outside-sources table as seen and unused.
9. **The mutation check now runs the text tests.** Seven entries on where
   a text ends would otherwise have had nothing to catch them.
10. **The receive firmware refuses a MeshCore frame whose LoRa header
    declared no CRC, and only records one on the other protocols'
    settings.** The refusal is the author's ruling R8.5a about stock nodes.
    For Meshtastic and Kestrel nobody has given us such a rule, so there
    the frame is handed on as before with a line saying what it was. The
    register that holds the header's CRC setting (0x076B, bit 4) is not in
    the SX1262 data sheet; its address and bit come from the radio vendor's
    own driver, read for those two facts and nothing else. Because no
    board has shown it yet, the refusal has a key that turns it off without
    a reflash. This changes nothing that is sent.

### Not done

- The 6-byte ACK on send, a decoder for the anonymous sub-types, text
  type 3 by name, the test node's direct form, and the single dedup ring.
- `decode_ack_lenient` reports the fifth byte of a 6-byte ACK as a
  keep-alive count; by v1.2 that byte is reserved and means nothing.
- The ring key of an ACK inside a MULTIPART (v1.2.1 section 7.2) is not
  computed by the library; the tests check the pack's values against the
  formula by hand.
- v1.2.1 has a receiver drop a channel text whose type is not 0. The codec
  reads any type.
- A relay built on the library forwards a frame whose path length does not
  line up with its length; the author says a relay may refuse it. And a
  caller must not hand the library a frame whose LoRa header declared no
  CRC, which stock nodes drop.
- The transmit test for the dedup ring: three made-up flood ACK frames
  past a stock repeater. It needs a radio that can send raw frames and the
  owner's yes for the test.
- The receive firmware now reads whether a frame's LoRa header declared a
  CRC, and on a MeshCore setting refuses a frame that did not (see the
  decision below). It has been compiled and tested on the desktop, and has
  not run on a board.
- `mc-inspect` still shows an anonymous sub-type request as a login.

## The MeshCore side against stock devices, first round (2026-12-16, after 1.0.1)

A helper ran Part 1 of
[docs/meshcore/DEVICE-VALIDATION.md](docs/meshcore/DEVICE-VALIDATION.md)
on their own bench and sent back the capture. It was reviewed, then read
here with the test keys. The result is in
[docs/VALIDATION.md](docs/VALIDATION.md), "Stock MeshCore devices on a
bench": 167 of 167 frames decode, all 110 that carry ciphertext open, 33 of
33 ACK checksums are the ones meshy computes, and the 17 frames a stock
repeater re-sent are what the library's forwarding functions produce, byte
for byte. The library did not change. 429 of 429 vectors.

### Decisions made in this pass

1. **The decoder still refuses a text with no terminator.** (Until
   2026-12-18: see "Where a MeshCore text ends" below.) The devices
   send one whenever header and text fill the last block, and show and
   acknowledge one when they receive it; the specification author's
   reference reads one too. The specification's text says the terminator
   is required. A change to what this side accepts needs the specification
   behind it, so this goes to its author first, with the evidence, and the
   consequence is written down where a reader will find it: a node built
   on the library cannot read or acknowledge one text length in sixteen.
2. **`mc-inspect` tries the sender's side.** A tool change, not a library
   one. Eight frames sent by a test identity to a device whose seed nobody
   held were reported as not decryptable when the sender's seed was in the
   keys file. The pack's own frames now test this, one identity at a time.
3. **The capture, its keys and the notes stay outside the repository**, and
   the record holds counts. The frames are a helper's own test traffic
   under published test keys and could be made into vectors; that is the
   owner's decision and has not been asked.
4. **What a console decoded is not evidence we may use.** The notes that
   came with the capture held a console tool's decoded dumps of three
   answers. They are recorded as seen and unused in the outside-sources
   table, and the request to helpers now rules them out by name.
5. **`[agree]` is described as what it is.** The report that came with the
   capture read 167 agreements as agreement on the decrypted contents. The
   cross-check compares the envelope and the packet hash; the reference is
   given no keys. The tool's README now says so. Comparing decrypted texts
   with the reference as well would have shown the eight texts with no
   terminator as the disagreement they are, and is not done yet.

### What was run

The six capture files through `meshy-meshcore-sdr decode-hex` with
`mc-inspect` at `e9d7ab8` and again with the sender's-side change; the ACK
checksums recomputed in a separate script; a program that plays each run to
`tests/device/common/mc_test_node.h` as `bob`, `alice`, `carl` and `relay`;
a program that applies the library's forwarding functions to each frame
the repeater re-sent. The tool's own tests, with one added.

### Not done, and why

- **No question has gone to the specification's author.** They go through
  the owner.
- **`mc-inspect` still shows an anonymous request that is not a login as a
  login.** What else an anonymous request can be is one of the questions.
- **The cross-check does not compare decrypted texts.** See decision 5.
- **Nothing ran on a board of ours.**

## Towards testing the MeshCore side against real devices (2026-12-15, after 1.0.1)

The MeshCore side's own bar for its 1.0.0 is an exchange with real
devices, and what has been confirmed on hardware so far is the receive
direction only. This pass wrote down what is still needed, for someone
with stock devices to help with
([docs/meshcore/DEVICE-VALIDATION.md](docs/meshcore/DEVICE-VALIDATION.md)),
and wrote the one piece that was ours and missing: firmware that can hold
a conversation. The library did not change. 429 of 429 vectors.

### Decisions made in this pass

1. **The node that converses is test code, not API.** A MeshCore node
   layer is on the roadmap and its shape is the owner's to decide, so
   none was added to `include/`. What the firmware needs is in
   `tests/device/common/mc_test_node.h`: contacts, one channel, the
   replies a node owes, and nothing that retries by itself. Every piece
   of node behaviour in it cites the specification section or the
   author's ruling it comes from.

2. **The same code runs on the desktop first.** The board is not always
   to hand, and firmware nobody has run is a poor thing to hand a helper.
   `make device-node` (part of `make check`, and a CI step) runs the node
   against the specification author's synthetic pack: 168 checks, with
   every expected value read from the pack. Frames from the pack go in;
   the ADVERT, the direct messages, the channel message, the logins and
   the PATH return that the node builds are the pack's byte for byte; and
   two nodes hold a conversation through a relay played by the library's
   own forwarding functions. It passes on OpenSSL and on mbedTLS with
   Monocypher, which is the board's backend, and under ASan and UBSan.

3. **The conversation is a separate build, on the test tuning only.**
   `MESHY_DEVICE_ALLOW_CONVERSE` is a third flag beside the test
   transmitter's and the one-ADVERT build's. Every frame it sends goes
   through the test transmitter's routine, which refuses anywhere but the
   off-network tuning and sends at the radio's lowest power. The only
   frame sent unasked is the acknowledgement of a message addressed to
   the node. The receive-only build still contains no transmit code,
   which was checked in the built images.

4. **The node is `carl`.** It needs an identity that survives a reboot
   and that a helper can be told beforehand. The specification author's
   pack has a third published test identity that the firmware's fixed
   frames do not use, and the build already reads the pack, so no key is
   typed into the firmware and none is new to the repository.

5. **Flood by default, and both acknowledgements available.** A message
   that came by flood is answered with a PATH return carrying the ACK,
   which is what the specification and a ruling describe; a plain ACK is
   the other form the specification allows, and a console option selects
   it. Frames of ours go by flood unless told otherwise, because of the
   next point.

6. **A question the specification does not settle is left to the
   operator, and asked.** Section 8.2 reads as a direct path of relays
   only; the author's two direct vectors end with the destination's own
   hash. The node takes both on receive and offers each on send as an
   explicit option. The question is in `docs/meshcore/CORRECTIONS.md`
   with one more from the air, a group text that fills its blocks with no
   terminator, which the decoder refuses. Both are unsent. The second
   reading of section 8.2 also bears on the library: `pipeline.h`'s
   receive sequence forwards a direct frame whose one remaining hop is
   this node and does not deliver it. That is recorded with the question
   and not changed.

### What was run

| | Result |
|---|---|
| `make device-node` | 168 passed with gcc and with clang, under `-Werror`, and under ASan + UBSan; the same on the mbedTLS backend with Monocypher |
| ESP-IDF v5.4.1, esp32s3 | the T3-S3 firmware four ways: receive-only, test transmitter, one ADVERT, conversation. No warnings. The receive-only image has no transmit routine; the conversation image has neither the fixed test frames nor the ADVERT routine |
| `tests/device/tools/converse.py` | against a stand-in for the board on a pseudo-terminal: sets the clock, passes commands and keys, and sends nothing to firmware that is not the conversation build |

### Not done, and why

- **The conversation build has not run on a board.** The T3-S3 was in
  other use. Its first run is on our own bench, with the owner's
  agreement to transmit, before anyone else is asked to use it.
- **Nothing was transmitted.**
- **The command console is tested only by reading it.** The node under it
  is tested; the lines that parse a command and print an event are not
  exercised by anything until the firmware runs.

## Version labels in the docs (2026-12-01)

The docs written during the audit and validation passes called those
changes "1.1". No such version exists: `VERSION` is 1.0.1, the changes are
under "Unreleased" in the changelog, and `v1.0.1` is the only tag. The docs
and the header comments now say "after 1.0.1" or "on `main`", which is true
today and stays true whatever number the release that carries them gets.

`docs/MIGRATION.md` was reorganized into three parts at the same time: the
rename from the pre-release name and repository, 1.0.0 to 1.0.1, and 1.0.1
to the current `main`. The first two were missing or scattered; the third
is the old guide under an accurate heading. `/release` gained a step that
puts the version number into the places that say "not in a tagged release
yet".
