# Cleanroom audit trail — specification corrections

This document preserves the question→correction mapping for the protocol
specification that meshy-meshcore implements. Every byte-level rule below
was confirmed (or corrected) by the spec author during cleanroom Q&A. If a
future reviewer asks "where did this fact come from?", these are the
references.

The authoritative spec is `meshcore_protocol_spec_v1.1.md` (in the
project's documentation set, not vendored in-source). The corrections
below are already rolled into v1.1; this document records the provenance.

## Round 1 (12 questions, 4 substantive corrections)

| Spec section | Q&A id | Correction |
|---|---|---|
| §11.11 | R1.B1 | PATH dummy `extra_type` byte is **`0xFF`**, not `0x00`. Followed by 4 random bytes for packet-hash perturbation. On receive, `extra_type` is masked with `0x0F` before dispatch. v1.0 had `0x00` — would have caused silent interop failure. |
| §11.11 | R1.B2 | `extra_type` upper nibble is unconditionally masked off on receive; do not validate it. Send-side dummy emits `0xFF` (both nibbles). |
| §11.12 | R1.C1 | TRACE's `path_length` byte is a **raw uint8 cursor** (hops processed so far), NOT the bit-packed `(size_code << 6) \| hop_count` form used elsewhere. Hash size lives separately, in bits 0–1 of the `flags` byte at payload offset 8 (where `1 << code` gives 1/2/4 bytes — irregular vs §6.4 which uses 1/2/3). |
| §11.12 | R1.C2 | TRACE SNR log lives in the **path field** of the on-air frame, not at the end of the payload. Forward path lives in payload (after 9-byte tag/auth/flags prefix), fixed at composition, never mutated. Each hop appends one signed byte (`SNR × 4`, int8) to the path field and increments `path_length` by 1. **The on-air frame grows by exactly 1 byte per hop.** v1.0 had this materially wrong. |
| §11.12 | R1.C3 | TRACE is **one-way at the protocol layer**. End-of-trace destination delivers to application via callback; no automatic reply. `snr_log_length` (in bytes) equals number of hops processed, equals the path_length byte. |
| §11.14 | R1.D1 | DISCOVER_REQ `since` field detection is **length-based** (6 vs 10 byte payload). Bit 1 of the flags low-nibble is **not** `has_since`. |
| §18 step 5 | R1.E1 | ACK direct early-delivery is **NOT dedup-gated**. The CRC dedup table governs only forwarding. Application-layer ACK handlers may receive the same CRC multiple times and MUST be idempotent. v1.0 implied dedup-then-deliver — wrong direction. |
| §18 step 8 | R1.E2 | Step 8 is **flood-only**. Direct-routed packets handle their forwarding in step 5 and skip step 8. |

### Round 1 confirmations (no spec change, but pinned in implementation)

| Topic | Q&A id | Confirmation |
|---|---|---|
| RESPONSE plaintext recovery | R1.A1 | Receiver delivers full zero-padded buffer + padded length; no zero-stripping. |
| §3 padding | R1.A2 | NO extra block when plaintext is already a multiple of 16 bytes. Critical trap: PKCS#7-style "always pad" diverges. |
| MAC scope | R1.A3 | HMAC over **ciphertext only** across PAIR-ENC, CHAN-ENC, ANON-ENC. No AAD anywhere. Single primitive covers all three. |
| §24 inferred constants | R1.F1 | LoRa sync word, SNR thresholds, score-delay formula, retransmit-delay formula, dedup table sizes, preamble length, CRC mode all confirmed. |

## Round 2 (7 questions)

| Spec section | Q&A id | Correction or addition |
|---|---|---|
| §11.10 | R2.1b | ANON_REQ `sender_pubkey` is the sender's **long-term** Ed25519 pubkey. v1.0's "(ephemeral or long-term)" was wrong. ANON_REQ does not provide privacy-sense anonymity — long-term identity is broadcast. Adds a privacy note. |
| §11.7 | R2.2a | Strict per-pubkey monotonicity replay guard: `new_ts > stored_ts` required to accept. Equal-or-less is dropped. No clamp, no future-window check. |
| §11.7 | R2.2c | Default re-advert intervals: ~2 min for repeater zero-hop adverts, ~12 hr for flood adverts; configurable. Companion/chat firmware: typically manual-only, no fixed default. |
| §11.1 | R2.3 | "Typically just `self.pubkey[0]`" wording dropped — single-identity-per-node is universal. |
| §12.2 | R2.4 | Channel-collision receive cap: iterate **insertion order**, test up to **4 candidates** per incoming CHAN-ENC frame, accept first MAC-verifying match. |
| §21 | R2.4c | `MAX_GROUP_CHANNELS` typical value: **40** (in modern builds), not 16 as v1.0 said. |
| §17.6 (new) | R2.1a | New section on RNG quality split. Reference firmware uses two RNG implementations: high-entropy (radio-noise XOR platform-PRNG) for keygen; fast LCG (single-seed-at-boot) for jitter, dedup-perturbation, dispatcher priority calls. |
| §17.6 / §11.11 / §11.12 / §11.14 | R2.1b | Three on-the-wire RNG-output positions need ground-truth annotation in test vectors for byte-exact reproduction: PATH dummy `random4`, TRACE `tag`, DISCOVER_REQ `tag`. Everything else is deterministic given non-RNG inputs. Notably: TXT_MSG ciphertext is fully deterministic given (timestamp, attempt, text, shared_secret); ADVERT signature is fully deterministic (Ed25519 by RFC 8032 is deterministic). |

### Round 2 confirmations (implementation pinning)

| Topic | Q&A id | Confirmation |
|---|---|---|
| TXT_MSG `attempt_number` extension | R2.5a | `≥4` encoded via `null + attempt_byte` trailer is used in practice by mobile-app retry logic. Send-side support required for full interop. Cap on send: 1 byte (0–255). |
| ACK CRC invariance | R2.5b | ACK CRC is invariant across attempts of the same logical message: same `(timestamp, text, sender_pubkey)` → same CRC. Application-layer dedup keys on `(timestamp, sender, text)`, not on packet hash. |
| TRACE `auth_code` | R2.6 | Fully opaque to the protocol layer. No relay validation. Pure pass-through `uint32`. |
| Test-vector framing | R2.7a | `raw_frame_hex` in test vectors is on-air bytes only. KISS framing already stripped on host side. |
| SNR/RSSI semantics | R2.7b | Per-frame, radio-reported, real values from the receiving radio's per-packet metadata. |

## Round 3 (12 questions, 0 substantive corrections, 2 spec clarifications scheduled for v1.2)

Agent A's Round-3 answers confirmed every prior implementation choice and
identified zero spec errors. Two minor clarifications will roll into spec
v1.2:

| Spec section | Q&A id | Clarification |
|---|---|---|
| §11.12 | R3.Q2 | "Receivers MUST silently drop TRACE packets with non-direct route_type." Reference firmware bails at dispatch with a debug log; the codec layer now flags this at validation time via `is_flood_trace_drop()` (in `pipeline.h`) for caller convenience. Behavior was already interop-safe; the new helper just makes it cheaper to detect. |
| §14 | R3.Q6 | Explicit byte layout for the 9-byte KEEP_ALIVE inner REQ plaintext: `timestamp(4 LE) \|\| req_type=0x02 \|\| sync_since(4 LE)`. The expected ACK CRC is `SHA-256(plaintext_9 \|\| sender_pubkey_32)[0..4]`. The 9-byte plaintext encrypts to a single 16-byte AES-128-ECB block (one full block + 7 bytes of zero padding). Two test vectors attached to Round 3 (`meshcore_lite_keepalive_vectors.json`); both validate byte-exact. |

### Round 3 confirmations (no spec change, behavior matches reference)

| Topic | Q&A id | Confirmation |
|---|---|---|
| §18 step 5 ACK early-delivery | R3.Q1 | Application handler is invoked **unconditionally** on every direct-routed ACK reception. Dedup gates only forwarding, not delivery. App-layer ACK handlers MUST be idempotent on CRC. |
| §11.7 strict monotonicity | R3.Q3 | No future-window check, no `now`-clamp, no sanity bound. Strict-greater-than against the per-pubkey stored value is the entire defense. Rationale: receiver clocks in the field can be wildly skewed; future-window checks create worse false-positive drops than they prevent replay-acceptance. Optional integrator-supplied callback (`acceptAdvertTimestamp(now, advert_ts)`) is the suggested escape hatch for stricter-policy deployments; the codec layer ships the no-bound default. |
| §11.11 oversize PATH plaintext on receive | R3.Q4 | Recommended behavior: parse leniently (process what fits within 169 bytes, ignore tail), log at debug level. Don't drop the frame. Reference firmware does no length validation on PATH plaintext receive; centralizing the cap in the codec is fine but should not be more aggressive than the reference. v1.2 will add a "lenient-parse" note. |
| §6.1 sentinel `0xFF` | R3.Q5 | `0xFF` cannot legitimately appear as a wire-side header byte. It's set only by `markDoNotRetransmit()` as an in-memory marker on the local Packet object after decode, never in serialized output. The codec's `decode_frame` rejection via the unsupported-version branch (since `0xFF` decomposes to `version=3, payload_type=0xF, route_type=3`, and `version=3` is reserved) is interop-safe. Treat the rule as load-bearing. |
| §11.3.1 REQ sub-types | R3.Q7 | Treat as application-layer concerns. KEEP_ALIVE is the only REQ sub-type with a load-bearing protocol-level ACK formula and is therefore the only one with a codec-layer helper. The others (GET_STATUS, regions, owner-info, clock-and-status) layer above the codec via `pair_enc_encrypt` / `pair_enc_decrypt` plus caller-supplied plaintext schemas. |
| §12.2 channel-collision 4-cap | R3.Q9 | SHOULD, not MUST. The cap of 4 is a static buffer size in the reference receive path, not a wire-format constant. Future node-layer should default to 4 for behavioral parity, with a configurable knob raise-able by the integrator. |
| §15 Companion-role local processing | R3.Q10 | Companions still receive, decrypt, and locally process all packets addressed to them (TXT_MSG, ACK, ADVERT, DISCOVER). They simply don't forward other people's flood packets or retransmit on direct-route paths. The codec's separation of `should_forward_flood` from local delivery matches this exactly. |
| §22 Companion BLE/Serial/TCP | R3.Q11 | Out of scope for the codec layer. Lives in a separate `docs/companion_protocol.md` covering Nordic UART BLE, USB-CDC, and TCP framings — orthogonal to on-air bytes. A companion-protocol library would build on top of `meshy-meshcore`; no codec-side hooks. |

### Round 3 deliverables landed in the codec

- `compute_ack_crc_keepalive()`, `KeepAliveReqPlaintext`, `encode_keepalive_req_plaintext()`, `decode_keepalive_req_plaintext()` in `payload_txt_msg.h` (R3.Q6).
- `is_flood_trace_drop()` in `pipeline.h` (R3.Q2).
- `tests/test_payload_keepalive.cpp` driving both vectors from `meshcore_lite_keepalive_vectors.json`. Both `expected_ack_crc_hex` values (`2613e8fa`, `ffd18f1f`) match byte-for-byte; vector 1's full PAIR-ENC envelope (mac `9acd`, ct `0f8df628…419e`) matches end-to-end against the pinned alice→bob shared secret.
- `tests/test_routing.cpp` extended with flood-TRACE drop coverage (route_type 0/1 → drop; route_type 2/3 → keep; non-TRACE flood → keep).

Real-radio capture cross-validation (R3.Q8) is pending hardware setup; the
synthetic + KEEP_ALIVE corpus is the strongest available proxy in the
meantime.

## Round 4 (9 questions, 1 substantive correction, 4 forward-looking design)

Round 4 surfaced a real spec gap that Round 3 had missed.

### Round 4 spec correction (will land in v1.2 §11.6)

| Spec section | Q&A id | Correction |
|---|---|---|
| §11.6 | R4.Q3 | The ACK payload field is **4 OR 5 bytes**, not strictly 4. The 4-byte form (`ack_crc(4)`) is used by repeaters, sensors, and standard text-message ACKs. The 5-byte form (`ack_crc(4) \|\| unsynced_count(1)`) is emitted by room-servers in response to KEEP_ALIVE requests, where `unsynced_count` is the room-server's count of pending messages for the requesting client (uint8 saturating at 0xFF). Receivers distinguish by `payload_len`, not by any type tag. The dedup key is the first 4 bytes (the CRC) regardless of form. Spec v1.2 will add: "Receivers MUST accept ACK payloads of 4 or 5 bytes; bytes past `payload_len = 5` are ignored." |

### Round 4 confirmations (no spec change)

| Topic | Q&A id | Confirmation |
|---|---|---|
| ADVERT timestamp callback signature | R4.Q1 | `bool acceptAdvertTimestamp(pubkey[32], now, advert_ts, last_seen_ts)`. Callback fires AFTER strict-greater monotonicity check; nullptr-default means no policy filter. To live in the future node layer, not the codec. |
| PATH plaintext lenient-parse semantics | R4.Q2 | Encoder strict (rejects > 169 bytes with `Status::PayloadTooLong`), decoder lenient (parses what fits, treats any tail as `extra_data`). Optional `oversize` flag in the decoded struct is polish; reference firmware doesn't expose one and the codec doesn't need to either. |
| Contact-table identity model | R4.Q4 | Mirror reference's `ContactInfo`: pubkey + cached out_path (with 0xFF sentinel for "unknown") + last_advert_timestamp + verbatim app_data + parsed-name cache + bookkeeping. Node-layer concern, not codec. |
| Direct-route fallback to flood | R4.Q5 | Reference does **not** auto-fallback. Application layer decides retry policy. Surface timeout via callback; do not auto-retry inside the node layer. |
| Multipart ACK transmit policy | R4.Q6 | Default count = 0 (no multipart ACKs). Opt-in via integrator setting `extra_count` > 0; spacing fixed at 300ms; unconditional once enabled. |
| ADVERT scheduling cadence | R4.Q7 | Per-role dual-timer: zero-hop interval (default 2 min for repeater) + flood interval (default 12 hr). Chat clients default to manual-only (no periodic). All configurable; node-layer concern. |
| ESP-IDF Ed25519 path | R4.Q8 | **Reference firmware does not use mbedTLS PSA.** It uses rweather/Crypto (BSD-permissive, public-domain Arduino library) on every platform. Recommended approach: vendor a small Ed25519 implementation (rweather/Crypto subset or ed25519-donna, ~5-8 KB flash) inside meshy-meshcore as the embedded path. Symmetric primitives (SHA, HMAC, AES) keep going through PSA. |
| ESP-IDF RNG mapping | R4.Q9 | Both surfaces map to `esp_fill_random()`. Reference's two-surface RNG only diverges when running on LoRa-radio platforms that can sample radio noise. ESP-IDF v5.4.1 on ESP32-P4 has trivially fast hardware TRNG; no need to optimize. |

### Round 4 deliverables landed in the codec

- `payload_ack.h`: extended with `AckDecoded` struct, `decode_ack_lenient()` (4 or 5 bytes accepted), `build_ack_payload()` (4-byte standard), `build_keepalive_ack_payload()` (5-byte room-server). Pre-existing `Ack` / `decode_ack` / `encode_ack` 4-byte API kept intact for the multipart and TXT_MSG tests that consume the strict form.
- `tests/vectors/meshcore_lite_keepalive_vectors.json` upgraded from v1.0 → v1.1, now includes 3 new 5-byte vectors (unsynced=7, unsynced=0, unsynced=255) plus a full on-air 5-byte ACK frame (`0e0268e72613e8fa07`) with pinned packet hash `ea74398f4448389e`.
- `tests/test_payload_keepalive.cpp` extended from 35 → 88 assertions: 4-byte vs 5-byte length-aware decode, both builders, malformed-length rejection, buffer-too-small cases, and a full envelope-level decode + re-encode + packet-hash check on the on-air 5-byte ACK frame.

### Round 4 deliverables NOT landed (intentional)

- ADVERT-timestamp callback infrastructure (R4.Q1) — node-layer concern; codec stays nullptr-default.
- `oversize` flag on PathDecoded (R4.Q2) — optional polish; reference firmware doesn't expose one; deferred unless an integrator asks.
- All contact-table, retry-policy, multipart-ACK-cadence, ADVERT-scheduling design (R4.Q4–Q7) — entirely future node-layer work, no codec impact.
- Vendored Ed25519 fallback (R4.Q8) — will be added when ESP-IDF hardware verification begins; doesn't affect desktop OpenSSL/mbedTLS test suite.

### Round 4 spec v1.2 polish queue (Agent A's items)

1. §11.6 — acknowledge 5-byte ACK form for room-server KEEP_ALIVE responses (R4.Q3, the substantive correction).
2. §17.5 — clarify multipart ACKs are opt-in, default count = 0, fixed 300ms spacing (R4.Q6).
3. §13 — non-normative subsection on typical role-based ADVERT intervals (R4.Q7).

(These accumulate alongside the carryovers from Round 3: §11.12 explicit-drop sentence, §14 KEEP_ALIVE byte layout, §11.11 lenient-parse note, §7 cross-reference tidy.)
