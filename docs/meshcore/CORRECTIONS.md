# Cleanroom audit trail — specification corrections

This document records where each protocol fact in the meshy MeshCore
module came from. Every byte-level rule below was confirmed or corrected
by the specification's author in written Q&A. If a reviewer asks "how do
you know that?", the answer is a section number or a ruling id here.

The specification is `meshcore_protocol_spec_v1.1.md`. It is not shipped
in this repository. The corrections from Rounds 1 and 2 are already part
of v1.1; later rulings are queued for v1.2.

**Parties.** "Agent A" is the specification's author. "Agent B" is the
implementation side. Agent B has read only Agent A's documents: the
specification, the answers to Rounds 1 to 4, the r4 code review, the
Python reference and validators, and the JSON vector packs.

**Note on names.** The library was developed as `meshcore-lite` and is
now meshy's MeshCore module. The vector packs keep their original file
names (`meshcore_lite_*_vectors.json`), because the Q&A record refers to
them by those names.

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
- `tests/meshcore/test_payload_keepalive.cpp` driving both vectors from `meshcore_lite_keepalive_vectors.json`. Both `expected_ack_crc_hex` values (`2613e8fa`, `ffd18f1f`) match byte-for-byte; vector 1's full PAIR-ENC envelope (mac `9acd`, ct `0f8df628…419e`) matches end-to-end against the pinned alice→bob shared secret.
- `tests/meshcore/test_routing.cpp` extended with flood-TRACE drop coverage (route_type 0/1 → drop; route_type 2/3 → keep; non-TRACE flood → keep).

Real-radio capture cross-validation (R3.Q8) has not happened yet. It is
the purpose of the 0.9.0 pre-release.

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

- `payload_ack.h`: `AckDecoded`, `decode_ack_lenient()`, `build_ack_payload()` (4-byte standard), `build_keepalive_ack_payload()` (5-byte room-server). The strict 4-byte `Ack` / `decode_ack` / `encode_ack` remain. (`decode_ack_lenient` was first written to accept exactly 4 or 5 bytes; see the post-Round-4 section for the change to "4 or more".)
- `tests/meshcore/vectors/meshcore_lite_keepalive_vectors.json` upgraded from v1.0 to v1.1: three 5-byte vectors (unsynced = 7, 0, 255) and a full on-air 5-byte ACK frame (`0e0268e72613e8fa07`) with packet hash `ea74398f4448389e`.
- `tests/meshcore/test_payload_keepalive.cpp` covers every field of all five vectors.

### Round 4 deliverables NOT landed (intentional)

- ADVERT-timestamp callback infrastructure (R4.Q1) — node-layer concern; codec stays nullptr-default.
- `oversize` flag on PathDecoded (R4.Q2) — optional polish; reference firmware doesn't expose one; deferred unless an integrator asks.
- All contact-table, retry-policy, multipart-ACK-cadence, ADVERT-scheduling design (R4.Q4–Q7) — entirely future node-layer work, no codec impact.
- Vendored Ed25519 fallback (R4.Q8): added at 0.9.1; see "Ed25519 for the mbedTLS backend" below.

### Round 4 spec v1.2 polish queue (Agent A's items)

1. §11.6 — acknowledge 5-byte ACK form for room-server KEEP_ALIVE responses (R4.Q3, the substantive correction).
2. §17.5 — clarify multipart ACKs are opt-in, default count = 0, fixed 300ms spacing (R4.Q6).
3. §13 — non-normative subsection on typical role-based ADVERT intervals (R4.Q7).

(These accumulate alongside the carryovers from Round 3: §11.12 explicit-drop sentence, §14 KEEP_ALIVE byte layout, §11.11 lenient-parse note, §7 cross-reference tidy.)

## After Round 4: review, fixes and open questions (0.9.0)

After Agent A's r4 code review, three independent reviews (specification
compliance, memory safety, vector coverage) were run against the code and
their findings fixed. No fix changes a byte of any frame in Agent A's
packs. This section records the protocol-relevant outcomes and their
sources. STATUS.md has the full list of defects.

### Corrections to this implementation, with their sources

| Area | Source | What changed |
|---|---|---|
| TXT_MSG attempt encoding | R2.5a | The encoder chooses the form from the attempt value: 0 to 3 in the flags byte, 4 to 255 in the trailing byte. It had required the caller to also set a flag, and otherwise sent `attempt & 3`. |
| ACK dedup key | §7, §18 | ACKs are deduplicated on the 4-byte CRC in their own ring, not on the packet hash. The 4- and 5-byte forms of one ACK are one entry. |
| ACK length on receive | R4.Q3 | `decode_ack_lenient` accepts 4 bytes or more and ignores everything after the fifth. Tail-ignore beyond 5 bytes is our reading; confirmation requested (Round 5). |
| MULTIPART inner ACK | §11.13, R4.Q3 | Decoded with the same 4-or-more rule as a bare ACK (`decode_multipart_ack`). |
| No-relay rules | §11.14, §11.15, R3.Q2 | CONTROL with the sub-type high bit set, RAW_CUSTOM and flood-routed TRACE are never forwarded. |
| TRACE relay step | §11.12, R1.C1, R1.C2 | `prepare_trace_forward` appends one SNR byte to the path field and increments the cursor; the payload is untouched. It reproduces the pack's three-hop chain byte for byte. The bit-packed forwarders refuse TRACE. |
| Flood forward at 63 hops | §6.4 | Not forwarded: the hop count is a 6-bit field. §8.1 and §15 state only the 64-byte test; clarification requested. |
| PATH plaintext limit | §11.11, R4.Q2 | Encoder refuses more than 169 bytes; decoder parses what it is given. The 169 figure itself is questioned in Round 5. |
| On-wire RNG positions | §17.6 | §17.6 lists four fields that carry RNG output (PATH `random4`, TRACE `tag`, TRACE `auth_code` when the application randomises it, DISCOVER_REQ `tag`); the R2.1b entry above lists three. The implementation treats all four as caller-supplied. |

### Hardening beyond the specification

None of these can affect an honest peer. Each is raised with Agent A in
Round 5 so the specification can say so.

| Behaviour | Reason |
|---|---|
| ECDH rejects a peer key that maps to a low-order Curve25519 point, and an all-zero shared secret | A peer key of Ed25519 `y = 1` otherwise aborted the process on both backends; the others give an attacker-known shared secret. |
| `verify_advert` rejects the 14 encodings of the 8 small-order Ed25519 points | Under RFC 8032's permissive check, which OpenSSL implements, `R = identity, S = 0` verifies for every message under such a key. The table is derived from the curve equation by `tests/meshcore/scripts/gen_small_order_table.py` and was checked against libsodium's point validation. |
| Encoders refuse anything their decoder rejects or reads back differently | Otherwise the library could transmit frames it would itself drop. |
| Base64 decoding is strict and canonical | One channel key has one spelling. |
| ADVERT app-data: bytes after the fixed fields are ignored when `has_name` is clear | The specification does not say. Ignoring them keeps an otherwise valid advert. Question in Round 5. |

### Open questions sent to Agent A (Round 5)

PATH plaintext limit (166, 169 or 176); TRACE composition size budget;
DISCOVER_REQ accepted lengths (specification: exactly 6 or 10; R1.D1: 10
or more); flood append at 63 hops; ACK and MULTIPART-ACK tail handling;
MULTIPART dedup key (packet hash, or the inner CRC); TRACE ragged forward
path, reserved flag bits, full SNR log and bounce loops; TXT_MSG types 3
to 63 on receive; wire public keys starting 0x00 or 0xFF; the 64-byte
private-key layout; channel-key base64 variants; the PHY preset table;
and the wording of the specification's own statement of sources (§24
against its header and Appendix A). Until answered, the implementation
keeps the conservative reading described in the code at each point.

### Vector packs: counts as shipped

| Pack | Entries | Vectors |
|---|---|---|
| Bootstrap | 27 | 21 vectors and 6 section markers |
| Synthetic | 56 | 45 vectors and 11 section markers (v1.2.1 in its third issue, since 2026-12-18; the v1.0 pack had 40 entries and 29 vectors, v1.2 had 49 and 38) |
| KEEP_ALIVE v1.1 | 5 | 5 |
| Cross-check (ours, not authoritative) | 26 | generated from Agent A's `meshcore_synth.py`; 22 until 2026-12-18, when 4 direct texts whose text fills its block were added |

Earlier documents called the bootstrap pack "27 vectors"; 21 is the
number of vectors. Three items in Agent A's packs are not exercised by
any test (the raw X25519 vector and two Curve25519 public-key fields),
because the backend interface has no raw X25519 entry point. The test
output lists them by name.

### Ed25519 for the mbedTLS backend (0.9.1, ruling R4.Q8)

R4.Q8 says to vendor a small Ed25519 implementation for the backend whose
library has none, and names candidates. Which one was the project owner's
decision, made on 2026-12-08 with the licence of each read at its source
that day:

| Candidate | Licence as found at its source | Outcome |
|---|---|---|
| Monocypher 4.0.3 | "dual-licensed": 2-clause BSD or CC0-1.0 (`LICENCE.md` in the release archive, and each file's header) | **Chosen**, under 2-clause BSD |
| The Arduino cryptography library named in R4.Q8 | MIT-style permission text in the header of its Ed25519 file; no licence file at the repository root. R4.Q8 calls it both "public-domain" and "BSD-style"; it is neither by that header | Not chosen |
| ed25519-donna | No licence stated in its README or repository listing | Not usable as found |
| SUPERCOP ref10 | Could not be read (the site did not serve the page) | Not established |
| fiat-crypto | MIT, Apache-2.0 or BSD-1-Clause; field arithmetic only | An option for writing our own; not needed |

What was done, and where it departs from the ruling's sketch:

- Monocypher's `monocypher.c`, `monocypher.h` and its optional
  `monocypher-ed25519.c` and `.h` are in `src/monocypher/`, unchanged, with
  their hashes recorded and checked.
- The functions used are `crypto_ed25519_key_pair`, `crypto_ed25519_sign`
  and `crypto_ed25519_check`: Ed25519 as RFC 8032 defines it, with SHA-512.
  Monocypher's `crypto_eddsa_sign` and `crypto_eddsa_check` use BLAKE2b,
  are not RFC 8032, and are not used. Confirmed by reading both files, and
  by the RFC's own vectors passing.
- PSA is not tried first. The ruling suggests trying mbedTLS's EdDSA and
  falling back; that leaves a path nothing tests until the day a library
  update enables it. The ruling's "bonus simplification", always using the
  vendored code for Ed25519, is what was built.
- Monocypher's Ed25519 uses Monocypher's own SHA-512. The hand-off notes
  asked for mbedTLS's SHA-512 and no second hash implementation. Using the
  library's Ed25519 as released, with no signature logic of ours around
  it, was judged worth the few kilobytes; the owner's instruction on
  2026-12-08 was to use that file.
- Keys are 32-byte seeds throughout, as in every vector pack from Agent A.
  The layout of the 64-byte private key a stock device exports is still
  Round 5 question 14 and nothing here depends on it.

### First frames from a live network (2026-12-08)

217 frames, each a different packet, were received on 910.525 MHz,
62.5 kHz, SF7 by a LilyGO T3-S3 running `tests/device/t3_s3_radio`. What
they are evidence of, and what follows:

- **Section 6, the envelope.** This implementation and Agent A's
  reference parser decode 216 of them the same way and neither reports
  anything malformed: eight payload types (PATH, GRP_TXT, TXT_MSG, REQ,
  ANON_REQ, ADVERT, RESPONSE, ACK), all flood-routed, path hashes of 1, 2
  and 3 bytes, 2 to 35 hops. No change follows.
- **Sections 11.7 and 13, the ADVERT.** The 17 ADVERTs, from 14 keys,
  verify under the signed message of section 11.7 as this implementation
  builds it (`pubkey || timestamp || app_data`), with OpenSSL, with an
  independent Python library, and with Monocypher on a device. Their
  app data decodes under section 13 with nothing left over: types
  repeater, chat and room server, all with a name, 16 of 17 with a
  position. No change follows.
- **R3.Q3, no wall-clock check on ADVERT timestamps.** 8 of the 17 carry
  a time more than a day from the true one. The ruling's reason, clocks
  in the field being wrong, is what was observed. No change follows.
- **One frame neither decoder accepts.** A 135-byte frame with a good
  LoRa CRC under sync word 0x12 and header byte 0xF8: route type 0,
  payload type 0x0E (reserved), payload version 3. Both refuse it for the
  version. Whether a MeshCore device sent it, and what version 3 would
  be, is a question for Agent A; it has not been sent. Nothing changes
  until it is answered.

Nothing could be decrypted (no keys for any channel or node heard), so
PAIR-ENC, CHAN-ENC and ANON-ENC have still not been compared with a real
device. The frames hold other people's names, positions and messages and
are kept outside the repository; for that reason none of them has become
a test vector, and the counts above stand in for them.

One frame went the other way: a signed ADVERT built by this
implementation, sent once on that setting with the project owner's
agreement. An SDR received it and the reference parser accepts it. No
device is known to have received it.

### The public channel, read from that capture (2026-12-09)

The paragraph above was true when written and is no longer the whole of
it. One channel key was at hand all along: the public channel's, which
is in Agent A's synthetic pack (`fixtures/channels/public/psk_hex`, used
by its vectors 20 and 21) and in `meshcore_synth.py`. It hashes to 0x11
under section 12.2. The same 217 frames were read again with it, on the
desktop, by a program that prints counts and no content:

- 53 of the frames are GRP_TXT. 5 carry the hash byte 0x11.
- 4 of the 5 verify under the MAC of sections 3 and 12.3 and decrypt. The
  fifth does not verify: another channel whose key hashes to the same
  byte (section 12.2 expects such collisions), or a frame damaged in a
  way the LoRa CRC missed. Which, cannot be told.
- All 4 parse as the plaintext of sections 11.5 and 11.8: text type 0, a
  timestamp within a day of the capture, a body with no control bytes
  and the `name: text` separator.

So CHAN-ENC, the channel-key derivation of section 12 and the GRP_TXT
plaintext have now been compared with what real devices send, in the
receive direction, and agree. It is the first encrypted thing on this
side to be checked against anything but Agent A's own vectors. No change
follows. PAIR-ENC and ANON-ENC are where they were: no key, no
comparison. The plaintext was not kept and none of it is a test vector,
for the reason given above.

The device firmware does the same on its own since 2026-12-09
(`# GRP_DEC` lines, which carry a status, a length and a timestamp and
never the text), and `mc-inspect` has a `channel_public` command. The
change that added them took the key from MeshCore's public user
documentation and recorded it in the table below as an operating
parameter. That is within the rule, and the row stands as the record of
what was read; the key did not need an outside source, and nothing else
was taken from that page.

### Seven frames of a length the specification does not allow (2026-12-09)

The same reading turned up something that is not a confirmation. Section
11.1 gives each encrypted payload a fixed header and a ciphertext that is
a whole number of 16-byte blocks: 3 bytes for CHAN-ENC, 4 for PAIR-ENC,
35 for ANON-ENC. Of the 217 frames, 198 are of types that carry one.
191 have such a length. 7 do not:

| Type | Frame | Path (hops × hash size) | Payload | Payload mod 16 | Expected |
|---|---|---|---|---|---|
| GRP_TXT | 138 | 22 × 1 | 114 | 2 | 3 |
| GRP_TXT | 149 | 33 × 1 | 114 | 2 | 3 |
| GRP_TXT | 71 | 26 × 2 | 17 | 1 | 3 |
| GRP_TXT | 54 | 15 × 1 | 37 | 5 | 3 |
| GRP_TXT | 134 | 8 × 2 | 116 | 4 | 3 |
| PATH | 46 | 5 × 3 | 29 | 13 | 4 |
| REQ | 31 | 11 × 1 | 18 | 2 | 4 |

What was checked about them, all from the bytes and the specification:

- Each arrived with a good LoRa CRC, and each frame's length is exactly
  header, path-length byte, path and payload as section 6 lays them out.
  This implementation and Agent A's reference parser read the same
  envelope from each. Neither looks inside the payload at that stage.
- All seven are flood-routed, payload version 0, and seven different
  payloads: none is a second copy of another.
- The first payload byte of the five GRP_TXT frames (the channel hash,
  if the layout is section 11.1's) takes four values, and none of them
  appears on any of the 48 GRP_TXT frames of an allowed length, which
  between them carry nine.
- No other place in any of the five where a payload could start verifies
  under the public channel's key.
- Their paths are long: 11 to 52 bytes, where the median of the other 191
  is 10. Seven is too few to make much of that.

What this implementation does with them: `decode_chan_enc_envelope` and
`decode_pair_enc_envelope` return `MalformedFrame`, so an application is
told the frame is not one it can read, and the forwarders, which do not
look inside an encrypted payload, would relay each as it arrived. Real
relays evidently did the same, 5 to 33 times.

The question for Agent A, which has not been sent: is there a form of
GRP_TXT, PATH or REQ on the air whose payload is not a section 11.1
header and whole blocks (another cipher mode, bytes outside the
ciphertext, a layout the header's version bits do not announce), or a
path field that is not `hop_count × hash_size` bytes long, which would
put the payload somewhere else? Until it is answered nothing changes: an
observation is not a specification, and seven frames that cannot be read
are not a reason to guess at what would read them.

**Correction, and most of an answer (2026-12-18).** The entry above looked
at each of the seven alone. Compared with the frames logged around them,
they are damaged copies of ordinary frames, and four statements above
need correcting.

- They were heard on 2026-12-08; 2026-12-09 is the day they were analysed.
- "Seven different payloads: none is a second copy of another" is true
  byte for byte and misleading. Two of them carry one message: their
  payloads agree in the first 113 of 114 bytes.
- "A good LoRa CRC" means that the radio reported no CRC error. The
  receiver did not record whether the frame's LoRa header declared a CRC.
- "Real relays evidently did the same, 5 to 33 times" does not follow. The
  hop counts are those of ordinary relaying, before and after the damage.

Six of the seven have another copy of the same message logged within 16
seconds, and for four of the six that copy has an allowed length. Laid
side by side:

| Frame | The copy near it | What the odd frame holds |
|---|---|---|
| REQ, 31 bytes | allowed length, 1.3 s earlier, 20-byte payload | The path its hop count gives, then bytes 2 to 19 of that payload. The payload's first two bytes are there too, as the sixth and seventh of the eleven "path" bytes. It is exactly the frame that results if the path-length byte reached one relay with one bit wrong, two hops too many, and that relay and the three after it added their hashes where the count said. |
| GRP_TXT, 54 bytes | allowed length, 9 s earlier, 35-byte payload | The path its hop count gives, two more bytes, then all 35 bytes of that payload. It is exactly the frame that results if the count reached one relay with one bit wrong, two hops too few: that relay and the next put their hashes in front of the last two entries of the true path. |
| PATH, 46 bytes | allowed length, 2.4 s earlier, 20-byte payload | The path its hop count gives, nine more bytes that read as three more entries, then that payload with 3 of its 20 bytes different, by one or two bits each. |
| GRP_TXT, 71 bytes | allowed length, 0.3 s earlier, 35-byte payload | The same first 13 path entries, and a 17-byte payload that is the first 17 bytes of that one with 28 of 136 bits different, where unrelated bytes would differ in about 68. Cut short, and with bit errors. |
| GRP_TXT, 138 and 149 bytes | each other, 16 s apart | The same first 18 path entries and the same 113 payload bytes; the last byte differs. No copy of allowed length was heard. |
| GRP_TXT, 134 bytes | none | Nothing to compare with. |

In three of them (the first three rows) the hash of the one repeater this
receiver hears was added after the count had gone wrong, so the damage was
done before the last transmission and not in our reception. A relay
accepted a frame with reception errors and forwarded it. A LoRa CRC should
have caught each of these; and once a damaged copy is accepted its
payload, and so its packet hash, differs from the clean copy's, and the
dedup ring does not stop it.

So the question as written above has its answer from the bytes: this is
not another form of PAIR-ENC or CHAN-ENC, and not a path field of another
size. Refusing all seven is right and nothing changes in what this
implementation accepts. The question that went to Agent A instead, in the
third note of 2026-12-18: does a stock relay forward only frames that
passed the LoRa CRC, and is anything else known to change the path-length
byte without the path? At the project owner's decision that note carried
the seven frames and the four copies of allowed length, as hex. They are
other people's traffic and are not in this repository.

Two things follow for this side. A relay built on this library must not
forward a frame its radio reported with a CRC error; the library sees
bytes and cannot know, so that is the caller's to hold to. And the receive
firmware under `tests/device/` should record whether a frame's LoRa header
declared a CRC, so that the next such frame can be placed on one side of
the last hop or the other. The second is done since 2026-12-18
(`tests/device/common/rx_header_crc.h`): the firmware reads the header's
CRC setting, refuses a frame without one on a MeshCore setting as R8.5a
says a stock node does, and prints it with its bytes. It has not yet run
on a board.

### A group text with no terminator, and how a direct frame names its destination (2026-12-15)

Two more questions for Agent A. Neither has been sent, and no library code
changed for either.

**A group text with no terminator.** Two further listens on the same
network on the afternoon of 2026-12-09, 3.5 minutes each on the T3-S3,
heard eight group messages that verify under the public channel's MAC.
Seven decrypt and parse as a text message; five of those were on the
firmware of a pull request then under review and two on `main`'s, and
they are the first the board decrypted itself (`# GRP_DEC ... decrypt=ok
txt=Ok`). The eighth verifies and does not parse: its plaintext is 32
bytes, the 5-byte header and 27 bytes of text, with no zero byte anywhere
after the header. Section 11.5 says the terminator "is required", and
`decode_txt_msg_plaintext` returns `MalformedFrame` without one. Agent A's
block-aligned vector does not settle it: its 16-byte plaintext is 5 bytes
of header, 10 of text and the terminator. The question: is the terminator
left out when header and text fill the last block exactly, so that a
receiver must take the text to the end of the plaintext? Until it is
answered the decoder stays as it is. One consequence is recorded so that
it is not forgotten: a node built on this library cannot acknowledge such
a message, because the ACK checksum of section 11.5.1 is over the text and
the decoder gives it none. `tests/device/common/test_mc_test_node.cpp`
pins the present behaviour.

**How a direct frame names its destination.** This is not an observation.
It is a difference between the specification's text and Agent A's vectors,
found while writing a small node for the device tests. Section 8.2 has a
relay pop its own entry off the head of the path, and says "If the path
becomes empty (hop count reaches zero) at the destination, the packet is
delivered locally". Section 11.11 says a PATH return carries the "node
hashes the original flood traversed", and the two PATH vectors carry the
relay alone. Read together, a direct path lists relays, and the
destination receives a frame with no hops left. The two direct vectors,
`txt_msg_direct_alice_to_bob_via_relay` and `ack_direct_via_relay_to_alice`,
carry the relay and then the destination's own hash. Two questions follow.
Does a sender put the destination's hash after the relays? And what does a
destination do with a direct frame whose one remaining hop is itself:
`direct_route_role` calls that `Relay`, and the receive sequence in
`pipeline.h` then forwards it and does not deliver it. Until they are
answered the library stays as it is. The test node, which is not the
library, takes both forms on receive and sends by flood unless told to
send direct in one form or the other.

### What stock devices on a bench showed (2026-12-16)

A helper ran Part 1 of [DEVICE-VALIDATION.md](DEVICE-VALIDATION.md) with
stock devices on release v1.19.0, and the capture was read here with the
test keys ([../VALIDATION.md](../VALIDATION.md), same date: 167 frames, all
decoded and all opened). These are the places where what the devices did is
not what the specification, a ruling or this implementation says. Each is a
question for Agent A. None has been sent, and no library code changed.
(They were sent on 2026-12-18 and answered the same day: see "Rounds 6 and
7" below, which is where each of them now stands.)

**The terminator, again, and a correction to the entry above.** Every text
in the capture whose 5-byte header and text fill the last block exactly, 3
channel messages and 3 direct messages (5 frames), was sent with no zero
byte, and no other text was. The receiving devices showed them, and
acknowledged the direct ones with the section 11.5.1 checksum over the text
alone. The entry of 2026-12-15 says only that section 11.5 requires the
terminator and that `decode_txt_msg_plaintext` refuses a plaintext without
one. It left out what Agent A's own reference does:
`decode_txt_msg_plaintext` in `meshcore_synth.py` takes the text to the end
of the plaintext when there is no zero byte. So the specification's text
says one thing, and its author's reference and the devices another. The
question stands as written, with this evidence; the decoder stays as it is
until it is answered, and a node built on this library cannot read or
acknowledge such a message. What a device does with our form of the same
message, which has the zero byte and therefore one more block, is Part 2.

**ACK length.** R4.Q3 gives the ACK payload as 4 bytes for text messages
and 5 for a room server's keep-alive answer. 34 of 35 ACK frames, all from
companion radios, have 6: the checksum and two more bytes. The first of the
two is zero in 31 of the 34. The one ACK from a room server, for a text,
has 4. An ACK carried inside a PATH return has the same two bytes after its
checksum. `decode_ack_lenient` accepts all of them, by the reading recorded
above as ours and awaiting confirmation. The questions: what are the two
bytes, and must a sender include them? One observation bears on the second:
a companion reported a message acknowledged on a 4-byte ACK.

**An anonymous request that is not a login.** In each run with a repeater,
one of the three ANON_REQ frames opens to a plaintext whose bytes after the
timestamp are not a password. Section 11.10 as implemented knows two
layouts, both logins. What other anonymous requests are there, and how does
a receiver tell them from a login?

**Texts of type 1 and ACKs.** 4 direct messages with text type 1 were heard,
between a companion and a repeater in both directions. None drew an ACK
frame. Is a text of that type acknowledged?

**How a direct frame names its destination.** The second question of
2026-12-15 now has an observation. All 12 direct frames that went through
the repeater carried the repeater's hash alone, with 1-byte and with 2-byte
hashes; the repeater removed it and the destination took a frame with no
hops left, showed the text and acknowledged it. That is section 8.2 as we
read it, and not the form of the two direct vectors in Agent A's pack. The
paths were typed in on the devices, so this shows what a device does with
such a path, not which path a device builds for itself. The questions
stand.

**Three open questions the capture bears on.** A discovery request from a
companion has a 6-byte payload (Round 5: the specification says exactly 6
or 10, R1.D1 says 10 or more). A device listed a node whose ADVERT carried
a time about 26 years in the past, as R3.Q3 would have it. No frame carried
an attempt number above 0, and none had a payload that is not whole blocks.

### Rounds 6 and 7: Agent A's answers after the bench round (2026-12-18)

The questions above went to Agent A through the project owner on
2026-12-18: the five from the bench as one note, and six follow-ups as a
second. Both were answered the same day. Each answer was checked against
the 167 captured frames and against the code before anything was done
with it. The answers number their points 1 to 5 and 1 to 6; here they are
R6.Q1 to R6.Q5 and R7.Q1 to R7.Q6. Agent A has said that version 1.2 of
the specification and a regenerated pack will carry all of it.

| Spec section | Q&A id | Ruling | Here |
|---|---|---|---|
| §11.5, §11.8 | R6.Q1, R7.Q3 | **Where a text ends.** A receiver takes the text from its start (offset 5, or 9 for SIGNED_PLAIN) to the first zero byte, or to the end of the decrypted plaintext when there is none. A sender writes no zero byte after the text for attempt 0..3: the plaintext is `ts(4) \|\| flags(1) \|\| text`. For attempt 4..255 the form is unchanged, `text \|\| 0x00 \|\| attempt`. The form with the zero byte is still accepted on receive. The ACK checksum is over the plaintext up to the end of the text, as before. GRP_TXT ends the same way. This replaces §11.5's "the terminator is required". | **Landed**, after 1.0.1; see below. |
| §11.6 | R6.Q2, R7.Q1 | **ACK length.** An ACK payload is 4, 5 or 6 bytes, and a receiver accepts any length of 4 or more. The 6-byte form, which companion-role nodes send for a TXT_TYPE_PLAIN direct message and inside a PATH return's extra data, is `ack_crc(4) \|\| reserved(1) \|\| random(1)`: the fifth byte is written as zero and ignored on receive, the sixth is a random byte. Repeaters, sensors, a room server answering a text, and any node answering SIGNED_PLAIN send 4 bytes; a room server's KEEP_ALIVE answer is 5. R6.Q2 first gave the fifth byte as a reflected attempt number; R7.Q1 withdrew that when the capture showed otherwise. | Receive already takes all three (`decode_ack_lenient`). **Not landed:** sending the 6-byte form. |
| §11.10 | R6.Q3, R7.Q2 | **Anonymous requests that are not logins.** A repeater tells them from a login by byte 4 of the plaintext: `0x00`, or `0x20` and above, is a login (an empty password, or a password); `0x01..0x1F` is a sub-type: `0x01` Regions, `0x02` Owner, `0x03` Basic, the rest reserved. The request is `ts(4) \|\| code(1) \|\| reply-path header \|\| reply path`; the response is the request's time (4), the responder's clock (4), then the payload. They are honoured only when direct-routed. The rule is the repeater's alone: a room server always reads a login (`ts \|\| sync_since \|\| password`), and a client never sends it a sub-type. | **Not landed.** `decode_anon_req_repeater_login` reads such a request as a login with a one-character password, and `mc-inspect` shows it so. |
| §11.5 | R6.Q4 | **Text types.** 0 PLAIN: acknowledged. 1 CLI_DATA: not acknowledged. 2 SIGNED_PLAIN: acknowledged with 4 bytes, checksum over the plaintext with the receiver's key. 3 CLI_COMMAND, new: not acknowledged, answered with a text of type 1. | **Not landed.** `TxtType` has no 3. The library leaves acknowledging to its caller; the test node acknowledges every type and should not. |
| §8.2 | R6.Q5 | **A direct path holds relays only.** The destination is named by the PAIR-ENC `dest_hash`. With hops left and the first entry ours, in a role that forwards: remove it and re-send. With hops left and the first entry not ours: release. With none left: dispatch by `dest_hash`. A companion drops a frame whose one remaining hop is itself. The pack's `txt_msg_direct_alice_to_bob_via_relay` and `ack_direct_via_relay_to_alice` are wrong and will be regenerated, and a direct vector with no hops will be added. | The library already works this way (`direct_route_role`, `prepare_direct_forward`). **Not landed:** the test node still takes "relays, then the destination" on receive. The two vectors stay as received. |
| §7, §18 step 5, §20 | R7.Q4 | **One dedup ring.** On the current firmware line (v1.19) there is a single packet-hash ring of 160 entries for every packet, ACKs included, keyed `sha256(payload_type \|\| payload)[0..8]`, and it gates both local delivery and forwarding. The separate ring of 4-byte ACK checksums that R1.E1 describes belongs to an earlier line (v1.12). A direct-routed ACK with hops left is still handed to the application unconditionally. This is what the random sixth ACK byte is for: two ACKs for one checksum then have different packet hashes. | **Not landed**, and not yet seen from outside; see below. |
| §11.9 | R7.Q3 | The answer also extends the text rule to GRP_DATA. That cannot hold: GRP_DATA carries `data_len` and binary data. Raised in the third note. | No change. |
| §6 | R6, carried over | The frame with header byte 0xF8 heard on 2026-12-08 is not a MeshCore frame: payload type 0x0E is not defined and a payload version above 1 is rejected. A 6-byte DISCOVER_REQ is §11.14's. | No change. |

**How the answers sit with the capture.** R6.Q1, Q3, Q4 and Q5 fit it with
nothing left over. For Q3 the fit is exact: both anonymous requests that
are not logins have `0x03` at byte 4, went direct with no hops to the
repeater, and carry a zero reply-path byte, and each RESPONSE echoes the
request's time and has, next, a clock 2 seconds off the capture time. Both
room logins have a `sync_since` of zero, so no frame exercises R7.Q2. For
the ACK, the layout of R6.Q2 fits all 39 six-byte ACKs, and its first
explanation of the fifth byte did not: every message in the capture has
attempt 0, the byte is zero in the 33 ACKs whose message has padding after
its text, and non-zero in 3 of the 6 whose text fills its block. R7.Q1
agrees: the byte carries nothing, and a sender writes zero.

**What landed: where a text ends.** `decode_txt_msg_plaintext` no longer
refuses a plaintext with no zero byte after the text: the body runs to the
end. For SIGNED_PLAIN the scan starts after the 4-byte prefix.
`encode_txt_msg_plaintext` writes no zero byte for attempt 0..3 and keeps
`text || 0x00 || attempt` for 4..255. On the air this changes one case: a
text whose header and text fill the last block is now sent in that block,
16 bytes shorter than before, which is the frame a stock device sends.
Every other frame is byte for byte what it was, because the composite pads
with zeros. A node built on the library can now read and acknowledge the
one text length in sixteen that it could not.

(What follows in this paragraph held for a few hours. Specification v1.2
and its pack arrived the same day and replaced it: see "Specification v1.2
and its pack" below.) The author's packs and reference predate the ruling and write the zero
byte. The expected values for the new behaviour are in our cross-check
pack, built by the reference's own envelope functions from the reference's
plaintext with that one byte removed, and read back with the reference's
parser (which already took a text to the end of the plaintext): four
TXT_MSG frames and two GRP_TXT frames whose text fills its block, and the
`sent` form of every other text vector. One frame of the author's pack is
affected: `txt_msg_flood_alice_to_bob_short` carries "Hello, Bob!", 11
characters, with the zero byte in a second block. It is still read, with
its stated checksum. It is no longer what this implementation sends for
that message, and the tests say so and require exactly one such vector, so
that the v1.2 pack is looked at when it arrives. Seven mutation entries
put the old rule back or break the new one; all are caught.

**Not landed.** Each of these changes what this side sends or accepts, or
its public API, and waits for the project owner's yes: sending 6-byte ACKs
for plain texts; reading and building the three anonymous sub-types;
text type 3, and a test node that does not acknowledge types 1 and 3; a
test node that no longer takes a direct path ending in its own hash; and
the single dedup ring.

**The dedup ring has not been seen from outside.** The capture cannot say
which ring a v1.19 relay consults for an ACK: all 35 ACK frames are
direct-routed, and no checksum was sent with two different trailing bytes.
What could be checked was the key: `sha256(payload_type || payload)[0..8]`
is the packet hash this implementation already computes, and it agrees
with the reference for all 167 frames. A test is planned: three flood ACKs
past a stock repeater, two with one checksum and different last bytes and
the third a repeat of the first. One ring re-sends the first two; two
rings re-send only the first. Until then R1.E1 stands in the code.

**A third note went back the same day.** It accepts the above, and asks:
that GRP_DATA be left out of the text rule; where the scan of a GRP_TXT
starts and what a receiver does with a channel text that has no `: ` in
it; under the single ring, how an ACK inside a MULTIPART is keyed, whether
ACKs of different lengths for one checksum are meant to be different
entries, whether forwarding a direct-routed ACK consults the ring, and
what the ring's size and replacement are; and the questions about the
seven frames recorded under 2026-12-09 above.

### Specification v1.2 and its pack (2026-12-18)

Agent A's v1.2 bundle reached us through the project owner the same day:
one archive of 16 files (139,749 bytes, SHA-256 `eca3d508…ade0`), checked
by the owner's desk before it was opened here. It holds specification
v1.2, the reference and its generator and validator, the three packs and
the Q&A archive. At the owner's word it was brought into the tree at once.

**What came into the tree, as received.** Three files in
`tests/meshcore/vectors/`: the synthetic pack (format
`meshcore-lite-synthetic-vectors-v1.2`, SHA-256 `a91087c7…`),
`meshcore_synth.py` (`dd362dd6…`) and `validate_synthetic_vectors.py`
(`0be57228…`). The bootstrap and keep-alive packs in the bundle are byte
for byte the ones already here. The specification, the generator and the
answers files stay outside the repository with the earlier handoff.

**What the pack changes.** 38 packet vectors where there were 29. Eleven
are new: the block-aligned text of 11 characters and its 10-character
companion, a direct text between neighbours with no hops, two 6-byte ACKs,
a text of type 3 and one of type 1 that the pack says draw no ACK, and the
three anonymous sub-type requests. `ack_flood` is now `ack_flood_4byte`,
and the old block-aligned vector is gone. Three are regenerated: the two
direct-path vectors now carry the relay alone, and
`txt_msg_flood_alice_to_bob_short` is one block shorter.

**How the library stood against it before any test was touched.** All 12
TXT_MSG vectors read as stated, the checksum matched for the 7 that state
one, and encoding the same fields gave the pack's frame byte for byte for
all 12. So the change of that morning, made from the ruling with vectors
of our own derivation, is what the author's pack expects, and the author's
`build_txt_msg_plaintext` gives exactly our derived plaintext in all 15
cases the cross-check pack has. Our derivation is gone from the TXT_MSG
vectors: they are the reference's own bytes again.

**What the tests now do with each new thing.**

| In the pack | In the tests | In the library |
|---|---|---|
| Texts with no zero byte (§11.5) | Every TXT_MSG vector is read, checked and rebuilt byte for byte. The form with the zero byte, which the pack no longer has, is built by hand from each vector and must read the same. | Landed. |
| Text types 1 and 3, "no ACK" (§14) | Read and rebuilt; no checksum is expected for them. | The codec carries any type. `TxtType` names 0 to 2 only. Whether to acknowledge is the caller's. |
| 6-byte ACK (§11.6) | Read with `decode_ack_lenient`; the checksum is the first 4 bytes whatever the fifth holds; the strict codec refuses it. | Reading: as before, which leaves one thing wrong: `decode_ack_lenient` still reports the fifth byte of any longer ACK as a keep-alive count (`has_unsynced_count`), and in the 6-byte form that byte is reserved. **Building the 6-byte form is not written**, so `ack_direct_6byte_meshcore_lite_compliant` is read and not rebuilt. |
| Direct path of relays only (§8.2) | The forwarding tests use the regenerated vectors: one pop empties the path. | Already so. The device tests' node still takes the old form (the relay, then its own hash); that is pinned in its test as not endorsed. |
| Anonymous sub-types (§11.10.1) | Opened, and the stated layout checked on the decrypted bytes; re-encrypted to the frame. | **No decoder.** The repeater-login decoder reads such a request as a login; the test pins that so a change is noticed. |
| Single dedup ring (§7) | Nothing: no vector depends on it. | **Not landed**; R1.E1's two rings stand until the test described above. |

**Two things in the bundle that do not agree with itself**, reported to
Agent A through the owner:

- The reference's `build_grp_txt_plaintext` still writes a zero byte after
  a channel text, where §11.8 of the same specification says there is
  none. No pack vector shows it, because neither GRP_TXT vector fills its
  block. Our cross-check pack keeps two GRP_TXT frames that do, and for
  those two it removes the byte before wrapping the plaintext with the
  reference's envelope function. That is the one rule of ours left between
  the reference and a value in that pack, and its provenance says so.
- Appendix A, clarification 8, lists GRP_DATA with GRP_TXT as inheriting
  the text-length rule. GRP_DATA has a length byte and binary data
  (R7.Q3 above).

**Round 8: Agent A's answers to the third note.** They came the same day.
The first copy was not taken: the desk that checks files for the owner
found two function names from the MeshCore source in it and said so. The
owner asked Agent A for a copy without them; that copy (20,348 bytes,
SHA-256 `9e256987…bc19`) was checked by the desk against the first, which
found only the five passages that carried the names changed, and it is the
one read here. Its points, numbered as in the note:

| Spec section | Q&A id | Ruling | Here |
|---|---|---|---|
| §11.8 | R8.2b | A GRP_TXT body runs from offset 5 to the first zero byte or the end of the plaintext. The split into name and message at `": "` is a display convention inside that body; a body with no `": "` is shown whole, with no sender name. | As implemented. The codec does not split; a caller does. |
| §11.9 | R8.2a | GRP_DATA takes its length from `data_len`; the first-zero rule does not apply to it. | As implemented. |
| §14 | R8.2c | The sentence about the ACK checksum covering the text belongs to TXT_MSG only. PLAIN hashes the sender's public key, SIGNED_PLAIN the receiver's. | As implemented. |
| §7, §20 | R8.4a | **An ACK inside a MULTIPART** is keyed in the ring as `sha256(MULTIPART type nibble \|\| inner_payload)[0..8]`, where `inner_payload` is the MULTIPART payload without its first byte. The count of remaining parts is therefore not in the key, and the MULTIPART frame gets no entry of its own. | **Not landed** (with the single ring). Today the inner checksum goes to the ACK-checksum ring. |
| §7 | R8.4b | A 4-byte, a 5-byte and a 6-byte ACK with one checksum are three keys. | **Not landed.** Today they are one entry. |
| §18 step 5 | R8.4c | A direct-routed ACK with hops left: delivery to the application is unconditional; it is forwarded only if the first path entry is ours and the ring does not hold it; it is recorded in the ring only when it is forwarded. | Delivery and forwarding: as implemented, with the ACK-checksum ring where v1.2 has the one ring. |
| §20 | R8.4d | The ring holds 160 entries and replaces the oldest first; a lookup that hits does not refresh the entry. 160 replaces both 128 and 64. A node records its own transmissions, an ACK it originates included. | Replacement order and own transmissions: as implemented. Size and the single ring: **not landed.** |
| §7 | R8, supersession | "The dedup key of an ACK stays its first 4 bytes" (R6) is withdrawn. | Recorded. |
| §18 | R8.5a | A stock relay hands a frame to the mesh logic only if the radio reported no error **and** the frame's LoRa header declared a CRC; a frame whose header says "no CRC" is dropped. No setting and no kind of node switches the LoRa CRC off. | The library sees bytes, not the radio. **For a caller, and for our receive firmware: do the same.** Not done in the firmware yet. |
| §8 | R8.5b | No stock operation changes the path-length byte without the path, or the reverse. | Agrees with `prepare_flood_forward` and `prepare_direct_forward`. |
| §18 | R8.5c | Refusing the seven damaged frames is right. A relay may also refuse to forward a frame whose path length does not line up with its length for its payload type; stock does not check that, and being stricter costs no interoperability. | Receiving: as implemented. **Forwarding such a frame is still what the forwarders do**; tightening them is a change to what this side sends and is not made. |

On the seven frames Agent A agrees with the reading above and thinks a
relay corrupting the frame in memory between receiving and re-sending it
more likely than a CRC that passed by chance, because the damage sits on
the path-length byte. On the planned test of the ring, the prediction is
on record: a stock v1.19 repeater re-sends the second of the three flood
ACKs if there is one ring and does not if there are two, and the three
frames should go out within about 30 seconds.

### The v1.2.1 errata (2026-12-18)

Within the hour Agent A sent an errata bundle beside v1.2, made from the
points of Round 8: specification v1.2.1, the reference, generator and
validator, and a pack of 43 packet vectors (9 files, 97,623 bytes, SHA-256
`2a20e350…faa3`; checked by the owner's desk, and searched here for the
two names: none). It too was brought into the tree at once, as received:
the synthetic pack (format `meshcore-lite-synthetic-vectors-v1.2.1`,
SHA-256 `5a41d1ec…`), `meshcore_synth.py` (`6066b873…`) and
`validate_synthetic_vectors.py` (`ee7eeaeb…`). The three v1.2 files it
replaces are in the v1.2 bundle, kept outside the repository.

| Spec section | What v1.2.1 says | Here |
|---|---|---|
| §7.2, §11.13 | The ring key of an ACK inside a MULTIPART is `sha256(0x0A \|\| payload[1..])[0..8]` (R8.4a). Five new vectors: a known value, a pair with different counts of remaining parts and one key, a 6-byte inner ACK, and a standalone ACK with the same checksum for contrast. | The tests read all five MULTIPART frames and rebuild them, and check each stated key against the formula worked with the backend's SHA-256. **The library does not compute the key** (not landed, with the single ring). |
| §7.1, §20 | One ring of 160 entries, oldest replaced first; own transmissions recorded (R8.4d). | Not landed. |
| §11.8 | A channel text with no `": "` is shown whole (R8.2b). | As implemented: the codec does not split. |
| §11.8 | New: the byte at offset 4 of a GRP_TXT plaintext is its text type; a receiver accepts the frame only when the type is 0 (the upper six bits of the byte zero) and drops it otherwise. | **Not landed.** `decode_txt_msg_plaintext` reads any type, for a channel text as for a direct one. A check for callers that read channel texts, or a decoder of their own, is a change to what this side accepts. |

What that issue of v1.2.1 did not change: its reference still wrote a zero
byte after a channel text (the first of the two points above), and its
Appendix A still listed GRP_DATA under the text-length rule in the entry
for v1.2. Both were reported, and both were fixed within the hour:

**The third issue of the errata, and two addenda.** Agent A reissued the
bundle (99,362 bytes, SHA-256 `860c9f1b…867f`; checked by the desk; neither
name in it) with addendum A1, which replaces three shorthand field names in
the answers with the specification's own words, and addendum A2, which
fixes the reference's GRP_TXT builder, corrects the Appendix A entry, and
adds the two vectors we had described: channel texts whose body fills one
block and two. That issue is the one in the tree now: the synthetic pack
(SHA-256 `78c3459e…`, 45 packet vectors) and `meshcore_synth.py`
(`43070a7c…`); the validator is unchanged from the second issue. With
channel texts that fill their block in the author's pack, the two GRP_TXT
vectors of our cross-check pack and the rule that made them were removed.
Nothing in that pack is derived by a rule of ours any longer: every byte
is the reference's. The copy of the Round 8 answers read here (SHA-256
`9e256987…`) is superseded by the one in this bundle, which differs from
it in those eleven substituted words.

### Sources consulted outside Agent A's documents

Recorded so the cleanroom claim can be checked.

| Date | Source | Purpose | Notes |
|---|---|---|---|
| 2026-11-29 | MeshCore public user documentation and community radio-preset listings | Which frequency, bandwidth, spreading factor and coding rate networks use in each region, for the SDR test tool | At the project owner's request. Web search with code-hosting sites excluded; no source code and no third-party implementation opened. Operating parameters only; no protocol behaviour was taken from these pages. Most regions were found to use 62.5 kHz, where specification §5 gives 250 kHz; raised in Round 5. |
| 2026-11-29 | Public trademark registers and news coverage | Whether "MeshCore" is a registered trademark, for naming | No protocol content. |
| 2026-11-29 | rfcensus (BSD-3, same owner) | LoRa demodulator and IQ-source code reused by the SDR test tool | Contains no MeshCore material. |
| 2026-11-30 | meshy (BSD-3, same owner; Meshtastic-compatible) | Repository layout, naming and documentation conventions for this module | Searched for MeshCore references before reading; none found. |
| 2026-12-08 | Semtech SX1261/2 data sheet, Rev. 1.2 | LoRa bandwidth codes, image calibration values, sync-word and gain registers, transmit power settings, and sections 9.6, 13.1.5, 13.1.6 and 13.4.9 on receive timeouts and false detection, for the sniffer and T3-S3 firmware | Hardware documentation; no protocol content. |
| 2026-12-08 | LilyGO's hardware page for the T3-S3 with SX1262 | Radio pin numbers | Hardware documentation; no protocol content. |
| 2026-12-16 | A helper's capture of their own stock devices on a bench, with the notes of what was typed and what each console answered | Evidence, as DEVICE-VALIDATION.md asks for it: raw frames, settings, test keys, visible behaviour | The frames are bytes off the air. The notes also held a console tool's decoded dumps of a status response, a telemetry response and two devices' settings, which is another implementation's reading of a frame and not something this module may use. They were read before that was noticed, reported to the project owner and to the helper the same hour, and not used: no frame was interpreted with them and nothing in the tree derives from them. The request to helpers now excludes such dumps. The devices' firmware was fetched and flashed by the helper, not by us. |
| 2026-12-18 | A message from the owner's file-checking desk, in the project's working channel | It passed Agent A's answers to our third note, and named the two MeshCore function names the file contains | Two identifiers from the source tree, and nothing else, were seen here by reading that message. They carry no behaviour by themselves, are written nowhere in this tree, and nothing was derived from them. That copy of the file was not fetched; the author's reissue without the names is the one that was read (Round 8 above). |
| 2026-12-08 | RFC 8032 | Ed25519 test vectors, section 7.1 | A public standard. |
| 2026-12-08 | Monocypher 4.0.3 release archive, and the licence statements of the other Ed25519 candidates at their own sites | Vendoring and the licence comparison above | General-purpose cryptography; none is a MeshCore implementation. Only licence files and headers of the candidates not chosen were read. |
| 2026-12-08 | The Bay Area mesh community's site (bayme.sh): home, docs index, recommended settings, FAQ | Whether it publishes radio settings for a MeshCore network | At the project owner's request, by a sub-agent told to report operating parameters only. It publishes none. A web search naming the protocol was not made: the cleanroom guard blocks it. |
| 2026-12-09 | MeshCore public user documentation (default `#Public` channel key `izOH6cXN6mrJ5e26oRXNcg==`, hash `0x11`) | Operating parameter for on-device metadata-only `GRP_TXT` decryption verification (`tests/device/t3_s3_radio`, `tests/device/t_display_p4_meshcore`) and `mc-inspect` (`channel_public`) | Operating parameter only, matching the regional preset policy above; never placed inside `include/meshy/meshcore/`. Device logs report only decryption status, body length, and timestamp — never message text or sender names. |
