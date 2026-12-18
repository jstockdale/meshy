# Changelog

All notable changes to the meshy MeshCore module are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the module follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Its version is independent of meshy's.

## [0.9.1] — unreleased

The crypto backends fail closed instead of aborting, and the mbedTLS
backend has Ed25519. First changes made inside the meshy tree; see meshy's
own `CHANGELOG.md` for the move.

### Added

- **Ed25519 on the mbedTLS backend**, which mbedTLS 3.6 lacks. It comes
  from Monocypher 4.0.3, vendored unchanged in `src/monocypher/` under its
  2-clause BSD licence and compiled into its own namespace. On that
  backend `ed25519_available()` is now true, identities can be created,
  ADVERTs signed and verified, and no test is skipped. A build on mbedTLS
  compiles two more source files, `src/meshcore_monocypher.cpp` and
  `src/meshcore_ed25519_monocypher.cpp`.
- `test_ed25519`, on both real backends: the five Ed25519 vectors of
  RFC 8032 section 7.1; 128 key pairs and signatures made with OpenSSL,
  which each backend must reproduce byte for byte; 255 broken signatures
  that OpenSSL refuses, which each backend must refuse. Two packs of
  meshy's own under `tests/meshcore/vectors/` with their generator, and
  two Python checks that hold the packs to OpenSSL.
- 12 mutation entries for the code around Monocypher
  (`mutation_check.py --mbedtls`), all caught. `tests/check_third_party.sh`
  holds the vendored files to their released hashes.
- `mc-inspect` has a `channel_public` command that registers the public
  channel's key, and both device firmwares try that key on the group
  messages they hear and report a status, a length and a timestamp
  (`# GRP_DEC`), never the text. The key is the `public` fixture channel
  of the specification author's synthetic pack: the firmwares take it
  from the pack at build time and a test holds the tool's copy to it.
  Nothing about it is in the library. With it, four group messages from
  a live network's capture decrypt and parse as specified, the first
  encrypted traffic from real devices this module has read
  ([CORRECTIONS.md](CORRECTIONS.md)).

### Changed

- **A text ends at the first zero byte or at the end of the plaintext, and
  a sender writes no zero byte for attempt 0 to 3.** This is the
  specification author's ruling of 2026-12-18 (CORRECTIONS.md, R6.Q1 and
  R7.Q3), which replaces section 11.5's required terminator, and it is
  what stock devices do. `decode_txt_msg_plaintext` no longer returns
  `MalformedFrame` for a plaintext with no zero byte after the text: the
  body runs to the end. `encode_txt_msg_plaintext` writes header, optional
  prefix and text for attempt 0 to 3, and `text || 0x00 || attempt` for 4
  to 255 as before; its `out_len` is one less than it was for attempt 0 to
  3, and the longest text that fits is 171 bytes, where it was 170.
  **On the air:** a text whose header and text fill the last block exactly
  (11, 27, 43 ... characters of plain text) is now sent in that block, 16
  bytes shorter than before, as a stock device sends it. Every other frame
  is unchanged, because the composite pads with zeros. Both forms are read.
  The same applies to GRP_TXT, which uses this codec. A node built on the
  library can now read and acknowledge the texts from stock devices that
  it refused.

- **`mc-inspect` opens a frame from its sender's side too.** A direct
  message, request, PATH return or anonymous request that one of the
  configured identities sent now opens with that identity's seed and the
  addressee's public key, when the addressee is a configured contact. Up
  to now only the addressee's seed was tried. The record says which side
  opened the frame (`opened_as`). Found reading a capture of stock devices
  on 2026-12-16, where 8 of 110 frames stayed closed for this reason.
- **No crypto primitive aborts.** SHA-256, HMAC-SHA-256, AES-128 and the
  two random sources return `bool` in the backend interface, as the
  asymmetric ones already did, and zero their output when they fail. Up
  to 0.9.0 a failure inside OpenSSL or mbedTLS called `abort()`.
- Every codec function that reaches one of them checks the result and
  returns `Status::BackendNotAvailable` with no output: `packet_hash`,
  `composite_encrypt` and `composite_decrypt` (and through them the
  pairwise, anonymous and channel envelopes), the three ACK CRC
  functions, `generate_identity`. `compute_transport_code` returns
  0x0000, which `matches_any_transport_scope` never matches.
- A failed key agreement is `KeyRejected` only when the backend is
  otherwise working, and `BackendNotAvailable` when it is not.
- **API:** `transport_key_from_name` returns `Status` (was `void`).
  `channel_hash_from_psk(psk, out_hash)` returns `Status` and gives the
  hash through its second argument (was `uint8_t channel_hash_from_psk(psk)`,
  which had no way to report a failure). Both are `[[nodiscard]]`.
- The NULL backend refuses every primitive instead of aborting, so a build
  without a crypto library reports `BackendNotAvailable` from everything
  that needs one. `ed25519_available()` is false there and safe to call.
- The mbedTLS backend no longer aborts if PSA fails to initialise; every
  primitive then refuses.
- The OpenSSL backend clears OpenSSL's error queue on each failure path
  and refuses a random request too large for `RAND_bytes`.

### Tests

- **The specification author's v1.2.1 pack and reference replace v1.0's**
  (`tests/meshcore/vectors/`, as received; v1.2 and its errata both arrived
  on 2026-12-18): 45 packet vectors where there were 29. Every TXT_MSG and
  GRP_TXT vector is read and rebuilt byte for byte, the block-aligned ones
  included (a direct text of 11 characters, channel texts of one and two
  blocks). The 6-byte ACK vectors are
  read; the anonymous sub-type vectors are opened and their layout checked
  on the bytes; the regenerated direct-path vectors drive the forwarding
  tests; the five MULTIPART vectors are read and rebuilt, and the ring key
  each states for its inner ACK is checked against the formula of §7.2.
  Not exercised, and named in the test output: building a 6-byte ACK, a
  decoder for the sub-types, and computing that ring key in the library,
  none of which is written.
- Our cross-check pack is regenerated from the v1.2.1 reference and adds
  the block-filling direct texts the author's pack lacks: two blocks,
  SIGNED_PLAIN and the extended form. Every byte in it is the reference's.
  CLI_DATA vectors no longer state an ACK checksum (§14 of v1.2: not
  acknowledged).
- The form with a zero byte after the text, which neither pack has any
  longer, is built by hand from every pack vector and must read to the
  same text and checksum.
- Seven mutation entries on where a text ends; all are caught. The
  mutation check now runs `test_payload_txt_msg` and `test_payload_grp`
  too.
- `test_backend_failure` replaces the ten NULL-backend death tests: the
  NULL primitives, every crypto call site with no backend, and every call
  site with exactly one primitive failing (the failing stubs leave 0xCC in
  their output, so a call site that used it anyway is caught).
- 46 mutation entries, one per check; all are caught.

## [0.9.0] — 2026-11-30

First tagged pre-release, for testing against real devices. The API may
still change before 1.0.0, which will follow hardware verification.

Developed under the working title **meshcore-lite**; renamed at this
release to live in the meshy repository as its MeshCore module.

### Added

- Frame envelope encode and decode, packet hash, transport codes (§6,
  §7, §10).
- Identity generation with the first-byte rule; Ed25519 to X25519 key
  agreement (§4).
- The AES-128-ECB plus 2-byte HMAC composite and the pairwise, anonymous
  and channel envelopes (§3, §11.1, §12).
- Payload codecs: ADVERT with app-data, TXT_MSG (plain, CLI, signed;
  inline and extended attempt), ACK (4- and 5-byte), KEEP_ALIVE request,
  ANON_REQ room and repeater logins, GRP_TXT, GRP_DATA, PATH return,
  TRACE, MULTIPART, CONTROL discovery (§11).
- ACK CRC for text, signed text and KEEP_ALIVE (§14).
- Receive pipeline: packet-hash and ACK-CRC dedup rings, ADVERT replay
  guard, transport-scope filter, direct, flood and TRACE roles, and
  in-place forwarders (§18).
- Crypto backends: OpenSSL 3.x, mbedTLS 3.x (PSA), and a NULL backend
  for building without a crypto library.
- Strict hex and base64 for channel keys.
- Conformance tests driven by the specification author's three vector
  packs (55 vectors) and a non-authoritative cross-check pack (22
  entries), with all expected values generated from the JSON.
- A deterministic mutation fuzzer under ASan and UBSan (`tests/meshcore/fuzz/`).
- `tools/meshcore/`: `meshy-meshcore-sdr`, a receive-only RTL-SDR listener that
  decodes on-air frames with this library and cross-checks each one
  against the specification author's Python reference, with radio
  presets for the settings networks use in the field (mostly 62.5 kHz);
  `mc-inspect`, the JSON-emitting decoder it drives; and a patch for
  rfcensus's LoRa demodulator adding the narrow bandwidths.
- A runnable example, an ESP-IDF component wrapper, and this
  documentation set.

### Security

Found by review before this release and fixed in it:

- A degenerate peer public key in an ANON_REQ aborted the process.
  Key agreement now fails with `KeyRejected`.
- ADVERTs under a small-order Ed25519 public key verified for any
  content on OpenSSL. `verify_advert` now rejects those keys.
- The in-place forwarders could be driven to an out-of-bounds move by a
  wrong caller flag or a hostile length. They now decode the frame first.
- `path_pop_first` could read past a 64-byte path.
- Base64 decoding was malleable and left partial output on error.
- Shared secrets and derived keys were left on the stack.

### Known limitations

- Not yet tested against a real MeshCore device.
- Stock mbedTLS 3.6 has no Ed25519: on that backend identities cannot be
  created and ADVERTs cannot be signed or verified.
- QR-code provisioning, 64-byte private-key import and any node layer
  (radio, timers, contacts, retries) are not implemented.

See [STATUS.md](STATUS.md) for the full account and [ROADMAP.md](ROADMAP.md)
for what comes next.
