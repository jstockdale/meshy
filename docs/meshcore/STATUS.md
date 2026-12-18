# meshy, the MeshCore side: status at 0.9.1

## Result

**All 55 conformance vectors from the specification's author pass** on
OpenSSL and on mbedTLS, with no warnings and no sanitizer findings.
mbedTLS 3.6 has no Ed25519; that backend's comes from Monocypher, and it
reproduces OpenSSL's keys and signatures byte for byte.

**Not yet done: any exchange with a real MeshCore device.** Nearly every
check so far compares this code with the written specification, the
author's vectors and the author's Python reference. That establishes that
the code matches the specification. It does not establish that the
specification matches the firmware in the field. A first piece of that
now exists: 216 frames from a live network decode as the reference says
they should, and the 17 ADVERTs among them carry signatures that verify,
so the envelope and the ADVERT are what real devices send
([../VALIDATION.md](../VALIDATION.md)). Of the encrypted payloads, one has
been compared: four group messages on the public channel, whose key is in
the author's pack, verify, decrypt and parse as the specification says.
Messages between two nodes and anonymous requests have not, for want of
keys. Seven frames from the same network have a length the specification
does not allow for their type and are refused; that is an open question
for its author ([CORRECTIONS.md](CORRECTIONS.md)). One ADVERT of ours was
sent with no sign yet that a device received it. 0.9.0 exists so that can
be tested; 1.0.0 will be cut when it has been.

```
$ cmake -S . -B build -DMESHY_BUILD_TESTS=OFF -DMESHY_BUILD_KESTREL=OFF -DMESHY_BUILD_MESHCORE=ON -DMESHY_MESHCORE_CRYPTO_BACKEND=OPENSSL && cmake --build build
$ ctest --test-dir build
100% tests passed, 0 tests failed out of 31
```

| Build | ctest | Assertions | Warnings |
|---|---|---|---|
| OpenSSL 3 | 31 passed | 9,547 | 0 |
| mbedTLS 3.6 | 31 passed, none skipped | 9,547 | 0 |
| NULL | 20 passed | 3,424 | 0 |
| OpenSSL + ASan + UBSan | 31 passed | 9,547 | 0 |
| Mutation fuzzer, ASan + UBSan | 35,000,000 iterations (10,000,000 on the released tree) | 0 invariant violations, 0 reports | 0 |

The counts changed again after 1.0.1, from 8,142 to 9,547 on a real
backend and from 3,348 to 3,424 on NULL. Two things did it: the tests of
where a text ends, and the specification author's v1.2.1 pack, which has
45 packet vectors where the v1.0 pack had 29 (direct and channel texts
that fill their block, 6-byte ACKs, anonymous sub-type requests, direct
paths of relays only, and ACKs inside a MULTIPART).

The counts changed at 0.9.1. Ten tests that each checked one NULL backend
primitive called `abort()` became one test, `test_backend_failure`, that
checks every primitive refuses and every call site fails closed (157
assertions on a real backend). `test_ed25519` and two Python checks of
its packs were added (789 assertions). The mbedTLS column now equals the
OpenSSL one: with Ed25519 on that backend nothing is skipped or replaced.

The table is the default build. With `-DMESHY_MESHCORE_BUILD_TOOLS=ON`
and `-DMESHY_MESHCORE_BUILD_FUZZ=ON` two more ctests run (the SDR tool's
end-to-end self-test and a short fuzz pass), 33 in all, and the SDR
tool's own pytest suite has 81 tests.

## How it was checked

After the fourth Q&A round and the specification author's code review,
three independent reviewers read the code against the specification with
different briefs: specification compliance, memory safety, and whether
the tests really exercise the vectors. Their findings were fixed in four
work packages, each reviewed line by line before merging.

What that review found, and what was done:

| Finding | Severity | Resolution |
|---|---|---|
| A peer public key of `y = 1` in an ANON_REQ aborted the process on both crypto backends | remote crash | ECDH is fallible; hostile keys return `KeyRejected` |
| An ADVERT "signed" by a small-order public key verified for any content on OpenSSL | forged identity | `verify_advert` rejects the 14 encodings of the 8 small-order points |
| In-place forwarders trusted a caller flag and the frame's own length fields | out-of-bounds memmove | forwarders decode the frame first and take every offset from that |
| `path_pop_first` read up to 186 bytes from a 64-byte path | out-of-bounds read | bounded |
| TXT_MSG encoder sent attempt 5 as attempt 1 unless the caller also set a flag | wrong bytes on air | attempt form chosen from the attempt value |
| Encoders could emit frames their own decoder rejects | wrong bytes on air | every encoder validates what its decoder checks |
| ACKs were deduplicated by packet hash, not by CRC | protocol deviation | separate CRC ring; 4- and 5-byte forms share an entry |
| CONTROL zero-hop, RAW_CUSTOM and flood TRACE could be relayed | protocol deviation | never forwarded |
| TRACE was handled by forwarders that do not understand its path field | corrupted frames | dedicated `prepare_trace_forward` |
| Base64 accepted several spellings of one key and wrote partial output on error | key handling | strict canonical decode, no partial output |
| Shared secrets and key material left on the stack | hygiene | wiped |
| "Every vector passes" overstated: one vector unused, 52 stated fields never asserted, tests typed their own expected hex | test quality | all expected values generated from the packs; counts asserted; unconsumable items listed by name |

Evidence that the tests can fail:

- The code around Monocypher on the mbedTLS backend was broken in twelve
  ways (a refusal believed, a length off by one, the wrong seed, a key not
  copied out); `test_ed25519` and its neighbours fail for every one.
- The pipeline rules, each check of a crypto backend result, and the
  rules for where a text ends were each removed or broken in turn (126
  mutations: 73, 46 and 7), re-run against the final tree. 125 make a
  test or a compile-time assertion fail. The remaining one removes a null-pointer guard that
  the function it calls now repeats, so behaviour is unchanged.
- Every envelope field in the vector packs was corrupted in turn (31
  mutations); `test_wire` fails for every one.
- The vector-header generators are run against deliberately broken packs
  (38 cases) and must refuse all of them.
- The reviewers' crash and overread reproducers were rebuilt against the
  final tree and no longer reproduce.

## The SDR test tool

`tools/meshcore/meshy-meshcore-sdr` exists to close the gap above. What has been
shown so far:

- Every frame of the synthetic and KEEP_ALIVE packs was modulated to
  LoRa IQ, demodulated, decoded by this library and cross-checked with
  the reference parser, at 62.5 kHz SF7 and SF8 (coding rates 4/5 and
  4/8), 125 kHz SF9 and 250 kHz SF10: 30 of 30 frames in each of the six
  configurations.
- The patch to rfcensus's demodulator was applied to a fresh clone and
  compared with the unpatched version: rfcensus's unit suite has the
  same 24 failures before and after (all pre-existing), the 53 new tests
  pass, and decodes of its four real Meshtastic captures are identical
  except for one packet that fails its CRC in both versions.
- No configured key or derived secret appears in any output file or on
  the terminal (the tool's own tests check this; an independent run over
  the synthetic pack with every fixture key loaded confirmed it).

What has not been shown: reception from a real dongle, and reception of
real MeshCore transmissions. The modulator used for the loopback tests
was written from the same LoRa description as the demodulator, so the
loopback proves they agree with each other. The demodulator's handling
of the second sync symbol was measured on real Meshtastic captures; that
real MeshCore radios (sync word 0x12) behave the same way is expected
but unverified. The sign convention of `--ppm` is likewise unconfirmed
on hardware.

## Known gaps

**Blocking 1.0.0**

1. **No on-air verification.** See above. The SDR listener in `tools/meshcore/`
   and a hardware run are the plan.
2. ~~No Ed25519 on stock mbedTLS.~~ Done at 0.9.1: the mbedTLS backend
   uses Monocypher 4.0.3, vendored unchanged (R4.Q8; see CORRECTIONS.md
   for the choice and its licence).
3. **Open questions with the specification's author** (Round 5): the
   PATH plaintext limit, the TRACE size budget, DISCOVER_REQ lengths, and
   others where the specification and the rulings disagree. The library's
   current behaviour for each is the conservative reading.

**Not implemented**

- QR-code provisioning (specification §16); deferred until there is a
  device to test against.
- Import of the 64-byte private-key form; the layout is ambiguous in the
  specification.
- Channel-collision handling beyond the documented 4-candidate rule's
  primitives; the candidate loop itself is node-layer work.
- The companion (BLE/serial/TCP) protocol; out of scope for a codec.
- Any node layer: radio, timers, contact table, retries, advert schedule.

**Coverage limits**

- Three items in the author's packs cannot be exercised: the raw X25519
  vector and two Curve25519 public-key fields. The backend interface has
  no raw X25519 entry point by design.
- SIGNED_PLAIN and CLI_DATA text and most ADVERT flag combinations are
  covered only by the cross-check pack, which shows agreement with the
  author's Python reference, not with an authoritative vector. Official
  vectors have been requested.
- The KEEP_ALIVE pack has no Python validator.
- Not built or tested on MSVC, on macOS, or on a big-endian target.

## Decisions worth flagging

These go beyond the letter of the specification. Each is documented at
the code and listed in the Round 5 questions.

- Small-order and degenerate public keys are rejected. No honest node can
  hold one.
- Encoders are strict and decoders lenient where the specification says
  so (PATH tail, TRACE reserved flag bits, ADVERT bytes after the fixed
  app-data fields).
- A flood frame already at 63 hops is not forwarded, although the stated
  byte-length test alone would allow it for 1-byte hashes.
- A lenient ACK decode accepts 4 or more bytes and ignores everything
  after the fifth.
- The desktop default backend is OpenSSL.

## File layout

```
include/meshy/meshcore/meshcore.h          umbrella header, backend selection
include/meshy/meshcore/detail/
    common.h endian.h hex.h base64.h       spans, Status, utilities
    crypto_backend.h crypto_*.h            backend interface and three backends
    composite.h identity.h                 encryption composite, identities
    wire.h transport_code.h                frame envelope, packet hash, scopes
    payload_*.h                            one header per payload type
    dedup.h advert_monotonicity.h          fixed-size receive tables
    pipeline.h                             receive-side decisions and forwarders
tools/meshcore/mc_inspect/                          frame decoder that prints JSON (C++)
tools/meshcore/meshy_meshcore_sdr/                  SDR listener (Python) and its tests
tools/meshcore/rfcensus-patches/                    narrow-bandwidth patch for rfcensus
```

6,100 lines of library, 7,600 lines of tests.
