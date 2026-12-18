# meshy: the MeshCore side

A C++17 codec for the MeshCore mesh-radio protocol: frames, identities,
encryption, every payload type, and the routing decisions a node makes on
receive. It is one of the protocol sides of
[meshy](../../README.md), lives in `include/meshy/meshcore/`, and is built
from meshy's root. To tell its frames from another side's, see
[More than one protocol](../../README.md#more-than-one-protocol).

> **Not affiliated with, endorsed by, or sponsored by the MeshCore
> project.** "MeshCore" is the name of that project and of its protocol;
> it is used here only to say which protocol this module implements.

- **Status**: 0.9.1, a pre-release for testing. All 55 conformance
  vectors pass on both backends. It reads the frames of a live MeshCore
  network as the reference parser does (216 of 216 that either accepts)
  verifies the signatures on that network's ADVERTs and decrypts group
  messages on its public channel, and it has sent one ADVERT there, which
  an SDR confirmed on the air. **It has not yet exchanged a packet with a
  real MeshCore device**: nothing of ours is known to have been received
  by one, and of theirs only public-channel messages have been decrypted.
  1.0.0 follows that.
  See [STATUS.md](STATUS.md).
- **Target**: ESP-IDF v5.4.1 / ESP32-P4. Linux builds (g++ 13, clang 18)
  are supported for development and testing.
- **Crypto**: OpenSSL 3.x on the desktop, mbedTLS 3.x (PSA) on ESP-IDF.
  mbedTLS has no Ed25519, so on that backend it comes from Monocypher,
  vendored unchanged; see [Crypto backends](#crypto-backends).
- **License**: BSD-3-Clause.

## What's implemented

| Layer | Coverage |
|---|---|
| Frame envelope | header, transport codes, path field with 1/2/3-byte hashes; strict encode, bounds-checked decode |
| Packet hash | 8-byte hash, including the TRACE special case |
| Identity | Ed25519 seed and public key, first-byte rule, Ed25519→X25519 shared secret |
| Encryption | AES-128-ECB + 2-byte HMAC-SHA-256 composite; pairwise, anonymous and channel envelopes |
| Payloads | ADVERT, TXT_MSG (plain, CLI, signed), ACK (4- and 5-byte), REQ KEEP_ALIVE, ANON_REQ logins, GRP_TXT, GRP_DATA, PATH, TRACE, MULTIPART, CONTROL discovery |
| ACK CRC | text, signed text and KEEP_ALIVE forms |
| Transport codes | region scope key and per-packet code |
| Receive pipeline | packet-hash and ACK-CRC dedup, ADVERT replay guard, direct/flood/TRACE role and forwarding helpers |
| Utilities | strict hex and base64 (channel keys) |

The module is a codec plus the per-packet decisions. It does not own a
radio, timers, a contact table or retries; those belong to the node layer
that will sit on top of it. QR-code provisioning and the companion
(BLE/serial) protocol are not implemented. See [ROADMAP.md](ROADMAP.md).

## Quick start

### Build and test

From the root of the meshy tree:

```sh
make meshcore-check        # every configuration, then the reproducers
```

or one configuration by hand:

```sh
cmake -S . -B build -DMESHY_BUILD_TESTS=OFF -DMESHY_BUILD_KESTREL=OFF \
      -DMESHY_BUILD_MESHCORE=ON -DMESHY_MESHCORE_CRYPTO_BACKEND=OPENSSL
cmake --build build
ctest --test-dir build --output-on-failure
```

`MESHY_BUILD_TESTS=OFF` leaves out the Meshtastic-compatible side's vector
runner, which `make test` runs, and `MESHY_BUILD_KESTREL=OFF` the Kestrel
side and its two tests, which `make kestrel-check` runs. What is left is
this side's 31.

The tests need Python 3 (standard library only) to generate their vector
headers. Four optional checks run the spec author's Python reference and
need `pip install cryptography pynacl`; without those packages they are
reported as disabled, not failed.

### Use it

The library is header-only in the stb style: include the header anywhere,
and define `MESHY_MESHCORE_IMPLEMENTATION` in exactly one source file,
which also selects the crypto backend.

```cpp
// one .cpp file in your project
#define MESHY_MESHCORE_CRYPTO_USE_OPENSSL      // or ..._USE_MBEDTLS
#define MESHY_MESHCORE_IMPLEMENTATION
#include <meshy/meshcore/meshcore.h>
```

```cpp
// everywhere else
#include <meshy/meshcore/meshcore.h>
using namespace meshy::meshcore;

// Receive: bytes from the radio -> frame -> text.
Frame f;
if (decode_frame(const_byte_span{ rx, rx_len }, f) != Status::Ok) return;

if (f.payload_type == static_cast<std::uint8_t>(PayloadType::TxtMsg)) {
    std::uint8_t plain[kMaxPacketPayload];
    std::size_t  plain_len = 0;
    // Try each contact whose public key starts with the payload's
    // 1-byte source hash; the MAC tells you which one sent it.
    if (pair_enc_decrypt(my.seed, contact_pubkey, f.payload,
                         byte_span{ plain, sizeof plain }, &plain_len) == Status::Ok) {
        TxtMsgPlaintext msg;
        if (decode_txt_msg_plaintext(const_byte_span{ plain, plain_len }, msg) == Status::Ok) {
            // msg.body is the text; msg.timestamp, msg.attempt, msg.flags
        }
    }
}
```

[`examples/meshcore/text_message/main.cpp`](../../examples/meshcore/text_message/main.cpp) is a
complete program that sends a message from one identity to another and
builds the acknowledgement; it is compiled and run by the test suite.

Every function returns a `Status`, writes only into buffers you pass,
never allocates and never throws. Decoded structures hold spans into the
buffer you decoded from, so keep that buffer alive while you use them.

### Use from CMake

```cmake
add_subdirectory(meshy)               # the root of the meshy tree
target_link_libraries(my_app PRIVATE meshy::meshcore)
```

`meshy::meshcore` compiles the implementation for you with the backend
chosen by `MESHY_MESHCORE_CRYPTO_BACKEND`. Link `meshy::meshcore_headers`
if you would rather define `MESHY_MESHCORE_IMPLEMENTATION` yourself.
Added this way, only the library is built; tests and examples are built
when meshy is the top-level project. `MESHY_BUILD_MESHCORE` is `AUTO` by
default: this side is built when OpenSSL 3 or mbedTLS 3.x is found, and
left out with a message when neither is. Set it to `ON` to make a missing
crypto library an error. The same goes for Python, which only this side's
tests need: with `AUTO` they are left out with a warning where there is no
interpreter, and with `ON` that is an error.

### Use from ESP-IDF

meshy's root is the ESP-IDF component (see the main README). It compiles
this side's source files with the mbedTLS backend, Monocypher's Ed25519
included. Builds for esp32p4 and esp32s3 under ESP-IDF v5.4.1 and has run
on an ESP32-S3; see [tests/device](../../tests/device/README.md) for the
firmware that uses it.

### Alongside the Meshtastic-compatible side

Everything here is in namespace `meshy::meshcore` and every macro starts
with `MESHY_MESHCORE_`, so `<meshy/meshy.h>` and
`<meshy/meshcore/meshcore.h>` can be included in the same file;
`<meshy/protocols.h>` includes both. `meshy::identify` says which side a
received frame belongs to and hands it back tagged, and
`decode_frame(meshy::MeshCoreBytes, Frame&)` takes that tag: a frame
identified as the other protocol does not compile into this decoder.

## Crypto backends

| Backend | SHA-256, HMAC, AES, X25519 | Ed25519 | Use |
|---|---|---|---|
| `OPENSSL` | yes | yes | desktop default; everything works |
| `MBEDTLS` | yes | yes, from Monocypher | ESP-IDF |
| `NULL` | refuses | refuses | builds and tests the non-crypto half with no library present; everything that needs crypto returns `Status::BackendNotAvailable` |

mbedTLS 3.6 declares the PSA EdDSA interface but ships no implementation
of it. The mbedTLS backend therefore takes its Ed25519 from
[Monocypher](https://monocypher.org/) 4.0.3, a small third-party library
vendored unchanged in `src/monocypher/` under its 2-clause BSD licence
([THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md)). It is compiled
into a namespace of its own, so it does not collide with a Monocypher the
application links. Everything else on that backend (hashing, HMAC, AES,
key agreement, random numbers) is still mbedTLS.

Both backends give the same answers: `test_ed25519` holds each to the five
Ed25519 vectors of RFC 8032 and to 128 key pairs and signatures made with
OpenSSL, which the mbedTLS build reproduces byte for byte, and to 255
broken signatures that OpenSSL refuses.

A build on the mbedTLS backend compiles three source files:
`src/meshcore_impl.cpp`, `src/meshcore_monocypher.cpp` and
`src/meshcore_ed25519_monocypher.cpp`. meshy's CMake targets and ESP-IDF
component do this for you.

## Conformance

| Pack | Vectors | Source |
|---|---|---|
| Bootstrap (crypto primitives) | 21 | spec author |
| Synthetic (frames and payloads), v1.2.1 | 45 | spec author |
| KEEP_ALIVE and ACK forms | 5 | spec author |
| Cross-check (signed and CLI text, texts that fill their block, ADVERT flag combinations) | 26 | generated from the spec author's Python reference; not authoritative |

| Build | ctest | Assertions |
|---|---|---|
| OpenSSL | 31 / 31 | 9,547 |
| mbedTLS 3.6 | 31 / 31 | 9,547 |
| NULL | 20 / 20 | 3,424 |
| OpenSSL + ASan + UBSan | 31 / 31 | 9,547 |

All builds are warning-free under `-Wall -Wextra -Wpedantic -Wconversion`
and more. A deterministic mutation fuzzer (`tests/meshcore/fuzz/`) has run
35 million iterations against this code under ASan and UBSan with no
finding, the last 10 million on the released tree.

One bootstrap vector (raw X25519) and two Curve25519 public-key fields
are not exercised: the backend interface has no raw X25519 entry point.
The test output lists them by name.

## Test tools

`tools/meshcore/` holds a receive-only SDR listener for checking this library
against real MeshCore traffic. `meshy-meshcore-sdr` demodulates LoRa from
an RTL-SDR dongle or a recording, decodes each frame with this library
(through the helper `mc-inspect`), and compares the result with the
specification author's Python reference parser. Any difference is
reported as a `DISAGREEMENT`. It never transmits.

```sh
cmake -B build/tools -DMESHY_MESHCORE_BUILD_TOOLS=ON && cmake --build build/tools
meshy-meshcore-sdr doctor && meshy-meshcore-sdr selftest
meshy-meshcore-sdr listen --rtl-sdr --preset us-ca --keys keys.json --jsonl session.jsonl
```

It uses the LoRa demodulator from
[rfcensus](https://github.com/jstockdale/rfcensus), which needs the patch
in `tools/meshcore/rfcensus-patches/` to receive the 62.5 kHz bandwidth most
MeshCore networks use. [tools/meshcore/README.md](../../tools/meshcore/README.md) has the
install steps, a first-session walkthrough and what to send back. The
tool has been exercised on synthetic signals, on rfcensus's real
Meshtastic captures, and on an RTL-SDR dongle, where it received live
Meshtastic frames correctly (meshy's other side decrypted them). It has
not yet received real MeshCore traffic: see
[docs/VALIDATION.md](../VALIDATION.md).

## Cleanroom

This module was written without reading MeshCore's source code or any
third-party implementation of the protocol. Its only protocol inputs are
a written specification, four rounds of written questions and answers
with the specification's author, that author's Python reference and
vector packs, and one use of MeshCore's public user documentation for
radio presets. [CORRECTIONS.md](CORRECTIONS.md) records every ruling and
where each fact came from; [CONTRIBUTING.md](CONTRIBUTING.md) has the
rules that keep it that way.

## Security notes

Read [SECURITY.md](SECURITY.md) before deploying. In short: the
protocol's own cryptography is weak by modern standards (ECB mode, a
2-byte authentication tag), this module adds hardening the protocol does
not specify (it rejects degenerate and small-order keys), and the
fixed-size dedup tables can be flushed by anyone in radio range.

## Layout

Paths from the root of the meshy tree:

```
include/meshy/meshcore/   meshcore.h and detail/*.h, the library
src/meshcore_impl.cpp     the one translation unit behind meshy::meshcore
examples/meshcore/        complete programs, run as tests
tests/meshcore/           unit tests, vector packs, generators, fuzzer, reproducers,
                          build-matrix.sh, mutation_check.py
tools/meshcore/           SDR listener and mc-inspect, for on-air testing
tests/device/             firmware for real boards, including a MeshCore sniffer
docs/meshcore/            this file and the documents below
```

## Documentation

- [API.md](API.md): every public function, by header
- [SECURITY.md](SECURITY.md): threat notes and limits
- [tools/meshcore/README.md](../../tools/meshcore/README.md): the SDR test tool
- [STATUS.md](STATUS.md): what was verified and how, known gaps
- [ROADMAP.md](ROADMAP.md): what stands between this pre-release and 1.0.0, and after
- [CHANGELOG.md](CHANGELOG.md)
- [CORRECTIONS.md](CORRECTIONS.md): the specification Q&A record
- [CONTRIBUTING.md](CONTRIBUTING.md): cleanroom rules, test discipline
