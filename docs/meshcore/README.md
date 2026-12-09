# meshy — MeshCore module

A header-only C++17 codec for the MeshCore mesh-radio protocol: frames,
identities, encryption, every payload type, and the routing decisions a
node makes on receive. It is the second protocol module of
[meshy](https://github.com/jstockdale/meshy) and builds on its own.

> **Not affiliated with, endorsed by, or sponsored by the MeshCore
> project.** "MeshCore" is the name of that project and of its protocol;
> it is used here only to say which protocol this module implements.

- **Status**: 0.9.0, a pre-release for testing. All 55 conformance
  vectors pass (OpenSSL backend). **It has not yet exchanged a packet
  with a real MeshCore device**; 1.0.0 follows hardware verification.
  See [STATUS.md](STATUS.md).
- **Target**: ESP-IDF v5.4.1 / ESP32-P4. Linux builds (g++ 13, clang 18)
  are supported for development and testing.
- **Crypto**: OpenSSL 3.x on the desktop, mbedTLS 3.x (PSA) on ESP-IDF.
  Stock mbedTLS has no Ed25519; read [Crypto backends](#crypto-backends)
  before building a node on it.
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

```sh
cmake -B build -DMESHY_MESHCORE_CRYPTO_BACKEND=OPENSSL
cmake --build build
ctest --test-dir build --output-on-failure
```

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
add_subdirectory(meshcore)            # this directory
target_link_libraries(my_app PRIVATE meshy::meshcore)
```

`meshy::meshcore` compiles the implementation for you with the backend
chosen by `MESHY_MESHCORE_CRYPTO_BACKEND`. Link `meshy::meshcore_headers`
if you would rather define `MESHY_MESHCORE_IMPLEMENTATION` yourself.
Added this way, the module builds the library only; tests and examples
are built when it is the top-level project.

### Use from ESP-IDF

`components/meshy-meshcore/` is a component wrapper. Point
`EXTRA_COMPONENT_DIRS` at it; it selects the mbedTLS backend.

### Alongside the Meshtastic-compatible module

Everything here is in namespace `meshy::meshcore` and every macro starts
with `MESHY_MESHCORE_`, so `<meshy/meshy.h>` and
`<meshy/meshcore/meshcore.h>` can be included in the same file.

## Crypto backends

| Backend | SHA-256, HMAC, AES, X25519 | Ed25519 | Use |
|---|---|---|---|
| `OPENSSL` | yes | yes | desktop default; everything works |
| `MBEDTLS` | yes | **no, with stock mbedTLS 3.6** | ESP-IDF |
| `NULL` | refuses | refuses | builds and tests the non-crypto half with no library present; everything that needs crypto returns `Status::BackendNotAvailable` |

mbedTLS 3.6 declares the PSA EdDSA interface but ships no implementation
of it. On that backend `ed25519_available()` returns false, identity
creation and ADVERT signing return `Status::BackendNotAvailable`, and
`verify_advert()` rejects every advert. Message encryption and decryption
still work with an identity created elsewhere. A real ESP32 node needs an
Ed25519 implementation behind the backend interface; that is the first
item on the roadmap and a condition of 1.0.0.

## Conformance

| Pack | Vectors | Source |
|---|---|---|
| Bootstrap (crypto primitives) | 21 | spec author |
| Synthetic (frames and payloads) | 29 | spec author |
| KEEP_ALIVE and ACK forms | 5 | spec author |
| Cross-check (signed and CLI text, ADVERT flag combinations) | 22 | generated from the spec author's Python reference; not authoritative |

| Build | ctest | Assertions |
|---|---|---|
| OpenSSL | 28 / 28 | 7,323 |
| mbedTLS 3.6 | 27 passed, 1 skipped | 7,208 |
| NULL | 18 / 18 | 3,348 |
| OpenSSL + ASan + UBSan | 28 / 28 | 7,323 |

All builds are warning-free under `-Wall -Wextra -Wpedantic -Wconversion`
and more. A deterministic mutation fuzzer (`tests/meshcore/fuzz/`) has run
35 million iterations against this code under ASan and UBSan with no
finding, the last 10 million on the released tree.

One bootstrap vector (raw X25519) and two Curve25519 public-key fields
are not exercised: the backend interface has no raw X25519 entry point.
The test output lists them by name. On mbedTLS the Ed25519 vectors are
replaced by checks of the documented failure behaviour.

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
tool has been exercised on synthetic signals and on rfcensus's real
Meshtastic captures; it has not yet been run on a dongle or on real
MeshCore traffic.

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

Read [docs/SECURITY.md](SECURITY.md) before deploying. In short: the
protocol's own cryptography is weak by modern standards (ECB mode, a
2-byte authentication tag), this module adds hardening the protocol does
not specify (it rejects degenerate and small-order keys), and the
fixed-size dedup tables can be flushed by anyone in radio range.

## Layout

```
include/meshy/meshcore/   meshcore.h and detail/*.h, the library
src/                      the one translation unit behind meshy::meshcore
examples/                 complete programs, run as tests
tests/meshcore/                    unit tests, vector packs, generators, fuzzer
tools/                    SDR listener and mc-inspect, for on-air testing
components/               ESP-IDF component wrapper
docs/                     API reference, security notes
```

## Documentation

- [docs/API.md](API.md): every public function, by header
- [docs/SECURITY.md](SECURITY.md): threat notes and limits
- [tools/meshcore/README.md](../../tools/meshcore/README.md): the SDR test tool
- [STATUS.md](STATUS.md): what was verified and how, known gaps
- [ROADMAP.md](ROADMAP.md): what stands between 0.9.0 and 1.0.0, and after
- [CHANGELOG.md](CHANGELOG.md)
- [CORRECTIONS.md](CORRECTIONS.md): the specification Q&A record
- [CONTRIBUTING.md](CONTRIBUTING.md): cleanroom rules, test discipline
