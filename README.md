<!-- MESHY-MIGRATE-IGNORE -->
# meshy

A C++17 library for LoRa mesh radio protocols. It implements a
wire-compatible subset of three of them (Meshtastic-compatible, MeshCore,
and Kestrel v1), keeps them apart at the type level, and tells you which
one a received frame belongs to.

| Side | Speaks | State | Builds as |
|---|---|---|---|
| Meshtastic-compatible | a subset of the Meshtastic® protocol, sufficient to participate as a CLIENT, CLIENT_MUTE, or ROUTER_LATE node | released; validated on a device and on the air | header-only, mbedtls |
| MeshCore | a subset of the MeshCore protocol: the frame envelope, the encrypted payloads, and the receive and forwarding rules | pre-release; passes every vector from the specification's author, runs on an ESP32-S3, reads a live network's frames as the reference parser does and verifies the signatures on its ADVERTs; it has not yet exchanged a packet with a real device | headers plus source files; OpenSSL 3, or mbedTLS 3.x with Monocypher for Ed25519 |
| Kestrel v1 | Kestrel v1 (<https://github.com/kitchensinklabs/kestrel>, RFC-0001..RFC-0006): 26-byte wire frames, Deterministic CBOR, Ed25519 beacons, Noise_IK/IKpsk2 ratcheted DMs, Mode A/B groups, RFC-0006 BLE piconet & `GatewayEnvelope` | passes all checked-in official Kestrel v1 conformance vector packs (`tests/kestrel/vectors/`) across Monocypher, OpenSSL 3, and NULL backends | headers plus `src/kestrel_impl.cpp`; Monocypher (default, zero external deps), OpenSSL 3, or NULL |

The first is the original library and everything below up to
[Two protocols](#two-protocols) is about it. It has not moved: a program
that includes `<meshy/meshy.h>` and uses `MeshSession` builds and behaves
as before. The second has its own documentation in
[docs/meshcore/](docs/meshcore/README.md).

> **Not affiliated with, endorsed by, or sponsored by the Meshtastic
> project or Meshtastic LLC.** "Meshtastic" is a registered trademark of
> Meshtastic LLC; it is used here only to name the protocol with which
> this library is wire-compatible (nominative use).
>
> **Not affiliated with, endorsed by, or sponsored by the MeshCore project
> either.** "MeshCore" is used here only to name the protocol. Both sides
> are written from wire-format specifications, not from either project's
> source ([CONTRIBUTING.md](CONTRIBUTING.md)).

- **Status**: 1.0.1 is the latest tagged release. `main` also carries the
  audit and on-device validation fixes made since, the MeshCore side, the
  Kestrel v1 side, and the three-protocol front door, none of which are in
  a tagged release yet. **429 / 429 conformance vectors pass.** Coming from
  the pre-release name, 1.0.0 or 1.0.1? See [Upgrading](#upgrading).
- **Target**: ESP-IDF v5.4.1 / ESP32-P4. Off-target builds (Linux, g++ 13)
  are supported for validation and unit testing.
- **Crypto**: for the Meshtastic-compatible side, mbedtls 3.x (ESP-IDF) or
  2.28+ (off-target via compat shim), or OpenSSL 3 on a desktop
  (`-DMESH_CRYPTO_USE_OPENSSL=1`); for the MeshCore side, OpenSSL 3 or
  mbedTLS 3.x (with Monocypher for Ed25519); for the Kestrel v1 side,
  vendored Monocypher 4.0.3 by default (`MESHY_KESTREL_CRYPTO_BACKEND=MONOCYPHER`),
  or OpenSSL 3 (`OPENSSL`), or fail-closed `NULL`. Default builds therefore
  compile Monocypher, vendored unchanged under its 2-clause BSD licence
  ([THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)); pass
  `-DMESHY_KESTREL_CRYPTO_BACKEND=OPENSSL` (or `-DMESHY_BUILD_KESTREL=OFF`)
  for a desktop build on OpenSSL alone.
- **License**: BSD-3-Clause for everything of meshy's.

## What's implemented

| Layer | Coverage |
|---|---|
| 16-byte LoRa frame header | parse + build, all flag combinations |
| Channel-PSK encryption | AES-128 / AES-256 CTR with 4-byte counter |
| PKI for unicast DMs | x25519 ECDH + SHA-256 + AES-256-CCM (M=8) |
| Channel hash + PSK expansion | full upstream-compatible behavior |
| Protobuf wire format | varint, zigzag, fixed32/64, length-delimited |
| Data envelope + portnum messages | Text, NodeInfo (User), Position, Telemetry, Routing |
| Routing port (ACK/NAK) | encode + decode, request_id plumbing |
| Flooding / dedup | packet history, duplicate flag, relay of traffic the node cannot decrypt, `relay_node` stamping |
| Frequency-slot math | DJB2-driven channel slot selection |
| Airtime / CSMA | Semtech AN1200.13 formula, SNR-weighted backoff, per-role relay windows |
| MeshSession | full RX→decrypt→ACK pipeline, hop-aware auto-ACK, trust-on-first-use key learning, unpredictable non-repeating packet ids |

For features deferred to follow-up passes (full ReliableRouter,
NextHopRouter, traceroute, MQTT bridge, etc.) see [ROADMAP.md](ROADMAP.md).

## Quick start

### Integrate into your project

The library is header-only. Drop `include/meshy/` somewhere on your
include path, link against mbedtls, and you're done.

```cpp
#include <meshy/meshy.h>

MeshSession session;
session.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, /*node_num=*/0x12345678);
session.channels.addDefaultChannel();   // adds the well-known LongFast channel

// Build a text broadcast. A frame is at most MESH_MAX_PAYLOAD (255) bytes.
uint8_t frame[MESH_MAX_PAYLOAD];
size_t  n = session.buildTextTx(/*channel_idx=*/0, MESH_ADDR_BROADCAST,
                                "hello mesh", /*want_ack=*/false,
                                /*ok_to_mqtt=*/false, frame);
if (n > 0) {
    // TX `frame[0..n)` over your LoRa driver of choice.
}   // n == 0: the message does not fit in one frame, or the channel is bad.
```

For receiving:

```cpp
MeshRxResult rx{};
if (session.processRx(raw, raw_len, rssi, snr, &rx)) {
    // 1. The auto-ACK, if this frame needed one. It is a single slot that
    //    the next processRx call empties, so send it now.
    if (const uint8_t* ack = session.pendingAckBytes()) {
        // TX `ack[0..session.pendingAckLen())` over your radio.
        session.clearPendingAck();
    }

    // 2. The message, if we could read it and have not seen it before.
    if (rx.decrypted && !rx.is_duplicate) {
        if (rx.data.portnum == PORT_TEXT_MESSAGE) {
            // rx.data.payload[..rx.data.payload_len] is the UTF-8 text
        }
    }

    // 3. The relay. This does not depend on step 2: a mesh node passes on
    //    traffic it cannot decrypt.
    if (rx.should_rebroadcast) {
        uint8_t relay[MESH_MAX_PAYLOAD];
        size_t  rn = session.buildRelay(relay, raw, raw_len);
        uint32_t delay_ms = meshRebroadcastDelayMs(session.preset, session.role, snr);
        // TX `relay[0..rn)` after delay_ms.
    }
}
```

`processRx` returns true for any frame that parses. Check `rx.decrypted`
before reading `rx.data`.

See [examples/](examples/) for runnable programs.

### Build the test runner (optional)

```sh
make test
```

Requires `g++` (C++17), `libmbedtls-dev`, and `nlohmann-json3-dev`. On
Ubuntu 24.04:

```sh
apt-get install -y g++ libmbedtls-dev nlohmann-json3-dev
make test
```

### Use from ESP-IDF

The repo root is an ESP-IDF component. Put it under your project's
`components/` directory:

```sh
git submodule add https://github.com/jstockdale/meshy.git components/meshy
```

or pull it through the component manager in `main/idf_component.yml`:

```yaml
dependencies:
  meshy:
    git: https://github.com/jstockdale/meshy.git
    version: v1.0.1
```

Then add `meshy` to `REQUIRES` (or `PRIV_REQUIRES`) in the
`idf_component_register()` call of whichever component includes it.
It pulls in IDF's own mbedtls. The Meshtastic-compatible side is
header-only; the component also compiles the MeshCore side's three source
files (its implementation, and Monocypher for Ed25519), which the linker
leaves out of a program that does not use that side.

### Use from desktop CMake

As a subdirectory:

```cmake
add_subdirectory(meshy)
target_link_libraries(your_app PRIVATE meshy::meshy)
```

Or install it (`cmake -S . -B build && cmake --install build`) and use
`find_package(meshy REQUIRED)` with the same `meshy::meshy` target.
The target carries the include path, C++17, and the mbedtls link.

### Use OpenSSL instead of mbedtls

On a desktop the Meshtastic-compatible side can take its crypto from
OpenSSL 3. Define `MESH_CRYPTO_USE_OPENSSL=1` for every source file that
includes meshy and link `-lcrypto`; no mbedtls is needed:

```sh
g++ -std=c++17 -DMESH_CRYPTO_USE_OPENSSL=1 -I include app.cpp -o app -lcrypto
```

With CMake, configure meshy with `-DMESHY_CRYPTO_BACKEND=OPENSSL` and the
`meshy::meshy` target carries the definition and the link.

The bytes on the air are the same from either library: all 429 conformance
vectors pass on both, and `make cross-backend` has each library answer a
few thousand generated cases and the other agree with every one. mbedtls
stays the default, and the only choice under ESP-IDF.

## Two protocols

A program that receives for both networks includes `<meshy/protocols.h>`
and asks `meshy::identify` which protocol each frame is:

```cpp
#include <meshy/protocols.h>

void onFrame(const uint8_t* raw, size_t len, uint8_t sync_word, float rssi, float snr) {
    meshy::dispatch(meshy::identify(raw, len, sync_word),
        [&](meshy::MeshtasticBytes frame) {
            MeshRxResult rx{};
            if (session.processRx(frame, rssi, snr, &rx) && rx.decrypted) { /* ... */ }
        },
        [&](meshy::MeshCoreBytes frame) {
            meshy::meshcore::Frame f;
            if (meshy::meshcore::decode_frame(frame, f) == meshy::meshcore::Status::Ok) { /* ... */ }
        },
        [&](const meshy::Identified&) { /* neither network's frame */ });
}
```

Neither protocol puts its name in a frame. What separates them on the air
is the LoRa sync word, `meshy::kSyncWordMeshtastic` (0x2B) or
`meshy::kSyncWordMeshCore` (0x12): a radio delivers only frames sent with
the sync word it is set to, so the caller knows it, and
`identify(raw, len, sync_word)` answers from it. For bytes with no such
history (a log, a capture file) `identify(raw, len)` reports which
protocols' framing the bytes satisfy and names one only when exactly one
does. It often cannot tell, and says so with `ambiguous()`: a
Meshtastic-compatible frame is a 16-byte header and a payload with no fixed
values, so any 16 to 255 bytes satisfy it.

The frame comes back tagged with its protocol. `MeshSession::processRx`
and `meshParsePacket` take `meshy::MeshtasticBytes`;
`meshy::meshcore::decode_frame` takes `meshy::MeshCoreBytes`; neither tag
converts to the other. Handing a frame to the wrong decoder is a compile
error, not a frame that happens to parse.

The Meshtastic-compatible API keeps its global names. For code that handles
both and wants each call to say which protocol it is for,
`<meshy/meshtastic/meshtastic.h>` gives the same types a second spelling:
`meshy::meshtastic::Session` is `MeshSession`.

Linking: identifying frames and decoding either envelope is header-only.
Decrypting MeshCore payloads needs that side's compiled part: link
`meshy::meshcore` from CMake, or see
[docs/meshcore/README.md](docs/meshcore/README.md). A runnable version of
the code above is [examples/05_two_protocols.cpp](examples/05_two_protocols.cpp).

## Wire compatibility

The library produces byte-identical output to the upstream Meshtastic
protocol on all tested code paths. Conformance is locked by 429 test
vectors covering every normative behavior. See
[STATUS.md](STATUS.md#fix-n-items-all-five-locked-tamper-verified) for
the corrected behaviors that this library implements (and that earlier
implementations got wrong).

## Upgrading

[docs/MIGRATION.md](docs/MIGRATION.md) is the full guide, with before and
after code for each change and a step-by-step checklist written for coding
agents. Where to start depends on what your project uses now.

### From the pre-release name and repository

Before 1.0.0 this library was developed under a working name that
referenced the Meshtastic trademark. It was renamed to `meshy` and its
repository is <https://github.com/jstockdale/meshy>. Only the library's own
name moved: the repository, the include path (`<meshy/meshy.h>`), the CMake
package and target (`meshy::meshy`) and the `MESHY_` build options. Public
API symbols (`MeshSession`, `meshBuildPacket`, etc.) are unchanged.

First replace your copy of the library (a submodule, copied headers or a
dependency URL) with one from the new repository. Then run the rename
codemod on your own source tree:

<!-- MESHY-MIGRATE-IGNORE -->
```sh
scripts/migrate_from_meshtastic_lite.sh --dry-run path/to/your/code
scripts/migrate_from_meshtastic_lite.sh path/to/your/code
```

The dry run lists what it would change and what it would leave for you to
review. Part 1 of the guide has the steps in full, and
[scripts/README.md](scripts/README.md) says what the script rewrites and
how to exclude files.

### From 1.0.0 to 1.0.1

1.0.1 changed no wire format and no public API, so application code needs
no edits. It is the first release that builds against mbedtls 3.x, which
ESP-IDF 5.4 ships. The CMake options became `MESHY_BUILD_TESTS` and
`MESHY_BUILD_EXAMPLES`, and `find_package(meshy)` works from an installed
prefix. Part 2 of the guide lists what to check in your build.

### From 1.0.1 to the current `main`

`main` has fixes made after 1.0.1, from a protocol and wire-compatibility
audit and from testing on a device and on the air. They are listed under
"Unreleased" in [CHANGELOG.md](CHANGELOG.md) and are not in a tagged
release yet, so this part applies if you build from `main` and not if you
use the `v1.0.1` tag. Nothing was removed and code written for 1.0.x still
compiles, but one function is deprecated and several behaviors changed.
Part 3 of the guide covers each one. The short version:

| If your code... | Do this |
|---|---|
| calls `meshBuildRelay(out, raw, len)` | **Deprecated.** Use `session.buildRelay(out, raw, len)`, or add your node number as a fourth argument. The old form does not set the `relay_node` byte. |
| treats a true return from `processRx` as "decrypted" | Check `rx.decrypted` before reading `rx.data`. `processRx` now returns true for any frame that parses, so that frames the node cannot read can still be relayed. |
| relays only inside `if (rx.decrypted)` | Move the relay out. `rx.should_rebroadcast` is valid whether or not the frame decrypted. |
| delivers every decoded message to the user | Skip it when `rx.is_duplicate` is set. That also covers your own messages relayed back to you (`rx.is_own_echo`). |
| calls `node_keys.setKey()` to change a peer's key | Use `replaceKey()`. `setKey()` now keeps the first key it was given and returns false for a different one. Watch `rx.key_mismatch`. |
| ignores the return value of a TX builder | Handle 0. Oversized messages are refused instead of overflowing the frame. |
| fills a `MeshCryptoKey` by hand | `length` must be 0, 16 or 32; anything else now fails. |
| seeds `rand()` so packet ids differ per boot | No longer needed. Ids and backoff delays now come from the library's RNG. Tests that expect fixed ids call `id_gen.reseed()`. |
| stores more than 64 peer keys | `setKey` can now return false: keys you store are never evicted. Use `removeKey` to make room. |
| relies on a peer's key staying known | Store it with `pinKey` or `setKey`. A key that was only learned from the air can be evicted. |
| sets `id_gen.counter` and `id_gen.random_base` to choose packet ids | Call `id_gen.reseed(base)`. Ids are no longer consecutive unless you do. |
| passes a `rand_fn` to `buildDmTx` or `buildTextDm` | Drop the argument; the library draws the PKI nonce itself and reports a failed draw. |
| builds with `MESH_CRYPTO_USE_MBEDTLS=0` | Define `MESH_RANDOM_U32_OVERRIDE`. Without a random source the build stops. |
| calls meshy from more than one thread | Define `MESHY_RNG_LOCK()` and `MESHY_RNG_UNLOCK()`. The DRBG is shared by all sessions. |

To silence the deprecation warning while you migrate, define
`MESHY_NO_DEPRECATION_WARNINGS` before including meshy.

If you are a coding agent integrating or upgrading meshy in another
project: read [docs/MIGRATION.md](docs/MIGRATION.md) and follow its
"Checklist for coding agents" section, which starts by working out which
of the three cases above applies, then build with warnings enabled.
[docs/API.md](docs/API.md) lists every public symbol and marks the
deprecated ones. Do not edit files under `include/meshy/` in the
integrating project.

## Cleanroom

This is a cleanroom implementation. It was written from a wire-format
specification document; no upstream Meshtastic source code was consulted.
See [CONTRIBUTING.md](CONTRIBUTING.md) before submitting changes.

## Layout

```
include/meshy/    public headers
tests/            conformance test runner + JSON vectors; tests/device runs on hardware
examples/         minimal usage examples
scripts/          rename codemod for pre-1.0 users
docs/             API reference, upgrade guide, validation report
```

## Documentation

- [STATUS.md](STATUS.md) — what's implemented, key decisions
- [ROADMAP.md](ROADMAP.md) — what's deferred
- [CHANGELOG.md](CHANGELOG.md) — version history
- [docs/API.md](docs/API.md) — public API reference
- [docs/MIGRATION.md](docs/MIGRATION.md) — upgrading from the pre-release name, 1.0.0 or 1.0.1, for people and coding agents
- [docs/VALIDATION.md](docs/VALIDATION.md) — on-device and on-air test results
- [CONTRIBUTING.md](CONTRIBUTING.md) — cleanroom contribution rules
