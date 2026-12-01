<!-- MESHY-MIGRATE-IGNORE -->
# meshy

A header-only C++17 library implementing a wire-compatible subset of the
Meshtastic® mesh-radio protocol, sufficient to participate as a CLIENT,
CLIENT_MUTE, or ROUTER_LATE node on a sub-GHz LoRa mesh.

> **Not affiliated with, endorsed by, or sponsored by the Meshtastic
> project or Meshtastic LLC.** "Meshtastic" is a registered trademark of
> Meshtastic LLC; it is used here only to name the protocol with which
> this library is wire-compatible (nominative use).

- **Status**: 1.0.1. **136 / 136 conformance vectors pass.**
- **Target**: ESP-IDF v5.4.1 / ESP32-P4. Off-target builds (Linux, g++ 13)
  are supported for validation and unit testing.
- **Crypto**: mbedtls 3.x (ESP-IDF) or 2.28+ (off-target via compat shim).
- **License**: BSD-3-Clause.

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
| Flooding / dedup | packet history, role-aware rebroadcast |
| Frequency-slot math | DJB2-driven channel slot selection |
| Airtime / CSMA | Semtech AN1200.13 formula, SNR-weighted backoff |
| MeshSession | full RX→decrypt→ACK pipeline, automatic key learning |

For features deferred to follow-up passes (full ReliableRouter,
NextHopRouter, traceroute, MQTT bridge, etc.) see [ROADMAP.md](ROADMAP.md).

## Renamed from the pre-release name

This project was developed under a working name that referenced the
Meshtastic trademark; at 1.0.0 it was renamed to `meshy`. If you have an
existing checkout against the pre-release name, run the included codemod
on your source tree:

<!-- MESHY-MIGRATE-IGNORE -->
```sh
scripts/migrate_from_meshtastic_lite.sh --dry-run path/to/your/code
scripts/migrate_from_meshtastic_lite.sh path/to/your/code
```

See [scripts/README.md](scripts/README.md) for what it rewrites and how
to exclude files. Public API symbols (`MeshSession`, `meshBuildPacket`,
etc.) are unchanged — only the library's own name moved.

## Quick start

### Integrate into your project

The library is header-only. Drop `include/meshy/` somewhere on your
include path, link against mbedtls, and you're done.

```cpp
#include <meshy/meshy.h>

MeshSession session;
session.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, /*node_num=*/0x12345678);
session.channels.addDefaultChannel();   // adds the well-known LongFast channel

// Build a text broadcast.
uint8_t frame[256];
size_t  n = session.buildTextTx(/*channel_idx=*/0, MESH_ADDR_BROADCAST,
                                "hello mesh", /*want_ack=*/false,
                                /*ok_to_mqtt=*/false, frame);
// TX `frame[0..n)` over your LoRa driver of choice.
```

For receiving:

```cpp
MeshRxResult rx{};
if (session.processRx(frame, n, rssi, snr, &rx) && rx.decrypted) {
    if (rx.data.portnum == PORT_TEXT_MESSAGE) {
        // rx.data.payload[..rx.data.payload_len] is the UTF-8 text
    }

    // Auto-ACK is built (if applicable) into a pull-model output buffer.
    if (const uint8_t* ack = session.pendingAckBytes()) {
        // TX `ack[0..session.pendingAckLen())` over your radio.
        session.clearPendingAck();
    }
}
```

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
It's header-only and pulls in IDF's own mbedtls.

### Use from desktop CMake

As a subdirectory:

```cmake
add_subdirectory(meshy)
target_link_libraries(your_app PRIVATE meshy::meshy)
```

Or install it (`cmake -S . -B build && cmake --install build`) and use
`find_package(meshy REQUIRED)` with the same `meshy::meshy` target.
The target carries the include path, C++17, and the mbedtls link.

## Wire compatibility

The library produces byte-identical output to the upstream Meshtastic
protocol on all tested code paths. Conformance is locked by 136 test
vectors covering every normative behavior. See
[STATUS.md](STATUS.md#fix-n-items-all-five-locked-tamper-verified) for
the corrected behaviors that this library implements (and that earlier
implementations got wrong).

## Cleanroom

This is a cleanroom implementation. It was written from a wire-format
specification document; no upstream Meshtastic source code was consulted.
See [CONTRIBUTING.md](CONTRIBUTING.md) before submitting changes.

## Layout

```
include/meshy/    public headers
tests/            conformance test runner + JSON vectors
examples/         minimal usage examples
scripts/          rename codemod for pre-1.0 users
docs/             API reference
```

## Documentation

- [STATUS.md](STATUS.md) — what's implemented, key decisions
- [ROADMAP.md](ROADMAP.md) — what's deferred
- [CHANGELOG.md](CHANGELOG.md) — version history
- [docs/API.md](docs/API.md) — public API reference
- [CONTRIBUTING.md](CONTRIBUTING.md) — cleanroom contribution rules
