# Examples

Six minimal programs demonstrating the public API. All build with the
top-level Makefile or CMake. The first four use the Meshtastic-compatible
side alone; the fifth receives for two protocols, and the sixth dispatches
all three (Meshtastic, MeshCore, and Kestrel v1). Programs for the
MeshCore and Kestrel sides alone are in [meshcore/](meshcore/) and
[kestrel/](kestrel/).

```
make examples
./examples/build/01_decode_frame
./examples/build/02_build_text_broadcast
./examples/build/03_session_round_trip
./examples/build/04_relay
./examples/build/05_two_protocols
./examples/build/06_three_protocols
```

| Example | Demonstrates |
|---|---|
| `01_decode_frame.cpp`           | `MeshSession::processRx`, channel-PSK decrypt, reading the decoded `MeshData` |
| `02_build_text_broadcast.cpp`   | `MeshSession::buildTextTx`, `MeshSession::radioConfig`, `meshPacketAirtimeMs` |
| `03_session_round_trip.cpp`     | Two sessions exchanging a `want_ack` message; the receiver's auto-ACK feeds back the sender's `ack_for_packet_id` |
| `04_relay.cpp`                  | Relaying a frame the node cannot decrypt: `should_rebroadcast`, `MeshSession::buildRelay`, the `relay_node` byte, the per-role relay delay window, and `is_duplicate` |
| `05_two_protocols.cpp`          | One receive callback for two networks: `meshy::identify` with the radio's sync word and from the bytes alone, `meshy::dispatch`, the tagged frame types `meshy::MeshtasticBytes` and `meshy::MeshCoreBytes`, and what `ambiguous()` means |
| `06_three_protocols.cpp`        | One receive callback for all three networks: Meshtastic (`0x2B`), MeshCore (`0x12`), and Kestrel v1 (`0x56`) via 4-handler `meshy::dispatch` and `meshy::KestrelBytes` |

The first four exercise the channel-PSK paths only. PKI DM examples are deferred
until the next release adds a byte-locked vector to harden that path
(see [../ROADMAP.md](../ROADMAP.md) — "Suggested test vectors").
