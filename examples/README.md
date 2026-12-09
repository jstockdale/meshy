# Examples

Five minimal programs demonstrating the public API. All build with the
top-level Makefile or CMake. The first four use the Meshtastic-compatible
side alone; the fifth receives for both protocols. Programs for the
MeshCore side alone are in [meshcore/](meshcore/).

```
make examples
./examples/build/01_decode_frame
./examples/build/02_build_text_broadcast
./examples/build/03_session_round_trip
./examples/build/04_relay
./examples/build/05_two_protocols
```

| Example | Demonstrates |
|---|---|
| `01_decode_frame.cpp`           | `MeshSession::processRx`, channel-PSK decrypt, reading the decoded `MeshData` |
| `02_build_text_broadcast.cpp`   | `MeshSession::buildTextTx`, `MeshSession::radioConfig`, `meshPacketAirtimeMs` |
| `03_session_round_trip.cpp`     | Two sessions exchanging a `want_ack` message; the receiver's auto-ACK feeds back the sender's `ack_for_packet_id` |
| `04_relay.cpp`                  | Relaying a frame the node cannot decrypt: `should_rebroadcast`, `MeshSession::buildRelay`, the `relay_node` byte, the per-role relay delay window, and `is_duplicate` |
| `05_two_protocols.cpp`          | One receive callback for two networks: `meshy::identify` with the radio's sync word and from the bytes alone, `meshy::dispatch`, the tagged frame types `meshy::MeshtasticBytes` and `meshy::MeshCoreBytes`, and what `ambiguous()` means |

The first four exercise the channel-PSK paths only. PKI DM examples are deferred
until the next release adds a byte-locked vector to harden that path
(see [../ROADMAP.md](../ROADMAP.md) — "Suggested test vectors").
