# Kestrel v1 Conformance Vector Packs

Authoritative wire-format and cryptographic test vectors from the Kestrel v1
specification repository (`https://github.com/kitchensinklabs/kestrel`,
`tests/vectors/`, dual-licensed `Apache-2.0 OR MIT`, RFC-0001..RFC-0006):

- `01_wire_headers.json` — RFC-0002 26-byte wire header & relay preparation
- `02_deterministic_cbor.json` — RFC-0002 Deterministic CBOR validation
- `03_identity_beacons.json` — RFC-0003 NodeId derivation & Ed25519 beacons
- `04_noise_ik_and_ratchet.json` — RFC-0003 Noise_IK / Noise_IKpsk2, DM ratchet & ACK receipts
- `05_sender_key_groups.json` — RFC-0003 Mode A (Ed25519 + Sender Keys) & Mode B groups
- `09_ble_piconet_and_gateway.json` — RFC-0006 BLE chunking & `GatewayEnvelope` CBOR

`test_kestrel.cpp` reads these files directly from `MESHY_KESTREL_VECTORS_DIR`
and verifies every expected hex value against the live `meshy::kestrel` codec.
