# Kestrel v1 vector packs

Third-party files, kept exactly as received. Do not edit them.

These are six of the nine vector packs of the Kestrel v1 specification,
copied from `tests/vectors/` of its repository:

- **Source**: <https://github.com/kitchensinklabs/kestrel>
- **Taken at**: commit `b699c02cabd7` (2026-12-08), the last to change that
  directory when these were compared with it, byte for byte, on 2026-12-09
- **Licence**: Apache-2.0 or MIT, as that repository states in its
  `Cargo.toml` and in the SPDX line of its files. It carries no licence
  text file of its own to copy here.

| File | Covers | SHA-256 |
|---|---|---|
| `01_wire_headers.json` | RFC-0002: the 26-byte frame header, and what a relay rewrites | `02e4532a017a974f1466470b6bbf3973f7ffa6df5e2521d88f91a131f2e1f710` |
| `02_deterministic_cbor.json` | RFC-0002: deterministic CBOR, valid and invalid | `079691c49de3c4560bfdfe2cc3fdc9ef140d09b1c0620170d1cc3e61550b420e` |
| `03_identity_beacons.json` | RFC-0003: node ids and signed identity beacons | `6028ba80443e36f1ab844dc1774b48af0576c538159967194446688a626393ce` |
| `04_noise_ik_and_ratchet.json` | RFC-0003: Noise_IK and Noise_IKpsk2, the direct-message ratchet, ACK receipts | `5636b4e462546846b1dd84b79732d442dd6ff08d54b73ee63fadb4362c07e228` |
| `05_sender_key_groups.json` | RFC-0003: group channels, Mode A and Mode B | `4714eb9f2a22a17bc1edcfb377fa4ce5962fedb8834f70951aa95f2fc4229ada` |
| `09_ble_piconet_and_gateway.json` | RFC-0006: BLE chunking and the gateway envelope | `4787c437daa51d6a58e06373e7025f82b1901b0c28d8d3010248da600a169d25` |

`tests/check_third_party.sh` fails if any of them differs from the hash
recorded here, if one is missing, or if a file appears that is not listed.
To take a newer pack, replace the whole file from the source, update its
row and the commit above, and run `make kestrel-check`.

`../test_kestrel.cpp` reads these files from `MESHY_KESTREL_VECTORS_DIR`,
which CMake sets, and compares every expected value in them with what
`meshy::kestrel` produces.

## The three packs that are not here

The specification has three more packs, for parts of Kestrel that
meshy's Kestrel side does not implement:

| Pack | Covers |
|---|---|
| `06_replay_and_routing` | routing and the medium-access rules of RFC-0004: airtime, CSMA, the replay and eclipse checks |
| `07_kenc_and_ota` | encrypted key envelopes and signed firmware updates |
| `08_companion_noise_xx` | the Noise_XX link between a node and a companion app |

When one of those parts is written, its pack comes in with it.
