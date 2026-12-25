<!-- MESHY-MIGRATE-IGNORE -->
# On-device and on-air validation

What has been tested on real hardware and against a live mesh, how, and what
came out. `make test` and CI cover the library on a desktop and prove it
compiles for the target. This document covers what those cannot: the code
running on an ESP32-P4, receiving and transmitting on a network of nodes
running other firmware.

The harnesses that produced these results are in
[tests/device](../tests/device/README.md). Nothing here is a claim about
hardware or conditions other than the ones listed.

There are seven entries, newest first: the [bench session of
2026-12-19](#bench-session-2026-12-19), which is the first run of the
conversation firmware and of the header CRC read, [stock MeshCore devices
on a bench, 2026-12-16](#stock-meshcore-devices-on-a-bench-2026-12-16),
which is the first with traffic between devices whose keys we hold, [three
sides on the
T3-S3, 2026-12-09](#three-sides-on-the-t3-s3-2026-12-09), which is the first for
the Kestrel side, the [SDR and T3-S3 checks of
2026-12-08](#sdr-and-t3-s3-checks-2026-12-08), which are the first for the
MeshCore side and the first on an ESP32-S3, the [run after the security
review](#run-after-the-security-review-2026-12-07), the [re-test after the
fixes](#re-test-after-the-fixes-2026-11-30) and the original [run of
2026-11-30](#run-of-2026-11-30) that found the defects.

## Bench session, 2026-12-19

The first run on hardware of two things written since the last entry: the
receive loops' reading of whether a frame's LoRa header declared a CRC, and
the conversation firmware. A helper lent the T3-S3 and the RTL-SDR for the
day, and the owner approved flashing and transmitting for this session. The
stock MeshCore devices of the 2026-12-16 entry were not on the bench, so
**nothing here is an exchange with another implementation**: every frame
of ours that was sent was received by the SDR, not by a MeshCore device.

### What was run

| | |
|---|---|
| Tree | `bb1a033` on a desktop and in the firmware, plus one line not yet committed at the time: the receive-only Kestrel tuning `K` of `tests/device/t3_s3_radio` |
| Board | LilyGO T3-S3 (ESP32-S3, SX1262), three builds of `tests/device/t3_s3_radio` in turn: receive-only, with the test transmitter, and the conversation build. No warnings in any. Its flash was read out first, to be written back at the end |
| Second receiver | RTL-SDR Blog V4 with `meshy-meshcore-sdr`, `mc-inspect` built from this tree on OpenSSL, and the specification author's reference parser as cross-check. `doctor` clean, loopback self-test 6 of 6 |
| Start-up checks on the board | 12 of 12 MeshCore known-answer checks and 18 of 18 Kestrel ones, on every start |
| Transmitting | Only on 921.000 MHz, 62.5 kHz, SF7, 4/5, at -9 dBm, through the firmware's test transmitter. Each run was announced beforehand where the bench is coordinated |

### Results

| Check | Result |
|---|---|
| **Header CRC read, Kestrel frames** | Two listens of 6.5 and 19.5 minutes on 917.250 MHz, 500 kHz, SF9: 10 frames with a good CRC, no CRC error, no header error. **All 10 were read as declaring a CRC** (`no_crc` 0), which is what a Kestrel node sends. All 10 are identity beacons and all 10 verify on the board. Of the nine in the second listen, three were first transmissions and six relayed copies; two are in the log of another node on the bench at the same second |
| **Header CRC read, a live MeshCore network** | 14.5 minutes on 910.525 MHz, 62.5 kHz, SF7: 140 frames with a good CRC, 16 with a CRC error, 5 header errors. **All 140 were read as declaring a CRC**, and none was refused. All 140 are well formed; 8 ADVERTs, every signature valid on the board. RSSI -96 to -94 dBm, SNR -8.25 to -3 dB |
| Header CRC read, the Meshtastic channel | 9.5 minutes on 913.125 MHz, 250 kHz, SF9: one frame with a good CRC, read as declaring one, parsed and decrypted; 6 CRC errors and 8 header errors. Too few to say anything about Meshtastic frames. On 2026-12-09 the same setting gave 21 frames in five minutes; why it was nearly silent today was not looked into |
| A frame that declares no CRC | **Not seen.** Nothing on the bench sends one, so the refusal itself has run only in the desktop test. What the board has shown is the other half: 151 frames from three protocols' devices, known to carry a CRC, all reported as carrying one |
| **The pack on the air** | The test transmitter sent the 45 frames of the specification author's v1.2.1 pack and three frames the library built, once each. 48 `tx_done`. The SDR received **48 of 48 byte for byte**; `mc-inspect` and the reference parser agree on all 48; 26 opened with the pack's test keys; the sync word read as 0x12 on all 48. On 2026-12-08 the older pack's 29 frames were sent the same way and one in 32 was lost on each run |
| **The conversation build's first start** | Comes up as the pack's `carl`, named `meshy-test`; the public key it prints equals the pack's. Takes the clock from the host. Sent nothing until told to |
| Its ADVERT and a channel message | Two frames, both received byte for byte. The ADVERT's signature verifies on the desktop; the channel message opens with the pack's test channel key and reads as typed. Both decoders agree on both |
| Its direct messages | Seven, to the pack's `alice`: texts of 2, 10, 11, 12, 27 and 28 characters and a second attempt of one of them. All seven received byte for byte and opened with `alice`'s test key; each text reads as typed and the second attempt reads as attempt 1. The frames are 22, 22, 22, 38, 38 and 54 bytes: the 11-character text fills its block and the 12-character one starts the next, which is the text ending of specification v1.2.1 |
| The ACK it expects | For each of the seven the board printed the ACK it will wait for. `mc-inspect` computes the same value from the received frame, 7 of 7. That is the firmware and the desktop agreeing with each other; the reference parser prints no ACK, and no device answered |
| Its logins | One as to a repeater and one as to a room server, to the pack's `relay`: both received byte for byte and opened; the password reads as typed in each layout |
| Its empty PATH return | Refused by the node and not sent, as written: it goes along a path learned from a frame the peer sent, and no peer had sent one |

In all, 107 frames were transmitted: the 59 above, and 48 in a first
attempt at the pack run that nothing recorded. The SDR tool had failed to
start for want of a setting, and the board was keyed without that being
checked. The run was repeated with the listener confirmed recording; the
later runs check it before the first frame.

### Receiver restarts

The watchdog's counts, since they are what a quiet capture has to be read
against. On the Kestrel setting, 3 restarts in 19.5 minutes and 0.6 s
counted deaf; two of them when the channel rose to -67 dBm with nothing
decodable, about five minutes apart, from a transmitter near the bench
that is not on that setting and was not identified. On the MeshCore
setting, 89 in 14.5 minutes (23 for a raised floor, 66 for a preamble with
no frame after it) and 6.9 s deaf. On the Meshtastic channel, 73 in 9.5
minutes, 71 of them a preamble with no frame, 0.6 s deaf.

The SDR listened beside the board on the MeshCore network's setting and
heard nothing, not a preamble. The frames arrived at the board at -95 dBm
and an SNR below -3 dB, and the dongle, at the gain used for the bench
transmitter, is the less sensitive of the two. So that listen has one
receiver, not two.

### One thing found

The Kestrel nodes on the bench were not where the firmware listened. Key
`k` is the profile in the Kestrel side's `radio.h`: 906.875 MHz, 250 kHz,
preamble 8. Two listens there, 5 and 2.5 minutes, heard nothing. The
nodes send on the US profile the specification now gives for use over the
air (RFC-0004 section 4.1 and RFC-0002 section 1.1, read at commit
`9d11ef6b0bba` of its repository): channel 29 of a 500 kHz grid,
917.250 MHz, SF9, preamble 16. The firmware got a second receive-only
tuning, `K`, for it. The constants in `radio.h` are public API and were
not changed; whether they should follow the specification is the owner's
decision.

### The display

Added the same evening, after the board's dark screen was taken at the
bench for a dead board: the firmware now shows on the T3-S3's display
which build it is, the tuning, and counts (`tests/device/common/
status_screen.h`). The receive-only build with it was flashed. On the
board the display answered at its I2C address and took its start-up
commands, the start-up checks passed as before (12 of 12 and 18 of 18),
and the receiver came up. The session that wrote it cannot see the panel.
Word came from the bench later that evening, at second hand: a close-up
photograph taken there was described in the project's channel as showing
the five lines the right way up and legible at the start-up brightness
(`MESHY RX ONLY`, `KS-US915-500K`, `917.250 500 SF9`, `RX 0 ERR 0`,
`NOCRC 0`), with no turn of the picture needed. Whether a lit display
beside the receiver costs it anything was not measured.

### Not done

- Anything with a stock MeshCore device: receiving its frames on the test
  tuning, a message each way with its acknowledgement, the channel each
  way, a repeater in between, a login that is answered. Parts 2 and 3 of
  [docs/meshcore/DEVICE-VALIDATION.md](meshcore/DEVICE-VALIDATION.md)
  still stand as written.
- A frame whose header declares no CRC, on a board.
- The T-Display-P4 firmware with the same header CRC read was built and
  not flashed.

No capture, recording or keys file from this session is in the
repository.

## Stock MeshCore devices on a bench, 2026-12-16

Part 1 of [docs/meshcore/DEVICE-VALIDATION.md](meshcore/DEVICE-VALIDATION.md):
stock devices exchange known traffic, every frame is captured, and meshy
reads the capture with the test keys. A helper ran it on their own bench
with their own devices. Nothing of ours transmitted, and no board of ours
ran meshy firmware in it. It is the first time the MeshCore side has read
messages between two nodes, requests, logins and the frames a repeater
re-sends, because it is the first traffic for which we hold a key at each
end.

### What was run

| | |
|---|---|
| Devices | Stock MeshCore firmware, release v1.19.0, as flashed and stated by the helper: two companion radios (a Seeed XIAO ESP32-S3 with a Wio-SX1262, and a Station G2 or a T-Echo), a repeater and a room server (Station G2) |
| Identities | The specification author's pack identities `alice`, `bob`, `relay` (the repeater) and `carl` (the room server), which are published test keys; in the first run the repeater had an identity of its own, of which we hold the public key only |
| Radio | 921.000 MHz, 62.5 kHz, SF7, 4/5, preamble 16, sync word 0x12, 2 dBm, all on one bench |
| Capture | A T3-S3 running the helper's own receive-only logger: raw bytes of each frame with a good CRC, the time, RSSI and SNR. Six runs, 167 frames |
| Traffic | ADVERTs; channel messages on the public channel and a private test channel, with texts of 1 to 16 characters; direct messages each way, with texts of 1 to 16 characters; one message sent while its addressee was off the channel; logins to the repeater and the room server; requests and their responses; traces; a discovery request; one message under a region scope; and direct messages through the repeater, with 1-byte and 2-byte path hashes |
| Read with | meshy at `e9d7ab8` on a desktop, OpenSSL backend: `mc-inspect` through `meshy-meshcore-sdr decode-hex --file`, with the specification author's reference parser as cross-check; the ACK checksums recomputed apart from the tool; and two small programs against the library, one that plays the capture to the device tests' node and one that compares what the repeater re-sent |

### Results

| | |
|---|---|
| Frames that decode | 167 of 167. The reference parser reads the same envelope and packet hash for all 167 |
| ADVERT signatures | 12 of 12 verify, from 5 keys; the node types and names read as the devices were set |
| Frames that carry ciphertext | 110. Every ciphertext is a whole number of 16-byte blocks |
| Opened with the keys | 110 of 110: 102 as the addressee, and 8 from the sender's side, which `mc-inspect` did not try until this run (see the findings) |
| Texts | Every text in the capture reads as it was typed: 22 channel messages and 45 direct-message frames |
| ACK checksums | 40 on the air, 35 in ACK frames and 5 inside PATH returns, for 33 different messages. All 33 equal the checksum computed from the message as section 11.5.1 gives it |
| Logins | 6 login frames, to the repeater and to the room server; the password in each reads as typed, in the layout the specification gives for that kind of node |
| PATH returns | 15, all opened: 5 carry an ACK, 3 carry the response to a login sent by flood, 7 are the form with nothing inside |
| What the repeater re-sent | 17 frames, 5 by flood and 12 direct, 4 of those with 2-byte path hashes. For all 17, `prepare_flood_forward` or `prepare_direct_forward` applied to the frame as first heard gives the repeater's bytes exactly |
| Region scope | 1 frame; its transport code equals the code computed from the scope's name |
| TRACE and discovery | 6 TRACE frames and 4 discovery frames decode |
| The device tests' node, played the capture as `bob`, `alice` and `carl` | Reads 34 direct messages. For the 30 of them that a stock device acknowledged, it computes the checksum that device sent |
| The same, on 2026-12-18, with the library after the ruling on where a text ends | Reads 37 direct messages and refuses none, where it read 34 and refused 3. For all 33 that a stock device acknowledged it computes the checksum that device sent. Of the channel texts it reads 22 and refuses none, where it read 19 and refused 3 |

### Findings

Each is an observation. None changed the library; where one differs from
the specification it is a question for the specification's author, listed
in [docs/meshcore/CORRECTIONS.md](meshcore/CORRECTIONS.md) under the same
date.

1. **A text that fills its last block has no terminator.** (Since
   2026-12-18 this is the rule, by the specification author's ruling, and
   the library reads and sends this form: what follows is the record of
   the day.) 8 frames, 3
   channel messages and 5 direct-message frames (3 messages, 2 of them
   heard before and after the repeater), have a plaintext of exactly 16 or
   32 bytes with no zero byte after the text. They are every frame in the
   capture whose header and text fill the block, and no other. The stock
   devices showed all of them and acknowledged the direct ones, with a
   checksum over the text without a zero byte. `decode_txt_msg_plaintext`
   refuses them, so a node built on meshy neither shows nor acknowledges
   such a message: one text length in sixteen.
2. **Companion radios send 6-byte ACKs.** 34 of the 35 ACK frames have two
   bytes after the checksum; the room server's has none. The library's
   receive path takes both. A companion treated the room server's 4-byte
   ACK as an acknowledgement, which is the form meshy sends.
3. **`mc-inspect` tried only the addressee's key.** 8 frames that a test
   identity sent to a device whose seed nobody holds stayed closed, though
   the sender's seed and the addressee's public key open them. It now
   tries that side too and says which side opened a frame.
4. **A direct path lists the relays and not the destination.** In all 12
   direct frames sent through the repeater the path was the repeater's hash
   alone, the repeater removed it, and the destination took a frame with no
   hops left. The paths were set by hand; see what this does not show.
5. **Two anonymous requests are not logins.** They open, and their
   plaintext is not a password. `mc-inspect` shows every anonymous request
   as a login in both layouts and so shows these wrongly.
6. **Texts of the command type were not acknowledged.** 4 direct messages
   of text type 1 drew no ACK frame from a stock device; the node in
   `tests/device/common` would send one.

### What this does not show

- **meshy's firmware receiving any of it.** The capture was made by the
  helper's logger and read on a desktop with the OpenSSL backend.
- **Anything of ours accepted by a device.** That is Part 2.
- **The attempt counter.** The message sent to an absent addressee was
  sent once; no frame with an attempt above 0 was heard.
- **A path a device learned through the repeater.** On one bench the two
  companions heard each other first and learned a path with no hops, so the
  paths through the repeater were typed in. What a device does with a path
  that ends in the destination's own hash, as the pack's two direct vectors
  have it, was not tried.
- **Completeness of the capture.** One channel message that was typed in
  the first run is not in it. It was sent again in the second run and is
  there.
- **The seven frames of odd length** heard on a live network on
  2026-12-09. Nothing like them appeared here.

### Privacy and provenance

The capture holds only the helper's own test traffic under test keys. It
is kept outside the repository, as are the keys file and the notes that
came with it, and only counts are recorded here. The notes list what was
typed and what each device's console answered. A few of those answers are
the console tool's decoded reading of a status or telemetry response and
of a device's settings. They were seen and are not used: no frame was
interpreted with them. This is recorded in the outside-sources table of
[docs/meshcore/CORRECTIONS.md](meshcore/CORRECTIONS.md).

### Reproducing this

With the capture files and their keys file in a directory outside the
repository, and `mc-inspect` built as `tools/meshcore/README.md` section
1.3 says:

```sh
meshy-meshcore-sdr decode-hex --file <run>.jsonl --keys keys.json --jsonl <run>.decoded.jsonl
```

prints one line per frame and the totals for the run. The six runs give
40, 19, 10, 46, 8 and 44 frames decoded and 33, 14, 8, 26, 7 and 22
opened.

## Three sides on the T3-S3, 2026-12-09

The Kestrel side and a change to the T3-S3 firmware's radio handling had
been merged the day before. This entry is the merged tree on hardware: the
first run of the Kestrel side on a device, the first Kestrel frames from
the air, the first encrypted traffic of a MeshCore network read, the
other two sides run again, and the cause of the deaf receiver of the
previous entry. **Nothing was transmitted.** Two instruments,
as before: the LilyGO T3-S3 running the receive-only build of
`tests/device/t3_s3_radio`, and the RTL-SDR with the tool in
`tools/meshcore`. The T-Display-P4 took no part.

### Summary

| Check | Result |
|---|---|
| ESP-IDF v5.4.1 builds from this tree | esp32p4: the smoke project, the on-device vector runner, the radio listener and the MeshCore sniffer. esp32s3: the smoke project and the T3-S3 firmware three ways (receive-only, with its test transmitter, and as the one-ADVERT build). Eight builds, no warnings. Only the receive-only T3-S3 build was flashed. |
| T3-S3 start-up, MeshCore side | 12 of 12 known-answer checks, as on 2026-12-08: the backend's five and Ed25519's seven. Public key 14.6 ms, sign 29.2 ms, verify 45.4 ms. |
| **T3-S3 start-up, Kestrel side: its first run on a device** | **18 of 18 known-answer checks**, every expected value taken by the build from the specification's vector packs: both identities' keys and node ids from their seeds, and one seed for both key pairs refused; the pack's beacon verified, and built on the board byte for byte; its three invalid beacons refused; both Noise_IK messages read, and written byte for byte; the pack's verification code and handshake hash on both sides; its three direct messages decrypted, the third across a DH ratchet step, and encrypted on the board to the pack's bytes; the first and the third refused when offered again; its ACK receipt verified; in group Mode A the pack's frame decrypted and a member's forgery refused, in Mode B the pack's frame decrypted and refused the second time. Monocypher backend. Identity 46.7 ms, beacon verify 45.6 ms, beacon build 30.4 ms, the four handshake operations 330 ms together, three direct messages decrypted in 35 ms; about 2.8 kB of stack beyond what the MeshCore checks had used. |
| **The Kestrel default radio setting, 906.875 MHz 250 kHz SF9, sync word 0x56: three listens** | **101 frames with a good CRC** in about eleven minutes (14 in 2 minutes, 37 in 3.4, 50 in 6) and 4 with a CRC error. All 101 are identity beacons, and **all 101 signatures verify on the board**. They are 44 different beacons from three nodes, each heard one to three times. There turned out to be three Kestrel nodes within a few metres, which this session did not set up and knew nothing of. See "Kestrel frames from the air". |
| The same setting, T3-S3 and SDR together, 205 s | T3-S3: 37 frames, no CRC error. SDR (tuner gain 10 dB): 23 with a good CRC and 3 with a bad one; it read the sync word as 0x56 on 21 of the 23 and as 0x66 on 2. 21 frames are the same bytes on both receivers; the SDR's 23 are 14 different packets, all 14 of which the T3-S3 also heard. All 23 verify on the desktop. |
| Those Kestrel frames through meshy on the desktop | every frame decodes and every beacon verifies with Monocypher and with OpenSSL; the device's verdict and the desktop's agree on every frame; in every one the node id is the hash of the signing key and the metadata is deterministic CBOR |
| The front door on live frames of all three protocols | told the sync word: 21 of 21 Meshtastic, 216 of 217 MeshCore (the other is the frame of 2026-12-08 that no decoder accepts) and 37 of 37 Kestrel named and well formed. From the bytes alone: the 21 Meshtastic frames are named Meshtastic, none fitting another framing, so adding a third protocol did not make any of them ambiguous; the 216 MeshCore frames also fit the Meshtastic framing and the 37 Kestrel frames fit all three, and `identify` says `ambiguous()` for each, as documented. The sync word is what tells these protocols apart. |
| The live Meshtastic channel, 913.125 MHz 250 kHz SF9, 300 s | 21 frames with a good CRC, no CRC error; 18 decrypted on the default channel, 3 on other channels; device and desktop agree on all 21 (0 `MESH` lines differ); 14 relay frames identical byte for byte; no relay decision breaks the rule; `processRx` median 554 us, maximum 856 us |
| The US MeshCore setting, 910.525 MHz 62.5 kHz SF7, 46 minutes over three runs | 78 frames with a good CRC and 64 with a CRC error; all 78 well formed; 12 ADVERTs, every signature valid on the board (45.5 to 46.9 ms each). Every good frame arrived at -91 or -92 dBm with an SNR of -9.75 to -7.25 dB, median -8.5, which is the edge of what SF7 can be received at and is why nearly half failed their CRC. On 2026-12-08 the median was -3.5 dB and 2 frames in 156 failed. Why the same network came in 5 dB worse was not established. Twelve of the frames were group messages, none on the public channel, so the board's own `# GRP_DEC` check had nothing to try. |
| Group messages on the public channel, in the 2026-12-08 capture, on the desktop | 53 of the 217 frames are GRP_TXT; 5 carry the public channel's hash byte; **4 verify, decrypt and parse** as the specification lays out a group text message (type 0, a timestamp within a day of the capture, a printable body with the `name: text` separator); the fifth fails the MAC. The first encrypted traffic from real MeshCore devices this side has read. The key is the public channel's, from the specification author's pack. A program that prints counts did the reading; the text was not kept. |
| Lengths of the encrypted frames in that capture | 198 of the 217 are of types whose payload the specification gives a fixed header and whole 16-byte blocks. 191 have such a length. **7 do not** (5 GRP_TXT, 1 PATH, 1 REQ), and the envelope decoders refuse them. A question for the specification's author, recorded in `docs/meshcore/CORRECTIONS.md`; no code changed. |
| **Why the receiver goes deaf** | It is driven deaf by transmitters a few metres away on other frequencies, and does not recover when they stop. With the SDR timing the three Kestrel nodes' transmissions, 3.65 MHz from where the board was listening, **24 of 25 of them were followed by the board's receiver going deaf**, about 0.4 s after each began; they account for 38 of the 52 deaf events in that run, where chance would give 5. A Meshtastic relay arriving at -33 dBm, 2.6 MHz the other way, did the same **24 times in 24**. Between them they account for about all of the deaf events. See "What makes the receiver go deaf". |
| The radio's regulator, DC-DC against LDO, on the MeshCore setting | Two runs alternating the two every two minutes with a console key, nine pairs, about 17.5 minutes on each. DC-DC: 262 restarts of a deaf receiver (29.1 a segment, 23 to 35), deaf 7.5% of the time, 25 frames with a good CRC, 31 with a bad one. LDO: 229 (25.4 a segment, 20 to 33), deaf 6.5%, 30 good, 29 bad. The SNR of what was received is the same on both. A small difference against DC-DC, inside the spread between segments. See "The regulator". |
| The SDR tool with no radio | `doctor` clean; loopback self-test 6 of 6 configurations; its test suite 79 passed, 3 skipped, one more than before: the new test that holds `mc-inspect`'s built-in public channel key to the specification author's pack |

### Setup

| | |
|---|---|
| Board | the LilyGO T3-S3 of the previous entry. Its flash was saved before anything was written, as it had been in other use since. |
| Firmware | `tests/device/t3_s3_radio`, receive-only build, ESP-IDF v5.4.1; mbedTLS backend with Monocypher's Ed25519 for the MeshCore side, Monocypher for the Kestrel side |
| SDR | the RTL-SDR Blog V4 of the previous entry, 1 MS/s, tuner gain 10 dB for the nearby Kestrel nodes |
| Decoders on the desktop | meshy from this tree: the Kestrel side on Monocypher and again on OpenSSL 3.5, the MeshCore side on OpenSSL, the Meshtastic-compatible side on mbedtls 3.6 through `tests/device/tools/replay.cpp` |
| meshy | the three-protocol branch after its merges, 429 of 429 vectors, MeshCore support 0.9.1, Kestrel support 0.1.0 |

### Kestrel frames from the air

Tuned to the profile of RFC-0002 to see that the setting configures and
stays quiet, the board instead logged a frame within seconds. What was
heard, over the three listens:

- **Three senders.** Every frame is an identity beacon (frame type 3) of
  165 to 167 bytes. Three node ids, three signing keys, and in every
  frame the node id is the hash of the key that signed it.
- **Every signature verifies**, on the board with Monocypher and on the
  desktop with Monocypher and with OpenSSL, with no disagreement between
  device and desktop on any frame: 101 of 101.
- **They relay each other.** Each node sends a beacon about every 50
  seconds with the next sequence number, and each beacon is heard up to
  three times: once with the hop limit it started with (3 of 3) and again
  with one hop used (2 of 3). The copies differ only in the six header
  bytes a relay may change, and all of them verify, because the signature
  covers the rest. That is the mutable and immutable split of RFC-0001
  seen working on frames this code did not make.
- **They are close.** -11, -13 and -48 dBm at the board. The SDR, a
  different receiver with a different demodulator and no meshy code in
  front of the bytes, heard the same frames and read sync word 0x56.

Whose nodes they are and what software they run was not established from
the frames, and this session did not put them there. If they run the
specification's reference implementation, this is the first evidence of
the Kestrel side agreeing with another implementation, in the receive
direction and for beacons only. If they run meshy, it is meshy agreeing
with itself across two devices. The project owner knows which.

The beacons carry their nodes' keys and metadata. They are kept outside
the repository like every other capture, and only counts are given here.

### What makes the receiver go deaf

The entry of 2026-12-08 found that this board's SX1262, left in
continuous receive, stops hearing weak signals every few seconds until
reception is restarted through standby, and said the cause was not
established. It called the conditions "a busy band". That was a guess,
and it was wrong. The three Kestrel nodes found today are the main cause.

They arrive at the board at -11 to -13 dBm (one at -48 dBm). The board
was put on the MeshCore setting, 3.65 MHz higher with a 62.5 kHz filter,
with a new console key (`x`) that logs every restart with its time, while
the SDR watched the Kestrel frequency. Each run began with both receivers
on the Kestrel setting, so that frames both heard would set the two
clocks against each other; they agreed to within 25 ms over seven
minutes.

| | First run | Second run |
|---|---|---|
| How a Kestrel transmission was found | the SDR tool decoded it | any burst 10 dB above the floor in the raw recording |
| Time on the MeshCore setting | 360 s | 239 s |
| Deaf events on the board | 98 | 52 |
| Kestrel transmissions in that time | 44 seen | 25, each 0.44 to 0.68 s long |
| of which followed by a deaf event | 41, within 0.2 to 0.8 s of their start | 24 |
| Deaf events during a transmission or within 0.65 s of its end | | 38 of 52; a random moment is that close 10% of the time |

In the second run the deaf event came 0.3 to 0.5 s after the transmission
began in 17 cases and 0.5 to 1.0 s after in 18. The firmware declares the
receiver deaf when the floor has been 8 dB up for 0.3 s, so the floor
rises as the transmission starts.

What happens, then: a transmitter a few metres away, megahertz off the
channel, pushes the receiver's floor up 15 dB while it is on the air.
That much is a receiver being blocked, and the data sheet's figures allow
for it: blocking immunity of 88 to 90 dB at 1 to 2 MHz, measured for a
wanted signal 3 dB above sensitivity, and these transmissions are some
110 dB above this setting's sensitivity. What the data sheet does not
describe is the rest. The transmission lasts half a second, and the floor
stays up afterwards: on 2026-12-08, before the firmware had a watchdog, it
stayed up for minutes, until the radio was taken through standby.
`SetRx` alone does not bring it back. So one beacon from a neighbour costs
a receiver that is left alone not half a second but everything after it.

That left a quarter of the deaf events in the second run with no Kestrel
transmission near them. The Meshtastic listen had shown where to look:
all 21 of its frames arrived at -32 to -34 dBm, so one relay of that
network is also close by. A third run put the SDR on the Meshtastic
channel, 2.6 MHz above the MeshCore setting, in the same way. In 299 s
the board went deaf 65 times and that relay transmitted 24 times, **and
all 24 transmissions were followed by a deaf event**, 0.4 to 0.7 s after
they began in 20 cases. They account for 24 of the 65 (a random moment is
that close 5% of the time). With the Kestrel nodes' share of about three
quarters in the run that measured them, the two together cover the deaf
events; the runs were separate, with one SDR, so the shares are not of
the same minutes and need not add to exactly one.

The Meshtastic relay settles two things the Kestrel nodes could not. Its
frames are 0.17 to 0.35 s on the air, shorter than the 0.3 s the firmware
waits before it declares the receiver deaf and counted from when the
floor rose. So the floor was still up after the transmission had ended,
in this run and not only in the earlier day's notes. And it arrives at
-33 dBm, about 90 dB above the sensitivity the data sheet gives for this
setting: not an extreme signal, and what a node of ordinary power gives
from some ten metres away.

Three things follow.

- How often the receiver goes deaf is how often its neighbours transmit.
  It was 6 times a minute on 2026-12-08 and 13 to 15 today, on the same
  frequency, and the difference is not the regulator (below).
- The same transmissions do no harm where they belong. On the Kestrel
  setting, where they are in the channel and are received as frames, the
  receiver did not go deaf once in thirteen minutes.
- A receiver for any of these protocols that shares a desk, a mast or an
  enclosure with another transmitter needs to restart its receiver, or it
  will be found "working" and hearing only its neighbour. That includes a
  gateway with a radio for each network. The watchdog in the test
  firmware is one way; meshy has no radio driver to put one in.

### The regulator

The firmware that was merged switches the SX1262's supply from its LDO to
its DC-DC converter at start-up (`SetRegulatorMode`, data sheet section
13.1.4), as part of a change to how the board returns to receive after
transmitting. The first listen with it, ten minutes on the MeshCore
setting, restarted a deaf receiver 147 times and was deaf 7.3% of the
time, against 3% on 2026-12-08. To see whether the regulator was why, the
firmware was given a key (`g`) that switches it while running, and the
MeshCore setting was listened to with the two alternating every two
minutes: three pairs, then six more.

| | DC-DC | LDO |
|---|---|---|
| Segments of about 117 s | 9 | 9 |
| Restarts of a deaf receiver | 262 | 229 |
| per segment: mean, and range | 29.1, 23 to 35 | 25.4, 20 to 33 |
| Time deaf | 79.0 s, 7.5% | 68.7 s, 6.5% |
| Frames with a good CRC | 25 | 30 |
| Frames with a CRC error | 31 | 29 |
| Median SNR of the good frames | -8.75 dB | -8.5 dB |

Taking each DC-DC segment with the LDO segment after it, DC-DC had more
restarts in 6 pairs, the same number in 2 and fewer in 1, by 3.7 on
average. Taking each with the LDO segment before it, more in 4 and fewer
in 3.

What that says: the regulator is not why the receiver went deaf more
often than the day before. On LDO it did so just as much more; the
neighbours were transmitting more often. There is a small
difference against DC-DC, about one restart more every half minute and one
percentage point more time deaf, and it is not much larger than the
difference between two segments on the same regulator. Frames received
and their SNR do not differ. So the merged setting was left as it is.
What it was for, the turn-round after a transmission, was not tested
here, because nothing was transmitted.

The same thing shows at 250 kHz. On the Meshtastic channel, 6.25 MHz from
the Kestrel nodes, the floor stepped from -86.3 to -71 dBm, the same
15 dB as on the narrow setting, 48 times in five minutes (4.8% of the
time deaf), which is about how often those nodes transmit.

The merged change also restarts reception when the floor sits above
-82 dBm and steady for three blocks, for a receiver that was already deaf
when the floor was first learned. That did not fire on any setting here:
the highest floor was -85.8 dBm. It is a fixed level, and the floor rises
with bandwidth: there are 10 dB between it and this board's floor at
62.5 kHz, 4 dB at 250 kHz, and by the same arithmetic about 1 dB at
500 kHz, which no setting in the firmware's table uses. Where the band is
louder than that, the firmware would restart reception about twice a
second for nothing.

### What these checks do not show

- **Nothing was transmitted, on any protocol.** Every result here is in
  the receive direction.
- **Kestrel: beacons only, and from nodes of unknown software.** No direct
  message, group frame, receipt or link probe was heard, so the session
  and group code has met only the specification's vectors, on the desktop
  and on the board. Nothing of ours has been sent as Kestrel.
- **MeshCore: one kind of encrypted payload.** Group messages on the
  public channel decrypt. Messages between two nodes and anonymous
  requests have not been compared with a real device, for want of keys.
  Seven frames cannot be read at all, and why is not known.
- **The board's own public-channel check found nothing to try.** The four
  decryptions were done on the desktop from the earlier capture. In about
  46 minutes on the MeshCore setting that night the board heard 78 frames,
  12 of them group messages, none on the public channel, so it never
  printed a `# GRP_DEC` line. The check on the board is the same library
  call as on the desktop and has not been seen to succeed there.
- **Why the receiver does not recover** after a strong transmission ends
  is not known, only that it does not, and what brings it back. Whether
  other SX1262 boards do the same has not been tried: one board, one
  module.
- **Nothing ran on the ESP32-P4.** Its sniffer now carries the receiver
  watchdog, the ADVERT check, the public-channel check and the DC-DC
  setting, all written on the T3-S3 and none of it run on the P4.
- The Meshtastic-compatible side was received on the T3-S3, not
  transmitted from it.

### Privacy

As before: the logs and per-frame files are outside the repository, and
the figures above are counts and signal measurements. No node is
identified and no message is quoted. The group messages that were
decrypted were counted and checked for their shape, and their text was
neither printed nor stored.

### Reproducing this

```sh
cd tests/device/t3_s3_radio && idf.py set-target esp32s3 && idf.py -p PORT flash
KEYS="6:k" python ../tools/capture.py PORT kestrel.log 300      # the # KAT kestrel lines, then the Kestrel setting
KEYS="6:m" python ../tools/capture.py PORT mt.log 300           # then replay and analyze.py, as in tests/device/README.md
KEYS="6:2,126:g,246:g,366:g" python ../tools/capture.py PORT regulator.log 490   # two minutes on each regulator, twice
KEYS="6:k,66:2,67:x" python ../tools/capture.py PORT deaf.log 340   # a minute with the SDR's frequency, then every restart logged
meshy-meshcore-sdr listen --rtl-sdr --frequency 906875000 --bandwidth 250k --sf 9 \
    --gain 10 --max-runtime 200 --no-plaintext --jsonl kestrel-sdr.jsonl
```

The SDR tool decodes what it hears as MeshCore, which Kestrel frames are
not; what it is used for here is its record of each frame's bytes and
sync word.

## SDR and T3-S3 checks, 2026-12-08

The first time the MeshCore side met real radios, the first frames from a
live MeshCore network, the first frame of ours sent on one, and the first
run of either side on an ESP32-S3. Two instruments: an RTL-SDR dongle with the SDR tool in `tools/meshcore`,
receive only, and a LilyGO T3-S3 (ESP32-S3 with an SX1262) running
`tests/device/t3_s3_radio`. The T-Display-P4 took no part: it was in use
for other work, so its new sniffer firmware was built and not run.

### Summary

| Check | Result |
|---|---|
| The SDR tool with no radio | `doctor` clean; loopback self-test 6 of 6 configurations; its test suite 78 passed, 3 skipped; the specification author's 29 synthetic frames all decode and agree with the reference |
| SDR on a channel known to be busy: 913.125 MHz, 250 kHz, SF9, 180 s | 9 frames, every one with a good LoRa CRC and sync word 0x2B, coding rate 4/5, SNR 14.3 to 21.6 dB, carrier offset 0.45 ppm |
| Those 9 frames through meshy on the desktop | 9 of 9 identified as Meshtastic from the sync word and well formed; 9 of 9 identified as Meshtastic from the bytes alone, none ambiguous; 8 decrypted with the default channel key (4 telemetry, 2 position, 2 node info), the ninth being on another channel |
| The same 9 frames offered to the MeshCore decoders | rejected by meshy's decoder and by the reference parser alike |
| Ed25519 on the T3-S3 (Monocypher, under the mbedTLS backend) | 7 of 7 start-up checks: RFC 8032's first vector verifies; the public keys of the pack's two test identities come out of their seeds; a signature made on the board verifies there and is refused for a changed message and for another key; an ADVERT is signed, verified, and refused with a later timestamp. Public key 14.6 ms, sign 29.3 ms, verify 45.4 ms. |
| T3-S3 start-up | known-answer checks of the MeshCore side's mbedTLS backend 5 of 5 (SHA-256, HMAC-SHA-256, AES-128 both ways, random source); radio answers, TCXO found on DIO3, no device errors after calibration; sync-word registers read back as written on every tune |
| T3-S3 transmitting MeshCore frames off-network, SDR receiving: 921.000 MHz, 62.5 kHz, SF7, -9 dBm, two runs of 32 frames | every frame transmitted (64 of 64 `tx_done`, no radio errors); the SDR detected all 64 and decoded 62 byte for byte, 31 in each run, a different frame lost in each, so each of the 32 was received intact at least once; meshy's decoder and the reference parser agree on all 62 |
| The three frames built on the T3-S3 | a channel message and a direct message decrypt on the desktop under the test keys to the text that was sent; the acknowledgement for the direct message, built after the board decrypted it with the other test identity, matches |
| T3-S3 on the live Meshtastic channel after those tests: 913.125 MHz, 250 kHz, SF9, 237 s | 34 frames with good CRC, 1 CRC error; 30 decrypted, all 30 on the public channel, 4 on other channels; device and desktop agree on all 34 (0 `MESH` lines differ); 19 relay frames identical byte for byte; 10 duplicates flagged of 10 expected; no relay decision breaks the rule; `processRx` median 521 us |
| Listening on the US MeshCore setting, 910.525 MHz 62.5 kHz SF7: first attempts | T3-S3: 4 frames in about 59 minutes over six runs. The receiver was deaf for nearly all of that time, which was found later the same day; see "The receiver that went deaf". SDR: nothing in 300 s twice and 1,800 s once. |
| The same, with the receiver watchdog | T3-S3: **154 frames with a good CRC in 17.9 minutes** over two runs (89 in 10 minutes, 65 in 8), 2 with a CRC error and 1 with a header error. Reception was restarted 113 times and the receiver was deaf 3% of the time. RSSI -89 to -95 dBm, SNR -8.25 to -1.25 dB with a median of -3.5: all of it at or below the noise floor. |
| Every live MeshCore frame captured that day, through meshy on the desktop and the reference parser | 217 frames, each a different packet. **216 decode and the two decoders agree on every one**; the other has a header byte the specification does not define (payload version 3) and both refuse it. No disagreement. Eight payload types: PATH 59, GRP_TXT 53, TXT_MSG 27, REQ 26, ANON_REQ 23, ADVERT 17, RESPONSE 10, ACK 1. All flood-routed; path hashes of 1, 2 and 3 bytes (75, 86 and 55 frames); 2 to 35 hops, median 7; 22 to 170 bytes. None decrypts: no keys for those channels or nodes. |
| ADVERTs from real devices | 17, signed by 14 different keys (10 from repeaters, 4 from chat nodes, 3 from room servers). **Every signature verifies**: by meshy on the desktop (OpenSSL), by the `cryptography` package with no meshy code involved, and, for the 9 that arrived after the firmware learned to check them, on the board (Monocypher), in 45.7 ms each. |
| One real ADVERT sent on that setting, with the owner's go for that run | a signed ADVERT for a chat node named `meshy-test`, flood-routed, 113 bytes, sent once at +22 dBm (`tx_done`, 401 ms on the air, no radio errors), after the bytes had passed three checks on the desktop. The SDR decoded it off the air byte for byte, signature valid, both decoders agreeing. No repeater was heard passing it on in the 300 s that followed, which says nothing either way: the receiver was deaf for most of them. |
| Other MeshCore settings, SDR only: 915.000 MHz 250 kHz SF10 (180 s); 927.875 and 907.875 MHz SF7, 923.125 and 920.250 MHz SF8, all 62.5 kHz (120 s each) | no preamble on any |
| ESP-IDF v5.4.1 builds | esp32p4: the smoke project (component staged with and without `src/`), the on-device vector runner, the radio listener and the MeshCore sniffer. esp32s3: the T3-S3 firmware, receive-only, with its test transmitter, and as the one-ADVERT build. No warnings. |

### Setup

| | |
|---|---|
| SDR | RTL-SDR Blog V4 (RTL2832U, USB 0bda:2838), 1 MS/s, tuner gain 40 dB for listening, 20 dB for the transmit test and 0 dB for the ADVERT at full power, no frequency correction applied |
| Demodulator | rfcensus at its v0.7.16 commit with the narrow-bandwidth patch in `tools/meshcore/rfcensus-patches`, rebuilt from source |
| Decoders on the desktop | `mc-inspect` built from this tree with the OpenSSL backend, cross-checked by the tool against the specification author's Python reference |
| Board | LilyGO T3-S3, ESP32-S3 revision v0.2 with 4 MB flash, SX1262 module with a TCXO; pins from LilyGO's hardware page for the board |
| Firmware | `tests/device/t3_s3_radio`, ESP-IDF v5.4.1, mbedTLS backend for the MeshCore side; the transmit test used the build with `MESHY_DEVICE_ALLOW_TX=1`, the ADVERT the build with `MESHY_DEVICE_ALLOW_NET_ADVERT=1` alone, and the board was reflashed receive-only after each |
| Host | arm64 Linux, the machine the earlier entries used |
| meshy | the two-protocol branch, 425 of 425 vectors, MeshCore support 0.9.1 |

### The transmit test

The T3-S3 sent, on a frequency that is no MeshCore network's and at the
radio's lowest power, the 29 frames of the specification author's synthetic
pack, byte for byte, and three frames built on the board by meshy with that
pack's test identities and test channel key. The SDR, 200 kHz off to the
side as the tool tunes it, received them.

What it shows:

- **meshy's MeshCore frames go on the air as LoRa that an independent
  receiver decodes to the same bytes**, with the sync word, preamble,
  header and CRC settings of the specification's section 5 programmed into
  an SX1262 by this firmware. The receiver is not an SX1262 and shares no
  code with the transmitter.
- **The MeshCore side runs on a device.** The encoders, the AES and HMAC
  composite and the X25519 key agreement ran on an ESP32-S3 under mbedTLS,
  and a desktop under OpenSSL decrypted what they produced. Until now that
  side had run only on desktops.
- **The 62.5 kHz bandwidth works end to end**: the SX1262 code for it
  (0x03, from the data sheet) and the SDR tool's narrow path, which had
  only ever seen its own loopback.

What the SDR tool got wrong, at an SNR of 17 to 22 dB:

- It lost one frame in each run, a different one each time, and replaying
  the first recording loses the same one again. Both lost frames had their
  preamble and sync word detected and failed later, in the header or the
  CRC. That is the demodulator, on a recording that can be replayed.
- It read the sync word as 0x22 on 4 frames of each run and 0x12 on the
  rest, from a transmitter whose sync-word registers read back 0x1424
  after every frame. The frames it misread decoded correctly; only the
  label is wrong, and the tool then flags them as foreign. Both findings
  belong to the patched demodulator in rfcensus, not to meshy, and the
  recordings are kept for it.

### Frames from a live network

The board, on its receive-only build, listened on the setting public
listings give for MeshCore in the United States. Once its receiver stayed
awake (next section) it heard a busy network: 154 frames with a good LoRa
CRC under sync word 0x12 in 17.9 minutes, about one every seven seconds,
all of them weak, at or below the noise floor. With the frames caught
during the experiments that led there, 217 were captured that day, and
each is a different packet.

These are the first frames from another implementation that this code has
seen, and there are now enough of them to say something:

- **The envelope of the specification's section 6 describes what a real
  network sends.** meshy's decoder and the specification author's
  reference parser read 216 frames identically, with path hashes of all
  three sizes and paths of 2 to 35 hops, across eight payload types. The
  one frame they both refuse has a header byte (0xF8: a reserved payload
  type, payload version 3) that the specification does not define; what
  sent it is a question for its author.
- **The ADVERT of sections 11.7 and 13 is what real devices send, and the
  signature is over what the specification says.** All 17 ADVERTs heard,
  from 14 different keys, verify: under meshy with OpenSSL, under a Python
  library that shares nothing with meshy, and, where the board checked
  them, under Monocypher on an ESP32-S3. This is the first thing above the
  envelope to have been checked against a real device, and the first
  signature from one that the board's Ed25519 has met.
- **Clocks on the network are not to be trusted**, as the specification
  warns: 8 of the 17 ADVERTs carry a time more than a day from the true
  one. A receiver that refused ADVERTs by wall-clock time would have
  dropped half of them; the specification's rule, newer than the last one
  from the same key and nothing else, does not.

What they do not show is anything encrypted. None of the frames could be
decrypted, so no channel hash, MAC or plaintext layout from a real device
has been checked. The SDR, at the same place, heard none of this network:
signals this weak are below what it decodes.

### The receiver that went deaf

The first six listening runs gave 4 frames in 59 minutes, and the board's
instantaneous RSSI read -77 dBm throughout. That was put down to something
raising the floor near 910.5 MHz. It was the receiver.

Measured on the board, receive only, on that setting:

| | |
|---|---|
| Floor just after tuning | -91 to -92 dBm |
| What happens | between two readings 5 ms apart it steps to -77 dBm and stays there. No interrupt is pending, no device error is set, and the chip still reports receive mode. Sometimes a detected preamble is left latched, more often not. |
| How often | every few seconds: 113 times in 17.9 minutes |
| Frames received while it lasts | almost none: none in the first minute of one run, against 28 in the three minutes after the watchdog was switched on in the same run |
| `SetRx` again | no change: still -77 dBm |
| `SetStandby`, then `SetRx` | -92 dBm at once, with either kind of standby |
| On 921.000 MHz, where nothing transmits | not seen: the floor stayed at -91 to -93 dBm |
| `SetLoRaSymbNumTimeout(8)`, the data sheet's answer to false detections | not a remedy in continuous receive: the chip raises Timeout and drops to standby about every 23 ms, whenever that many symbols pass with nothing detected |

The data sheet does not describe this. Its section 13.4.9 says the LoRa
modem locks as soon as it detects a symbol, which may be a false
detection, and that fits a receiver that stops hearing after something
arrives; the cause was not established beyond that. The step is the same
size each time and nothing strong precedes it in readings taken every
5 ms.

The test firmware now watches for it: when the floor has sat 8 dB above
the quietest seen on the tuning for about 0.3 s with no frame arriving, or
a preamble was detected and nothing followed in the time the longest frame
takes, it restarts reception through standby. With that the receiver was
deaf for 3% of the time instead of nearly all of it, and the rate went
from 4 frames an hour to more than 8 a minute.

Two things follow. The first listening figures in this entry, and the
remark that the SDR and the board heard nothing on other settings, were
taken with a receiver in this state and should not be read as a quiet
band. And anything that listens with this radio for long needs such a
restart; meshy has no radio driver, so this lives in
[tests/device](../tests/device/README.md), and the T-Display-P4 firmware,
which has the same radio and no watchdog yet, should be assumed to need
it.

### One ADVERT on the network

With the owner's go for that one run, the board sent a single real frame
on the network's setting: a signed ADVERT for a chat node named
`meshy-test`, flood-routed, with an empty path and no position, at
+22 dBm.

It was built on the board, by meshy's MeshCore side under mbedTLS with
Monocypher's Ed25519, with an identity generated there for that one frame
and a timestamp from the host's clock; the seed was wiped as soon as the
frame was signed. Before anything was transmitted the board printed the
bytes and the desktop checked them three ways that share no code: the
layout by hand, the signature with the `cryptography` package, and
meshy's desktop decoder against the reference parser. The driver that
does this refused eleven deliberately wrong frames in a test of its own
before it was trusted with a real one. Then the frame went out once.

What is known: the radio reported the transmission complete after 401 ms;
the SDR, a different receiver sharing no code with the board, decoded the
frame off the air byte for byte, read its signature as valid, and the
reference parser agreed. So a correct ADVERT, as far as the specification
and its author's own parser can tell, was on the air on the network's
frequency at full power.

What is not known: whether any device received it. In the 300 s that
followed the board heard one unrelated frame and no copy of the ADVERT
behind a longer path, which is what a repeater passing it on would look
like. But the receiver went deaf within about two seconds of the
transmission and stayed so for the rest of the listen, and finding that
out is what led to the previous section. A frame that arrived a second
after the transmission was received; anything later would have been
missed. The signals from this network also reach the board at or below
its noise floor, so a repeater hearing the board is not a given either.
The test needs running again, with the watchdog, to say anything about
that; it has not been, because each transmission needs its own go.

Captures longer than a few minutes were cut short earlier in the day by
the host, not the board: the kernel log shows the machine's USB host
controller being removed and registered again four times while a capture
was running, which ends the capture and power-cycles the board. The
figures in this entry count listening time only up to each cut. The
later runs, including both with the watchdog and the ADVERT run, were
not interrupted. `capture.py` does not reconnect after such a drop.

### What these checks do not show

- **Nothing has been exchanged with a real MeshCore device.** meshy has
  read 216 of a live network's frames and verified the signatures on its
  ADVERTs. It has sent one ADVERT there. No device is known to have
  received it, and no reply to anything of ours has been seen.
- Nothing encrypted from a real device has been decrypted: there were no
  keys for any channel or node heard. Channel messages, direct messages
  and acknowledgements have so far been exchanged only between meshy and
  its own tools.
- One frame was sent on a network's setting, and only an ADVERT. Nothing
  else has been.
- Nothing ran on the ESP32-P4 in this entry.
- Why the receiver goes deaf is not established, only how to see it and
  how to recover. (It was found the next day: "What makes the receiver
  go deaf" in the entry above.)
- The Meshtastic-compatible side was received on the T3-S3, not
  transmitted from it.

### Privacy

The recordings and the per-frame files from this session are kept outside
the repository. The figures above are counts and signal measurements;
nothing here identifies a node or quotes anyone's message, and the names
and positions in the ADVERTs heard were counted, not recorded here. The
text quoted from the transmit test is the test's own, and the one node
named is ours.

### Reproducing this

```sh
# once: see tools/meshcore/README.md for rfcensus, the patch and the tool
meshy-meshcore-sdr doctor && meshy-meshcore-sdr selftest
meshy-meshcore-sdr listen --rtl-sdr --frequency 913125000 --bandwidth 250k --sf 9 \
    --gain 40 --max-runtime 180 --record check.cu8 --jsonl check.jsonl
meshy-meshcore-sdr listen --rtl-sdr --preset us-ca --gain 40 --max-runtime 300 \
    --no-plaintext --record us-ca.cu8 --jsonl us-ca.jsonl
```

The first `listen` needs a busy Meshtastic channel in range; substitute the
frequency, bandwidth and spreading factor of yours. The T3-S3 runs,
including the transmit test and the one-ADVERT run, are in
[tests/device/README.md](../tests/device/README.md).

## Run after the security review, 2026-12-07

The fixes for the security review (SEC-01 to SEC-17 in
[STATUS.md](../STATUS.md)) change the receive path, the transmit builders,
the key store and where packet ids come from. They were run on the same
board, ESP-IDF and network as before, from the working tree that became
the commit. Nothing was transmitted in this run.

| Test | Result |
|---|---|
| Conformance vectors executed on the device | 366 of 366 pass; same set of names as the desktop run |
| Starting packet id over five boots | Five different values; id source ready and ids permuted on each |
| Backoff sample over five boots | Five different pairs |
| Live frames, device against desktop | Identical: 53 of 53 headers, 37 of 37 payloads |
| Relay frames built for that traffic | 42 checked byte for byte, none wrong |
| Earlier captures replayed through the new desktop build | Same number of frames decoded in each: 108, 44, 62 and 44 |
| Our own packets in the last transmit capture, replayed | Recognized as before; all 52 lines identical to the earlier result |

**The stricter decoders against real traffic.** The review's protobuf
changes reject input that used to decode: field number 0, tags wider than
32 bits, enum values that do not fit. The question that matters is whether
anything on a live mesh looks like that. Four stored captures, 287 frames
in all, were replayed through the new build, and each decodes exactly as
many frames as it did before. In the eight-minute capture taken for this
run, all 37 frames on the channel the node holds a key for decoded, with no
application decoder failure, and the 16 that did not decode were on six
other channel bytes.

**Packet ids.** Five resets of the receive-only firmware gave five
different next ids (the firmware works the next id out on a copy of the
generator, so looking does not use it up), `tx_ready=1` and
`ids_permuted=1` each time, and five different pairs of backoff draws.

**On-device run.**

```
target esp32p4, chip rev v1.0, 2 core(s); ESP-IDF v5.4.1; mbedtls 3.6.2
sizeof(MeshSession)=7376
366 passed, 0 failed, 0 skipped
23 vector file(s), total 32814 ms, minimum free heap 275304
=== DEVICE RUN PASS ===
```

This includes the small-order key vectors, so mbedtls 3.6.2 as ESP-IDF
builds it refuses those points too, and the vector that feeds a session 64
invented nodes with a NODEINFO and a valid PKI message each. The run takes
33 seconds where the last took 19, most of it the x25519 operations in that
vector and in the others that generate key pairs.

**Live capture.** 53 frames with a good CRC from 37 senders in 477 seconds
on Bay Mesh, Medium Fast; 13 more failed the radio's CRC. 46 distinct
packets and 7 later copies, every one of the 7 flagged `is_duplicate` and
none of them relayed. 42 first copies were marked for relay, 14 of them
frames the node could not read; the 4 that were not had no hops left. All
16 position packets decoded a non-zero `precision_bits`. `processRx` took a
median of 244 microseconds and at most 568.

Not tested in this run: transmitting. The changes on the transmit side
(permuted ids, the hop limit clamp, no ACK for id 0, for our own address or
for an ACK, and the refusal to send without an id source or on a channel
whose key is pending) are covered by vectors on the desktop and on the
device, and the own-echo path by the replay above, but none of it has been
put on the air since the change. Everything under [Not
tested](#not-tested) in the first run also still stands.

## Re-test after the fixes, 2026-11-30

The three defects the first run found (F1 to F3 below), and four older
known issues, were fixed and then tested on the same board before the
change was committed. Same hardware, ESP-IDF and network as the first run;
the library is the working tree that became the fix commit.

| Test | Result |
|---|---|
| Conformance vectors executed on the device | 274 of 274 pass; same set of names as the desktop run |
| Starting packet id over five boots | Five different values |
| Backoff sample over five boots | Five different values |
| `precision_bits` on live position packets, decoded on the device | Non-zero on 41 of 41 |
| Live frames, device against desktop | Identical: 72 of 72 headers, 62 of 62 payloads |
| Our own packets in the earlier transmit captures, replayed through the fixed build | 10 of 10 relayed copies recognized as our own |
| Our own packets, live on the device (two new broadcasts, 2026-12-01) | 4 of 4 relayed copies recognized as our own |
| Transmit keystroke sent to the receive-only build | Ignored; nothing transmitted |

**Packet ids and backoff (F2).** The receive-only firmware, which no longer
seeds `std::rand()` itself, was reset five times. The next packet id it
reported was different each time, and so was a pair of backoff draws. In
the first run three resets gave identical ids and an identical first frame.

**Position precision (F1).** In a five-minute capture the device decoded 41
position packets, and `precision_bits` was 13, 14, 15, 19 or 32 on every
one. Replaying the first run's captures through the fixed desktop build
gives the same picture for the 82 positions in them.

**Own packets (F3).** First without transmitting: the two transmit captures
from the first run, which contain ten relayed copies of this node's own
packets as other stations sent them, were replayed through the fixed build
with the session told what it had sent. All ten were flagged `is_own_echo`
and `is_duplicate`, and none was marked for relay. On the device the same
behavior is covered by the `val4_*` vectors, which are among the 274.

Then live, on 2026-12-01, once two more transmissions had been approved.
The transmit build of the fixed firmware sent two text broadcasts 80
seconds apart, "nice evening" and "testing 1 2 3 ... is this thing mesh?".
Two stations relayed each one, and every relayed copy matched what was sent
apart from the hop count and `relay_node`. On the device all four copies
were flagged `is_own_echo` and `is_duplicate`, including the first copy of
each, which is the one the unfixed code took for a new message, and none
was marked for relay. The desktop replay agreed with the device on all 52
frames of that capture. The two packet ids were consecutive from a random
start that differed from every earlier boot. Predicted against measured
airtime: 140 ms and 145 ms for the 32-byte frame, 191 ms and 196 ms for
the 57-byte one.

**On-device run.**

```
target esp32p4, chip rev v1.0, 2 core(s); ESP-IDF v5.4.1; mbedtls 3.6.2
274 passed, 0 failed, 0 skipped
22 vector file(s), total 19494 ms
=== DEVICE RUN PASS ===
```

The run takes about 19 seconds where it took 4 before. The timing vectors
make roughly 37,000 backoff draws, and a draw from the CTR-DRBG costs about
0.4 ms on this chip. In use there is one draw per transmission.

**Live capture with the fixed build.** 72 frames from 26 nodes in five
minutes, 62 decrypted, no decoder failure, 18 relay frames checked byte for
byte, duplicate flags exact (45 of 45).

Still not tested: everything listed under [Not tested](#not-tested) in the
first run.


## Run of 2026-11-30

### Summary

| Test | Result |
|---|---|
| Builds and runs as an ESP-IDF component on the target | Pass |
| Conformance vectors executed on the device | 243 of 243 pass |
| Live reception on Bay Mesh, decoded by meshy on the device | 363 frames from 108 nodes; no decoder failure |
| Same frames decoded by the desktop build | Identical: 363 of 363 headers, 330 of 330 payloads |
| Relay frames meshy built for that traffic | 118 checked byte for byte, none wrong |
| Transmit: four text broadcasts | All four rebroadcast by other stations, payloads byte-identical; one needed a second attempt |
| Predicted airtime against measured transmit time | Within 6 ms on five transmissions |

Four findings came out of the run. They are listed under
[Findings](#findings); two are defects in meshy.

### Setup

Hardware: LilyGO T-Display-P4 V1. ESP32-P4 revision v1.0, 16 MB flash,
SX1262 radio with a TCXO, internal antenna. Console over the board's
USB-UART bridge at 115200 baud.

Software: meshy's headers as of `main` at `14278d6` (the audit fixes, made after
1.0.1 and not in a tagged release), built with ESP-IDF v5.4.1 and its mbedtls 3.6.2, with hardware AES, SHA and ECC
enabled in the mbedtls configuration. The desktop side of each comparison
was the same commit built with g++ 15 and mbedtls 3.6.5.

Network: Bay Mesh, the San Francisco Bay Area community mesh. Its published
settings were read from the network's own site before tuning: region US,
modem preset Medium Fast, frequency slot 45, default primary channel name,
key `AQ==`. meshy derives the same thing from `REGION_US`,
`MODEM_MEDIUM_FAST` and `addDefaultChannel()`: channel number 44 of 104
counting from zero, 913.125 MHz, 250 kHz bandwidth, spreading factor 9,
coding rate 4/5, sync word 0x2B, channel hash byte 0x1F.

The radio driver is test code in the listener firmware, written from the
Semtech SX1261/2 datasheet. It is not part of meshy. Board wiring came from
LilyGO's device-driver repository.

### 1. Target build and smoke test

`tests/idf_smoke`, the application CI builds, was flashed and run. It sends
a broadcast and a PKI direct message between two sessions in memory and
checks the relay frame and the ACK. Output: `meshy smoke: PASS`. No compiler
warning came from meshy code under ESP-IDF's flags.

### 2. Conformance vectors on the device

`tests/device/vectors` compiles `tests/run_vectors.cpp` unmodified for the
target and feeds its handlers all 21 vector files from flash.

```
target esp32p4, chip rev v1.0, 2 core(s); ESP-IDF v5.4.1; mbedtls 3.6.2
sizeof(MeshSession)=5352 sizeof(MeshRxResult)=560 sizeof(size_t)=4
243 passed, 0 failed, 0 skipped
21 vector file(s), total 3917 ms
=== DEVICE RUN PASS ===
```

The set of passing vector names is the same as the desktop run's. This
covers every audit fix (AUD-01 to AUD-11) and the protobuf length-overflow
fix on a 32-bit target, where `size_t` is 4 bytes and the wraparound
arithmetic differs from a desktop.

### 3. Radio bring-up

Checks made before trusting anything received: the I/O expander answered at
its address; the radio returned its version string; with no TCXO control the
radio reported an oscillator start error, and with DIO3 supplying 1.8 V the
error cleared and calibration completed with no error flags; the sync word
register read back as written (0x24 0xB4 for sync word 0x2B); the radio
reported receive mode. Noise floor on the internal antenna: about -112 dBm.

### 4. Live reception

Four captures over about 23 minutes, receive path only, every frame passed
to `MeshSession::processRx` on the device.

| Measure | Value |
|---|---|
| Frames received with a good CRC | 363 |
| Frames the radio rejected (CRC or header error) | 50 |
| Distinct sending nodes | 108 |
| Distinct packets | 143 |
| Decrypted on the default channel | 330 |
| Not decryptable (other channels: 12 different channel bytes) | 33 |
| Application decoder failures | 0 |
| Frames whose hop fields were inconsistent | 0 |

Decrypted payloads by port: position 130, node info 77, telemetry 66, text
44, traceroute 6, routing 1, and 6 on port 65, which meshy has no name for.
All 66 telemetry packets decoded, and the device-metrics fields seen on the
air (1 to 5) are all ones meshy reads. All 77 node-info packets decoded, including the `macaddr`,
`role` and `is_unmessagable` fields added by FIX-5.

Most signals were weak (median RSSI -111 dBm, median SNR -11 dB, which is
near the demodulation limit for this preset), with one strong relay nearby.
Every frame in the captures had been relayed at least once.

### 5. Device against desktop

Each capture was replayed on a desktop: the raw frames from the device's log
went through a desktop `MeshSession` configured the same way, and the two
sets of results were compared line by line.

| Compared | Lines | Differences |
|---|---|---|
| Header and session results (`MESH`) | 363 | 0 |
| Decoded payloads (`APP`) | 330 | 0 |
| Relay frames rebuilt and checked on the desktop | 118 | 0 wrong |

So a 32-bit RISC-V build using hardware AES and a 64-bit ARM build using
software AES agree on every frame of real traffic, including duplicate
flags, relay decisions and pinned keys.

### 6. Behavior on live traffic

Duplicates: 220 frames were repeats of a packet already seen, and 220 were
flagged `is_duplicate`. Without that flag an application would have
delivered those messages more than once.

Relay decisions: of the 139 first copies from other nodes, all 118 with hops
remaining were marked `should_rebroadcast` and none of the 21 with a hop
limit of 0 were. None of the 220 later copies was marked, and none of this
node's own four packets. 9 of the frames marked for relay were ones meshy
could not decrypt, which is the
case AUD-02 fixed: up to 1.0.1 those would not have been relayed. Each relay
frame meshy built differed from its input only in the hop count and in
`relay_node`, which carried this node's low byte.

`relay_node` on the air: 258 of the 363 relayed frames carried a non-zero
`relay_node`, and 105 carried zero. Most relays on this mesh stamp the byte,
as AUD-04 now makes meshy do.

Key pinning: 12 public keys were pinned in the longest capture, from
node-info broadcasts carrying 32-byte keys. No key mismatch was reported in
any capture.

Nothing was addressed to this node, so no auto-ACK was built. The ACK path
was not exercised on the air.

`processRx` took a median of 239 microseconds per frame on the device and at
most 629.

### 7. Transmit

A build with the test transmitter enabled sent four text broadcasts on the
default channel at +22 dBm, hop limit 3, about a minute apart, each after a
listen-before-talk check. Frames were built by `MeshSession::buildTextTx`.
The test is whether other stations rebroadcast them: a station only relays a
frame it received intact and accepted.

| Message | Frame | Heard back from | Delay to each copy | Hop limit of each copy |
|---|---|---|---|---|
| "Hello world ... er ... mesh!" | 48 bytes | 2 relays | 9.9 s, 13.1 s | 2, 1 |
| "hope everyone's having a nice night out there" | 65 bytes | none, then 2 relays on a second attempt | 4.4 s, 9.4 s | 2, 1 |
| "tx test" | 27 bytes | 3 relays | 0.9 s, 8.3 s, 9.4 s | 2, 1, 0 |
| "thx 73" | 26 bytes | 3 relays | 0.4 s, 2.5 s, 3.9 s | 2, 0, 1 |

Every copy heard back matched what was sent in every byte except the hop
count and `relay_node`. For two of the messages the copies show the hop
limit stepping 2, 1, 0, so the frame travelled three hops out. meshy decoded
its own packets when they came back, flagged the later copies as duplicates,
and marked none of them for relay.

The second message was not heard back on its first transmission. The
listen-before-talk reading at that moment was -105 dBm, 7 dB above the noise
floor, and the nearby relay spent the following twenty seconds forwarding a
burst of other packets, so the likeliest cause is a collision at the relay
with a transmission this node could barely hear. The channel check in the
test firmware was then tightened (300 ms with no preamble detected and RSSI
within 4 dB of the floor, instead of 80 ms within 10 dB) and the message was
sent once more under a new packet id; two stations relayed it. Whether the
first copy reached anyone is not known.

Airtime: `meshPacketAirtimeMs` against the time from the transmit command to
the radio's transmit-done interrupt.

| Frame | Predicted | Measured |
|---|---|---|
| 48 bytes | 170 ms | 176 ms |
| 65 bytes | 211 ms | 217 ms, 217 ms |
| 27 bytes | 130 ms | 135 ms |
| 26 bytes | 119 ms | 125 ms |

The measured figure includes the command and the polling interval, which
accounts for the constant 5 to 6 ms.

### 8. Cost of the PKI path

On the ESP32-P4 at 360 MHz, an x25519 operation takes about 67 ms. The
hardware ECC option was enabled in mbedtls, but a figure that size suggests
Curve25519 is still computed in software. Building a PKI direct message costs one operation (68 ms).
Receiving one and building its ACK costs two (135 ms), during which
`processRx` does not return. A channel message costs about 160 microseconds
to build and 180 to receive.

### Findings

All three defects below were fixed after this run; see the re-test at the
top of this document.

**F1. `Position.precision_bits` is read from the wrong field. Defect.**
All 130 position packets received carried a varint in protobuf field 23 with
values such as 12, 13, 15, 19 and 32, which is what a precision in bits looks
like. None carried field 12, which is the field `meshDecodePosition` reads
into `precision_bits`. meshy therefore reported `precision_bits = 0` for
every live position. The vectors in `protobuf_position.json` locked field
12. Fixed since (VAL-2): the decoder reads field 23 and the vectors were
re-encoded. The choice of field 23 rests on this observation, not on the
specification.

**F2. Packet ids and backoff delays repeat on every boot. Defect, confirmed
on hardware.** Three resets of the same firmware produced the same first
three packet ids each time and a byte-identical first frame. The AES-CTR
nonce is the packet id and the sender, so a rebooted node reuses keystream
under the same channel key, and its first packets carry ids its neighbours
have already seen. The relay and transmit backoff draws were identical on
every boot too, so two nodes powered up together choose the same slots. The
cause is `std::rand()`, which nothing seeds. The library's own DRBG gave
different output on every boot. The test firmware seeds `std::rand()` from
the hardware RNG before creating a session, and its packet ids did differ
between its two transmit runs. Fixed since (VAL-3): ids and backoff slots
come from the library DRBG, and the test firmware no longer seeds anything.

**F3. A node's own packets are not recognized when they come back.
Limitation.** `buildTx` does not record the packets it builds in the packet
history, so the first rebroadcast heard of one's own message arrives as a
new, decrypted message from oneself with `is_duplicate` false. An
application has to compare `packet.from` with its own node number. This is
also what implicit-ACK detection, the first roadmap item, would build on.
Fixed since (VAL-4): such a packet is flagged `is_own_echo` and
`is_duplicate`.

**F4. The channel check in the test firmware was too lenient at first.
Test harness, not meshy.** Described under Transmit. LoRa frames can sit
below the noise floor, so an RSSI threshold alone does not show that a
channel is free. meshy supplies the backoff timing; channel sensing is the
caller's job, and a caller should use the radio's preamble or
channel-activity detection.

Two observations that are not defects: 6 packets arrived on port 65, which
`MeshPortNum` does not name, and were passed through undecoded as intended;
and telemetry packets that carry something other than device metrics decode
with `has_device_metrics` false, as documented.

### Not tested

- A PKI direct message from or to a node running other firmware. That needs
  this node to announce its public key and a peer to address it. PKI was
  exercised only between two meshy sessions and by the vectors.
- The auto-ACK on the air, and so the hop budget from AUD-01 as another
  implementation sees it. No frame was addressed to this node.
- `ROLE_ROUTER_LATE` timing against other nodes. The window from AUD-06 is
  checked by vectors only, and its width did not come from a specification.
- Relaying. Relay frames were built and checked but never transmitted.
- Any preset other than Medium Fast, any region other than US, the external
  antenna, and transmit power or spectrum, which need instruments.
- Runs longer than ten minutes, and behavior under memory pressure.
- mbedtls 2.28 on a device. CI covers it on a desktop.

### Privacy

The captures contain other people's node names, messages and positions.
They are not in this repository, and nothing in this document identifies a
node other than the one under test. The analysis tool prints aggregates
only.

### Reproducing this

See [tests/device/README.md](../tests/device/README.md). In short: flash
`tests/device/vectors` and read the summary line; flash
`tests/device/t_display_p4_radio`, capture its console, then run
`tests/device/tools/replay.cpp` and `analyze.py` over the capture. The
transmit test used that firmware built with `-DMESHY_DEVICE_ALLOW_TX=1` and
with the four messages above in place of its default test strings.
