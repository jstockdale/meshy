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

There are four entries, newest first: the [SDR and T3-S3 checks of
2026-12-08](#sdr-and-t3-s3-checks-2026-12-08), which are the first for the
MeshCore side and the first on an ESP32-S3, the [run after the security
review](#run-after-the-security-review-2026-12-07), the [re-test after the
fixes](#re-test-after-the-fixes-2026-11-30) and the original [run of
2026-11-30](#run-of-2026-11-30) that found the defects.

## SDR and T3-S3 checks, 2026-12-08

The first time the MeshCore side met real radios, the first frames from a
live MeshCore network, and the first run of either side on an ESP32-S3. Two
instruments: an RTL-SDR dongle with the SDR tool in `tools/meshcore`,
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
| Listening on the US MeshCore setting, 910.525 MHz 62.5 kHz SF7 | T3-S3: **4 frames** in about 59 minutes of listening over six runs, each with a good CRC under sync word 0x12, RSSI -91 to -95 dBm, SNR -3.75 to -5.5 dB; one more arrived with a failed CRC and was not used. SDR: nothing in 300 s twice and 1,800 s once; signals that weak are below what it decodes. |
| Those 4 frames, decoded on the board and on the desktop | one ANON_REQ, one REQ and two GRP_TXT, all flood-routed, with 9, 10, 11 and 12 hops of 3-, 1-, 2- and 3-byte path hashes; every length consistent with the frame's; meshy's decoder and the reference parser agree on all four. None decrypts: no keys for those channels or those destinations. |
| Other MeshCore settings, SDR only: 915.000 MHz 250 kHz SF10 (180 s); 927.875 and 907.875 MHz SF7, 923.125 and 920.250 MHz SF8, all 62.5 kHz (120 s each) | no preamble on any |
| ESP-IDF v5.4.1 builds | esp32p4: the smoke project (component staged with and without `src/`), the on-device vector runner, the radio listener and the MeshCore sniffer. esp32s3: the T3-S3 firmware, receive-only and with its test transmitter. No warnings. |

### Setup

| | |
|---|---|
| SDR | RTL-SDR Blog V4 (RTL2832U, USB 0bda:2838), 1 MS/s, tuner gain 40 dB for listening and 20 dB for the transmit test, no frequency correction applied |
| Demodulator | rfcensus at its v0.7.16 commit with the narrow-bandwidth patch in `tools/meshcore/rfcensus-patches`, rebuilt from source |
| Decoders on the desktop | `mc-inspect` built from this tree with the OpenSSL backend, cross-checked by the tool against the specification author's Python reference |
| Board | LilyGO T3-S3, ESP32-S3 revision v0.2 with 4 MB flash, SX1262 module with a TCXO; pins from LilyGO's hardware page for the board |
| Firmware | `tests/device/t3_s3_radio`, ESP-IDF v5.4.1, mbedTLS backend for the MeshCore side; the transmit test used the build with `MESHY_DEVICE_ALLOW_TX=1` and the board was reflashed receive-only afterwards |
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

After the transmit test the board, back on its receive-only build, listened
on the setting public listings give for MeshCore in the United States. It
received four frames, each with a good LoRa CRC under sync word 0x12, at
-91 to -95 dBm and an SNR of -3.75 to -5.5 dB, which is near the limit for
SF7. The SDR, listening at the same time for one of them, detected nothing:
signals that weak are below what it decodes from where it stood.

These are the first frames from another implementation that this code has
seen. What they show is narrow and worth having: the envelope of the
specification's section 6 (header byte, path-length byte with its hash-size
code, path, payload) describes what a real network sends, with path hashes
of all three sizes (1, 2 and 3 bytes) and paths of up to 12 hops, and
meshy's decoder and the specification author's reference parser read them
identically. What they do not show is anything about payloads: none of the
four could be decrypted, so no channel hash, MAC, plaintext layout or
signature from a real device has been checked.

Two things limit what the listening figures mean. The first is not
understood; the second is, and is the host's doing:

- The board's instantaneous RSSI reads -77 dBm continuously on this
  frequency, against -93 dBm at 921 MHz on the same board and -85 to
  -88 dBm on the Meshtastic channel. Something raises the floor near
  910.5 MHz here, at this place or on this board. The four frames came
  through it; weaker ones will not have.
- Captures longer than a few minutes were cut short by the host, not the
  board: the kernel log shows the machine's USB hub chain disconnecting
  and re-enumerating four times that evening while a capture was running,
  which ends the capture and power-cycles the board (it then starts again
  on its test frequency). The sixth run, meant to be 30 minutes, was cut
  the same way after 17. Listening time above is counted only up to each
  cut. `capture.py` does not yet reconnect after such a drop.

### What these checks do not show

- **Nothing has been exchanged with a real MeshCore device.** Four of a
  live network's frames were decoded as far as the envelope. No payload of
  theirs has been decrypted, and no frame of ours has been decoded by
  another implementation: both ends of the transmit test are meshy's work
  or its tools'.
- Nothing has been transmitted on a setting a MeshCore network uses.
- Nothing ran on the ESP32-P4 in this entry.
- Ed25519 on the board was checked against known answers and against
  itself, not against a signature from a real device: no ADVERT was among
  the frames received.
- The Meshtastic-compatible side was received on the T3-S3, not
  transmitted from it.

### Privacy

The recordings and the per-frame files from this session are kept outside
the repository. The figures above are counts and signal measurements;
nothing here identifies a node or quotes anyone's message. The text quoted
from the transmit test is the test's own.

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
including the transmit test, are in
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
