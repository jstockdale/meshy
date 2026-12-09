# Device tests

Tests that run on real hardware. `make test` and CI prove the library on a
desktop and prove it compiles for the target; these prove it works on the
target and against a live mesh. CI builds every project here for its target
(job `device-tests-build`) but cannot run them. Running them is a manual
step, and [docs/VALIDATION.md](../../docs/VALIDATION.md) records the results
of the last run.

All commands assume ESP-IDF v5.4.1 with `export.sh` sourced.

## `vectors/`: the conformance vectors on the device

Works on any ESP-IDF target. It compiles `tests/run_vectors.cpp` unmodified
(with its host `main` switched off by `RUN_VECTORS_NO_MAIN`) and feeds its
handlers every file in `tests/test_vectors/`, bundled into the firmware
image at build time. Needs `nlohmann/json.hpp` on the build host.

```sh
cd tests/device/vectors
idf.py set-target esp32p4
idf.py -p /dev/ttyACM0 flash
python ../tools/capture.py /dev/ttyACM0 run.log 120 '=== DEVICE RUN (PASS|FAIL) ==='
grep -E 'passed,|DEVICE RUN' run.log
```

Expect the same summary line `make test` prints, followed by
`=== DEVICE RUN PASS ===`.

## `t_display_p4_radio/`: live traffic through meshy

For the LilyGO T-Display-P4 V1 (ESP32-P4 with an SX1262). It tunes the radio
from `MeshSession::radioConfig()`, passes every received frame to
`processRx`, and prints one `RX` line (raw frame), one `MESH` line (what
`processRx` reported) and one `APP` line (the decoded payload) per frame.
The SX1262 driver in `main.cpp` is test code written from the Semtech
datasheet; meshy itself has no radio driver.

```sh
cd tests/device/t_display_p4_radio
idf.py set-target esp32p4
idf.py -p /dev/ttyACM0 flash
KEYS="20:n" python ../tools/capture.py /dev/ttyACM0 capture.log 600
```

The default build is receive-only: the code that puts the radio into
transmit is compiled out. Console keys: `m`, `l`, `s` switch to the
MediumFast, LongFast or ShortFast default channel; `i` and `e` select the
internal or external antenna; `n` prints the noise floor.

To check a capture against the desktop build:

```sh
g++ -std=c++17 -O1 -I include tests/device/tools/replay.cpp -o replay -lmbedtls -lmbedcrypto -lmbedx509
tr -d '\r' < capture.log > capture.txt
./replay capture.txt <node number in hex, from the MESHY line> m > host.txt
python tests/device/tools/analyze.py capture.txt host.txt
```

`replay` runs the same frames through a desktop `MeshSession` and prints
them in the device's format; `analyze.py` compares the two line by line and
prints aggregate statistics. It prints no names, message text or positions.

### Transmit test

```sh
idf.py -DMESHY_DEVICE_ALLOW_TX=1 build flash
KEYS="60:1,120:2,180:3,240:4" python ../tools/capture.py /dev/ttyACM0 tx.log 400
grep -E '^(TX |TXDONE|ECHO)' tx.log
```

With that flag the digit keys `1` to `4` each send one fixed text broadcast
from `kMessages` in `main.cpp`, at up to +22 dBm, after a listen-before-talk
check. An `ECHO` line means another station rebroadcast one of our packets
and we heard it: that station received the frame, accepted it and relayed
it. `bytes_match=1` means the relayed copy differs from what we sent only in
the hop count and the `relay_node` byte.

This transmits on a shared radio channel. Only use it where you are allowed
to transmit, with an antenna connected, and keep the message count small.
Flash the default build again afterwards so the board is left unable to
transmit.

### Captures are not for the repository

A capture of a public mesh contains other people's node names, messages and
positions. Keep capture files out of version control and out of bug
reports; share the output of `analyze.py` instead. That holds for both
radio projects here.

## `t_display_p4_meshcore/`: a MeshCore frame sniffer

For the same board. It tunes the SX1262 to a MeshCore network's settings and
prints every frame it receives, with what `meshy::identify` and
`meshy::meshcore::decode_frame` made of it. It has no transmit code at all,
under any build flag.

```sh
cd tests/device/t_display_p4_meshcore
idf.py set-target esp32p4
idf.py -p /dev/ttyACM0 flash
KEYS="5:2" python ../tools/capture.py /dev/ttyACM0 capture.log 600
```

The sync word, preamble length, CRC and header mode are the ones every
MeshCore node shares (the specification's section 5, through
`meshy/meshcore/detail/radio.h`). Frequency, bandwidth and spreading factor
differ from network to network, so the digit keys choose among settings:
`1` is the specification's default (915.000 MHz, 250 kHz, SF10) and what the
firmware starts on; `2` to `7` are regional settings from public community
listings, the same ones `meshy-meshcore-sdr list-presets` prints
(`2` is `us-ca`: 910.525 MHz, 62.5 kHz, SF7). `KEYS="5:2"` above presses `2`
five seconds after boot. `i` and `e` select the antenna, `n` prints the noise
floor. A frequency outside 863–870 and 902–928 MHz, or a bandwidth other
than 62.5, 125, 250 or 500 kHz, is refused and the radio stays where it was.

Every console line begins with `# ` except the one line per frame with a
good CRC, which is JSON. That makes a capture readable by the desktop tool
in `tools/meshcore`:

```sh
tr -d '\r' < capture.log | grep '^{' > frames.jsonl
meshy-meshcore-sdr decode-hex --file frames.jsonl            # add --keys to decrypt
grep -E '^# (KAT|RADIO|STAT)' capture.log
```

`# KAT` lines are known-answer checks of the crypto backend run once at
boot: SHA-256, HMAC-SHA-256 and AES-128 against the values in FIPS 180-4,
RFC 4231 and FIPS 197, and Ed25519 (Monocypher's, on this backend) against
RFC 8032's first test vector. `# MC` lines
give each frame's route type, payload type, hop count, lengths and packet
hash, and what `meshy::identify` would have said from the bytes alone. The
`# RADIO tuned` line reads the sync-word registers back; it must end
`readback 1424 (ok)`.

Nothing is decrypted on the device. The frames it prints are still other
people's traffic: the rule above applies.

## `t3_s3_radio/`: both protocols on a LilyGO T3-S3

For the LilyGO T3-S3 (ESP32-S3 with an SX1262, V1.2 or V1.3). One firmware
that tunes the radio to a MeshCore or a Meshtastic setting, chosen from the
console, and hands each received frame to the side of meshy that
`meshy::identify` names from the radio's sync word.

```sh
cd tests/device/t3_s3_radio
idf.py set-target esp32s3
idf.py -p PORT flash
KEYS="6:m" python ../tools/capture.py PORT capture.log 240      # the Meshtastic channel
KEYS="6:2" python ../tools/capture.py PORT capture.log 300      # a MeshCore setting
```

The console is the board's own USB port. Keys: `1` a MeshCore test
frequency that is no network's (921.000 MHz, 62.5 kHz, SF7), `2` the US
MeshCore setting from community listings, `3` the specification's default,
`m` and `l` the US MediumFast and LongFast default channels of a Meshtastic
network, `n` the noise floor. On a MeshCore tuning the output is the
sniffer's (a JSON line per frame, `#` lines otherwise); on a Meshtastic
tuning it is the `RX` and `MESH` lines of `t_display_p4_radio`, so `replay`
and `analyze.py` work on a capture as described above. At start-up it prints
the same `# KAT` known-answer lines as the sniffer, more for Ed25519 (the
public keys of two test identities from their seeds, a signature made and
checked, an ADVERT signed and verified, and how long each operation takes
on the board), and what it found out about the radio module (TCXO or
crystal).

### Off-network transmit test

```sh
idf.py -DMESHY_DEVICE_ALLOW_TX=1 build flash
meshy-meshcore-sdr listen --rtl-sdr --frequency 921000000 --bandwidth 62.5k --sf 7 --gain 20 \
    --keys fixture-keys.json --record tx.cu8 --jsonl tx.jsonl          # on the desktop, first
KEYS="20:v,100:b" python ../tools/capture.py PORT tx.log 135
```

With that flag, and only on tuning `1`, the key `v` sends the specification
author's 29 synthetic frames byte for byte and `b` sends three frames the
firmware builds itself with the same pack's test identities and test
channel key: a channel message, a direct message, and the acknowledgement
for it (which it first decrypts with the other test identity). Each frame
goes out once, at -9 dBm, the SX1262's minimum. On any other tuning the
transmit routine refuses: frames for made-up nodes do not belong on a
frequency a real network uses. An SDR on the desktop is the receiver; the
frames it decodes are compared with the `# TX ... hex=` lines of the board's
log. `fixture-keys.json` holds the pack's published test keys in the format
of `tools/meshcore/README.md`, section 8.3.

This transmits. Only use it where you are allowed to, and flash the default
build again afterwards so the board is left unable to transmit.

## `common/meshy/`

An ESP-IDF component wrapper that points at this checkout's `include/` and
compiles `src/meshcore_impl.cpp` with the mbedTLS backend, so the projects
above always build the working tree. `tests/idf_smoke` is the test that
builds meshy through its real component manifest.

## `tools/`

`capture.py` resets a board over its USB-UART bridge and records the
console, optionally sending keystrokes at set times. `replay.cpp` and
`analyze.py` are described above.
