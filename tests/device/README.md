# Device tests

Tests that run on real hardware. `make test` and CI prove the library on a
desktop and prove it compiles for the target; these prove it works on the
target and against a live mesh. CI builds every project here for esp32p4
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
reports; share the output of `analyze.py` instead.

## `common/meshy/`

An ESP-IDF component wrapper that points at this checkout's `include/`, so
the projects above always build the working tree. `tests/idf_smoke` is the
test that builds meshy through its real component manifest.

## `tools/`

`capture.py` resets a board over its USB-UART bridge and records the
console, optionally sending keystrokes at set times. `replay.cpp` and
`analyze.py` are described above.
