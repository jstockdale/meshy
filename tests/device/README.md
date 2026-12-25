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

A frame whose LoRa header declared no CRC arrives looking like one whose
CRC was good, although nothing checked it. Such a frame gets a `NOCRC`
line before its `RX` line and is counted in `STAT` as `no_crc`; it is
handed on as before (`common/rx_header_crc.h`, under [`common/`](#common)).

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

A frame whose LoRa header declared no CRC is refused, as a stock MeshCore
node refuses it: nothing checked its payload. It is printed as a `# ERR`
line with the word `no_crc` and its bytes, and counted in `# STAT` as
`no_crc`. Key `h` turns the refusal off and on; with it off such a frame
gets a `# NOCRC` line and is then printed like any other. The `# STAT`
line says which it is (`header_crc=required` or `recorded_only`). See
[`common/`](#common) for where this comes from and what has not yet been
seen on a board.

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

Like the T3-S3 firmware below, and with the same code, it restarts a
receiver that has gone deaf (see "The receiver watchdog"), checks the
signature of every ADVERT it hears (`# ADV`), and tries the public channel
key on group messages (`# GRP_DEC`): status, length and timestamp only,
with the plaintext wiped and never printed. It also switches the radio's
supply to its DC-DC converter. **None of that has been run on the P4.** It
was written on the T3-S3 and carried over, and the firmware that has run
on this board, `t_display_p4_radio`, leaves the regulator alone. Treat the
first run of this build on the board as a test of those additions.

The frames it prints are other people's traffic: the rule above applies.

## `t3_s3_radio/`: all three sides on a LilyGO T3-S3

For the LilyGO T3-S3 (ESP32-S3 with an SX1262, V1.2 or V1.3). One firmware
that tunes the radio to a MeshCore, a Meshtastic or a Kestrel setting,
chosen from the console, and hands each received frame to the side of
meshy that `meshy::identify` names from the radio's sync word.

```sh
cd tests/device/t3_s3_radio
idf.py set-target esp32s3
idf.py -p PORT flash
KEYS="6:m" python ../tools/capture.py PORT capture.log 240      # the Meshtastic channel
KEYS="6:2" python ../tools/capture.py PORT capture.log 300      # a MeshCore setting
KEYS="6:k" python ../tools/capture.py PORT capture.log 300      # the Kestrel bench profile
KEYS="6:K" python ../tools/capture.py PORT capture.log 300      # the Kestrel US profile
```

The console is the board's own USB port. Keys: `1` a MeshCore test
frequency that is no network's (921.000 MHz, 62.5 kHz, SF7), `2` the US
MeshCore setting from community listings, `3` the specification's default,
`m` and `l` the US MediumFast and LongFast default channels of a Meshtastic
network, `k` the Kestrel radio profile as the Kestrel side's `radio.h` has
it (906.875 MHz, 250 kHz, SF9, preamble 8), which is the specification's
narrow bench profile, `K` the US profile of RFC-0004 section 4.1 (channel
29 of its 500 kHz grid, 917.250 MHz, SF9, with the 16-symbol preamble of
RFC-0002 section 1.1), which is what a Kestrel node sends on over the air
(both receive only, nothing here sends a Kestrel frame), `n` the noise
floor and the radio's interrupt flags, `w` the receiver watchdog off and
on, `r` start reception again, `g` the radio's regulator between DC-DC
and LDO, `x` whether every restart of the receiver is logged or only the
first five, `o` the board's display off and on, `f` its picture turned
round, `d` its brightness (three levels in turn), `h` whether a frame whose LoRa header declared no CRC is
refused on a MeshCore tuning (the start-up choice) or only recorded. On
the Meshtastic and Kestrel tunings such a frame is always only recorded:
a `# NOCRC` line before it, and `no_crc` in the `# STAT` line.

On a MeshCore tuning the output is the sniffer's (a JSON line per frame,
`#` lines otherwise), with two more lines where they apply. `# ADV` gives
the result of checking an ADVERT's signature on the board. `# GRP_DEC`
gives the result of trying the public channel key on a group message:
status, body length and timestamp, with the plaintext wiped and never
printed. That key is the `public` channel fixture of the specification
author's vector pack. The build of each firmware reads it from the pack
(`make_frames.py` here, `make_public_channel.py` for the sniffer), so it
is typed nowhere; it is in the firmware only, not in the library. On a
Meshtastic tuning the output is the `RX` and `MESH` lines of
`t_display_p4_radio`, so `replay` and `analyze.py` work on a capture as
described above. On the Kestrel tuning it is the JSON line and a `# KS`
line with the frame's header fields, and for a beacon a `# KSB` line with
the result of verifying it.

At start-up it prints the same `# KAT` known-answer lines as the sniffer,
more for Ed25519 (the public keys of two test identities from their seeds,
a signature made and checked, an ADVERT signed and verified, and how long
each operation takes on the board), and what it found out about the radio
module (TCXO or crystal). Then come the `# KAT kestrel` lines: the Kestrel
side run against its specification's vector packs on the device. Both
identities, the beacon verified and built byte for byte, the three invalid
beacons, both Noise_IK messages read and written byte for byte, the code
and handshake hash, three direct messages decrypted and encrypted across a
ratchet step, replays refused, the ACK receipt, and a frame of each group
mode. `make_kestrel_kat.py` generates those values from the packs at build
time, so none is typed into the firmware. The last lines give the time
each step takes and the stack it needs.

**The receiver watchdog.** Left in continuous receive near another
transmitter, this board's SX1262 goes deaf: the reading of `GetRssiInst`
steps from about -92 to -77 dBm between two readings 5 ms apart and stays
there, with no interrupt pending and the chip still reporting receive mode,
and from then on only strong frames are received. What sets it off is a
strong signal on another frequency: a node a few metres away transmitting
megahertz from the channel does it nearly every time it transmits (24 of
25 transmissions arriving at -12 dBm in one measured run, 24 of 24
arriving at -33 dBm in another), and the receiver does not come back
when the transmission ends. `SetRx` again does not cure it;
`SetStandby` and then `SetRx` does, at once. The receive loop
therefore watches the floor and restarts reception through standby when it
has risen 8 dB for about 0.3 s with no frame arriving, and also when a
preamble was detected and no frame or error followed in the time the
longest frame takes. The `# STAT` line counts the restarts and the time
spent deaf. Without the watchdog the board heard 4 frames in an hour on a
network that, with it, gives several a minute; `docs/VALIDATION.md` has the
measurements. The data sheet's `SetLoRaSymbNumTimeout` (section 13.4.9) is
not a cure in continuous receive: with a symbol count set, the chip raises
Timeout and drops to standby whenever that many symbols pass with nothing
detected. A driver for this radio that listens for long needs something
like this watchdog. meshy has no radio driver, so this lives in the test
firmware.

It happens at 250 kHz as it does at 62.5 kHz, with the same 15 dB step
(-86 to -71 dBm on the Meshtastic channel), and how often is how often
the neighbours transmit. It does not happen on the channel the strong
transmitter is itself on, where its frames are simply received. Key `x`
logs every restart with its time, which is how the two were matched
(`docs/VALIDATION.md`, "What makes the receiver go deaf"). The first
write-ups of this called it a busy band; it is a near transmitter. The
watchdog also restarts reception when the
floor it first learned is itself above -82 dBm and steady, for a receiver
that was deaf before it was first measured. That level is fixed: it is
10 dB above this board's floor at 62.5 kHz and 4 dB above it at 250 kHz,
so a wider setting than the ones in the table, or a louder band, would
trip it continually.

**The regulator.** The firmware starts the SX1262 on its DC-DC converter.
Key `g` switches to the LDO and back while it runs, and the `# STAT` line
says which is in use, so the two can be compared on the same air:
`KEYS="6:2,126:g,246:g,366:g"` gives two minutes on each, twice. Over nine
such pairs on the MeshCore setting the receiver went deaf a little more
often on DC-DC (29.1 against 25.4 restarts a segment) and received the
same; `docs/VALIDATION.md` has the table. Switching resets the watchdog's
counters, which is what makes each segment's counts its own.

### Off-network transmit test

```sh
idf.py -DMESHY_DEVICE_ALLOW_TX=1 build flash
meshy-meshcore-sdr listen --rtl-sdr --frequency 921000000 --bandwidth 62.5k --sf 7 --gain 20 \
    --keys fixture-keys.json --record tx.cu8 --jsonl tx.jsonl          # on the desktop, first
KEYS="20:v,100:b" python ../tools/capture.py PORT tx.log 135
```

With that flag, and only on tuning `1`, the key `v` sends the specification
author's 45 synthetic frames byte for byte and `b` sends three frames the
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

### One real ADVERT on a network

```sh
idf.py -B build-advert -DMESHY_DEVICE_ALLOW_NET_ADVERT=1 build
idf.py -B build-advert -p PORT flash
python ../tools/net_advert.py PORT advert.log --check-only      # builds and checks, sends nothing
python ../tools/net_advert.py PORT advert.log --listen 300      # sends it, once
idf.py -p PORT flash                                            # the default build again
```

The opposite case from the test transmitter: one real frame where a network
listens. With that flag the firmware can send a single signed ADVERT for a
chat node named `meshy-test`, flood-routed, with an empty path and no
position, at +22 dBm, on a MeshCore tuning that is not the test tuning.
The rules are in the code and the driver holds to them:

- one per boot, and the build made for this need not contain the test
  frames' transmitter at all (leave `MESHY_DEVICE_ALLOW_TX` off);
- the time in the ADVERT is real: the host sets the board's clock (key
  `T`), and the board refuses to build an ADVERT without it;
- the identity is generated on the board for that one frame and its seed is
  wiped as soon as the ADVERT is signed, so nothing else can be sent as
  that node;
- key `p` builds and prints the frame and sends nothing. `net_advert.py`
  then checks those bytes on the desktop three ways that share no code
  (the layout by hand, the signature with the `cryptography` package, and
  meshy's desktop decoder against the specification author's reference
  parser), and only if all pass does it press `A`, which sends exactly
  those bytes;
- it then listens, and counts frames that carry the same ADVERT payload
  behind a longer path: a repeater passing it on.

This puts a frame, and a node name, in front of everyone on that network.
Each run needs to have been agreed beforehand, for that run. Use a build
directory of its own (`-B`), because `idf.py` remembers `-D` settings, and
flash the default build afterwards.

### A conversation with a real device

```sh
idf.py -B build-converse -DMESHY_DEVICE_ALLOW_CONVERSE=1 build
idf.py -B build-converse -p PORT flash
python ../tools/converse.py PORT conversation.log      # sets the clock, then takes what you type
idf.py -p PORT flash                                   # the default build again
```

The third thing this firmware can be built to send, and the one that
answers. With that flag it is a small MeshCore node on the off-network test
tuning: it announces itself, takes a direct message addressed to it and
acknowledges it, sends one and recognises the acknowledgement, exchanges
messages on one channel, and logs in to a repeater or a room server. It is
for the bench, with a real MeshCore device set to the same radio setting;
[docs/meshcore/DEVICE-VALIDATION.md](../../docs/meshcore/DEVICE-VALIDATION.md)
is the test it was written for. **It has run on a board with an SDR as
the only listener** (2026-12-19, [docs/VALIDATION.md](../../docs/VALIDATION.md)):
its ADVERT, a channel message, direct messages and logins went out as
built. It has not yet met a real device, so nothing it receives and
answers has been exercised on the air.

The rules, which are in the code:

- only on tuning `1`, at -9 dBm: every frame goes out through the test
  transmitter's routine, which refuses on any other tuning;
- the node is `carl`, one of the published test identities of the
  specification author's pack, named `meshy-test`. The build takes its
  seed from the pack as it takes the other test keys, so nothing is typed
  into the firmware and its key is nobody's secret. Its public key is
  printed at start-up (`# NODE ready`);
- the only frame it sends unasked is the acknowledgement of a message
  addressed to it. Everything else is a command;
- frames carry the time, so the host sets the clock first. `converse.py`
  does that, and refuses to send anything to a board that is not this
  build.

A command is a line that starts with a colon. The receive loop keeps
running while one is typed.

| Command | What it does |
|---|---|
| `:a` | sends a signed ADVERT with the present time |
| `:p <64 hex>` | adds a peer by its public key; a peer whose ADVERT is heard is added by itself |
| `:l` | lists the peers, each with its number |
| `:m <n> <text>` | sends a direct message to peer `n` and says which ACK it expects |
| `:r <n> <k> <text>` | the same, as attempt number `k` |
| `:k <hex>` | sets the one channel's key, 32 or 64 hex digits; the key is not echoed |
| `:c <text>` | sends a message on that channel, as `meshy-test: text` |
| `:g <n> <password>`, `:G <n> <password>` | logs in to peer `n` as a repeater, or as a room server |
| `:x <n>` | sends peer `n` a PATH return with nothing inside it |
| `:o ack path` or `:o ack flood` | how a message that came by flood is acknowledged: a PATH return with the ACK inside (the default), or a plain ACK |
| `:o route flood`, `:o route relays`, `:o route dest` | how frames to a peer whose path is known are sent: by flood (the default), direct with the relays in the path, or direct with the relays and then the peer |

Each received frame gets a `# NODE` line saying what the node made of it:
`advert`, `text` (with who it was from, the text, the ACK computed for it
and the reply sent), `ack` and `path` (with whether the ACK is the one a
sent message was waiting for), `channel`, `response`. Text is printed
here, unlike everywhere else in this firmware: these are the test's own
messages, on a frequency no network uses.

The two `:o route` forms that send direct date from when the specification
and its author's vectors differed on whether a direct frame's path ends
with the destination's own hash. The author has since ruled (2026-12-18,
R6.Q5 in [CORRECTIONS.md](../../docs/meshcore/CORRECTIONS.md)) that the
path holds relays only and the destination is found by its hash in the
payload, and the v1.2 pack's direct vectors are built that way. So `:o
route relays` is the form the specification describes. `:o route dest`,
and the node's taking of that form on receive, are still there, pinned in
the desktop test as taken and not endorsed, until the owner decides
whether they go; do not use `:o route dest` against a real device unless
that form is what the run is about. The node floods unless told otherwise.

This transmits. Agree each run beforehand, use a build directory of its own
(`-B`), and flash the default build afterwards.

## `common/`

`common/meshy/` is an ESP-IDF component wrapper that points at this
checkout's `include/` and compiles `src/meshcore_impl.cpp` with the mbedTLS
backend, so the projects above always build the working tree.
`tests/idf_smoke` is the test that builds meshy through its real component
manifest.

`common/mc_test_node.h` is the small MeshCore node the conversation build
runs: test code, written from the specification and its author's rulings
like the library it uses, and not part of meshy's API.
`common/test_mc_test_node.cpp` runs the same node on the desktop against
the specification author's synthetic pack (`make device-node`, part of
`make check`): the pack's frames go in, the frames the node builds are
compared with the pack's byte for byte where the pack has the same frame,
and two nodes hold a conversation through a relay played by the library's
forwarding functions.

`common/status_screen.h` is what the T3-S3 firmware shows on the board's
display, so that a board running it does not look dead to someone who did
not flash it: the build on the first line (`MESHY RX ONLY`, or `MESHY TEST
TX`, `MESHY CONVERSE`, `MESHY NET ADVERT` drawn dark on a lit bar, since
those can transmit), the tuning, its frequency, bandwidth and spreading
factor, the count of good frames and of failed receptions, and the count
of frames with no CRC or, in a build that can transmit, of frames sent,
with the level of the last good frame beside it. A mark at the bottom
right changes every second while the loop runs and one at the bottom left
lights for each reception. During the start-up checks it says so, and if
the radio does not start it says that and stays. The file has the font,
drawn for it, the drawing, and the display controller's start-up commands
from its data sheet; the firmware adds the I2C calls and sends at most one
changed page, about 4 ms, each time round its receive loop.
`common/test_status_screen.cpp` checks the words of each state and reads
the drawing back, under `make device-node`. The display answered and took
its commands on a T3-S3 on 2026-12-19; key `o` turns it off for a run
where it is to be ruled out as a source of noise.

`common/rx_header_crc.h` is what the three receive loops make of a
reception: a header error, a CRC error, a frame whose LoRa header declared
no CRC, or a frame to hand on. An SX1262 in explicit-header mode goes by
what the received header says, so a frame that declares no CRC is
delivered with no error flag and nothing checked. The MeshCore
specification's author has ruled that a stock node refuses such a frame
(R8.5a in [CORRECTIONS.md](../../docs/meshcore/CORRECTIONS.md)), and on a
MeshCore setting the firmware now does the same. The radio keeps the
header's CRC setting in a register its data sheet does not list; the
address and the bit are the ones the radio vendor's own driver reads, as
the file says. `common/test_rx_header_crc.cpp` runs every combination of
flags, header and switch on the desktop, also under `make device-node`.
On its first run on a board (T3-S3, 2026-12-19) 151 frames from devices
that send a CRC came through with `no_crc` staying at 0. A frame that
declares none has not been seen on a board, since nothing on the bench
sends one; if a radio ever reports good frames as `no_crc`, key `h` puts
the receiver back as it was and the register is the thing to look at.

## `tools/`

`capture.py` resets a board over its USB-UART bridge and records the
console, optionally sending keystrokes at set times. `replay.cpp` and
`analyze.py` are described above. `net_advert.py` drives the one-ADVERT
build of `t3_s3_radio`, and `converse.py` the conversation build, as
described there.
