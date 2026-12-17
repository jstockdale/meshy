# meshy-meshcore-sdr: receive-only SDR test tool for meshy-meshcore

`meshy-meshcore-sdr` listens to a MeshCore channel with an RTL-SDR dongle (or reads
a recording). Each frame it hears goes through three stages:

1. **LoRa demodulation.** rfcensus's demodulator, extended by a patch shipped
   here.
2. **Decoding with meshy-meshcore.** The helper program `mc-inspect` decodes
   the frame and decrypts it when you have given the keys.
3. **Cross-check.** The frame is compared with the spec author's independent
   reference parser (`tests/meshcore/vectors/meshcore_synth.py`). Any difference is
   printed as a `DISAGREEMENT` and written to a file you can send back.

It never transmits.

The tool reports a frame as decoded only when meshy-meshcore decoded it, and
as agreeing only when the reference parser read it identically. Frames whose
LoRa CRC failed are shown but not decoded (unless you ask with
`--decode-bad-crc`). Keys you give it never appear in any output.

In the commands below, `<module>` is this module's directory: `meshcore/`
inside a meshy checkout.

Contents:

1. [Install](#1-install)
2. [Check the installation](#2-check-the-installation)
3. [First hardware session](#3-first-hardware-session)
4. [Calibrating the dongle (frequency error)](#4-calibrating-the-dongle-frequency-error)
5. [Reading the output](#5-reading-the-output)
6. [What to send back](#6-what-to-send-back)
7. [Troubleshooting](#7-troubleshooting)
8. [Reference](#8-reference): presets, sample rates, keys file, JSONL fields, mc-inspect protocol, limitations

---

## 1. Install

You need:

- Linux or macOS;
- Python 3.11 or newer;
- a C/C++ toolchain, CMake and Ninja;
- `git`;
- for live reception, the rtl-sdr tools and a dongle.

### 1.1 Python packages

```sh
python3 -m pip install numpy cryptography pynacl
```

`cryptography` and `pynacl` are needed by the reference parser. Without them
the cross-check is switched off and every frame says `reference_unavailable`;
it never says `agree`.

These are dependencies of this tool and of the test scripts, not of the
library: nothing of them is compiled into meshy or into a program that
uses it. Their licences are within the project's rule (`cryptography` is
Apache-2.0 or BSD-3-Clause, `pynacl` Apache-2.0, `pytest` and `setuptools`
MIT) with one exception that has the owner's yes: `numpy` is BSD-3-Clause
and bundles small parts under CC0 and Zlib, which the rule asks to be
agreed case by case. It was agreed on 2026-12-09, for this tool.

### 1.2 rfcensus with the narrowband patch

meshy-meshcore-sdr uses rfcensus's LoRa demodulator. Stock rfcensus cannot receive
62.5 kHz, which most MeshCore networks use, and cannot decode MeshCore's sync
word at SF8. The patch in `tools/meshcore/rfcensus-patches/` fixes both. It applies to
rfcensus commit `a71c78e` (v0.7.16).

```sh
git clone https://github.com/jstockdale/rfcensus ~/rfcensus      # or use your existing checkout
cd ~/rfcensus
git checkout -b meshcore-narrowband a71c78e
git am <module>/tools/rfcensus-patches/0001-lora-narrow-bandwidths-measured-sync-symbol-model-es.patch
cd rfcensus/decoders/_native/lora
make -B
```

**`-B` matters.** The rfcensus repository contains prebuilt aarch64 object
files. A plain `make` on any other machine tries to link them and fails.

Tell meshy-meshcore-sdr where the checkout is, for example in your shell profile:

```sh
export MESHY_MESHCORE_SDR_RFCENSUS=~/rfcensus
```

You can pass `--rfcensus ~/rfcensus` on each command instead. rfcensus's own
framework dependencies (pydantic, rich and others) are not needed: when they
are missing, meshy-meshcore-sdr loads only the LoRa module.

If rfcensus is unpatched, or its library was built before the patch,
meshy-meshcore-sdr stops and prints the exact commands that fix it.

### 1.3 mc-inspect (the meshy-meshcore side)

Build it from the module directory with OpenSSL:

```sh
cd <module>
cmake -S . -B build/tools -G Ninja -DMESHY_MESHCORE_CRYPTO_BACKEND=OPENSSL -DMESHY_MESHCORE_BUILD_TOOLS=ON \
      -DMESHY_MESHCORE_SDR_RFCENSUS=$MESHY_MESHCORE_SDR_RFCENSUS
cmake --build build/tools
ctest --test-dir build/tools -R tools_selftest --output-on-failure    # optional, ~15 s
```

meshy-meshcore-sdr finds `build/*/tools/mc-inspect` by itself. Otherwise set
`MESHY_MESHCORE_SDR_MC_INSPECT=/path/to/mc-inspect` or pass `--mc-inspect`.

Which crypto backend to use:

- **OpenSSL** is recommended.
- **mbedTLS** (`-DMESHY_MESHCORE_CRYPTO_BACKEND=MBEDTLS -DMBEDTLS_DIR=...`) works too.
  Stock mbedTLS has no Ed25519, so ADVERT signatures are shown as
  `sig=unchecked`, never as valid.
- **NULL** cannot be used: configuring the tools with it stops with an error.

### 1.4 The meshy-meshcore-sdr command

Either install it in editable mode, which gives a `meshy-meshcore-sdr` command:

```sh
python3 -m pip install -e <module>/tools/meshy_meshcore_sdr
```

or run it in place:

```sh
export PYTHONPATH=<module>/tools/meshy_meshcore_sdr
python3 -m meshy_meshcore_sdr --help
```

Use the editable install (`-e`), not a plain install. The tool finds the
reference parser and vector packs through the source tree.

### 1.5 rtl-sdr tools (live reception only)

- Debian/Ubuntu: `sudo apt install rtl-sdr`
- macOS: `brew install librtlsdr`

On Linux the kernel's DVB-T driver grabs the dongle. Unload and blacklist it:

```sh
sudo modprobe -r dvb_usb_rtl28xxu
echo 'blacklist dvb_usb_rtl28xxu' | sudo tee /etc/modprobe.d/blacklist-rtl.conf
```

---

## 2. Check the installation

```sh
meshy-meshcore-sdr doctor
meshy-meshcore-sdr selftest
```

`doctor` prints one line per requirement (`ok`, `WARN` or `FAIL`) with the
fix for each failure. File input and `selftest` need everything except
`rtl_sdr` and the dongle.

`selftest` is the acceptance test. For six radio configurations it does the
following with every frame of the two vector packs (30 frames):

- modulate the frame to IQ at 1 MS/s, with 10 dB SNR, a +1.5 kHz carrier
  offset and the channel 200 kHz off-centre;
- receive it through exactly the `listen` path;
- require it to decode exactly once, with a good CRC, the MeshCore sync word,
  the pack's packet hash, agreement from the reference parser and, for
  encrypted types, decryption.

The six configurations are 62.5 kHz SF7 and SF8, each at CR 4/5 and 4/8;
125 kHz SF9; and 250 kHz SF10.

Expected result, about 15 s:

```
  PASS  62.5k-SF7-CR4/5    30/30 frames ok, 30 received; 6.1 s of IQ processed in 0.8 s
  PASS  62.5k-SF7-CR4/8    30/30 frames ok, 30 received; 8.1 s of IQ processed in 1.0 s
  PASS  62.5k-SF8-CR4/5    30/30 frames ok, 30 received; 10.2 s of IQ processed in 1.9 s
  PASS  62.5k-SF8-CR4/8    30/30 frames ok, 30 received; 13.7 s of IQ processed in 1.4 s
  PASS  125k-SF9-CR4/5     30/30 frames ok, 30 received; 9.6 s of IQ processed in 1.5 s
  PASS  250k-SF10-CR4/5    30/30 frames ok, 30 received; 9.1 s of IQ processed in 1.1 s
selftest PASSED: 6/6 configurations clean
```

Do not go on to hardware until both commands are clean, apart from the dongle
lines in `doctor`.

---

## 3. First hardware session

### 3.1 Pick your preset

```sh
meshy-meshcore-sdr list-presets
```

Choose the line for your region, for example `us-ca` (910.525 MHz, 62.5 kHz,
SF7) or `eu-uk-narrow` (869.618 MHz, 62.5 kHz, SF8). If your local network
uses something else, give `--frequency`, `--bandwidth` and `--sf` instead.
`--sf 7,8` listens for both.

There is no default radio setting: `listen` refuses to start without one.
Coding rate needs no setting, because every frame's LoRa header carries it.

### 3.2 Plug in, then run doctor again

```sh
meshy-meshcore-sdr doctor          # "RTL-SDR dongle visible" must now say ok
rtl_test -t                  # optional: the dongle answers
```

### 3.3 Listen, and record everything

Put your keys in a file, so that they stay out of your shell history (format
in §8.3). Then, replacing `us-ca` with your preset:

```sh
chmod 600 ~/meshcore-keys.json
mkdir -p ~/meshy-meshcore-sdr-session && cd ~/meshy-meshcore-sdr-session
meshy-meshcore-sdr listen --rtl-sdr --preset us-ca --gain 40 \
    --keys ~/meshcore-keys.json \
    --record session1.cu8 --jsonl session1.jsonl --pcap session1.pcap \
    --vectors session1-vectors.json
```

What the options do:

- **`--record session1.cu8`** saves the raw IQ and a
  `session1.manifest.json`. This is the most valuable output: it can be
  replayed through any future version of the tool. At 1 MS/s it grows by
  2 MB/s (7.2 GB/hour). If space is short, leave it out.
- **`--gain 40`** sets a fixed tuner gain. Omit it for AGC. If nothing
  decodes, try 30 and 49.6.
- **Default tuning.** The dongle is tuned 200 kHz below the channel, away
  from its own spike at the centre of the capture. The header line `capture:`
  shows the frequencies used.
- **`--ppm N`** applies the dongle's frequency correction, if you already
  know it (see §4).

The tool prints its settings before it starts:

```
# settings: 910.525000 MHz, BW 62.5 kHz, SF 7 (preset us-ca); sync word 0x12; coding rate from each frame's header
# capture: centre 910.325000 MHz, 1000000 S/s, signal offset +200000 Hz
# keys: 1 channel(s), 1 identity(ies), 0 contact(s), 0 scope(s); reference cross-check: on
#   channel public: hash 0x11
# listening; type a line + Enter to insert a label, Ctrl-C to stop
```

### 3.4 Make traffic and label it

While it runs, type a line and press Enter to drop a label into the record.
For example:

- `sending channel msg from node A`
- `advert from repeater`
- `DM A->B`

Then do what the label says on your MeshCore nodes. Useful traffic, in
order:

1. A **flood ADVERT** from each node, using "send advert" in the app.
2. A **public channel message**, which decrypts with the public channel PSK.
3. A **direct message** between two of your nodes, if you have the identity
   seed of one of them in the keys file.
4. Anything through a **repeater**, which shows hop counts and paths.

Press Ctrl-C to stop. The tool then prints a session summary (§5.3).

### 3.5 Replay a recording

```sh
meshy-meshcore-sdr listen session1.cu8 --preset us-ca --keys ~/meshcore-keys.json --jsonl replay.jsonl
```

The manifest supplies the sample rate, the tuning and your labels. On replay
the labels reappear as label records, in order, between the frames.

---

## 4. Calibrating the dongle (frequency error)

At 62.5 kHz the demodulator tolerates a carrier offset of **±BW/4 = ±15.6 kHz**.
Measured on synthetic signals at SF7 and SF8: every frame decodes between
-15 and +15 kHz, and none at ±17.5 kHz. That is about ±17 ppm at 910 MHz and
±18 ppm at 869 MHz.

That range covers the transmitter's crystal error and your dongle's error
together:

- a TCXO dongle (for example RTL-SDR Blog V3/V4) is within about 2 ppm;
- a cheap dongle without a TCXO can be off by 30–100 ppm, and then nothing
  decodes.

At 125 kHz the tolerance is ±31 kHz, and at 250 kHz it is ±62 kHz.

**Every decoded frame shows its offset:**

```
10:30:42.315 #0  SF8 4/8 -13.1dBFS dsnr 14.9 CFO -3499Hz (-4.0ppm) sync=0x12 len=108 ...
```

**When the offset is too large to decode**, the tool still sees the preamble.
It measures the offset independently, over a ±125 kHz range at 62.5 kHz, and
prints for example:

```
# SF7: preamble detected but the LoRa header failed to decode (x1); independent estimate of its carrier offset: -39978 Hz (-43.9 ppm)
```

**At the end of a session** the summary gives the median offset and a
suggestion. Live, it suggests a `--ppm` value ("Try --ppm N (currently M)").
For a recording, it suggests an `--offset-hz` value, as in this synthetic
test with a -40 kHz error:

```
# carrier offset estimated on 3 failed frame(s): median -40039 Hz
# FREQUENCY ERROR: median carrier offset -40039 Hz (-44.0 ppm at 910.525 MHz); the decoder tolerates +-15.6 kHz at this bandwidth.  For this recording, try --offset-hz 159961 (currently 200000).  ...
```

Re-running with `--offset-hz 159961` decoded all 3 frames, against 0 before.

**Procedure:**

1. Listen for a few minutes with traffic from at least two different nodes.
2. Take the suggested `--ppm` (median over several nodes, because each
   transmitter has its own crystal error) and restart with it.
3. Decoded frames should now show offsets within a few hundred Hz. If they
   grew instead, use the opposite sign. The sign convention follows
   librtlsdr's `-p` but has not yet been confirmed on hardware, so please
   report which sign worked.
4. Write the value down. It is a property of the dongle and drifts a little
   as it warms up.

---

## 5. Reading the output

### 5.1 One line per frame

```
10:31:09.116 #3  SF8 4/8 -13.2dBFS dsnr 16.5 CFO -3498Hz (-4.0ppm) sync=0x12 len=38  flood hops=0 TXT_MSG decrypted[alice->bob] 'Hello, Bob!' ack=d94d80a1 hash=...  [agree]
```

The fields, left to right:

- **LoRa layer:**
  - spreading factor (`SF8`) and coding rate (`4/8`), the latter from the
    frame's header;
  - level in dBFS (not dBm);
  - `dsnr`, the demodulator's quality figure. It is not a channel SNR: it
    reads about 14 dB low. Use it only to compare frames with each other.
  - carrier offset (`CFO`);
  - sync word. Anything other than `0x12` is flagged
    `[NOT the MeshCore sync word]`.
- **MeshCore layer:** route type, hops, payload type and the decoded content.
- **Packet hash.**
- **Verdict** in brackets:

| verdict | meaning |
|---|---|
| `[agree]` | meshy-meshcore decoded it and the reference parser read identical envelope fields and packet hash. The reference is given no keys, so this says nothing about what a frame decrypts to |
| `[both reject]` | neither could parse it (fine for noise or foreign traffic) |
| `[DISAGREEMENT]` | they differ; a banner explains how, and the record goes to the disagreements file |
| `[reference_unavailable]` | the cross-check could not run (missing Python modules); never counted as agreement |
| `[INSPECT_FAILURE]` | mc-inspect crashed or timed out on this frame (it is restarted); always worth reporting |

A frame whose LoRa CRC failed is shown as `CRC FAIL - not decoded`. Use
`--decode-bad-crc` to decode it anyway, for diagnosis only.

### 5.2 `--no-plaintext`

`--no-plaintext` keeps decrypted message text out of the screen, the JSONL
and the vectors file. Each such field is replaced by
`[withheld: --no-plaintext]`. Use it when you share logs of other people's
traffic. Decryption still happens, so you still see which key decrypted what.

### 5.3 Session summary

The summary counts:

- frames received, CRC failures, and frames with a foreign sync word;
- library decodes and decryptions;
- cross-check verdicts;
- per-decoder statistics.

For the per-decoder statistics: there are two decoders per SF, `phase0` and
`phase1`, fed half a sample apart. Header failures on one of them while the
other decodes are normal.

Last comes the frequency-error line (§4).

The exit status is 0, or 1 when there was a DISAGREEMENT or mc-inspect
failure. A live session exits 0 unless `--strict` is given.

---

## 6. What to send back

After a session, send:

1. **`meshy-meshcore-sdr-disagreements-<time>.jsonl`**, if one was created. It is
   written only when there was at least one DISAGREEMENT or mc-inspect
   failure. Each line is the full record: raw frame hex, PHY data, both
   parsers' readings and the field-by-field differences.
2. **The session JSONL**, **`--vectors` file** and **PCAP**. The PCAP opens
   in Wireshark (LoRaTap). Only frames with a good CRC are in the PCAP and
   vectors file.
3. **The `.cu8` recording and its `.manifest.json`**, if you can. Even a
   few minutes around a disagreement let us replay it exactly.
4. **The terminal output**, including the settings header and the summary.

Your keys are not in any of these files. For other people's message text,
re-run the replay with `--no-plaintext` before sharing, or remove those
records yourself.

The vectors file is **observed** traffic, not ground truth. It records what
meshy-meshcore decoded, and its header says so.

---

## 7. Troubleshooting

| symptom | cause / fix |
|---|---|
| `rtl_sdr exited ... No supported devices found` | dongle not plugged in or not visible: `meshy-meshcore-sdr doctor`, `lsusb`, try another port |
| `usb_claim_interface error` / device busy | another program has the dongle, or the DVB driver is loaded (§1.5) |
| nothing at all, no "preamble detected" lines | wrong preset/frequency, no traffic, antenna, or gain: try `--gain 40` / `49.6`; check with an SDR waterfall that bursts are at the channel frequency |
| "preamble detected but the LoRa header failed" with a large estimated offset | frequency error: §4 |
| "preamble detected but header failed", offset small | weak signal or collisions: move closer, raise gain; at SF7 a frame needs roughly 0 dB in-channel SNR |
| `WARNING: N samples were dropped` | the computer fell behind; frames in the gaps are lost. Lower `--sample-rate` (250000 works for 62.5 kHz), listen to one SF, or raise `--reader-buffer-secs` |
| `sync=0x2b [NOT the MeshCore sync word]` | Meshtastic or other LoRa traffic on the same settings; it is shown, counted and not decoded as MeshCore |
| `rfcensus ... does not have the meshcore narrowband patch` | §1.2; the message includes the exact `git am` and `make -B` commands |
| `liblora_demod ... API 1` / stale library | `cd <rfcensus>/rfcensus/decoders/_native/lora && make -B` |
| `reference parser unavailable` | `pip install cryptography pynacl` |
| `mc-inspect not found` | build it (§1.3) or pass `--mc-inspect` |
| `ADVERT ... sig=unchecked` | mc-inspect was built with mbedTLS (no Ed25519); rebuild with OpenSSL |
| `warning: keys file ... is readable by other users` | `chmod 600` the keys file |

---

## 8. Reference

### 8.1 Presets

The output of `meshy-meshcore-sdr list-presets`. The source is the docs.meshcore.io
FAQ and the meshcore.ninja network list, consulted 2026-11-29. These are
community listings, not normative.

| name | MHz | BW kHz | SF | CR | note |
|---|---|---|---|---|---|
| us-ca | 910.525 | 62.5 | 7 | 4/5 | USA/Canada |
| eu-uk-narrow | 869.618 | 62.5 | 8 | 4/8 | EU/UK |
| au-narrow | 916.575 | 62.5 | 7 | 4/8 | Australia |
| au-mid | 915.075 | 125 | 9 | 4/5 | Australia |
| au-wide | 915.800 | 250 | 10,11 | 4/5 | Australia (listed as SF10 or SF11; both decoded) |
| nz | 917.375 | 62.5 | 7 | 4/5 | New Zealand |
| f923.125-sf8, f927.875-sf7, f907.875-sf7, f869.525-sf7, f869.432-sf7, f433.375-sf9, f920.25-sf8 | | 62.5 | | | other listings |
| f433.65-sf11 | 433.650 | 250 | 11 | | other listing |
| legacy-869.525-sf11, legacy-917.375-sf11, legacy-920.25-sf11 | | 250 | 11 | | deprecated, possibly still on air |
| spec-default | 915.000 | 250 | 10 | 4/5 | the protocol spec's §5 default |

Any preset value can be overridden, for example
`--preset us-ca --sf 7,8 --frequency 910525000`.

### 8.2 Supported radio settings and sample rates

**Bandwidths:** 15.625, 31.25, 62.5, 125, 250 and 500 kHz. 7.8, 10.4, 20.8
and 41.7 kHz are not supported, because they are not whole numbers of Hz and
the demodulator API takes integers.

**Spreading factors:** SF7 to SF12. SF5 and SF6 are not implemented.

**Header and LDRO:** explicit header only. LDRO is set automatically when the
symbol time exceeds 16 ms (SF11 and SF12 at 125 kHz; SF10 to SF12 at
62.5 kHz).

**Maximum frame length:** 255 bytes at every SF/CR. Before the patch,
rfcensus capped this at 134 bytes at SF7 CR 4/8.

**Sample rate.** Choose an integer multiple of the bandwidth. Then the tool
filters the channel properly before decimating; otherwise it falls back to
rfcensus's unfiltered resampler and says so, and in the tests that path
decoded nothing at 62.5 kHz below 0 dB SNR. Measured CPU on one core of the
test machine, receiving one SF:

| bandwidth | sample rate | CPU | note |
|---|---|---|---|
| 62.5 kHz SF7 | **1 MS/s (default)** | ~10 % | recommended; tuned 200 kHz off-centre |
| 62.5 kHz SF7 | 250 kS/s | ~1.3 % | for slow machines; channel at the capture centre |
| 62.5 kHz SF7 | 2 MS/s | ~20 % | no benefit |
| 250 kHz SF10 | 1 MS/s | ~6 % | |
| 250 kHz SF10 | 2 MS/s | ~23 % | |

RTL-SDR dongles accept 225 001–300 000 and 900 001–3 200 000 S/s. Avoid
2.048 MS/s and 2.4 MS/s: they are not multiples of 62.5 kHz.

**Sensitivity** at 62.5 kHz, 1 MS/s, synthetic signal with an in-channel
SNR, 12 frames per point:

- SF7: 4/12 decoded at -6 dB, 10/12 at -4 dB, and all of 40 from +3 dB up;
- SF8: 5/12 at -8 dB, 12/12 at -4 dB.

### 8.3 Keys file

```json
{
  "channels":   [{"name": "public", "psk_base64": "<the channel's base64 PSK>"},
                 {"name": "club",   "psk_hex": "<32 or 64 hex digits>"}],
  "identities": [{"name": "me", "seed_hex": "<64 hex: your node's private seed>",
                  "pubkey_hex": "<64 hex, optional>"}],
  "contacts":   [{"name": "alice", "pubkey_hex": "<64 hex>"}],
  "scopes":     [{"name": "region", "scope_name": "#my-region"},
                 {"name": "private", "key_hex": "<32 hex>"}]
}
```

The same keys can be given on the command line with `--psk NAME:HEX`,
`--identity NAME:SEEDHEX`, `--contact NAME:PUBHEX` and
`--scope NAME:#scope`. Each option can be repeated.

- **Identities** let the tool decrypt direct messages, requests and responses
  addressed to that identity, and the ones that identity sent to a contact
  (the record says which: `opened_as` is `addressee` or `sender`).
- **Contacts**, and the senders of ADVERTs it hears, are the possible peers.
  A frame one of your identities sent opens only when its addressee is a
  contact given here: the tool cannot learn that key from the frame.
- **Identity public keys:** with mbedTLS, `pubkey_hex` is derived with PyNaCl
  when it is omitted.
- **Errors** name the field but never repeat the value.
- **File permissions:** a keys file readable by other users produces a
  warning.

### 8.4 JSONL records

Records are a superset of the spec author's `meshcore_capture.py sniff`
format. The shared fields keep their names and meaning: `kind`, `seq`, `ts`,
`raw_frame_hex`, `frame_len`, `header_decoded` and the label record's `text`.

Two of his fields are omitted: `snr_db` and `rssi_dbm` are values a LoRa
modem reports, and an RTL-SDR cannot measure them. This is the same thing his
script does when the modem sends no metadata. The SDR's own measurements are
in `phy` under different names.

| `kind` | fields |
|---|---|
| `session_start` | `ts`, `tool`, `radio` {frequency_hz, bandwidth_hz, sfs, sync_word}, `receiver_mode`, `preset`, `source` |
| `label` | `ts`, `text`, `sample_offset`, `from_manifest` (on replay) |
| `rx_frame` | `seq`, `ts`, `raw_frame_hex`, `frame_len`, `header_decoded` {header_byte_hex, route_type, payload_type, payload_version}, `label` (latest label), `phy`, `decode_attempted`, `skip_reason`, `mc_inspect` (the library's full reading), `reference` (the reference parser's reading), `crosscheck` {verdict, differences[], hint} |
| `frame_failure` | preamble seen but header/CRC failed: `ts`, `failure` (`header` or `crc`), `sf`, `count`, `sample_offset`, `cfo_estimate` |
| `session_end` | `ts`, `counts`, `decoder_stats` |

The `phy` fields are:

- `sample_offset`, `time_offset_s`, `sample_rate_hz`;
- `frequency_hz`, `capture_center_hz`, `bandwidth_hz`;
- `sf`, `coding_rate`, `cr_index`, `ldro`;
- `crc_status` (`ok`, `fail`, `unverified` for frames under 2 bytes, or
  `absent`);
- `sync_word`, `sync_word_is_meshcore`;
- `rssi_dbfs`, `demod_snr_db` (see §5.1);
- `cfo_hz`, `cfo_ppm`;
- `decoder_phases`.

`sample_offset` is within one symbol of the frame's first sample, typically
0.6–0.8 symbol early.

`decode-hex --file` accepts this JSONL, or `sniff` output, directly. It
re-decodes every record that has `raw_frame_hex`.

### 8.5 Other subcommands

```sh
meshy-meshcore-sdr decode-hex 1100e734... [--keys K] [--jsonl out.jsonl]   # frames as hex, no radio
meshy-meshcore-sdr decode-hex --file session1.jsonl --keys K               # re-decode a session
meshy-meshcore-sdr synth --pack tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json \
    --preset us-ca --cr 5 --offset-hz 200000 --cfo 2000 --snr 5 test.cu8  # make a test recording
meshy-meshcore-sdr listen --rtl-tcp 192.168.1.20:1234 --preset us-ca       # dongle on another machine (rtl_tcp)
```

### 8.6 mc-inspect protocol

`mc-inspect` reads commands on stdin and writes one JSON object per command
on stdout. It exists so that the Python tool, or you, can drive meshy-meshcore
directly:

```
channel   NAME PSK_HEX              16- or 32-byte channel PSK
channel_public [NAME]               the public channel's key, built in (NAME defaults to #Public)
identity  NAME SEED_HEX [PUB_HEX]   own Ed25519 seed; PUB_HEX only needed without Ed25519 (mbedTLS)
contact   NAME PUBKEY_HEX           known peer public key
scope     NAME KEY_HEX              16-byte transport key
scopename NAME NAME_HEX             public scope name (key = SHA-256(name)[0..16])
frame     ID FRAME_HEX              decode one on-air frame
reset                               forget dedup state, learned contacts, advert timestamps
version                             library version, crypto backend, Ed25519 support
quit
```

Blank lines and `#` comments produce no output. Malformed input gets
`{"type":"error",...}` and the program carries on.

`channel_public` registers the one key the tool carries: the public
channel's, which everyone who uses the protocol has and which hashes to
0x11. It is the `public` fixture channel of the specification author's
synthetic pack, and a test holds the built-in bytes to the pack. Anything
decrypted with it is still other people's conversation: the rule about
captures applies, and `listen --no-plaintext` keeps it out of the output.

Hex arguments are never echoed. With mbedTLS, a public key passed with
`identity` is not echoed either, because it cannot be checked against the
seed. No secret is ever written to stdout or stderr.

### 8.7 Known limitations

- **No fractional timing correction in the demodulator.** The tool runs two
  decoders half a sample apart instead, and decoded frames are merged.
- **Carrier offset range.** Frames with an offset beyond ±BW/4 are detected
  and measured but not decoded (§4). Rarely, a decoded frame's reported
  offset is off by one FFT bin (244 Hz at SF8 / 62.5 kHz).
- **Level and SNR are relative.** `rssi_dbfs` and `demod_snr_db` are useful
  only for comparing frames with each other.
- **Flood-routed TRACE** frames are parsed differently by meshy-meshcore and
  the reference parser. This is a known spec gap: receivers drop flood TRACE.
  Such frames are always reported as DISAGREEMENT, with an explanatory note.
- **Sync word.** A frame's sync word is reported, not used as a filter, so
  Meshtastic and other LoRa traffic on the same settings appears, flagged.
- **Not covered:** implicit-header LoRa and SF5/SF6.
- **Testing so far.** The receive chain has been tested on synthetic signals
  from our own modulator, and on real Meshtastic captures for the rfcensus
  regression. It has not yet been tested on real MeshCore transmissions. That
  is what this first session is for.
