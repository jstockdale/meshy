# Validating the MeshCore side against real devices

What meshy's MeshCore side still needs before it can be called tested
against real MeshCore devices, written for whoever has such devices and
is willing to help. It says what to do, what to send back, and what must
not be sent. Read "The rule for helping" before anything else.

Written 2026-12-15. The module is at 0.9.1, a pre-release; its own bar for
1.0.0 is "tested against real MeshCore devices" ([ROADMAP.md](ROADMAP.md)).

## Where it stands

What has been checked against real devices, all of it in the receive
direction, on a LilyGO T3-S3 (ESP32-S3 with an SX1262) listening to a live
network ([../VALIDATION.md](../VALIDATION.md)):

| | Result |
|---|---|
| Frame envelope | 216 of 217 live frames decode exactly as the specification author's reference parser decodes them, and both refuse the other one; 78 more on a later day, all well formed |
| ADVERT | every signature heard verifies: 17 from 14 keys on the desktop and by an independent library, 12 more on the board |
| Group messages on the public channel | 4 from a capture verify, decrypt and parse as the specification lays them out, and so did 7 more on the board later on 2026-12-09 (those 7 are in [CORRECTIONS.md](CORRECTIONS.md), not yet in that record) |
| Crypto on the device | 12 of 12 known-answer checks at start-up |

And on a desktop, from a capture of stock devices talking to each other
with test keys (Part 1 below, run by a helper on 2026-12-16;
[../VALIDATION.md](../VALIDATION.md)):

| | Result |
|---|---|
| Frames | 167 of 167 decode, and all 110 that carry ciphertext open |
| Messages between two nodes, and the ACK for each | every text reads as typed; 33 of 33 ACK checksums are the ones meshy computes |
| Logins, requests, responses, PATH returns | all open; the login passwords read as typed |
| A stock repeater's re-sent frames | 17 of 17 are, byte for byte, what the library's forwarding functions produce |
| What did not match | 8 texts that fill their block and have no zero byte after them were refused. The specification's author ruled on 2026-12-18 that this is the form to send and to read, and the library now does both |

What has not:

| | Why not |
|---|---|
| Anything of ours being accepted by a real device | One ADVERT was sent on a network and an SDR decoded it off the air. No device is known to have taken it in. Nothing else has been sent to one. |
| Traffic between two nodes received by meshy's own firmware | Part 1 was captured by a helper's receiver and read on a desktop |
| The attempt counter, and a path a device learned through a repeater | Part 1 did not produce either; see "Part 1" |
| Things seen on the air that the specification does not explain | See "Part 3" |
| The ESP32-P4, the board the library is meant for | The MeshCore side has been built for it and never run on it |

## What can start now

Almost all of it. Only one piece waits on work of ours, and nothing else
should be held for it.

| Part | Needs from us | Can start |
|---|---|---|
| 1: your devices talk, meshy listens | nothing | a first round was run on 2026-12-16; what is left of it is listed under Part 1 |
| 2a: meshy's existing test frames in front of your devices | the project owner's agreement to the transmission, and our board | as soon as those two are arranged; no new code |
| 2b: a conversation between meshy and your device | the firmware for it is written and has not yet run on a board; its first run on our bench comes first | when we say it is ready |
| 3: questions for the specification's author | nothing | now |
| 4: the ESP32-P4 | ours to do | does not involve you |

## The rule for helping

meshy's MeshCore side is written from the protocol's specification and
from nothing else: never from the MeshCore source, and never from another
implementation of the protocol. That is the project's provenance, and it
decides what a helper can send. The same rule is why this document asks
for behaviour and bytes and not for explanations.

**What we can take:**

- Frames, as raw bytes in hex, that your own devices sent or received.
- What a device visibly did: it listed a node, it showed a message, it
  treated one as acknowledged, it did nothing. With the time.
- The radio settings you used.
- Keys of test identities and test channels made for this and thrown away
  afterwards.
- Text of the specification, and rulings from its author. Those come
  through the project owner and are recorded in
  [CORRECTIONS.md](CORRECTIONS.md).

**What we cannot take, and ask you not to send:**

- Source code of MeshCore or of anything compatible with it, in any form:
  files, excerpts, links to lines, package names to go and read.
- A description of how the firmware or an app does something inside. "It
  showed the message" is an observation. "It does that because the code
  pads with..." is not something we may read.
- The output of another implementation's decoder as a statement of what a
  frame means. Send the frame's bytes; what your tool made of them stays
  with you. That includes what a console or an app prints when it decodes
  a device's answer: a status, a telemetry reading, a settings listing.
  "The request was sent and an answer arrived" is the observation; the
  decoded answer is not.

If you have read the MeshCore source, you are on the other side of that
wall, and that is fine: answer with what the devices did and with what the
specification says. Where the specification is silent or the devices do
something it does not say, that is a question for its author, not
something to explain to us.

If you are unsure whether something is safe to send, do not send it, and
ask the project owner.

**Other people's traffic.** Use your own devices. Do not send us captures
of anyone else's messages, names or positions, and do not put a capture or
a key in this repository. Results are recorded here as counts.

**Transmitting.** Everything below that transmits is done by your devices,
on a frequency no network uses, where you are allowed to transmit.
meshy's own test firmware transmits nothing unless the project owner has
agreed that test.

## The test setting

| | |
|---|---|
| Frequency | 921.000 MHz (tuning `1` of our test firmware); any frequency no network near you uses will do, tell us which |
| Bandwidth, spreading factor, coding rate | 62.5 kHz, SF7, 4/5 |
| Preamble | 16 symbols |
| Sync word | 0x12 |
| Header, CRC | explicit header, CRC on |
| Power | as low as your devices go; they will be on one bench |

If your devices cannot be set to this, tell us what they can be set to.
One caution from our own bench: an SX1262 receiver goes deaf when another
node transmits a few metres away on another frequency, and stays deaf
until it is restarted ([../VALIDATION.md](../VALIDATION.md), "What makes
the receiver go deaf"). Keep unrelated transmitters away from the test, or
expect a listener to miss frames.

## Part 1: your devices talk, meshy listens

Nothing of ours transmits. Your devices exchange known traffic on the test
setting, every frame is captured, and we read the capture with the keys
you give us. This settles the pairwise and anonymous encryption, the ACK
checksum, PATH, and the routing fields, none of which we have been able to
compare with a real device.

**You need:** two stock devices that message each other (call them A and
B), and, if you have them, a repeater and a room server.

**Capture.** Either of these:

- Our T3-S3 or our SDR listens beside your devices. Its use is arranged
  through the project owner. `tools/meshcore/README.md`, section 3, is the
  procedure for the SDR.
- You capture with any LoRa receiver that gives the raw bytes of each
  frame whose CRC was good. One frame per line in hex, with the time and
  the step it belongs to.

**Keys we need to read it.** Tell us:

- each device's public key (64 hex digits);
- the key of one private test channel you create for this;
- for the messages between A and B, one of the two private keys. If a
  device can be given a private key, give A the test identity `alice` and
  B the test identity `bob` from the specification author's synthetic pack
  (`tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json`,
  `fixtures/identities`): we already hold those, they are published test
  keys, and nothing else needs to change hands. If a device can only
  export its own key, send the export as the device gives it, for a
  throwaway identity; we can use it once the specification's author has
  said how such an export is laid out, which is one of the open
  questions in Part 3, and we will not guess. If it can do neither, skip
  the steps marked "needs a private key" here and they are covered in
  Part 2b.

**Traffic, in this order, each step labelled and with the exact text:**

| Step | Send | What it settles |
|---|---|---|
| 1 | A flood ADVERT from every device | ADVERT again, on devices whose keys and types we know |
| 2 | One message on the public channel, one on the private test channel | channel encryption with a 16-byte and with your chosen key |
| 3 | Sixteen messages on the private test channel whose texts are 1, 2, 3 ... 16 plain ASCII characters long | where the text ends when it fills its block exactly; see observation 3 in Part 3 |
| 4 | A direct message A to B, then B to A (needs a private key) | pairwise encryption, the message layout, and the ACK each device returns |
| 5 | Sixteen direct messages A to B with texts of 1 to 16 characters (needs a private key) | the same boundary for direct messages, and whether any length gives a payload that is not a whole number of blocks |
| 6 | A direct message that is not acknowledged the first time, so the sender tries again (switch B off, send, switch it on) | the attempt counter |
| 7 | With a repeater between A and B: a direct message each way, then another each way | flood with a growing path, the PATH that comes back, and the direct route used afterwards |
| 8 | A logging in to the repeater, and to the room server if there is one, with a password you tell us | ANON_REQ and the response to it |
| 9 | Whatever else your devices can be made to send: a trace, a keep-alive, a discovery request, a message under a region scope | each is a payload the specification defines and no real device has shown us with keys we hold |

For steps 3 and 5 the exact lengths matter more than the content: sixteen
consecutive lengths put the end of the text at every position in a block,
whatever the device adds in front of it.

**Send back:** the capture; for each step its label, the time, the exact
text typed, and what each device showed; the keys listed above; the name
and type each device was set to; and the radio setting used.

**What we will do with it:** decode every frame with meshy and with the
specification author's reference parser, verify every checksum and
signature, decrypt with the keys, and compare each text with what you
typed. We report back counts and, for anything that does not match, the
frame and the field.

**After the first round (2026-12-16).** Steps 1 to 5, 8 and 9 are done.
Three things are left, for a second round:

- Step 6 gave no second attempt: the sender sent once and reported that no
  acknowledgement came. If any client you have sends a message again by
  itself, that frame is the one we need.
- Step 7 gave no path learned through the repeater, because the two
  devices heard each other directly and learned a path with no hops. The
  paths through the repeater were typed in. If the devices can be kept from
  hearing each other, the path a device then builds is what we need.
- A path typed in as the repeater's hash followed by the destination's own
  hash: whether the destination shows the message, and what is then on the
  air. The specification author's two direct vectors have that form.

## Part 2: meshy's frames in front of your devices

The other direction: frames that meshy made, received by stock devices.
It comes in two pieces, and only the second waits on anything of ours.

Both transmit from our T3-S3, on the test setting, at the radio's lowest
power (-9 dBm). Each run needs the project owner's agreement beforehand;
the owner arranges that and the board.

### 2a: with the firmware that exists today

Nothing needs writing for this. The test firmware's transmit build
(`tests/device/README.md`, "Off-network transmit test") already sends two
sets of frames on the test setting. One is the frames of the
specification author's synthetic pack, byte for byte: 45 of them since
the v1.2.1 pack of 2026-12-18, where the round of 2026-12-08 sent 29. The other is three
frames the firmware builds itself with the pack's test identities: a
channel message, a direct message from `alice` to `bob`, and the
acknowledgement for it. Each frame goes out once, and the board's log
names each one as it sends it.

What your devices do with those frames is the result:

| What we send | What your device needs first | What to tell us |
|---|---|---|
| ADVERTs for `alice`, a chat node, with and without a position, and for a repeater | nothing | whether each appears among the device's known nodes, and under what name and type |
| A text on the public channel | nothing | whether it is shown, and the text |
| A text on the pack's private channel | that channel's key (`fixtures/channels/private` in the pack) | the same |
| Direct messages from `alice` to `bob`: a short one, one that fills its block exactly, one of several blocks, one carrying attempt number 5, and ones with 2- and 3-byte path hashes | to be `bob`: the pack's `bob` private key, if a device can be given one | which are shown, the text, and whether the device answers |
| The rest of the pack: acknowledgements, PATH returns, logins, discovery, traces | nothing | only whether anything visible happens |

The frames in the pack carry times from October 2024. The specification's
author has ruled that the time in an ADVERT is not checked against the
clock (R3.Q3 in [CORRECTIONS.md](CORRECTIONS.md)). What a device does with
a message that old is one of the things this shows.

The third frame the firmware builds is an acknowledgement in `bob`'s
name, so a device set up as `bob` will hear a frame that claims to be its
own; say if it reacts.

If your device transmits anything in answer, an ACK for instance, capture
it with your receiver as in Part 1. Our board is busy sending the next
frame and will miss most answers. We check each answer against what meshy
computes for the frame it answers.

### 2b: a conversation

This is the test that 1.0.0 waits for, and the one piece that waits on
us. It needs test firmware that can receive a message addressed to it,
acknowledge it, and send one back on request. That firmware exists since
2026-12-15: the conversation build of `tests/device/t3_s3_radio`
(`tests/device/README.md`, "A conversation with a real device"). Its logic
runs on the desktop against the specification author's pack, and the
firmware compiles. It has not yet run on a board, and its first run, on
our own bench, is ours to do before we ask for this part. Parts 1, 2a and
3 do not depend on it.

In it meshy is the pack's test identity `carl`
(`fixtures/identities/carl`), a chat node named `meshy-test`. Your device
learns it from its ADVERT, or you add it by that public key. No other
device on the bench may hold `carl` while this runs, and a device that has
`carl` among its contacts from an earlier test should have that contact
removed first: in the first round of Part 1 a room server used it.

Two messages to include each way, because of what Part 1 showed: a direct
message of 11 characters and one of 27. A stock device sends those with no
zero byte after the text. Until the ruling of 2026-12-18 meshy sent them
one block longer and could not read the device's; it now sends and reads
the device's form, and this is where that is seen against a device.

When it is ready, on the test setting:

| Step | What happens | It passes when |
|---|---|---|
| 1 | meshy sends an ADVERT with the present time | your device lists the node under the name and type we sent |
| 2 | Your device sends meshy a direct message | meshy decrypts it to the text you typed, and your device treats the message as acknowledged once meshy's ACK arrives |
| 3 | meshy sends your device a direct message | your device shows the text we sent, and the ACK it returns matches the checksum meshy computed |
| 4 | A message each way on the private test channel | each side shows the other's text |
| 5 | Steps 2 and 3 again through your repeater | the same, and the path each side learns is the one the frames took |
| 6 | meshy logs in to your repeater with the password you set | the repeater answers and meshy reads the answer |

For every step in 2a and 2b we need only what your device showed and
when. A frame of ours that a device ignores is a result too: tell us
which frame and send nothing about why.

## Part 3: questions for the specification's author

These are not for a helper to answer from knowledge of the firmware. They
are listed so that whoever relays them has them in one place. They go to
the author through the project owner, and the answers go into
[CORRECTIONS.md](CORRECTIONS.md).

Three come from the air. Details and counts are in CORRECTIONS.md under
the dates given.

1. **A frame with header byte 0xF8** (2026-12-08): route type 0, payload
   type 0x0E, payload version 3. Both our decoder and the author's
   reference parser refuse it for the version. Was it a MeshCore frame,
   and what is version 3?
2. **Seven frames whose length the specification does not allow**
   (2026-12-09): 5 GRP_TXT, 1 PATH and 1 REQ, of 198 frames that carry
   ciphertext, have a payload that is not the fixed header plus whole
   16-byte blocks. Is there a form of these payloads that is not header
   and whole blocks, or a path field that is not hop count times hash
   size?
3. **A group text with no terminator** (2026-12-09): one public-channel
   message verified and decrypted to 32 bytes, a 5-byte header and 27
   bytes of text, with no zero byte after the text. The specification as
   we read it ends the text with a zero byte, and our decoder refuses a
   plaintext without one. Is the terminator left out when the text fills
   the last block exactly? Steps 3 and 5 of Part 1 showed what devices on
   release v1.19.0 do: every such text, 8 frames, has no terminator, and
   the receiving device shows and acknowledges it. What they should do is
   the author's to say. **Answered 2026-12-18:** yes. A receiver takes the
   text to the end of the plaintext, and a sender writes no zero byte for
   attempt 0 to 3. The library does both now (CORRECTIONS.md, Rounds 6
   and 7).

A fourth comes from reading, not from the air.

4. **How a direct frame names its destination** (2026-12-15): section 8.2
   reads as a path of relays, with the destination receiving a frame that
   has no hops left; the two direct-routed vectors in the author's pack
   end with the destination's own hash. Does a sender put the
   destination's hash after the relays, and what does a destination do
   with a frame whose one remaining hop is itself? Step 7 of Part 1 showed
   a path of relays only, typed in by hand, working in both directions.

Part 1 added three more, recorded in CORRECTIONS.md under 2026-12-16: the
two bytes a companion radio puts after an ACK's checksum, an anonymous
request that is not a login, and whether a text of type 1 is acknowledged.

The rest are the open questions already recorded in CORRECTIONS.md under
"Round 5", none of which has an answer recorded: the PATH plaintext limit,
the size budget of a TRACE, the lengths a DISCOVER_REQ may have, appending
to a path at 63 hops, bytes after an ACK's checksum, the dedup key for
MULTIPART, several TRACE cases, TXT_MSG types 3 to 63 on receive, public
keys beginning 0x00 or 0xFF, the layout of the 64-byte private key a
device exports, the spellings of a channel key in base64, the radio
presets, where networks use 62.5 kHz and the specification's default is
250 kHz, and the others listed there.

## Part 4: the ESP32-P4

Ours to do, listed so the picture is whole. The library targets the
ESP32-P4 and the MeshCore side has only been built for it. Its sniffer
firmware (`tests/device/t_display_p4_meshcore`) needs one run on the
board, next to the T3-S3, on the same traffic.

## What counts as done

- Part 1, steps 1 to 8: every frame decodes, every checksum and signature
  verifies, every decrypted text is the text that was typed, and every
  ACK carries the checksum meshy computes for the message it answers.
  As of 2026-12-16 that holds for the 167 frames of the first round, with
  one exception, the texts with no terminator, which the author's ruling
  of 2026-12-18 settled and the library now reads, and with step 6 and the
  learned path of step 7 still to be seen.
- Part 2a: what a stock device did with each frame meshy sent is known,
  and every frame it ignored or refused is explained by the specification
  or has become a question for its author.
- Part 2b, steps 1 to 5: a stock device accepts an ADVERT, a direct
  message and an ACK that meshy produced, and meshy reads what the device
  sends back, directly and through a stock repeater.
- The four numbered questions in Part 3 each have an answer from the
  specification's author, and the code agrees with the answer.
- The sniffer has run on the ESP32-P4.

Anything that does not match becomes a test vector and a question for the
specification's author. The code changes only when the specification
does. Results go into [../VALIDATION.md](../VALIDATION.md) as counts,
with the date and the settings, and never as captures.

## Where things are

| | |
|---|---|
| What has been run so far, and how | [../VALIDATION.md](../VALIDATION.md) |
| Every ruling from the specification's author, the open questions, and every outside source used | [CORRECTIONS.md](CORRECTIONS.md) |
| The SDR listener and the frame inspector, and the keys file they take | `tools/meshcore/README.md` (keys file: section 8.3) |
| The device firmware, the conversation build and how to capture from it | `tests/device/README.md` |
| The published test identities and channels | `tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json`, under `fixtures` |
| The cleanroom rule in full | `CLAUDE.md` and [CONTRIBUTING.md](CONTRIBUTING.md) |
