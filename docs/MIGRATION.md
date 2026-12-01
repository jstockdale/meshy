<!-- MESHY-MIGRATE-IGNORE -->
# Upgrading meshy

This guide is for a project built against an earlier state of the library.
It is written for two readers: a person updating an application, and a
coding agent doing the same job. The last section is a checklist an agent
can follow mechanically.

There are three parts. Find the row that matches what your project uses
now, start at that part, and work down through the ones after it.

| Your project uses | Start at |
|---|---|
| The pre-release library, under its working name `meshtastic-lite` | [Part 1](#part-1-from-the-pre-release-name-and-repository) |
| meshy 1.0.0 | [Part 2](#part-2-from-100-to-101) |
| meshy 1.0.1 | [Part 3](#part-3-from-101-to-the-current-main) |

## Which state of the library you have

1.0.1 is the latest tagged release (`v1.0.1`). Parts 1 and 2 take you to
it.

The `main` branch has changes made after 1.0.1: the fixes from a protocol
audit and from testing on a device and on the air. They are listed under
"Unreleased" in [CHANGELOG.md](../CHANGELOG.md) and have no version number
yet, so `VERSION` on `main` still reads 1.0.1 and cannot tell the two
apart. Part 3 covers those changes. It applies if you build from `main`.
It does not apply to the `v1.0.1` tag: the functions it tells you to call
are not there.

To see which state you have, look in the copy of the library your project
builds against:

| You find | You have |
|---|---|
| Headers under `include/meshtastic/` | The pre-release library |
| `include/meshy/` and a `VERSION` file reading 1.0.0 (include guards are still `MESHTASTIC_LITE_..._H`) | 1.0.0 |
| `VERSION` reading 1.0.1, and no `meshAckHopBudget` in `include/meshy/meshy_radio.h` | 1.0.1 |
| `meshAckHopBudget` in `include/meshy/meshy_radio.h` | `main` after 1.0.1 |

## Part 1: From the pre-release name and repository

Before its first release the library was developed as `meshtastic-lite`.
At 1.0.0 it was renamed to `meshy`, to respect the Meshtastic trademark,
and its repository is <https://github.com/jstockdale/meshy>.

The rename changed the library's own name wherever it appears and nothing
else. Public API symbols (`MeshSession`, `meshBuildPacket`,
`MESH_SYNC_WORD` and the rest) are the same, so the calls your code makes
stay as they are.

| | Pre-release | meshy |
|---|---|---|
| Repository | `meshtastic-lite` | `https://github.com/jstockdale/meshy` |
| Include | `#include <meshtastic/meshtastic.h>` | `#include <meshy/meshy.h>` |
| Header directory and file names | `meshtastic` | `meshy` |
| CMake package | `find_package(meshtastic-lite)` | `find_package(meshy)` |
| CMake target | `meshtastic::lite` | `meshy::meshy` |
| CMake options | `MESHTASTIC_LITE_BUILD_TESTS`, `MESHTASTIC_LITE_BUILD_EXAMPLES` | `MESHY_BUILD_TESTS`, `MESHY_BUILD_EXAMPLES` |
| Include guards and other macros | `MESHTASTIC_LITE_...` | `MESHY_...` |
| Internal namespace | `meshtastic_lite_detail` | `meshy_detail` |

1.0.0 also corrected five decoding and encryption behaviors relative to the
code that preceded it. They are tagged `[FIX-1]` to `[FIX-5]` under 1.0.0 in
[CHANGELOG.md](../CHANGELOG.md). None changes a function signature, but
some decoded values differ (position altitude, for one), so read that list
if your application stored or compared values from a pre-release build.

### 1. Replace your copy of the library

Do this first. The codemod in the next step rewrites your code. It leaves a
submodule of the old library alone, and if it finds old headers copied
straight into your tree it renames them without making them any newer.
Either way the library itself has to come from the new repository.

If the library is a git submodule (the path is an example; use yours):

```sh
git submodule deinit -f components/meshtastic-lite
git rm -f components/meshtastic-lite
rm -rf .git/modules/components/meshtastic-lite
git submodule add https://github.com/jstockdale/meshy.git components/meshy
git -C components/meshy checkout v1.0.1
git add components/meshy
```

Leave out the `checkout` line to follow `main` instead of the 1.0.1 tag.
"Which state of the library you have" above explains the difference.

If you copied the headers into your tree, delete that copy and put
`include/meshy/` from the new repository in its place.

If a build file names the old repository, change the URL to
`https://github.com/jstockdale/meshy.git`. That covers an ESP-IDF
`idf_component.yml`, a PlatformIO `lib_deps` entry and a CMake
`FetchContent_Declare`. The codemod makes this edit in the files it
rewrites and reports the ones it does not, such as `.gitmodules`. For the
ESP-IDF component manager the entry becomes:

```yaml
dependencies:
  meshy:
    git: https://github.com/jstockdale/meshy.git
    version: v1.0.1
```

### 2. Run the rename codemod on your project

The script is in the meshy repository. Point it at your project, not at
meshy, and start with a dry run:

```sh
path/to/meshy/scripts/migrate_from_meshtastic_lite.sh --dry-run path/to/your/project
path/to/meshy/scripts/migrate_from_meshtastic_lite.sh path/to/your/project
git -C path/to/your/project diff
```

The dry run changes nothing. It prints every file it would rewrite or
rename and every place it found an old name and left it. Running the script
twice is safe; the second run has nothing to do.

In source and documentation files it applies every row of the table above.
In build and configuration files (`.sh`, `.ini`, `.yml`, `.toml`,
`Dockerfile` and similar) it applies all of them except the bare
`meshtastic` to `meshy` rule, because in those files the word often means
the upstream project. [scripts/README.md](../scripts/README.md) has the
full list of file types and of what is never touched.

### 3. Go through what the codemod reported

The output ends with up to two lists.

"left alone, review by hand" lists each line in a build or configuration
file where a lowercase `meshtastic` was kept. Decide from context: if it
named this library, change it to `meshy`; if it names the upstream project
(`pip install meshtastic`, a PlatformIO dependency on the upstream
firmware), leave it.

"file types this script doesn't rewrite" lists files such as `.gitmodules`,
`.py` and `.js` that mention the old name. Edit those by hand.

The capitalized word "Meshtastic" is never changed. It is the protocol's
name. A file containing the text `MESHY-MIGRATE-IGNORE` is skipped
entirely; put that marker in a comment in any file that should keep
mentioning the old name, such as a changelog.

### 4. Build

Build your project. If it built against the pre-release library it should
now build against meshy 1.0.1 with no further source changes. Continue with
part 2 for the build-side items, and with part 3 if you took `main`.

## Part 2: From 1.0.0 to 1.0.1

1.0.1 changed no wire format and no public API. Application code that
compiles against 1.0.0 compiles against 1.0.1 unchanged. 1.0.1 is the first
release that builds against mbedtls 3.x, which is what ESP-IDF 5.4 ships;
1.0.0 did not compile there.

What may need an edit is the build around the library:

| If your project... | Do this |
|---|---|
| passes `-DMESHTASTIC_LITE_BUILD_TESTS` or `-DMESHTASTIC_LITE_BUILD_EXAMPLES` to CMake | Rename them to `-DMESHY_BUILD_TESTS` and `-DMESHY_BUILD_EXAMPLES`. 1.0.0 still used the old option names. |
| tests one of the library's include guards, such as `#ifdef MESHTASTIC_LITE_RADIO_H` | The guards are now `MESHY_..._H`. |
| carries a patch or a define to make 1.0.0 compile against mbedtls 3.x | Remove it. `meshGenerateKeyPair` no longer reads a private mbedtls field. |
| works around `find_package(meshy)` failing from an installed prefix | Remove the workaround. 1.0.1 installs `meshyConfig.cmake`, and the installed target links mbedtls by name. |
| was migrated with the codemod as shipped in 1.0.0 | Run the current one again. It also handles `MESHTASTIC_LITE_...` names and build files. On macOS the 1.0.0 script left backup files ending in `-e`; delete them. |
| builds with ESP-IDF | The repository root is now an ESP-IDF component with an `idf_component.yml`. See "Use from ESP-IDF" in the [README](../README.md). |

The codemod makes the first two edits for you.

## Part 3: From 1.0.1 to the current `main`

These changes were made after 1.0.1. They are on `main` and are not in a
tagged release yet; see "Which state of the library you have" above. This
part covers every one of them that can affect code written against 1.0.0
or 1.0.1.

Nothing was removed. Code written for 1.0.x still compiles. One function is
deprecated and warns, and a number of behaviors changed in ways a caller
can observe. Each is listed below with what it did before, what it does
now, and the edit to make.

### At a glance

| # | What | Kind | Action needed |
|---|---|---|---|
| 1 | `meshBuildRelay(out, raw, len)` | Deprecated | Call `session.buildRelay(out, raw, len)` or pass your node number as a fourth argument |
| 2 | `MeshSession::processRx` return value | Behavior change | Check `result.decrypted` before reading `result.data` |
| 3 | `MeshRxResult::is_duplicate` | New field | Skip delivery to the user when it is set |
| 4 | `MeshNodeKeyStore::setKey` | Behavior change | Use `replaceKey` where you meant "overwrite" |
| 5 | TX builders and `meshBuildPacket` on oversized input | Behavior change | Handle a return of 0; a frame is at most 255 bytes |
| 6 | `meshDecodeData` / `meshDecodeUser` on oversized fields | Behavior change | None, unless you relied on truncation |
| 7 | `meshCryptCtr` / `meshEncrypt` / `meshDecrypt` with a bad key length | Behavior change | Use key lengths 0, 16 or 32 only |
| 8 | Secondary channel with PSK `{0x00}` | Behavior change | None, unless you relied on it inheriting the primary key |
| 9 | Auto-ACK hop fields, `ROLE_ROUTER_LATE` relay delay | On-air change | None in code; expect different timing and ACK reach |
| 10 | Packet ids and backoff delays | Behavior change | None, unless a test depends on fixed ids: use `id_gen.reseed()` |
| 11 | `MeshRxResult::is_own_echo`; own packets are flagged duplicates | New field | None if you already skip duplicates |
| 12 | `MeshNodeKeyStore` when full | Behavior change | Handle a false return from `setKey`; `removeKey` to make room |
| 13 | `meshParsePacket` on frames over 255 bytes; `addChannel` on an unstorable PSK | Behavior change | Handle the error return |
| 14 | `MeshPosition::precision_bits` | Behavior change | None; it now holds the real value |

### 1. `meshBuildRelay` needs your node number

Every node that relays a frame writes the low byte of its own node number
into header byte 15, `relay_node`, so the next node can tell who it heard
the frame from. The three-argument `meshBuildRelay` copied that byte through
unchanged. It is deprecated and still behaves that way.

Before:

```cpp
uint8_t relay[MESH_MAX_PAYLOAD];
size_t n = meshBuildRelay(relay, raw, raw_len);
```

After, with a session (preferred):

```cpp
uint8_t relay[MESH_MAX_PAYLOAD];
size_t n = session.buildRelay(relay, raw, raw_len);
```

After, without a session:

```cpp
size_t n = meshBuildRelay(relay, raw, raw_len, our_node_num);
```

Both return 0 when the frame cannot be relayed: shorter than a header,
longer than 255 bytes, or `hop_limit` already 0.

The old call produces a compiler warning that names the replacement. If your
build turns warnings into errors and you need time to migrate, define
`MESHY_NO_DEPRECATION_WARNINGS` before including any meshy header, or pass
`-Wno-error=deprecated-declarations`.

### 2. `processRx` returns true for frames it cannot decrypt

In 1.0.x `processRx` returned false unless the payload decrypted. That also
meant `should_rebroadcast` was never set for traffic on other channels or
for PKI direct messages between other nodes, so a meshy node never relayed
them. A flooding mesh depends on nodes passing along what they cannot read.

`processRx` now returns true whenever the frame parses. `result.decrypted`
tells you whether the payload was readable, and `result.should_rebroadcast`
is valid either way.

Before:

```cpp
MeshRxResult rx{};
if (session.processRx(raw, raw_len, rssi, snr, &rx)) {
    handleMessage(rx.data);            // 1.0.x: only reached when decrypted
}
```

After:

```cpp
MeshRxResult rx{};
if (session.processRx(raw, raw_len, rssi, snr, &rx)) {
    if (const uint8_t* ack = session.pendingAckBytes()) {
        transmit(ack, session.pendingAckLen());
        session.clearPendingAck();
    }
    if (rx.decrypted && !rx.is_duplicate) {
        handleMessage(rx.data);
    }
    if (rx.should_rebroadcast) {
        uint8_t relay[MESH_MAX_PAYLOAD];
        size_t n = session.buildRelay(relay, raw, raw_len);
        if (n > 0) {
            scheduleTransmit(relay, n,
                             meshRebroadcastDelayMs(session.preset, session.role, snr));
        }
    }
}
```

Code that already tested `rx.decrypted`, as the 1.0 README and examples do,
keeps working. Code that tested only the return value will now be handed
frames whose `rx.data` is all zeros (`portnum == PORT_UNKNOWN`).

When `decrypted` is false, only `packet`, `is_duplicate` and
`should_rebroadcast` in the result are meaningful.

### 3. Duplicates are flagged

In a flooding mesh you hear most packets more than once: the original, then
each neighbour's relay of it. 1.0.x decoded every copy and gave the caller no
way to tell. `MeshRxResult::is_duplicate` is now true for any `(from, id)`
pair already in the packet history.

A duplicate is still decoded, and a duplicate `want_ack` packet addressed to
you is still ACKed. That second part is deliberate: a sender that missed
your ACK retransmits under the same packet id, and it needs an answer.
Deliver a message to the user only when `rx.decrypted && !rx.is_duplicate`.

### 4. `setKey` no longer overwrites a different key

`MeshNodeKeyStore` now trusts a key on first use and keeps it. In 1.0.x any
NODEINFO broadcast replaced the stored key for the node it claimed to come
from, and NODEINFO is not authenticated, so anyone on a shared channel could
redirect another node's direct messages to themselves.

`setKey(node, key)` returns true if `key` is now, or already was, the pinned
key for `node`. It returns false, and changes nothing, if a different key is
pinned. `processRx` sets `result.key_mismatch` when a NODEINFO carries a key
that differs from the pinned one.

Before, to update a peer's key:

```cpp
session.node_keys.setKey(node, new_key);        // 1.0.x: always overwrote
```

After:

```cpp
session.node_keys.replaceKey(node, new_key);    // deliberate overwrite
// or forget the peer and let its next NODEINFO be pinned afresh:
session.node_keys.removeKey(node);
```

Loading keys from storage into an empty store with `setKey` works as before.
If a peer reflashes its device its key changes, and its messages stop
decrypting until your application calls `replaceKey` or `removeKey`. Show
`key_mismatch` to the user so they can decide.

`pinKey` is the same operation as `setKey` with a result code in place of
the bool (`MESH_KEY_PIN_STORED`, `_UNCHANGED`, `_CONFLICT`, `_INVALID`,
`_FULL`).

### 5. Oversized frames are refused

A LoRa frame is at most 255 bytes: a 16-byte header and up to 239 bytes of
payload (`MESH_MAX_FRAME_PAYLOAD`). In 1.0.x `buildTx` could write 256 bytes
and `buildDmTx` up to 268, past both the radio limit and a 256-byte buffer.

These now return 0 and write nothing when the result would not fit:

| Call | Largest input that fits |
|---|---|
| `meshBuildPacket` | 239-byte payload |
| `MeshSession::buildTx`, `buildTextTx` | 239 bytes of encoded `Data`; 234 bytes of text |
| `MeshSession::buildDmTx`, `buildTextDm` | 227 bytes of encoded `Data`; 222 bytes of text |
| `meshPkiEncrypt` | 227-byte plaintext (`MESH_PKI_MAX_PLAINTEXT`) |

Check the return value of every builder. A TX buffer of `MESH_MAX_PAYLOAD`
(255) bytes is always enough. `meshBuildPacket` also returns 0 for a null
payload pointer with a non-zero length.

### 6. Oversized protobuf fields are rejected

`meshDecodeData` fails if `payload` is longer than 240 bytes, and
`meshDecodeUser` fails if `public_key` is longer than 32 bytes. In 1.0.x both
were silently cut to size, which turned a 64-byte `public_key` into 32 bytes
that looked like a valid key. `PbCursor::readBytes` still truncates; the new
`PbCursor::readBytesStrict` does not.

All decoders also reject a length field larger than the bytes that remain.
In 1.0.x a length near 2^64 passed the bounds check and could put a decoder
into an endless loop. This needs no change on your side, but it is the
reason to upgrade even if nothing else here affects you.

### 7. Key length must be 0, 16 or 32

`meshCryptCtr`, `meshEncrypt` and `meshDecrypt` return false and leave the
buffer untouched when `MeshCryptoKey::length` is anything else. In 1.0.x a
bad positive length silently ran AES-128 and a negative length was treated
as "no encryption". Keys produced by `meshExpandPsk` are always valid, so
this only affects code that fills a `MeshCryptoKey` by hand.
`meshKeyLengthValid(length)` performs the check.

### 8. A secondary channel with PSK `{0x00}` stays unencrypted

A secondary channel with an empty PSK (`psk_len == 0`) inherits the primary
channel's key, as before. A secondary channel with the one-byte PSK `0x00`
asks for no encryption. 1.0.x gave it the primary's key anyway; it is now
left unencrypted, which also changes its channel hash byte.

Inheritance no longer depends on the order of `addChannel` calls: a secondary
registered before the primary picks up the key when the primary is added. If
you change a primary channel's key in place afterwards, call
`channels.resolveInheritedKeys()`.

### 9. On-air changes that need no code change

The auto-ACK that `processRx` builds now carries a hop budget instead of
always going out with `hop_limit = 0`. A packet that took two hops to arrive
is ACKed with `hop_limit = hop_start = 2`, so relays carry the ACK back. A
packet heard directly is still ACKed with 0. If the sender did not report its
starting hop count, the ACK uses `MESH_HOP_RELIABLE`. `meshAckHopBudget`
exposes the rule.

`ROLE_ROUTER_LATE` now waits until after every `ROLE_CLIENT` relay window
has closed. In 1.0.x the two roles used the same window. On LongFast a late
router's relay now goes out between 7616 and 14756 ms after reception,
instead of between 448 and 7588 ms. `meshRebroadcastWindowMs` returns the
bounds for a role.

### 10. Packet ids and backoff delays are random per boot

In 1.0.x the first packet id after `MeshSession::init` was the same on
every boot, and so were the backoff delays, because both came from
`std::rand()`. The AES-CTR nonce is built from the packet id, so a rebooted
node reused keystream. Ids now start from a value drawn from the library's
DRBG and count up from there; backoff slots are drawn from it too.

Nothing changes for an application. A test that expects particular ids
should set them:

```cpp
session.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, node);
session.id_gen.reseed(0x1000);          // next ids: 0x1000, 0x1001, ...
```

If you seeded `std::rand()` yourself to work around this, you can stop. To
supply your own random source, define `MESH_RANDOM_U32_OVERRIDE` before
including meshy as the name of a function returning `uint32_t`.

### 11. Your own packets are recognized when they come back

A broadcast you send is usually heard again from each neighbour that relays
it. In 1.0.x the first such copy looked like a new message from yourself.
The TX builders now record what they build, and `processRx` sets both
`is_own_echo` and `is_duplicate` for those copies. If you deliver only when
`rx.decrypted && !rx.is_duplicate`, your own messages no longer appear as
received. `is_own_echo` is also evidence of delivery: some node received
the packet and relayed it.

If you build frames with `meshBuildPacket` directly, call
`session.noteOutboundPacket(id)` for each one you send.

### 12. The key store keeps verified keys

A key is verified when the application stored it (`setKey`, `pinKey`,
`replaceKey`) or when a PKI packet from that node has passed authentication
under it. Keys learned from NODEINFO start unverified. When the 64 slots
are full, a new key evicts the oldest unverified one. In 1.0.x it evicted
the oldest key of any kind.

The visible change: if all 64 keys are verified, `setKey` and `replaceKey`
for a new node return false and `pinKey` returns `MESH_KEY_PIN_FULL`. Call
`removeKey` for a peer you no longer need first.

### 13. More inputs are refused instead of adjusted

`meshParsePacket`, and with it `processRx`, returns false for a buffer
longer than 255 bytes; it used to truncate. `addChannel` returns -1 for a
PSK longer than 34 bytes or a null PSK pointer with a non-zero length; it
used to register the channel with no key.

### 14. `precision_bits` now holds the real value

`meshDecodePosition` read `precision_bits` from protobuf field 12. Live
position packets carry it in field 23, so the field was always 0. It now
reads field 23. No code change is needed, but code that treated 0 as "full
precision" will now see values such as 13 or 32.

### The single ACK slot

This is not new, but it is now documented in the header: the pending
auto-ACK is one slot, and every `processRx` call empties it on entry. Read
`pendingAckBytes()` and transmit after each `processRx` call, before the
next one.

## Checklist for coding agents

Work through the groups in order in the project that uses meshy. Each step
names a search pattern and the edit. Do not edit files under
`include/meshy/`.

### A. Find the starting point

A1. In the project's own files, search for `meshtastic-lite`,
    `meshtastic_lite`, `MESHTASTIC_LITE_`, `meshtastic::lite` and
    `#include <meshtastic/`. If there is any hit, do group B. If there is
    none, go to group C.

### B. The rename

This group applies to a project that used the pre-release name, and to one
that used 1.0.0 and still passes the old `MESHTASTIC_LITE_` CMake options.

B1. Find how the project obtains the library: a git submodule, a copied
    `include/` directory, or a URL in `idf_component.yml`, `platformio.ini`
    or a CMake `FetchContent_Declare`. Replace it with
    `https://github.com/jstockdale/meshy.git`, as in part 1, step 1. Do not
    rewrite a copy of the old library in place.

B2. From a meshy checkout, run
    `scripts/migrate_from_meshtastic_lite.sh --dry-run <project>` and read
    the output. Then run it again without `--dry-run`.

B3. For each line the script printed under "left alone, review by hand",
    decide from context whether it names this library (change it to `meshy`)
    or the upstream Meshtastic project, as in `pip install meshtastic` or
    `import meshtastic` (leave it). Edit each file printed under "file types
    this script doesn't rewrite" by hand on the same rule.

B4. Repeat the search from A1. The only hits left should be ones you
    decided to keep in B3 and files marked `MESHY-MIGRATE-IGNORE`.

B5. Remove anything that existed only to work around 1.0.0: a patch or
    define that made it compile against mbedtls 3.x, and any substitute for
    `find_package(meshy)`. Delete files ending in `-e` that an earlier run
    of the script left next to the files it rewrote.

B6. Build the project.

### C. Code changes after 1.0.1

Before starting this group, open `include/meshy/meshy_radio.h` in the copy
of the library the project builds against and search for
`meshAckHopBudget`. If it is absent, the project uses 1.0.1 or 1.0.0: stop
here, because the functions named below do not exist in those. If it is
present, do every step.

C1. Search for `meshBuildRelay(`. For each call with three arguments, add the
    node number as a fourth argument, or replace the call with
    `<session>.buildRelay(out, raw, len)` when a `MeshSession` is in scope.
    Do not define `MESHY_NO_DEPRECATION_WARNINGS` as the fix; that only hides
    the warning.

C2. Search for `processRx(`. For each call, find where the result is used. If
    `result.data`, `result.channel_idx`, `result.is_pki`, the routing fields
    or `result.ack_for_packet_id` are read without a preceding check of
    `result.decrypted`, add one. Do not change a `processRx(...) &&
    rx.decrypted` test that is already there.

C3. In the same places, make sure the message is delivered to the
    application only when `!result.is_duplicate`.

C4. In the same places, check that `result.should_rebroadcast` is acted on
    even when `result.decrypted` is false. If relaying sits inside an
    `if (rx.decrypted)` block, move it out. Use item 2 of part 3 as the
    shape.

C5. Search for `setKey(`. For each call, decide from context whether it
    means "store if new" (leave it, and handle a false return) or "replace"
    (change it to `replaceKey(`). A call that runs when the user accepts a
    changed key is a replace.

C6. Search for `buildTx(`, `buildDmTx(`, `buildTextTx(`, `buildTextDm(`,
    `buildNodeInfoTx(`, `meshBuildPacket(` and `meshPkiEncrypt(`. Make sure a
    return value of 0 is handled and never passed to the radio as a length.
    Make sure the output buffer is at least `MESH_MAX_PAYLOAD` bytes.

C7. Search for `MeshCryptoKey` values built by hand (assignments to
    `.length`). Confirm the length is 0, 16 or 32.

C8. Search for `pendingAckBytes(`. Confirm it is read after every `processRx`
    call and before the next one.

C9. Search for `srand(` near meshy session setup. If it exists only to make
    packet ids differ between boots, it is no longer needed; leave it if
    anything else in the project uses `rand()`. Search tests for hard-coded
    packet ids and add `id_gen.reseed(<first id>)` after `init` where a test
    expects a particular sequence.

C10. Where received messages are shown to a user, confirm the condition is
     `decrypted && !is_duplicate`. That also hides the node's own messages
     when they are relayed back. Do not add a separate comparison of
     `packet.from` with the node number unless the project needs it for
     something else.

C11. Search for `setKey(`, `pinKey(` and `replaceKey(` again and make sure a
     false or `MESH_KEY_PIN_FULL` result is handled; the store can now be
     full. Search for `addChannel(` and make sure -1 is handled.

C12. Build with deprecation warnings enabled and confirm none remain. If the
     project has tests that pin frame bytes, expect auto-ACK frames for
     multi-hop packets to differ in the flags byte (header byte 12) and relay
     frames to differ in byte 15.
