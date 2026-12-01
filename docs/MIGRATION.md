# Migrating from meshy 1.0.x to 1.1

This guide covers every change in 1.1 that can affect code written against
1.0.0 or 1.0.1. It is written for two readers: a person updating an
application, and a coding agent doing the same job. The last section is a
checklist an agent can follow mechanically.

Nothing in 1.1 was removed. Code written for 1.0.x still compiles. One
function is deprecated and warns, and a number of behaviors changed in ways
a caller can observe. Each is listed below with what it did before, what it does now,
and the edit to make.

## At a glance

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

## 1. `meshBuildRelay` needs your node number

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

## 2. `processRx` returns true for frames it cannot decrypt

In 1.0.x `processRx` returned false unless the payload decrypted. That also
meant `should_rebroadcast` was never set for traffic on other channels or
for PKI direct messages between other nodes, so a meshy node never relayed
them. A flooding mesh depends on nodes passing along what they cannot read.

In 1.1 `processRx` returns true whenever the frame parses. `result.decrypted`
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

## 3. Duplicates are flagged

In a flooding mesh you hear most packets more than once: the original, then
each neighbour's relay of it. 1.0.x decoded every copy and gave the caller no
way to tell. `MeshRxResult::is_duplicate` is now true for any `(from, id)`
pair already in the packet history.

A duplicate is still decoded, and a duplicate `want_ack` packet addressed to
you is still ACKed. That second part is deliberate: a sender that missed
your ACK retransmits under the same packet id, and it needs an answer.
Deliver a message to the user only when `rx.decrypted && !rx.is_duplicate`.

## 4. `setKey` no longer overwrites a different key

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

`pinKey` is the same operation as `setKey` with a four-way result
(`MESH_KEY_PIN_STORED`, `_UNCHANGED`, `_CONFLICT`, `_INVALID`).

## 5. Oversized frames are refused

A LoRa frame is at most 255 bytes: a 16-byte header and up to 239 bytes of
payload (`MESH_MAX_FRAME_PAYLOAD`). In 1.0.x `buildTx` could write 256 bytes
and `buildDmTx` up to 268, past both the radio limit and a 256-byte buffer.

In 1.1 these return 0 and write nothing when the result would not fit:

| Call | Largest input that fits |
|---|---|
| `meshBuildPacket` | 239-byte payload |
| `MeshSession::buildTx`, `buildTextTx` | 239 bytes of encoded `Data`; 234 bytes of text |
| `MeshSession::buildDmTx`, `buildTextDm` | 227 bytes of encoded `Data`; 222 bytes of text |
| `meshPkiEncrypt` | 227-byte plaintext (`MESH_PKI_MAX_PLAINTEXT`) |

Check the return value of every builder. A TX buffer of `MESH_MAX_PAYLOAD`
(255) bytes is always enough. `meshBuildPacket` also returns 0 for a null
payload pointer with a non-zero length.

## 6. Oversized protobuf fields are rejected

`meshDecodeData` fails if `payload` is longer than 240 bytes, and
`meshDecodeUser` fails if `public_key` is longer than 32 bytes. In 1.0.x both
were silently cut to size, which turned a 64-byte `public_key` into 32 bytes
that looked like a valid key. `PbCursor::readBytes` still truncates; the new
`PbCursor::readBytesStrict` does not.

All decoders also reject a length field larger than the bytes that remain.
In 1.0.x a length near 2^64 passed the bounds check and could put a decoder
into an endless loop. This needs no change on your side, but it is the
reason to upgrade even if nothing else here affects you.

## 7. Key length must be 0, 16 or 32

`meshCryptCtr`, `meshEncrypt` and `meshDecrypt` return false and leave the
buffer untouched when `MeshCryptoKey::length` is anything else. In 1.0.x a
bad positive length silently ran AES-128 and a negative length was treated
as "no encryption". Keys produced by `meshExpandPsk` are always valid, so
this only affects code that fills a `MeshCryptoKey` by hand.
`meshKeyLengthValid(length)` performs the check.

## 8. A secondary channel with PSK `{0x00}` stays unencrypted

A secondary channel with an empty PSK (`psk_len == 0`) inherits the primary
channel's key, as before. A secondary channel with the one-byte PSK `0x00`
asks for no encryption. 1.0.x gave it the primary's key anyway; 1.1 leaves it
unencrypted, which also changes its channel hash byte.

Inheritance no longer depends on the order of `addChannel` calls: a secondary
registered before the primary picks up the key when the primary is added. If
you change a primary channel's key in place afterwards, call
`channels.resolveInheritedKeys()`.

## 9. On-air changes that need no code change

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

## 10. Packet ids and backoff delays are random per boot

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

## 11. Your own packets are recognized when they come back

A broadcast you send is usually heard again from each neighbour that relays
it. In 1.0.x the first such copy looked like a new message from yourself.
The TX builders now record what they build, and `processRx` sets both
`is_own_echo` and `is_duplicate` for those copies. If you deliver only when
`rx.decrypted && !rx.is_duplicate`, your own messages no longer appear as
received. `is_own_echo` is also evidence of delivery: some node received
the packet and relayed it.

If you build frames with `meshBuildPacket` directly, call
`session.noteOutboundPacket(id)` for each one you send.

## 12. The key store keeps verified keys

A key is verified when the application stored it (`setKey`, `pinKey`,
`replaceKey`) or when a PKI packet from that node has passed authentication
under it. Keys learned from NODEINFO start unverified. When the 64 slots
are full, a new key evicts the oldest unverified one. In 1.0.x it evicted
the oldest key of any kind.

The visible change: if all 64 keys are verified, `setKey` and `replaceKey`
for a new node return false and `pinKey` returns `MESH_KEY_PIN_FULL`. Call
`removeKey` for a peer you no longer need first.

## 13. More inputs are refused instead of adjusted

`meshParsePacket`, and with it `processRx`, returns false for a buffer
longer than 255 bytes; it used to truncate. `addChannel` returns -1 for a
PSK longer than 34 bytes or a null PSK pointer with a non-zero length; it
used to register the channel with no key.

## 14. `precision_bits` now holds the real value

`meshDecodePosition` read `precision_bits` from protobuf field 12. Live
position packets carry it in field 23, so the field was always 0. It now
reads field 23. No code change is needed, but code that treated 0 as "full
precision" will now see values such as 13 or 32.

## The single ACK slot

This is not new, but it is now documented in the header: the pending
auto-ACK is one slot, and every `processRx` call empties it on entry. Read
`pendingAckBytes()` and transmit after each `processRx` call, before the
next one.

## Checklist for coding agents

Work through these in order in the code that uses meshy. Each step names a
search pattern and the edit. Do not edit files under `include/meshy/`.

1. Search for `meshBuildRelay(`. For each call with three arguments, add the
   node number as a fourth argument, or replace the call with
   `<session>.buildRelay(out, raw, len)` when a `MeshSession` is in scope.
   Do not define `MESHY_NO_DEPRECATION_WARNINGS` as the fix; that only hides
   the warning.

2. Search for `processRx(`. For each call, find where the result is used. If
   `result.data`, `result.channel_idx`, `result.is_pki`, the routing fields
   or `result.ack_for_packet_id` are read without a preceding check of
   `result.decrypted`, add one. Do not change a `processRx(...) &&
   rx.decrypted` test that is already there.

3. In the same places, make sure the message is delivered to the
   application only when `!result.is_duplicate`.

4. In the same places, check that `result.should_rebroadcast` is acted on
   even when `result.decrypted` is false. If relaying sits inside an
   `if (rx.decrypted)` block, move it out. Use section 2 above as the shape.

5. Search for `setKey(`. For each call, decide from context whether it
   means "store if new" (leave it, and handle a false return) or "replace"
   (change it to `replaceKey(`). A call that runs when the user accepts a
   changed key is a replace.

6. Search for `buildTx(`, `buildDmTx(`, `buildTextTx(`, `buildTextDm(`,
   `buildNodeInfoTx(`, `meshBuildPacket(` and `meshPkiEncrypt(`. Make sure a
   return value of 0 is handled and never passed to the radio as a length.
   Make sure the output buffer is at least `MESH_MAX_PAYLOAD` bytes.

7. Search for `MeshCryptoKey` values built by hand (assignments to
   `.length`). Confirm the length is 0, 16 or 32.

8. Search for `pendingAckBytes(`. Confirm it is read after every `processRx`
   call and before the next one.

9. Search for `srand(` near meshy session setup. If it exists only to make
   packet ids differ between boots, it is no longer needed; leave it if
   anything else in the project uses `rand()`. Search tests for hard-coded
   packet ids and add `id_gen.reseed(<first id>)` after `init` where a test
   expects a particular sequence.

10. Where received messages are shown to a user, confirm the condition is
    `decrypted && !is_duplicate`. That also hides the node's own messages
    when they are relayed back. Do not add a separate comparison of
    `packet.from` with the node number unless the project needs it for
    something else.

11. Search for `setKey(`, `pinKey(` and `replaceKey(` again and make sure a
    false or `MESH_KEY_PIN_FULL` result is handled; the store can now be
    full. Search for `addChannel(` and make sure -1 is handled.

12. Build with deprecation warnings enabled and confirm none remain. If the
   project has tests that pin frame bytes, expect auto-ACK frames for
   multi-hop packets to differ in the flags byte (header byte 12) and relay
   frames to differ in byte 15.

To confirm which behavior a meshy checkout has, look for
`meshAckHopBudget` in `include/meshy/meshy_radio.h`. It is present from 1.1
onward and absent before.
