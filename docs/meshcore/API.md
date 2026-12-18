# API reference

Everything is in namespace `meshy::meshcore` and reached through one
header:

```cpp
#include <meshy/meshcore/meshcore.h>
```

Each header under `include/meshy/meshcore/detail/` opens with a comment
giving the wire layout it implements and the specification section and
rulings behind it. This document is the map; those comments are the
detail. `§` numbers refer to the protocol specification, `R1.C2` and the
like to rulings recorded in [CORRECTIONS.md](CORRECTIONS.md).

## Conventions

- **Results.** Every fallible function returns `Status`. `to_string(Status)`
  gives its name. Nothing throws; everything is `noexcept`.
- **Buffers.** Inputs are `const_byte_span { const uint8_t* data; size_t size; }`.
  Outputs are a caller-owned `byte_span` plus an optional `size_t*` that
  receives the number of bytes written. Nothing allocates.
- **Lifetimes.** Decoded structures hold spans into the buffer that was
  decoded. Keep that buffer alive and unmodified while you use them.
- **On error** an output buffer is untouched or zeroed, as each header
  states, and a decoder's output structure never carries data from an
  earlier call.
- **Encoders are strict**: they refuse anything the matching decoder
  would reject or read back differently. **Decoders are bounds-checked**,
  and lenient only where the specification says a receiver must be.

### Status values

| Group | Values |
|---|---|
| Success | `Ok` |
| Caller errors | `BufferTooSmall`, `InvalidArgument` |
| Bad wire bytes | `MalformedFrame`, `UnsupportedVersion`, `PathTooLong`, `PayloadTooLong`, `ReservedSizeCode`, `HopCountOverflow` |
| Crypto | `MacMismatch`, `SignatureInvalid`, `KeyRejected`, `DecryptionFailed`, `NoPrivateKey`, `BackendNotAvailable`, `RngExhausted` |
| Text encodings | `InvalidHex`, `OddLengthHex`, `InvalidBase64` |
| Routing outcomes | `DropAsDuplicate`, `DropAsForeignTransport`, `DropAsNotForMe` |

`PayloadTooLong` and `PathTooLong` are also what an encoder returns when
asked to build something that cannot fit.

`BackendNotAvailable` is what any function that needs a crypto primitive
returns when the crypto library could not do its part: a build with the
NULL backend, an algorithm the backend lacks, or a failure inside the
library such as an allocation. Nothing aborts.
The function has produced nothing: output buffers are zeroed or left as
they were, never half written, and a failure while checking a tag is
never reported as `MacMismatch`. `compute_transport_code`, which returns
a code and not a `Status`, returns 0x0000, a value no frame matches.

## `meshcore.h`

The umbrella header. In exactly one source file, define a backend macro
and `MESHY_MESHCORE_IMPLEMENTATION` before including it:

| Macro | Effect |
|---|---|
| `MESHY_MESHCORE_IMPLEMENTATION` | emit the backend implementation in this file |
| `MESHY_MESHCORE_CRYPTO_USE_OPENSSL` | OpenSSL 3.x backend |
| `MESHY_MESHCORE_CRYPTO_USE_MBEDTLS` | mbedTLS 3.x (PSA) backend |
| `MESHY_MESHCORE_CRYPTO_USE_NULL` | no crypto; every primitive refuses, and the functions that need one return `Status::BackendNotAvailable` |
| `MESHY_MESHCORE_VERSION_MAJOR` / `_MINOR` / `_PATCH` | library version |

The CMake target `meshy::meshcore` does this for you.

## `common.h`, `endian.h`

`const_byte_span`, `byte_span` (both with `subspan(off, n)`), `Status`,
`to_string`, and `secure_zero(void*, size_t)`, a wipe the compiler will
not remove. `load_le_u16/u32/i32` and `store_le_u16/u32/i32` read and
write the protocol's little-endian integers.

## `hex.h`, `base64.h`

```cpp
Status hex_encode(const_byte_span bytes, byte_span out, size_t* written = nullptr);
Status hex_decode(const_byte_span hex,   byte_span out, size_t* written = nullptr);
size_t base64_encoded_size(size_t n);
Status base64_encode(const_byte_span bytes, byte_span out, size_t* written = nullptr);
Status base64_decode(const_byte_span text,  byte_span out, size_t* written = nullptr);
```

Hex encodes lowercase and decodes either case. Base64 is RFC 4648 with
the standard alphabet and `=` padding, and decoding is strict: one
spelling per value, no whitespace. Both decoders validate the whole
input before writing, so an error leaves no partial key in `out`. Used
for channel keys (§12.1).

## `identity.h` (§4)

```cpp
struct Identity { uint8_t seed[32]; uint8_t pubkey[32]; };

bool    ed25519_available();
Status  generate_identity(Identity& out, size_t max_attempts = kIdentityMaxAttempts);
Status  identity_from_seed(const uint8_t seed[32], Identity& out);
bool    pubkey_from_seed(const uint8_t seed[32], uint8_t pubkey[32]);
uint8_t identity_hash(const uint8_t pubkey[32]);       // the 1-byte hash: pubkey[0]
bool    is_valid_pubkey(const uint8_t pubkey[32]);     // first byte not 0x00 or 0xFF
bool    is_small_order_pubkey(const uint8_t pubkey[32]);
```

`generate_identity` draws seeds until the public key's first byte is
neither 0x00 nor 0xFF, and wipes rejected seeds. `ed25519_available()`
reports whether the backend can do Ed25519 at all, by verifying RFC 8032's
first test vector; when it cannot, identity functions return
`BackendNotAvailable`. It is true on the OpenSSL backend and, since 0.9.1,
on the mbedTLS backend (through Monocypher); it is false on the NULL
backend.

## `composite.h` (§3)

```cpp
size_t composite_ciphertext_size(size_t pt_len);
Status composite_encrypt(const uint8_t secret_32[32], const_byte_span plaintext,
                         byte_span out_ciphertext, uint8_t out_mac[2],
                         size_t* out_ct_len = nullptr);
Status composite_decrypt(const uint8_t secret_32[32], const_byte_span ciphertext,
                         const uint8_t mac[2], byte_span out_padded_plaintext,
                         size_t* out_pt_len = nullptr);
```

The protocol's one cipher construction: AES-128-ECB over zero-padded
blocks, then HMAC-SHA-256 over the ciphertext truncated to 2 bytes.
Decryption checks the tag first and returns the zero-padded plaintext;
the payload decoders know where each message really ends. You normally
call the envelope functions below instead.

## `wire.h` (§6, §7, §9)

```cpp
struct Frame {
    uint8_t  route_type, payload_type, payload_version;
    bool     has_transport_codes;
    uint16_t transport_code_1, transport_code_2;
    uint8_t  path_length_byte;      // raw: (size_code << 6) | hop_count, or the TRACE cursor
    const_byte_span path, payload;
};

Status decode_frame(const_byte_span input, Frame& out);
Status encode_frame(const Frame& frame, byte_span out, size_t* out_len = nullptr);
Status packet_hash(const Frame& frame, uint8_t out[8]);
```

`decode_frame` returns an empty `Frame` on any failure. `encode_frame`
checks the route and payload type ranges, the version, the path-length
byte against the path it is given, and the size limits, so
encode-then-decode is the identity. `packet_hash` is the 8-byte
duplicate-detection hash, including TRACE's special rule.

Enumerations `RouteType` (`TransportFlood`, `Flood`, `Direct`,
`TransportDirect`) and `PayloadType` (`Req`, `Response`, `TxtMsg`, `Ack`,
`Advert`, `GrpTxt`, `GrpData`, `AnonReq`, `Path`, `Trace`, `Multipart`,
`Control`, `RawCustom`), with `is_flood`, `is_direct`,
`has_transport_codes`.

Header and path-length helpers: `pack_header`, `header_route_type`,
`header_payload_type`, `header_payload_version`, `pack_path_length_byte`,
`hop_count_from_path_byte`, `size_code_from_path_byte`,
`hash_size_for_code`.

Path helpers on a caller-owned 64-byte path buffer: `path_append`,
`path_pop_first`, `path_match_first`. A node forwarding a frame should
use the `prepare_*_forward` functions in `pipeline.h`, which operate on
the whole frame.

Limits: `kMaxFrameSize` 255, `kMaxPacketPayload` 184, `kMaxPath` 64,
`kMaxHopCount` 63.

## `transport_code.h` (§10)

```cpp
Status   transport_key_from_name(const_byte_span scope_name, uint8_t out_key[16]);
uint16_t compute_transport_code(const uint8_t key[16], uint8_t payload_type,
                                const_byte_span payload);
```

Region scoping. The code is never one of the reserved values 0x0000 and
0xFFFF; an oversize payload yields 0x0000, which matches nothing.

## Envelopes

Three ways a payload is encrypted. Each has an envelope struct with
`decode_*_envelope` / `encode_*_envelope`, and one-call encrypt and
decrypt functions that do the key agreement, the composite, and the
framing.

### `payload_pair_enc.h` (§11.1): between two known identities

```cpp
Status pair_enc_encrypt(const uint8_t my_seed[32], const uint8_t peer_pk[32],
                        uint8_t dest_hash, uint8_t src_hash,
                        const_byte_span plaintext, byte_span out_wire,
                        size_t* out_len = nullptr);
Status pair_enc_decrypt(const uint8_t my_seed[32], const uint8_t sender_pk[32],
                        const_byte_span wire_payload, byte_span out_padded_plaintext,
                        size_t* out_pt_len = nullptr);
```

Used by TXT_MSG, REQ, RESPONSE and PATH. The wire names the sender only
by a 1-byte hash, so a receiver calls `pair_enc_decrypt` for each
contact with that hash until one returns `Ok`.

### `payload_anon_enc.h` (§11.1, §11.10): sender's full key on the wire

`anon_enc_encrypt`, `anon_enc_decrypt`, used by ANON_REQ. The decryptor
needs no contact entry: the sender's public key is in the payload. A
degenerate sender key returns `KeyRejected`.

Login plaintexts: `AnonReqRoomLoginPlaintext { timestamp, sync_since, password }`
and `AnonReqRepeaterLoginPlaintext { timestamp, password }`, each with
`decode_*` and `encode_*`.

### `payload_chan_enc.h` (§12): shared channel key

```cpp
Status  channel_hash_from_psk(const_byte_span psk, uint8_t& out_hash);
Status  channel_secret_from_psk(const_byte_span psk, uint8_t secret[32]);
Status  chan_enc_encrypt(const uint8_t channel_secret[32], uint8_t channel_hash,
                         const_byte_span plaintext, byte_span out_wire,
                         size_t* out_len = nullptr);
Status  chan_enc_decrypt(const uint8_t channel_secret[32], const_byte_span wire_payload,
                         byte_span out_padded_plaintext, size_t* out_pt_len = nullptr);
```

Used by GRP_TXT and GRP_DATA. Several channels can share a 1-byte hash;
try up to four candidates in insertion order (R2.4).

## Payloads

### `payload_txt_msg.h` (§11.5, §14)

```cpp
struct TxtMsgPlaintext {
    uint32_t timestamp;
    uint8_t  txt_type;            // TxtType::Plain, CliData, SignedPlain
    uint8_t  attempt;             // 0..255
    uint8_t  flags;               // decode only: the flags byte as received
    bool     extended_attempt;    // decode only
    uint8_t  sender_prefix[4];    // SignedPlain only
    const_byte_span body;
};
Status decode_txt_msg_plaintext(const_byte_span padded_pt, TxtMsgPlaintext& out);
Status encode_txt_msg_plaintext(const TxtMsgPlaintext& pt, byte_span out,
                                size_t* out_len = nullptr);
uint8_t txt_wire_flags(uint8_t txt_type, uint8_t attempt);

Status compute_ack_crc_txt_plain (uint32_t timestamp, uint8_t flags, const_byte_span body,
                                  const uint8_t sender_pk[32], uint8_t out[4]);
Status compute_ack_crc_txt_signed(uint32_t timestamp, uint8_t flags,
                                  const uint8_t sender_prefix[4], const_byte_span body,
                                  const uint8_t receiver_pk[32], uint8_t out[4]);
```

Where a text ends (ruling of 2026-12-18): the decoder takes the body to
the first zero byte, or to the end of the plaintext when there is none,
which is how a text that fills its last block arrives. The encoder writes
no zero byte after the text for attempt 0 to 3; the composite's zero
padding ends it for the receiver. GRP_TXT uses the same two functions.

The encoder chooses the attempt form from `attempt` alone: 0 to 3 go in
the flags byte, 4 to 255 in a trailing byte after a zero byte (R2.5a). The ACK CRC is
computed over the flags byte as it went on the air: pass `msg.flags`
from a decoded message, or `txt_wire_flags(type, attempt)` for one you
are sending.

Also here, the KEEP_ALIVE request (R3.Q6): `KeepAliveReqPlaintext
{ timestamp, req_type, sync_since }`, `decode_keepalive_req_plaintext`,
`encode_keepalive_req_plaintext`, `compute_ack_crc_keepalive`.

### `payload_ack.h` (§11.6, R4.Q3)

```cpp
struct AckDecoded { uint8_t crc[4]; bool has_unsynced_count; uint8_t unsynced_count; };
Status decode_ack_lenient(const_byte_span payload, AckDecoded& out);
Status build_ack_payload(const uint8_t crc[4], byte_span out, size_t* out_len = nullptr);
Status build_keepalive_ack_payload(const uint8_t crc[4], uint8_t unsynced_count,
                                   byte_span out, size_t* out_len = nullptr);
```

An ACK is 4 bytes, or 5 from a room server answering KEEP_ALIVE. Receive
paths use `decode_ack_lenient`, which accepts 4 or more bytes and
ignores anything after the fifth. `Ack`, `decode_ack` and `encode_ack`
are the strict 4-byte form.

### `payload_advert.h` (§11.7, §13)

```cpp
struct Advert { uint8_t pubkey[32]; uint32_t timestamp; uint8_t signature[64];
                const_byte_span app_data; };
Status decode_advert(const_byte_span payload, Advert& out);
Status encode_advert(const Advert& adv, byte_span out, size_t* out_len = nullptr);
bool   verify_advert(const Advert& adv);
Status sign_advert(const uint8_t seed[32], Advert& adv);

struct AdvertAppData { bool has_lat_lon, has_feature_1, has_feature_2, has_name;
                       uint8_t type; int32_t latitude_e6, longitude_e6;
                       uint16_t feature_1, feature_2; const_byte_span name; };
Status decode_advert_app_data(const_byte_span ad_bytes, AdvertAppData& out);
Status encode_advert_app_data(const AdvertAppData& ad, byte_span out,
                              size_t* out_len = nullptr);
```

`verify_advert` checks the Ed25519 signature and refuses small-order
public keys. It does not check the timestamp; use
`AdvertMonotonicityTable` for that. `AdvertType` names the node types.

### `payload_path.h` (§11.11)

`PathReturnPlaintext { path_length_byte, path, extra_type, extra_data }`
with `decode_path_return_plaintext` and `encode_path_return_plaintext`;
`path_extra_type_masked`, `path_extra_is_dummy`. The encoder limits the
plaintext to `kPathReturnMaxPlaintext` (169); the decoder parses what it
is given (R4.Q2).

### `payload_trace.h` (§11.12)

```cpp
struct TracePayload { uint32_t tag; uint32_t auth_code; uint8_t flags;
                      uint8_t hash_size_code, hash_size_bytes;
                      const_byte_span forward_path; };
Status decode_trace_payload(const_byte_span payload, TracePayload& out);
Status encode_trace_payload(const TracePayload& tp, byte_span out, size_t* out_len = nullptr);
bool   trace_at_destination(uint8_t path_length_byte_raw, const TracePayload& tp);
bool   trace_match_next(uint8_t path_length_byte_raw, const TracePayload& tp,
                        const uint8_t pubkey[32]);
```

In a TRACE the frame's path-length byte is a plain hop counter and the
path field is the SNR log (R1.C1, R1.C2). To relay one, use
`prepare_trace_forward` in `pipeline.h`. `trace_path_append` works on a
separate path buffer and must not be pointed into a frame.

### `payload_grp_data.h` (§11.9), `payload_multipart.h` (§11.13), `payload_control.h` (§11.14)

- `GrpDataPlaintext { data_type, data }`, `decode_grp_data_plaintext`,
  `encode_grp_data_plaintext`.
- `MultipartHeader { remaining, inner_payload_type, inner_payload }`,
  `decode_multipart`, `encode_multipart`, and `decode_multipart_ack`
  for a wrapped ACK.
- `DiscoverReq { prefix_only, type_filter, tag, has_since, since }` and
  `DiscoverResp { node_type, snr_x4, tag, is_prefix, pubkey }` with
  their `decode_*` and `encode_*`; `control_sub_type`,
  `control_is_zero_hop_only`.

GRP_TXT plaintext has the TXT_MSG layout; decode it with
`decode_txt_msg_plaintext` after `chan_enc_decrypt`.

## Receive tables

### `dedup.h` (§7)

```cpp
PacketHashDedup seen;     // 128 entries of 8 bytes
AckCrcDedup     acks;     // 64 entries of 4 bytes
bool contains(const uint8_t* key) const;
bool check_and_mark(const uint8_t* key);   // true if it was already present
void clear();
```

Fixed-size FIFO rings (`PodDedupTable<KEY_SIZE, CAPACITY>`). Prefer
`already_seen` and `mark_seen` in `pipeline.h`, which choose the right
ring and key for a frame.

### `advert_monotonicity.h` (§11.7, R2.2a)

```cpp
AdvertMonotonicityTable<64> table;
bool admit(const uint8_t pubkey[32], uint32_t timestamp);   // true: newer than stored
bool lookup(const uint8_t pubkey[32], uint32_t& out_timestamp) const;
```

An ADVERT is accepted only if its timestamp is strictly greater than the
last one accepted for that key. The table is a cache; persist the
timestamp in your contact record.

## `pipeline.h` (§18)

The decisions a node makes for each received frame. The header's opening
comment walks through the complete receive sequence in specification
order; start there when writing a node.

```cpp
bool already_seen(const Frame&, const uint8_t packet_hash[8],
                  const PacketHashDedup&, const AckCrcDedup&);
bool mark_seen   (const Frame&, const uint8_t packet_hash[8],
                  PacketHashDedup&, AckCrcDedup&);
bool matches_any_transport_scope(const Frame&, const uint8_t* keys, size_t key_count);
bool is_direct_ack_early_delivery(const Frame&);

enum class DirectRouteRole { Destination, Relay, OffPath, NotDirect, Drop };
DirectRouteRole direct_route_role(const Frame&, const uint8_t self_pk[32]);

bool   should_forward_flood(const Frame&, bool forwarding_allowed,
                            const uint8_t packet_hash[8],
                            const PacketHashDedup&, const AckCrcDedup&);
Status prepare_direct_forward(byte_span frame_buf, size_t* frame_len_io);
Status prepare_flood_forward (byte_span frame_buf, size_t* frame_len_io,
                              const uint8_t self_pk[32]);

enum class TraceRole { Destination, Relay, NotForMe, Invalid };
TraceRole trace_role(const Frame&, const uint8_t self_pk[32]);
Status    prepare_trace_forward(byte_span frame_buf, size_t* frame_len_io,
                                const uint8_t self_pk[32], int8_t snr_x4);
```

- ACKs are deduplicated by their 4-byte CRC, everything else by packet
  hash; `already_seen` and `mark_seen` pick the ring.
- A direct ACK passing through is delivered to the application before
  and regardless of dedup (R1.E1); the application's ACK handler must
  tolerate repeats.
- `should_forward_flood` never approves RAW_CUSTOM, a zero-hop-only
  CONTROL, a flood TRACE, a duplicate, or a frame whose path is full.
- The three `prepare_*_forward` functions rewrite a received frame in
  place into the frame to retransmit. Each decodes the buffer first, and
  on any error leaves the buffer and length unchanged. After one
  succeeds, a `Frame` decoded from the buffer earlier is stale; call
  `mark_seen` before forwarding.

## What's not exposed

- `meshy::meshcore::detail` is internal, including the crypto backend
  interface. `detail::set_test_backend` exists for the test suite.
- There is no raw X25519, Ed25519 or AES entry point; the protocol-level
  functions above are the supported surface.
- No radio, timing, storage or contact-table API. See
  [ROADMAP.md](ROADMAP.md).

## Threading

The library has no global mutable state apart from the test-only backend
override. Functions are re-entrant; the dedup and monotonicity tables
are plain objects with no internal locking, so guard a table that is
shared between threads.
