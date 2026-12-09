# Security notes

What a deployer should know. Three kinds of statement are kept apart
here: properties of the MeshCore protocol that no implementation can
change, hardening this module adds, and limits of this module.

## Properties of the protocol

These follow from the wire format. They are stated so that nobody
assumes more than the protocol gives.

- **Encryption is AES-128 in ECB mode.** Equal plaintext blocks under
  the same key give equal ciphertext blocks, so repeated content is
  visible to an observer. There is no nonce; only the message timestamp
  varies the first block.
- **Authentication is a 2-byte tag** (HMAC-SHA-256 truncated to 16
  bits). A forged or corrupted payload passes with probability 1 in
  65,536 per attempt. It filters noise and misaddressed packets; it does
  not stop a determined forger.
- **Addressing is by 1-byte hash.** A receiver identifies the sender by
  trying each contact whose public key starts with that byte.
- **Channel messages** are protected by a shared key; anyone holding it
  can read and write as any member.
- **ADVERTs are signed** with Ed25519, which is the one strong
  authentication in the protocol. Replay is limited only by a
  strictly-increasing timestamp per public key.
- **Path and routing fields are not authenticated.** Any relay can alter
  them.
- **TRACE has no loop bound** except the 64-byte SNR log: a forward path
  that names the same nodes repeatedly is relayed until the log fills.

## Hardening added by this module

Each is beyond the letter of the specification, cannot affect an honest
peer, and has been raised with the specification's author.

- **Degenerate ECDH keys are rejected.** A peer public key that maps to
  a low-order Curve25519 point (for example Ed25519 `y = 1`), or yields
  an all-zero shared secret, returns `Status::KeyRejected`.
- **Small-order Ed25519 public keys are rejected** in `verify_advert`.
  Under the permissive RFC 8032 check that OpenSSL implements, such a
  key "verifies" a fixed signature for every message, which would let
  anyone forge ADVERTs for those 8 identities.
- **Secrets are wiped**: shared secrets, derived keys, padded plaintext
  tails and hash inputs are zeroed with `secure_zero` before the
  function returns.
- **Decoders never read or write outside the buffers they are given**,
  and never hand back data from an earlier call: each one reinitialises
  its output before parsing, and `decode_frame` returns an empty frame
  on any failure. Forwarding helpers validate the whole frame before
  moving a byte. This is checked by a mutation fuzzer under ASan and
  UBSan.

## Limits of this module

- **The dedup tables are fixed-size FIFO rings.** 128 packet hashes and
  64 ACK CRCs. A sender in radio range can push an entry out by sending
  that many distinct frames (the smallest are 3 and 6 bytes), after
  which an old packet is accepted as new and may be re-forwarded. Size
  the tables for your traffic and rate-limit forwarding in the node
  layer.
- **The ADVERT replay table is also fixed-size.** After enough distinct
  identities evict an entry, an old ADVERT for that key is accepted
  again. Keep the last advert timestamp in your persistent contact
  record; the table is a cache.
- **No rate limiting and no timing policy.** The module decides per
  packet. Flood damping, retransmit jitter and duty-cycle limits are the
  node layer's job.
- **Constant-time behaviour is the crypto library's**, apart from the
  2-byte tag comparison, which this module does in constant time.
- **The crypto backends allocate** inside OpenSSL and mbedTLS. The codec
  itself does not.
- **A backend failure is reported, never fatal.** No crypto primitive
  aborts. When the crypto library cannot hash, authenticate, encrypt or
  produce random bytes (allocation failure, a PSA layer that did not
  initialise, a build with no crypto), the function that needed it
  returns `Status::BackendNotAvailable` and leaves no output: no
  ciphertext without its tag, no partly decrypted plaintext, no key or
  hash made of zeros. A failure while checking a tag is never reported as
  `MacMismatch`, and a failed key agreement is reported as `KeyRejected`
  only when the backend is otherwise working. `compute_transport_code`
  returns 0x0000, which matches no frame. Up to 0.9.0 these failures
  called `abort()`, which on a device is a reboot.
- **Ed25519 on the mbedTLS backend is Monocypher's**, not mbedTLS's,
  which has none. Monocypher describes itself as running in constant
  time, with no secret-dependent branches or indices, and excludes from
  that claim processors that do not multiply in constant time; that has
  not been measured on an ESP32. Its verification refuses a signature
  whose S is not below the group order and a public key or R that is not
  on the curve, and accepts non-canonical encodings of the public key and
  of R (which name the same points). OpenSSL's differs in such corner
  cases at most; on the 255 broken signatures of the differential pack
  the two agree. Small-order public keys are refused by this module
  before either library is asked.

## Reporting

Report a suspected vulnerability privately to the maintainer of the
meshy repository before opening a public issue.
