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
- **A backend failure aborts** for SHA-256, HMAC, AES and the random
  generator (these cannot fail on valid input, so a failure means the
  library is broken). Ed25519 and ECDH failures are reported through
  `Status`.
- **Stock mbedTLS cannot verify ADVERTs** (no Ed25519). On that backend
  every ADVERT is rejected, which fails closed.

## Reporting

Report a suspected vulnerability privately to the maintainer of the
meshy repository before opening a public issue.
