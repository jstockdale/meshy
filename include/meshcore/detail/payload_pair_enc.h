// SPDX-License-Identifier: BSD-3-Clause
//
// meshcore/detail/payload_pair_enc.h
//
// §11.1 "Pairwise-encrypted block" (PAIR-ENC).  Used by REQ, RESPONSE,
// TXT_MSG, PATH.  The envelope on the wire is:
//
//   dest_hash (1) | src_hash (1) | mac (2) | ciphertext (multiple of 16)
//
// The shared secret is the 32-byte X25519 ECDH output between the
// sender's seed and the recipient's pubkey, computed via the meshcore-
// specific Ed25519→Curve25519 transposition.  Inside the wire envelope
// the payload is exactly a §3 composite (`ct || mac`) but with the
// 2-byte mac re-positioned before the ciphertext at offset 2.

#ifndef MESHCORE_LITE_DETAIL_PAYLOAD_PAIR_ENC_H
#define MESHCORE_LITE_DETAIL_PAYLOAD_PAIR_ENC_H

#include "meshcore/detail/common.h"
#include "meshcore/detail/composite.h"
#include "meshcore/detail/crypto_backend.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace meshcore_lite {

// Wire-level constants for the PAIR-ENC envelope.
inline constexpr std::size_t kPairEncDestHashSize = 1;
inline constexpr std::size_t kPairEncSrcHashSize  = 1;
inline constexpr std::size_t kPairEncMacSize      = 2;
inline constexpr std::size_t kPairEncHeaderSize   =
    kPairEncDestHashSize + kPairEncSrcHashSize + kPairEncMacSize;  // 4

// View into a wire-form PAIR-ENC payload.  `ciphertext` points into
// the input buffer.
struct PairEncEnvelope {
    std::uint8_t   dest_hash = 0;
    std::uint8_t   src_hash  = 0;
    std::uint8_t   mac[2]    = {};
    const_byte_span ciphertext;
};

// Decode the envelope.  Returns Status::MalformedFrame if the payload
// is shorter than the 4-byte header or the ciphertext length isn't a
// multiple of 16.
inline Status decode_pair_enc_envelope(const_byte_span payload,
                                       PairEncEnvelope& out) noexcept {
    if (payload.size < kPairEncHeaderSize) return Status::MalformedFrame;
    out.dest_hash = payload.data[0];
    out.src_hash  = payload.data[1];
    out.mac[0]    = payload.data[2];
    out.mac[1]    = payload.data[3];
    const std::size_t ct_len = payload.size - kPairEncHeaderSize;
    if ((ct_len & 15u) != 0u) return Status::MalformedFrame;
    out.ciphertext = const_byte_span{ payload.data + kPairEncHeaderSize, ct_len };
    return Status::Ok;
}

// Encode the envelope into `out`.  `env.ciphertext.size` must be a
// multiple of 16 and fit (plus the 4-byte header) into `out`.
inline Status encode_pair_enc_envelope(const PairEncEnvelope& env,
                                       byte_span    out,
                                       std::size_t* out_len = nullptr) noexcept {
    if ((env.ciphertext.size & 15u) != 0u) return Status::MalformedFrame;
    const std::size_t need = kPairEncHeaderSize + env.ciphertext.size;
    if (out.size < need) return Status::BufferTooSmall;
    out.data[0] = env.dest_hash;
    out.data[1] = env.src_hash;
    out.data[2] = env.mac[0];
    out.data[3] = env.mac[1];
    if (env.ciphertext.size > 0) {
        std::memcpy(out.data + kPairEncHeaderSize,
                    env.ciphertext.data, env.ciphertext.size);
    }
    if (out_len) *out_len = need;
    return Status::Ok;
}

// One-shot encrypt: derive the X25519 ECDH shared secret from
// (my_seed, peer_pk), composite-encrypt the plaintext, lay out the
// envelope.
//
// Caller must pass dest_hash and src_hash explicitly because the
// codec layer doesn't know which pubkey-byte to use (the caller may
// be acting on behalf of an identity that isn't the seed's owner --
// e.g. routing on someone else's behalf).  The conventional values
// are dest_hash = peer_pk[0] and src_hash = sender_pk[0].
inline Status pair_enc_encrypt(const std::uint8_t my_seed [32],
                               const std::uint8_t peer_pk [32],
                               std::uint8_t       dest_hash,
                               std::uint8_t       src_hash,
                               const_byte_span    plaintext,
                               byte_span          out_wire,
                               std::size_t*       out_len = nullptr) noexcept {
    const auto* be = detail::current_backend();
    if (!be) return Status::BackendNotAvailable;

    const std::size_t ct_len = composite_ciphertext_size(plaintext.size);
    const std::size_t need   = kPairEncHeaderSize + ct_len;
    if (out_wire.size < need) return Status::BufferTooSmall;

    std::uint8_t shared[32];
    if (!be->x25519_ecdh_from_ed25519(my_seed, peer_pk, shared)) {
        return Status::KeyRejected;    // peer key has no usable ECDH image
    }

    out_wire.data[0] = dest_hash;
    out_wire.data[1] = src_hash;
    // composite_encrypt writes the ciphertext starting at out+4 and
    // the mac as a separate 2-byte buffer.
    std::uint8_t mac[2] = {};
    std::size_t  written = 0;
    Status s = composite_encrypt(
        shared,
        plaintext,
        byte_span{ out_wire.data + kPairEncHeaderSize, ct_len },
        mac,
        &written);
    if (s != Status::Ok) return s;
    out_wire.data[2] = mac[0];
    out_wire.data[3] = mac[1];

    if (out_len) *out_len = need;
    return Status::Ok;
}

// One-shot decrypt: derive the shared secret from (my_seed,
// sender_pk), verify+decrypt the ciphertext.  Returns
// Status::MacMismatch if the tag doesn't match.
//
// The output buffer receives the zero-padded plaintext (size = ct_len);
// the caller recovers the original logical length from the payload's
// own framing (TXT_MSG uses null-termination, RESPONSE has a length
// field, etc.).
inline Status pair_enc_decrypt(const std::uint8_t my_seed   [32],
                               const std::uint8_t sender_pk [32],
                               const_byte_span    wire_payload,
                               byte_span          out_padded_plaintext,
                               std::size_t*       out_pt_len = nullptr) noexcept {
    PairEncEnvelope env;
    Status s = decode_pair_enc_envelope(wire_payload, env);
    if (s != Status::Ok) return s;

    const auto* be = detail::current_backend();
    if (!be) return Status::BackendNotAvailable;

    std::uint8_t shared[32];
    if (!be->x25519_ecdh_from_ed25519(my_seed, sender_pk, shared)) {
        return Status::KeyRejected;    // sender key has no usable ECDH image
    }

    return composite_decrypt(
        shared,
        env.ciphertext,
        env.mac,
        out_padded_plaintext,
        out_pt_len);
}

}  // namespace meshcore_lite

#endif  // MESHCORE_LITE_DETAIL_PAYLOAD_PAIR_ENC_H
