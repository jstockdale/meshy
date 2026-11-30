// SPDX-License-Identifier: BSD-3-Clause
//
// meshcore/detail/payload_anon_enc.h
//
// §11.1 "Anon-encrypted block" (ANON-ENC) and §11.10 ANON_REQ
// plaintext layouts.  Used by ANON_REQ for first-contact requests
// where the receiver has no prior pairwise relationship with the
// sender.
//
// Wire envelope (§11.1):
//
//   dest_hash      (1)    First byte of recipient's pubkey
//   sender_pubkey  (32)   Sender's long-term Ed25519 pubkey (in clear)
//   mac            (2)    HMAC over ciphertext, key = ECDH(local_priv, sender_pubkey)
//   ciphertext     (rest) AES-128-ECB-zero-pad of the plaintext
//
// "Anonymous" here is a misnomer in the privacy sense: the sender's
// long-term identity is broadcast in the clear via `sender_pubkey`.
// The qualifier means "the receiver does not have a prior pairwise
// contact entry for the sender", per §11.10's privacy note.
//
// The receiver computes ECDH(my_seed, sender_pubkey) on the fly to
// derive the shared secret -- no cached pairwise key needed.

#ifndef MESHCORE_LITE_DETAIL_PAYLOAD_ANON_ENC_H
#define MESHCORE_LITE_DETAIL_PAYLOAD_ANON_ENC_H

#include "meshcore/detail/common.h"
#include "meshcore/detail/composite.h"
#include "meshcore/detail/crypto_backend.h"
#include "meshcore/detail/endian.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace meshcore_lite {

inline constexpr std::size_t kAnonEncDestHashSize  = 1;
inline constexpr std::size_t kAnonEncSenderPkSize  = 32;
inline constexpr std::size_t kAnonEncMacSize       = 2;
inline constexpr std::size_t kAnonEncHeaderSize    =
    kAnonEncDestHashSize + kAnonEncSenderPkSize + kAnonEncMacSize;   // 35

struct AnonEncEnvelope {
    std::uint8_t    dest_hash = 0;
    std::uint8_t    sender_pubkey[32] = {};
    std::uint8_t    mac[2] = {};
    const_byte_span ciphertext;
};

inline Status decode_anon_enc_envelope(const_byte_span payload,
                                       AnonEncEnvelope& out) noexcept {
    if (payload.size < kAnonEncHeaderSize) return Status::MalformedFrame;
    out.dest_hash = payload.data[0];
    std::memcpy(out.sender_pubkey, payload.data + 1, 32);
    out.mac[0] = payload.data[33];
    out.mac[1] = payload.data[34];
    const std::size_t ct_len = payload.size - kAnonEncHeaderSize;
    if ((ct_len & 15u) != 0u) return Status::MalformedFrame;
    out.ciphertext = const_byte_span{ payload.data + kAnonEncHeaderSize, ct_len };
    return Status::Ok;
}

inline Status encode_anon_enc_envelope(const AnonEncEnvelope& env,
                                       byte_span    out,
                                       std::size_t* out_len = nullptr) noexcept {
    if ((env.ciphertext.size & 15u) != 0u) return Status::MalformedFrame;
    const std::size_t need = kAnonEncHeaderSize + env.ciphertext.size;
    if (out.size < need) return Status::BufferTooSmall;
    out.data[0] = env.dest_hash;
    std::memcpy(out.data + 1, env.sender_pubkey, 32);
    out.data[33] = env.mac[0];
    out.data[34] = env.mac[1];
    if (env.ciphertext.size > 0) {
        std::memcpy(out.data + kAnonEncHeaderSize,
                    env.ciphertext.data, env.ciphertext.size);
    }
    if (out_len) *out_len = need;
    return Status::Ok;
}

// One-shot encrypt: derive ECDH(my_seed, peer_pk) -> shared, then
// composite-encrypt and lay out the wire bytes.  `my_seed` here is
// the originator's long-term Ed25519 seed (carl's, in the synthetic
// fixtures); the corresponding pubkey is what gets embedded in
// `sender_pubkey`.
inline Status anon_enc_encrypt(const std::uint8_t my_seed       [32],
                               const std::uint8_t my_pubkey     [32],
                               const std::uint8_t peer_pk       [32],
                               std::uint8_t       dest_hash,
                               const_byte_span    plaintext,
                               byte_span          out_wire,
                               std::size_t*       out_len = nullptr) noexcept {
    const auto* be = detail::current_backend();
    if (!be) return Status::BackendNotAvailable;

    const std::size_t ct_len = composite_ciphertext_size(plaintext.size);
    const std::size_t need   = kAnonEncHeaderSize + ct_len;
    if (out_wire.size < need) return Status::BufferTooSmall;

    std::uint8_t shared[32];
    if (!be->x25519_ecdh_from_ed25519(my_seed, peer_pk, shared)) {
        return Status::KeyRejected;    // peer key has no usable ECDH image
    }

    out_wire.data[0] = dest_hash;
    std::memcpy(out_wire.data + 1, my_pubkey, 32);

    std::uint8_t mac[2] = {};
    std::size_t  written = 0;
    Status s = composite_encrypt(
        shared,
        plaintext,
        byte_span{ out_wire.data + kAnonEncHeaderSize, ct_len },
        mac,
        &written);
    if (s != Status::Ok) return s;
    out_wire.data[33] = mac[0];
    out_wire.data[34] = mac[1];

    if (out_len) *out_len = need;
    return Status::Ok;
}

// One-shot decrypt: derive ECDH(my_seed, env.sender_pubkey), then
// composite-decrypt.  Caller does no candidate iteration here -- the
// sender pubkey is in the envelope itself.
inline Status anon_enc_decrypt(const std::uint8_t my_seed [32],
                               const_byte_span    wire_payload,
                               byte_span          out_padded_plaintext,
                               std::size_t*       out_pt_len = nullptr) noexcept {
    AnonEncEnvelope env;
    Status s = decode_anon_enc_envelope(wire_payload, env);
    if (s != Status::Ok) return s;

    const auto* be = detail::current_backend();
    if (!be) return Status::BackendNotAvailable;

    // env.sender_pubkey is attacker-controlled: it arrives in the clear
    // in the frame.  A degenerate key (y = 1, or a low-order point) is
    // rejected here as an ordinary drop; it must never abort the node.
    std::uint8_t shared[32];
    if (!be->x25519_ecdh_from_ed25519(my_seed, env.sender_pubkey, shared)) {
        return Status::KeyRejected;
    }

    return composite_decrypt(
        shared,
        env.ciphertext,
        env.mac,
        out_padded_plaintext,
        out_pt_len);
}

// ---------------------------------------------------------------------------
// §11.10 Plaintext layouts.
// ---------------------------------------------------------------------------

// Room-server login plaintext:
//   timestamp(4 LE) | sync_since(4 LE) | password (UTF-8, null-terminated)
struct AnonReqRoomLoginPlaintext {
    std::uint32_t   timestamp  = 0;
    std::uint32_t   sync_since = 0;
    const_byte_span password;   // UTF-8, NOT including null terminator
};

inline Status decode_anon_req_room_login(const_byte_span padded_pt,
                                          AnonReqRoomLoginPlaintext& out) noexcept {
    if (padded_pt.size < 8) return Status::MalformedFrame;
    out.timestamp  = load_le_u32(padded_pt.data);
    out.sync_since = load_le_u32(padded_pt.data + 4);

    // Password is up to the NULL terminator.
    std::size_t end = 8;
    while (end < padded_pt.size && padded_pt.data[end] != 0u) ++end;
    if (end >= padded_pt.size) return Status::MalformedFrame;
    out.password = const_byte_span{ padded_pt.data + 8, end - 8 };
    return Status::Ok;
}

inline Status encode_anon_req_room_login(const AnonReqRoomLoginPlaintext& pt,
                                          byte_span    out,
                                          std::size_t* out_len = nullptr) noexcept {
    const std::size_t need = 8 + pt.password.size + 1;
    if (out.size < need) return Status::BufferTooSmall;
    store_le_u32(out.data,     pt.timestamp);
    store_le_u32(out.data + 4, pt.sync_since);
    if (pt.password.size > 0) {
        std::memcpy(out.data + 8, pt.password.data, pt.password.size);
    }
    out.data[8 + pt.password.size] = 0u;
    if (out_len) *out_len = need;
    return Status::Ok;
}

// Repeater / sensor login plaintext:
//   timestamp(4 LE) | password (UTF-8, null-terminated)
struct AnonReqRepeaterLoginPlaintext {
    std::uint32_t   timestamp = 0;
    const_byte_span password;
};

inline Status decode_anon_req_repeater_login(const_byte_span padded_pt,
                                              AnonReqRepeaterLoginPlaintext& out) noexcept {
    if (padded_pt.size < 4) return Status::MalformedFrame;
    out.timestamp = load_le_u32(padded_pt.data);
    std::size_t end = 4;
    while (end < padded_pt.size && padded_pt.data[end] != 0u) ++end;
    if (end >= padded_pt.size) return Status::MalformedFrame;
    out.password = const_byte_span{ padded_pt.data + 4, end - 4 };
    return Status::Ok;
}

inline Status encode_anon_req_repeater_login(const AnonReqRepeaterLoginPlaintext& pt,
                                              byte_span    out,
                                              std::size_t* out_len = nullptr) noexcept {
    const std::size_t need = 4 + pt.password.size + 1;
    if (out.size < need) return Status::BufferTooSmall;
    store_le_u32(out.data, pt.timestamp);
    if (pt.password.size > 0) {
        std::memcpy(out.data + 4, pt.password.data, pt.password.size);
    }
    out.data[4 + pt.password.size] = 0u;
    if (out_len) *out_len = need;
    return Status::Ok;
}

}  // namespace meshcore_lite

#endif  // MESHCORE_LITE_DETAIL_PAYLOAD_ANON_ENC_H
