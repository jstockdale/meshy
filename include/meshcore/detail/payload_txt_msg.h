// SPDX-License-Identifier: BSD-3-Clause
//
// meshcore/detail/payload_txt_msg.h
//
// §11.5 TXT_MSG plaintext codec and §11.5.1 / §14 ACK-CRC formulas.
//
// On wire (after PAIR-ENC decryption), TXT_MSG plaintext is:
//
//   timestamp (4 LE)
//   flags     (1)        attempt(2 low bits) | txt_type(6 high bits)
//   body      (rest)     UTF-8, NULL-terminated; for SIGNED_PLAIN
//                        the first 4 bytes of body are sender's
//                        pubkey[0..4] prefix.
//
// "Extended attempt" (attempt >= 4): flags' attempt bits are zero,
// and after the body's NULL terminator a single byte = the actual
// attempt number is appended.  Receivers walk strlen on the body and
// can recover the actual attempt by reading the byte after the NULL
// (if any padding remains).
//
// The §14 ACK CRC depends on txt_type:
//
//   PLAIN / CLI_DATA:  SHA-256(ts || flags || body_no_null || sender_pk)[0..4]
//   SIGNED_PLAIN:      SHA-256(ts || flags || sender_prefix || body_no_null || receiver_pk)[0..4]

#ifndef MESHCORE_LITE_DETAIL_PAYLOAD_TXT_MSG_H
#define MESHCORE_LITE_DETAIL_PAYLOAD_TXT_MSG_H

#include "meshcore/detail/common.h"
#include "meshcore/detail/crypto_backend.h"
#include "meshcore/detail/endian.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace meshcore_lite {

// txt_type values (low 6 bits of flags occupy bits 2..7; the values
// here are the *unshifted* type numbers).  Only 0..2 are defined.
enum class TxtType : std::uint8_t {
    Plain        = 0,
    CliData      = 1,
    SignedPlain  = 2,
};

inline constexpr std::uint8_t kTxtFlagsAttemptMask = 0x03u;   // bits 0..1
inline constexpr std::uint8_t kTxtFlagsTypeShift   = 2;

inline constexpr std::size_t kTxtMsgPlaintextHeaderSize = 5;  // ts(4) + flags(1)

inline std::uint8_t pack_txt_flags(std::uint8_t txt_type,
                                   std::uint8_t attempt_low) noexcept {
    return static_cast<std::uint8_t>(
        (static_cast<std::uint8_t>(txt_type) << kTxtFlagsTypeShift) |
        (attempt_low & kTxtFlagsAttemptMask));
}
inline std::uint8_t txt_flags_type   (std::uint8_t flags) noexcept {
    return static_cast<std::uint8_t>(flags >> kTxtFlagsTypeShift);
}
inline std::uint8_t txt_flags_attempt(std::uint8_t flags) noexcept {
    return static_cast<std::uint8_t>(flags & kTxtFlagsAttemptMask);
}

// Decoded plaintext view.  `body` excludes the NULL terminator; for
// SIGNED_PLAIN it also excludes the 4-byte sender_prefix (which is
// surfaced in `sender_prefix`).  `extended_attempt` is true iff the
// padded plaintext carries the extended-attempt suffix (and `attempt`
// holds the recovered value).
struct TxtMsgPlaintext {
    std::uint32_t   timestamp     = 0;
    std::uint8_t    txt_type      = 0;
    std::uint8_t    attempt       = 0;
    bool            extended_attempt = false;
    std::uint8_t    sender_prefix[4] = {};   // SIGNED_PLAIN only
    const_byte_span body;                    // UTF-8, no NULL, no prefix
};

// Decode a TXT_MSG plaintext (the zero-padded output of
// composite_decrypt).  The caller passes the *padded* plaintext
// because the §3 composite doesn't carry the original length; we
// recover the body length by walking the NULL terminator inside.
//
// Returns Status::MalformedFrame on bad framing (plaintext shorter
// than the 5-byte header, missing NULL terminator on body, etc.).
inline Status decode_txt_msg_plaintext(const_byte_span padded_pt,
                                       TxtMsgPlaintext& out) noexcept {
    if (padded_pt.size < kTxtMsgPlaintextHeaderSize) return Status::MalformedFrame;

    out.timestamp = load_le_u32(padded_pt.data);
    const std::uint8_t flags = padded_pt.data[4];
    out.txt_type = txt_flags_type(flags);
    const std::uint8_t inline_attempt = txt_flags_attempt(flags);

    std::size_t body_off = 5;
    if (out.txt_type == static_cast<std::uint8_t>(TxtType::SignedPlain)) {
        if (padded_pt.size < body_off + 4) return Status::MalformedFrame;
        std::memcpy(out.sender_prefix, padded_pt.data + body_off, 4);
        body_off += 4;
    } else {
        std::memset(out.sender_prefix, 0, 4);
    }

    // Find the NULL terminator inside the padded plaintext.  Anything
    // past the NULL is either zero-pad bytes from §3 or the extended-
    // attempt byte.
    std::size_t null_pos = body_off;
    while (null_pos < padded_pt.size && padded_pt.data[null_pos] != 0u) ++null_pos;
    if (null_pos >= padded_pt.size) return Status::MalformedFrame;

    out.body = const_byte_span{ padded_pt.data + body_off, null_pos - body_off };

    // Extended-attempt encoding: when inline_attempt == 0 AND the
    // very next byte after NULL is nonzero (and within the padding
    // region), interpret that byte as the actual attempt number.
    // Other values of inline_attempt take precedence (they aren't
    // shadowed by the extended encoding).
    if (inline_attempt == 0u &&
        null_pos + 1 < padded_pt.size &&
        padded_pt.data[null_pos + 1] != 0u) {
        out.attempt = padded_pt.data[null_pos + 1];
        out.extended_attempt = true;
    } else {
        out.attempt = inline_attempt;
        out.extended_attempt = false;
    }
    return Status::Ok;
}

// Encode a TXT_MSG plaintext (NOT yet encrypted).  Writes:
//
//   ts(4) || flags(1) || [sender_prefix(4) for SIGNED] || body(N) || \0
//   [|| extended_attempt(1) when pt.extended_attempt]
//
// Returns the unpadded plaintext length in `out_len`.  The caller
// then composite-encrypts that length, which round-up-pads to 16.
inline Status encode_txt_msg_plaintext(const TxtMsgPlaintext& pt,
                                       byte_span    out,
                                       std::size_t* out_len = nullptr) noexcept {
    const bool is_signed = pt.txt_type == static_cast<std::uint8_t>(TxtType::SignedPlain);
    const std::size_t prefix = is_signed ? 4u : 0u;
    const std::size_t need =
        kTxtMsgPlaintextHeaderSize +
        prefix +
        pt.body.size +
        1u +                               // NULL terminator
        (pt.extended_attempt ? 1u : 0u);   // optional extended-attempt byte
    if (out.size < need) return Status::BufferTooSmall;

    // For extended attempt, the inline attempt bits MUST be zero per
    // §11.5.  We don't try to "fix up" caller errors; encode exactly
    // what's requested and let the asymmetric receiver reject if it
    // wants.
    const std::uint8_t inline_attempt =
        pt.extended_attempt ? 0u : static_cast<std::uint8_t>(pt.attempt & kTxtFlagsAttemptMask);
    const std::uint8_t flags = pack_txt_flags(pt.txt_type, inline_attempt);

    std::size_t off = 0;
    store_le_u32(out.data + off, pt.timestamp); off += 4;
    out.data[off++] = flags;
    if (is_signed) {
        std::memcpy(out.data + off, pt.sender_prefix, 4);
        off += 4;
    }
    if (pt.body.size > 0) {
        std::memcpy(out.data + off, pt.body.data, pt.body.size);
        off += pt.body.size;
    }
    out.data[off++] = 0u;   // NULL terminator
    if (pt.extended_attempt) {
        out.data[off++] = pt.attempt;
    }

    if (out_len) *out_len = off;
    return Status::Ok;
}

// ---------------------------------------------------------------------------
// §14 ACK CRC computation.
// ---------------------------------------------------------------------------

namespace detail {
inline void take_first_4(const std::uint8_t digest[32],
                         std::uint8_t       out[4]) noexcept {
    out[0] = digest[0];
    out[1] = digest[1];
    out[2] = digest[2];
    out[3] = digest[3];
}
}  // namespace detail

// PLAIN / CLI_DATA: SHA-256(ts || flags || body_no_null || sender_pk)[0..4].
//
// `body` MUST exclude the NULL terminator (per §11.5.1: "without the
// trailing null").  For extended-attempt messages, `body` is still
// just the original UTF-8 text; the post-NULL extended byte is not
// part of the CRC input.
inline void compute_ack_crc_txt_plain(std::uint32_t      timestamp,
                                      std::uint8_t       flags,
                                      const_byte_span    body,
                                      const std::uint8_t sender_pk[32],
                                      std::uint8_t       out[4]) noexcept {
    // Buffer: 4 + 1 + body.size + 32.  Body is bounded by the §3
    // composite, so at most kMaxPacketPayload-ish bytes.  Cap at the
    // most permissive bound: kMaxPacketPayload + 37.
    constexpr std::size_t kBodyMax = 256;
    std::uint8_t buf[4 + 1 + kBodyMax + 32];
    std::size_t  off = 0;
    store_le_u32(buf + off, timestamp); off += 4;
    buf[off++] = flags;
    if (body.size > 0) {
        std::memcpy(buf + off, body.data, body.size);
        off += body.size;
    }
    std::memcpy(buf + off, sender_pk, 32);
    off += 32;

    std::uint8_t digest[32];
    detail::current_backend()->sha256(buf, off, digest);
    detail::take_first_4(digest, out);
}

// SIGNED_PLAIN: SHA-256(ts || flags || sender_prefix(4) || body_no_null || receiver_pk)[0..4].
inline void compute_ack_crc_txt_signed(std::uint32_t      timestamp,
                                       std::uint8_t       flags,
                                       const std::uint8_t sender_prefix[4],
                                       const_byte_span    body,
                                       const std::uint8_t receiver_pk[32],
                                       std::uint8_t       out[4]) noexcept {
    constexpr std::size_t kBodyMax = 256;
    std::uint8_t buf[4 + 1 + 4 + kBodyMax + 32];
    std::size_t  off = 0;
    store_le_u32(buf + off, timestamp); off += 4;
    buf[off++] = flags;
    std::memcpy(buf + off, sender_prefix, 4); off += 4;
    if (body.size > 0) {
        std::memcpy(buf + off, body.data, body.size);
        off += body.size;
    }
    std::memcpy(buf + off, receiver_pk, 32);
    off += 32;

    std::uint8_t digest[32];
    detail::current_backend()->sha256(buf, off, digest);
    detail::take_first_4(digest, out);
}

// ---------------------------------------------------------------------------
// §14 KEEP_ALIVE ACK CRC.
//
// REQ sub-type 0x02 (KEEP_ALIVE) has a 9-byte inner plaintext:
//
//   timestamp  (4 LE)   sender wall-clock
//   req_type   (1)      = 0x02
//   sync_since (4 LE)   "keep contacts since this timestamp"
//
// Total inner plaintext: exactly 9 bytes.  PAIR-ENC encrypts this to
// one 16-byte AES block (with 7 bytes of zero padding).
//
// The expected ACK CRC is symmetric across sender/receiver:
//
//     ack_crc = SHA-256(plaintext_9 || sender_pubkey_32)[0..4]
//
// where `plaintext_9` is the inner REQ plaintext (NOT the ciphertext)
// and `sender_pubkey` is the originator's 32-byte Ed25519 long-term
// public key.  Both ends derive the same value: the receiver, having
// successfully decrypted under the shared secret it derived from the
// sender's pubkey, knows that pubkey and can recompute the CRC to
// ship back as the ACK payload.
//
// The protocol-level KEEP_ALIVE plaintext layout is the only REQ
// sub-type with a load-bearing ACK formula in the codec layer; the
// other sub-types (GET_STATUS, regions, owner-info, clock-and-status)
// are application-layer concerns that don't ride on a protocol-defined
// CRC.  See spec §14 / §11.3.
// ---------------------------------------------------------------------------

inline constexpr std::uint8_t kReqTypeKeepAlive = 0x02;
inline constexpr std::size_t  kKeepAliveReqPlaintextSize = 9;

struct KeepAliveReqPlaintext {
    std::uint32_t timestamp  = 0;   // sender wall-clock
    std::uint8_t  req_type   = kReqTypeKeepAlive;
    std::uint32_t sync_since = 0;   // "keep contacts since"
};

inline Status decode_keepalive_req_plaintext(const_byte_span padded_pt,
                                             KeepAliveReqPlaintext& out) noexcept {
    // The PAIR-ENC plaintext is zero-padded to 16 bytes; the logical
    // payload is the first 9 bytes regardless of the buffer's size.
    if (padded_pt.size < kKeepAliveReqPlaintextSize) return Status::MalformedFrame;
    out.timestamp  = load_le_u32(padded_pt.data);
    out.req_type   = padded_pt.data[4];
    out.sync_since = load_le_u32(padded_pt.data + 5);
    if (out.req_type != kReqTypeKeepAlive) return Status::MalformedFrame;
    return Status::Ok;
}

inline Status encode_keepalive_req_plaintext(const KeepAliveReqPlaintext& pt,
                                             byte_span    out,
                                             std::size_t* out_len = nullptr) noexcept {
    if (out.size < kKeepAliveReqPlaintextSize) return Status::BufferTooSmall;
    store_le_u32(out.data,     pt.timestamp);
    out.data[4] = pt.req_type;
    store_le_u32(out.data + 5, pt.sync_since);
    if (out_len) *out_len = kKeepAliveReqPlaintextSize;
    return Status::Ok;
}

// SHA-256(plaintext_9 || sender_pubkey_32)[0..4].
//
// `plaintext_9` MUST be the 9-byte inner REQ plaintext (not the
// 16-byte ciphertext, not the padded-and-decrypted form -- the
// logical 9-byte representation only).  Caller assembles those 9
// bytes via encode_keepalive_req_plaintext or hand-builds them.
inline void compute_ack_crc_keepalive(const_byte_span    plaintext_9,
                                      const std::uint8_t sender_pk[32],
                                      std::uint8_t       out[4]) noexcept {
    // Hash input is exactly 9 + 32 = 41 bytes.
    std::uint8_t buf[kKeepAliveReqPlaintextSize + 32];
    // Defensive: clamp to 9 bytes if the caller passed something larger
    // (e.g. they handed us the padded 16-byte buffer).  This matches
    // the spec's "first 9 bytes of the inner REQ plaintext" wording
    // exactly.
    const std::size_t pt_n = plaintext_9.size < kKeepAliveReqPlaintextSize
                              ? plaintext_9.size
                              : kKeepAliveReqPlaintextSize;
    std::memcpy(buf,         plaintext_9.data, pt_n);
    std::memcpy(buf + pt_n,  sender_pk,        32);

    std::uint8_t digest[32];
    detail::current_backend()->sha256(buf, pt_n + 32, digest);
    detail::take_first_4(digest, out);
}

}  // namespace meshcore_lite

#endif  // MESHCORE_LITE_DETAIL_PAYLOAD_TXT_MSG_H
