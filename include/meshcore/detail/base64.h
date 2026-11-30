// SPDX-License-Identifier: BSD-3-Clause
//
// meshcore/detail/base64.h
//
// RFC 4648 base64 codec.  Encode always emits canonical '=' padding;
// decode accepts both padded and unpadded inputs.  Used for the channel
// PSK provisioning flow described in spec §12.1 and §16; useful as a
// general utility for application-layer keys and identifiers.
//
// No alternative ("URL-safe") alphabet is supported; channel PSKs use
// the standard alphabet.

#ifndef MESHCORE_LITE_DETAIL_BASE64_H
#define MESHCORE_LITE_DETAIL_BASE64_H

#include "meshcore/detail/common.h"

#include <cstddef>
#include <cstdint>

namespace meshcore_lite {

namespace detail {

inline constexpr char b64_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// Returns 0..63 on a valid base64 character, -1 otherwise.
inline int b64_index(std::uint8_t c) noexcept {
    if (c >= 'A' && c <= 'Z') return static_cast<int>(c - 'A');
    if (c >= 'a' && c <= 'z') return static_cast<int>(c - 'a' + 26);
    if (c >= '0' && c <= '9') return static_cast<int>(c - '0' + 52);
    if (c == '+')             return 62;
    if (c == '/')             return 63;
    return -1;
}

}  // namespace detail

// Required output length (characters) for encoding `n` bytes with padding.
constexpr std::size_t base64_encoded_size(std::size_t n) noexcept {
    return ((n + 2) / 3) * 4;
}

// Encode `bytes` to canonical base64 with '=' padding.  `out.size` must
// be at least `base64_encoded_size(bytes.size)`.  On success, `*written`
// is set to the number of characters emitted.
inline Status base64_encode(const_byte_span bytes,
                            byte_span       out,
                            std::size_t*    written = nullptr) noexcept {
    const std::size_t need = base64_encoded_size(bytes.size);
    if (out.size < need) {
        return Status::BufferTooSmall;
    }

    std::size_t o = 0;
    std::size_t i = 0;
    // Encode full 3-byte groups.
    while (i + 3 <= bytes.size) {
        const std::uint32_t triple =
            (static_cast<std::uint32_t>(bytes[i + 0]) << 16) |
            (static_cast<std::uint32_t>(bytes[i + 1]) <<  8) |
            (static_cast<std::uint32_t>(bytes[i + 2]));
        out[o++] = static_cast<std::uint8_t>(detail::b64_alphabet[(triple >> 18) & 0x3F]);
        out[o++] = static_cast<std::uint8_t>(detail::b64_alphabet[(triple >> 12) & 0x3F]);
        out[o++] = static_cast<std::uint8_t>(detail::b64_alphabet[(triple >>  6) & 0x3F]);
        out[o++] = static_cast<std::uint8_t>(detail::b64_alphabet[ triple        & 0x3F]);
        i += 3;
    }
    // Tail: 0, 1, or 2 bytes remaining.
    const std::size_t rem = bytes.size - i;
    if (rem == 1) {
        const std::uint32_t v = static_cast<std::uint32_t>(bytes[i]) << 16;
        out[o++] = static_cast<std::uint8_t>(detail::b64_alphabet[(v >> 18) & 0x3F]);
        out[o++] = static_cast<std::uint8_t>(detail::b64_alphabet[(v >> 12) & 0x3F]);
        out[o++] = static_cast<std::uint8_t>('=');
        out[o++] = static_cast<std::uint8_t>('=');
    } else if (rem == 2) {
        const std::uint32_t v =
            (static_cast<std::uint32_t>(bytes[i + 0]) << 16) |
            (static_cast<std::uint32_t>(bytes[i + 1]) <<  8);
        out[o++] = static_cast<std::uint8_t>(detail::b64_alphabet[(v >> 18) & 0x3F]);
        out[o++] = static_cast<std::uint8_t>(detail::b64_alphabet[(v >> 12) & 0x3F]);
        out[o++] = static_cast<std::uint8_t>(detail::b64_alphabet[(v >>  6) & 0x3F]);
        out[o++] = static_cast<std::uint8_t>('=');
    }

    if (written) *written = o;
    return Status::Ok;
}

// Decode `text` (base64 with optional '=' padding) into `out`.  Returns
// Status::InvalidBase64 for any non-alphabet character (or for a malformed
// padding pattern).  On Status::Ok, `*written` is set to the number of
// bytes produced.
inline Status base64_decode(const_byte_span text,
                            byte_span       out,
                            std::size_t*    written = nullptr) noexcept {
    // Trim any trailing '=' padding so we can drive the decode loop on the
    // raw character count.  At most two pad characters are ever
    // canonical; anything more is rejected.
    std::size_t n = text.size;
    std::size_t pad = 0;
    while (n > 0 && text[n - 1] == '=') {
        ++pad;
        --n;
        if (pad > 2) return Status::InvalidBase64;
    }

    // After padding removal the remaining count modulo 4 must be 0, 2, or 3
    // (never 1, which can't represent any whole-byte residue).
    const std::size_t rem4 = n & 3u;
    if (rem4 == 1) return Status::InvalidBase64;

    // Required output capacity: floor(n*6 / 8) full bytes.
    const std::size_t need =
        (n / 4) * 3 +
        (rem4 == 2 ? 1 : (rem4 == 3 ? 2 : 0));
    if (out.size < need) {
        return Status::BufferTooSmall;
    }

    std::size_t o = 0;
    std::size_t i = 0;
    // Full 4-character groups.
    while (i + 4 <= n) {
        const int a = detail::b64_index(text[i + 0]);
        const int b = detail::b64_index(text[i + 1]);
        const int c = detail::b64_index(text[i + 2]);
        const int d = detail::b64_index(text[i + 3]);
        if ((a | b | c | d) < 0) return Status::InvalidBase64;
        const std::uint32_t v =
            (static_cast<std::uint32_t>(a) << 18) |
            (static_cast<std::uint32_t>(b) << 12) |
            (static_cast<std::uint32_t>(c) <<  6) |
            (static_cast<std::uint32_t>(d));
        out[o++] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
        out[o++] = static_cast<std::uint8_t>((v >>  8) & 0xFFu);
        out[o++] = static_cast<std::uint8_t>( v        & 0xFFu);
        i += 4;
    }
    // Tail: rem4 == 2 (one output byte) or rem4 == 3 (two output bytes).
    if (rem4 == 2) {
        const int a = detail::b64_index(text[i + 0]);
        const int b = detail::b64_index(text[i + 1]);
        if ((a | b) < 0) return Status::InvalidBase64;
        const std::uint32_t v =
            (static_cast<std::uint32_t>(a) << 18) |
            (static_cast<std::uint32_t>(b) << 12);
        out[o++] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
    } else if (rem4 == 3) {
        const int a = detail::b64_index(text[i + 0]);
        const int b = detail::b64_index(text[i + 1]);
        const int c = detail::b64_index(text[i + 2]);
        if ((a | b | c) < 0) return Status::InvalidBase64;
        const std::uint32_t v =
            (static_cast<std::uint32_t>(a) << 18) |
            (static_cast<std::uint32_t>(b) << 12) |
            (static_cast<std::uint32_t>(c) <<  6);
        out[o++] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
        out[o++] = static_cast<std::uint8_t>((v >>  8) & 0xFFu);
    }

    if (written) *written = o;
    return Status::Ok;
}

}  // namespace meshcore_lite

#endif  // MESHCORE_LITE_DETAIL_BASE64_H
