#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Mutation check for the receive pipeline (pipeline.h, dedup.h, payload_ack.h,
# payload_multipart.h, payload_control.h), for the checks of crypto
# backend results (composite.h, transport_code.h, wire.h, payload_chan_enc.h,
# payload_txt_msg.h, identity.h, crypto_null.h) and for where a text ends
# (payload_txt_msg.h).
#
#   tests/meshcore/mutation_check.py [--mbedtls[=PREFIX]] <scratch dir> [path to the meshy tree]
#
# The tree defaults to the one this script is in.  Copies the parts of it
# the MeshCore build needs to the scratch directory, then applies one source mutation
# at a time (each removes or breaks one rule), rebuilds the affected test
# binaries with the OpenSSL backend, and runs them.  A mutation is "caught"
# when a test fails or the code no longer compiles (a static_assert).  It
# prints one line per mutation and a list of survivors.
#
# Expected after 1.0.1, main list (built on OpenSSL): 126
# mutations (73 on the pipeline, 46 on the fail-closed crypto checks, 7 on
# where a text ends); 123
# caught by a failing test; 2 caught at compile time by a
# static_assert in the tests (printed as "does not compile", and listed on
# the final "survivors" line with "(no compile)" after their name: those
# two ARE caught); 1 real survivor, "drr: no self_pk null guard", which is
# equivalent (path_match_first rejects a null key itself, so removing the
# guard changes nothing).  Any other name on the survivors line is a rule
# no test protects: add the test.  The exit status says the same: 0 only
# when nothing but the equivalent mutation survived.
#
# With --mbedtls: 12 mutations of the Ed25519 glue, all caught, no survivor.
#
# A mutation whose search text no longer matches the source is reported as
# a pattern failure: update the mutation when you change that code, and add
# a mutation for every new rule you add (CONTRIBUTING.md, "Test discipline").
# Needs cmake, ninja, g++, OpenSSL 3 and Python 3.  Takes a while: it
# rebuilds for every mutation.
import os, shutil, subprocess, sys

# --mbedtls[=PREFIX] runs the mutations of the mbedTLS backend's Ed25519 glue
# instead of the main list, in a build on mbedTLS (PREFIX is its install
# prefix; /usr when omitted).  The main list is built on OpenSSL, where that
# code is not compiled at all.
MBEDTLS_PREFIX = None
_args = []
for _a in sys.argv[1:]:
    if _a == '--mbedtls':
        MBEDTLS_PREFIX = '/usr'
    elif _a.startswith('--mbedtls='):
        MBEDTLS_PREFIX = _a.split('=', 1)[1]
    else:
        _args.append(_a)
if not _args:
    sys.exit('usage: mutation_check.py [--mbedtls[=PREFIX]] <scratch dir> [path to the meshy tree]')
WORK = _args[0]             # scratch dir
SRC = _args[1] if len(_args) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
inc = 'include/meshy/meshcore/detail/'
P, D, A, M, C = inc + 'pipeline.h', inc + 'dedup.h', inc + 'payload_ack.h', inc + 'payload_multipart.h', inc + 'payload_control.h'

MUT = [
 # should_forward_flood
 ('sff: no flood check', P, "    if (!is_flood(rt)) return false;\n    if (!forwarding_allowed) return false;\n", "    if (!forwarding_allowed) return false;\n"),
 ('sff: no forwarding_allowed', P, "    if (!is_flood(rt)) return false;\n    if (!forwarding_allowed) return false;\n", "    if (!is_flood(rt)) return false;\n"),
 ('sff: no TRACE rule', P, "    if (detail::frame_is_type(f, PayloadType::Trace))     return false;\n    if (detail::frame_is_type(f, PayloadType::RawCustom)) return false;\n", "    if (detail::frame_is_type(f, PayloadType::RawCustom)) return false;\n"),
 ('sff: no RAW_CUSTOM rule', P, "    if (detail::frame_is_type(f, PayloadType::RawCustom)) return false;\n    if (detail::control_frame_is_zero_hop_only(f))        return false;\n", "    if (detail::control_frame_is_zero_hop_only(f))        return false;\n"),
 ('sff: no CONTROL rule', P, "    if (detail::control_frame_is_zero_hop_only(f))        return false;\n    if (detail::frame_is_type(f, PayloadType::Ack) &&\n        f.payload.size < kAckCrcSize) {\n        return false;\n    }\n\n    if (already_seen", "    if (detail::frame_is_type(f, PayloadType::Ack) &&\n        f.payload.size < kAckCrcSize) {\n        return false;\n    }\n\n    if (already_seen"),
 ('sff: no ACK<4 rule', P, "    if (detail::frame_is_type(f, PayloadType::Ack) &&\n        f.payload.size < kAckCrcSize) {\n        return false;\n    }\n\n    if (already_seen", "    if (already_seen"),
 ('sff: no dedup', P, "    if (already_seen(f, packet_hash, seen, acks)) return false;\n", ""),
 ('sff: no 63-hop check', P, "    if (hash_size == 0) return false;\n    if (hop_count >= kMaxHopCount) return false;\n", "    if (hash_size == 0) return false;\n"),
 ('sff: no 64-byte check', P, "    if (need > kMaxPath) return false;\n\n    return true;", "\n    return true;"),
 ('sff: off-by-one 64-byte', P, "    if (need > kMaxPath) return false;\n\n    return true;", "    if (need >= kMaxPath) return false;\n\n    return true;"),
 ('sff: no reserved code', P, "    if (hash_size == 0) return false;\n    if (hop_count >= kMaxHopCount) return false;\n", "    if (hop_count >= kMaxHopCount) return false;\n"),
 # ring selection
 ('ring: ACK uses packet ring (already_seen)', P, "    if (detail::frame_uses_ack_ring(f)) return acks.contains(f.payload.data);\n", ""),
 ('ring: ACK uses packet ring (mark_seen)', P, "    if (detail::frame_uses_ack_ring(f)) return acks.check_and_mark(f.payload.data);\n", ""),
 ('ring: short ACK in ACK ring', P, "           f.payload.size >= kAckCrcSize && f.payload.data != nullptr;", "           f.payload.data != nullptr;"),
 ('ring: null hash not seen', P, "    if (packet_hash == nullptr) return true;\n    return seen.contains(packet_hash);", "    if (packet_hash == nullptr) return false;\n    return seen.contains(packet_hash);"),
 ('ring: MULTIPART in ACK ring', P, "    return frame_is_type(f, PayloadType::Ack) &&\n", "    return (frame_is_type(f, PayloadType::Ack) || frame_is_type(f, PayloadType::Multipart)) &&\n"),
 # CONTROL classification
 ('ctrl: empty CONTROL relayable', P, "    if (f.payload.size == 0 || f.payload.data == nullptr) return true;", "    if (f.payload.size == 0 || f.payload.data == nullptr) return false;"),
 ('ctrl: predicate never true', C, "    return (first_byte & 0x80u) != 0;", "    return false;"),
 ('ctrl: predicate uses 0x08', C, "    return (first_byte & 0x80u) != 0;", "    return (first_byte & 0x08u) != 0;"),
 # early delivery
 ('early: no ACK check', P, "    if (!detail::frame_is_type(f, PayloadType::Ack)) return false;\n    if (!is_direct", "    if (!is_direct"),
 ('early: no direct check', P, "    if (!is_direct(static_cast<RouteType>(f.route_type))) return false;\n    if (hop_count_from_path_byte(f.path_length_byte) == 0) return false;", "    if (hop_count_from_path_byte(f.path_length_byte) == 0) return false;"),
 ('early: no hop check', P, "    if (hop_count_from_path_byte(f.path_length_byte) == 0) return false;\n    return f.payload.size >= kAckCrcSize;", "    return f.payload.size >= kAckCrcSize;"),
 ('early: no length check', P, "    return f.payload.size >= kAckCrcSize;\n}", "    return true;\n}"),
 # direct_route_role
 ('drr: no CONTROL branch', P, "    if (detail::control_frame_is_zero_hop_only(f)) {\n        return hop_count == 0 ? DirectRouteRole::Destination : DirectRouteRole::Drop;\n    }\n", ""),
 ('drr: CONTROL hop>0 -> Relay', P, "        return hop_count == 0 ? DirectRouteRole::Destination : DirectRouteRole::Drop;", "        return hop_count == 0 ? DirectRouteRole::Destination : DirectRouteRole::Relay;"),
 ('drr: TRACE not special', P, "    if (detail::frame_is_type(f, PayloadType::Trace)) return DirectRouteRole::NotDirect;\n\n    const std::uint8_t hop_count", "\n    const std::uint8_t hop_count"),
 ('drr: no self_pk null guard', P, "    if (self_pk == nullptr || f.path.data == nullptr || hash_size == 0 ||", "    if (f.path.data == nullptr || hash_size == 0 ||"),
 # mutator common
 ('mut: no len null', P, "    if (frame_len_io == nullptr)           return Status::InvalidArgument;\n", ""),
 ('mut: no buf null', P, "    if (frame_buf.data == nullptr)         return Status::InvalidArgument;\n", ""),
 ('mut: no len>size', P, "    if (*frame_len_io > frame_buf.size)    return Status::InvalidArgument;\n", ""),
 ('mut: no len>255', P, "    if (*frame_len_io > kMaxFrameSize)     return Status::InvalidArgument;\n", ""),
 # direct
 ('direct: no TRACE', P, "    if (detail::frame_is_type(f, PayloadType::Trace))          return Status::InvalidArgument;\n", ""),
 ('direct: no route check', P, "    if (!is_direct(static_cast<RouteType>(f.route_type)))      return Status::InvalidArgument;\n", ""),
 ('direct: no CONTROL', P, "    if (detail::control_frame_is_zero_hop_only(f))             return Status::InvalidArgument;\n\n    const std::uint8_t plb       = f.path_length_byte;\n    const std::uint8_t hop_count = hop_count_from_path_byte(plb);\n    const std::uint8_t size_code = size_code_from_path_byte(plb);\n    const std::size_t  hash_size = hash_size_for_code(size_code);\n    if (hop_count == 0)", "\n    const std::uint8_t plb       = f.path_length_byte;\n    const std::uint8_t hop_count = hop_count_from_path_byte(plb);\n    const std::uint8_t size_code = size_code_from_path_byte(plb);\n    const std::size_t  hash_size = hash_size_for_code(size_code);\n    if (hop_count == 0)"),
 ('direct: hop0 MalformedFrame', P, "    if (hop_count == 0) return Status::InvalidArgument;", "    if (hop_count == 0) return Status::MalformedFrame;"),
 ('direct: wrong plb', P, "        static_cast<std::uint8_t>(hop_count - 1u), size_code);\n    *frame_len_io = len - hash_size;", "        static_cast<std::uint8_t>(hop_count), size_code);\n    *frame_len_io = len - hash_size;"),
 # flood
 ('flood: no self null', P, "                                    const std::uint8_t self_pk[32]) noexcept {\n    if (self_pk == nullptr) return Status::InvalidArgument;\n    Frame f;", "                                    const std::uint8_t self_pk[32]) noexcept {\n    if (self_pk == nullptr) return Status::Ok;\n    Frame f;"),
 ('flood: no route check', P, "    if (!is_flood(static_cast<RouteType>(f.route_type)))  return Status::InvalidArgument;\n", ""),
 ('flood: no TRACE', P, "    if (!is_flood(static_cast<RouteType>(f.route_type)))  return Status::InvalidArgument;\n    if (detail::frame_is_type(f, PayloadType::Trace))     return Status::InvalidArgument;\n", "    if (!is_flood(static_cast<RouteType>(f.route_type)))  return Status::InvalidArgument;\n"),
 ('flood: no RAW', P, "    if (detail::frame_is_type(f, PayloadType::RawCustom)) return Status::InvalidArgument;\n", ""),
 ('flood: no CONTROL', P, "    if (detail::frame_is_type(f, PayloadType::RawCustom)) return Status::InvalidArgument;\n    if (detail::control_frame_is_zero_hop_only(f))        return Status::InvalidArgument;\n", "    if (detail::frame_is_type(f, PayloadType::RawCustom)) return Status::InvalidArgument;\n"),
 ('flood: no ACK<4', P, "    if (detail::frame_is_type(f, PayloadType::Ack) &&\n        f.payload.size < kAckCrcSize) {\n        return Status::InvalidArgument;\n    }\n", ""),
 ('flood: no hop overflow', P, "    if (hop_count >= kMaxHopCount) return Status::HopCountOverflow;\n", ""),
 ('flood: no path limit', P, "    if (old_path_bytes + hash_size > kMaxPath) return Status::PathTooLong;\n", ""),
 ('flood: no buffer check', P, "    if (new_len > kMaxFrameSize)  return Status::InvalidArgument;\n    if (new_len > frame_buf.size) return Status::BufferTooSmall;\n\n    const std::size_t tail_off", "    if (new_len > kMaxFrameSize)  return Status::InvalidArgument;\n\n    const std::size_t tail_off"),
 ('flood: wrong prefix len', P, "    std::memcpy(frame_buf.data + tail_off, self_pk, hash_size);", "    std::memcpy(frame_buf.data + tail_off, self_pk, 1);"),
 # trace
 ('trole: no direct check', P, "    if (!is_direct(static_cast<RouteType>(f.route_type)))   return TraceRole::Invalid;\n", ""),
 ('trole: no path size check', P, "    if (f.path.size != static_cast<std::size_t>(f.path_length_byte)) return TraceRole::Invalid;\n", ""),
 ('trole: no dest check', P, "    if (trace_at_destination(f.path_length_byte, tp)) return TraceRole::Destination;\n", ""),
 ('trole: no payload decode', P, "    if (decode_trace_payload(f.payload, tp) != Status::Ok) return TraceRole::Invalid;", "    (void)decode_trace_payload(f.payload, tp);"),
 ('tfwd: no self null', P, "                                    std::int8_t        snr_x4) noexcept {\n    if (self_pk == nullptr) return Status::InvalidArgument;\n", "                                    std::int8_t        snr_x4) noexcept {\n"),
 ('tfwd: NotForMe forwards', P, "        case TraceRole::NotForMe:    return Status::DropAsNotForMe;", "        case TraceRole::NotForMe:    break;"),
 ('tfwd: Destination forwards', P, "        case TraceRole::Destination: return Status::InvalidArgument;", "        case TraceRole::Destination: break;"),
 ('tfwd: no 64 limit', P, "    if (cursor + 1u > kMaxPath) return Status::PathTooLong;\n", ""),
 ('tfwd: no buffer check', P, "    if (new_len > kMaxFrameSize)  return Status::InvalidArgument;\n    if (new_len > frame_buf.size) return Status::BufferTooSmall;\n\n    const std::size_t path_off  = detail::path_offset(f);", "    if (new_len > kMaxFrameSize)  return Status::InvalidArgument;\n\n    const std::size_t path_off  = detail::path_offset(f);"),
 ('tfwd: SNR appended after payload', P, "    const std::size_t insert_at = path_off + cursor;    // end of SNR log", "    const std::size_t insert_at = len;"),
 ('tfwd: SNR at start of log', P, "    const std::size_t insert_at = path_off + cursor;    // end of SNR log", "    const std::size_t insert_at = path_off;"),
 ('tfwd: cursor not bumped', P, "        static_cast<std::uint8_t>(cursor + 1u);\n    *frame_len_io = new_len;", "        static_cast<std::uint8_t>(cursor);\n    *frame_len_io = new_len;"),
 # transport scope
 ('scope: no reserved skip', P, "        if (code == kTransportCodeReservedLow) continue;\n", ""),
 ('scope: no keys null', P, "    if (keys == nullptr) return false;\n", ""),
 # dedup
 ('dedup: polarity', D, "        if (contains(key)) return true;\n        std::memcpy", "        if (contains(key)) return false;\n        std::memcpy"),
 ('dedup: LIFO overwrite', D, "        write_idx_ = (write_idx_ + 1) % CAPACITY;", "        write_idx_ = (used_ + 1 < CAPACITY) ? (write_idx_ + 1) : write_idx_;"),
 ('dedup: dup refreshes (LRU-ish)', D, "        if (contains(key)) return true;\n", "        if (contains(key)) { std::memcpy(slots_[write_idx_], key, KEY_SIZE); write_idx_ = (write_idx_ + 1) % CAPACITY; return true; }\n"),
 # ack
 ('ack: lenient rejects 6+', A, "    if (payload.size < kAckPayloadMinBytes) return Status::MalformedFrame;", "    if (payload.size < kAckPayloadMinBytes || payload.size > 5) return Status::MalformedFrame;"),
 ('ack: unsynced only at exactly 5', A, "    if (payload.size > kAckUnsyncedCountOffset) {", "    if (payload.size == kAckPayloadMaxBytes) {"),
 ('ack: no reset', A, "                                 AckDecoded&     out) noexcept {\n    out = AckDecoded{};", "                                 AckDecoded&     out) noexcept {"),
 # multipart
 ('mp: no inner type check', M, "    if (mh.inner_payload_type != kMultipartInnerTypeAck) return Status::InvalidArgument;\n", ""),
 ('mp: strict inner ACK', M, "    return decode_ack_lenient(mh.inner_payload, out);", "    Ack s; Status st = decode_ack(mh.inner_payload, s); std::memcpy(out.crc, s.crc, 4); return st;"),
 ('mp: encode masks', M, "    if (mh.remaining > 0x0Fu || mh.inner_payload_type > 0x0Fu) {\n        return Status::InvalidArgument;\n    }\n", ""),
 ('mp: no size limit', M, "    if (mh.inner_payload.size > kMultipartMaxInnerBytes) return Status::PayloadTooLong;\n", ""),
 # control
 ('ctl: accept 11 bytes', C, "    if (payload.size != kDiscoverReqLenNoSince &&\n        payload.size != kDiscoverReqLenWithSince) {", "    if (payload.size != kDiscoverReqLenNoSince &&\n        payload.size < kDiscoverReqLenWithSince) {"),
 ('ctl: resp node_type masked', C, "    if (resp.node_type > 0x0Fu)      return Status::InvalidArgument;\n", ""),
 ('ctl: since w/o has_since', C, "    if (!req.has_since && req.since != 0) return Status::InvalidArgument;\n", ""),
]

# ---- Fail-closed crypto (0.9.1): every check of a backend result ----------
#
# Each of these puts back one way of carrying on after the crypto backend
# said no.  test_backend_failure must catch every one.
K, T, W, CH, TX, I, NB = (inc + 'composite.h', inc + 'transport_code.h', inc + 'wire.h',
                          inc + 'payload_chan_enc.h', inc + 'payload_txt_msg.h', inc + 'identity.h',
                          inc + 'crypto_null.h')
MUT += [
 ('fc: ecb full block failure ignored', K, "        if (!ok) return false;\n        off += 16;", "        off += 16;"),
 ('fc: ecb tail block failure ignored', K, "        secure_zero(padded, sizeof padded);\n        if (!ok) return false;\n", "        secure_zero(padded, sizeof padded);\n"),
 ('fc: encrypt carries on after a failure', K, "    if (!ok) {\n        secure_zero(full_mac, sizeof full_mac);\n        secure_zero(out_ciphertext.data, need);", "    if (false) {\n        secure_zero(full_mac, sizeof full_mac);\n        secure_zero(out_ciphertext.data, need);"),
 ('fc: encrypt leaves ciphertext behind', K, "        secure_zero(full_mac, sizeof full_mac);\n        secure_zero(out_ciphertext.data, need);\n", "        secure_zero(full_mac, sizeof full_mac);\n"),
 ('fc: encrypt leaves the tag as it was', K, "        out_mac[0] = 0;\n        out_mac[1] = 0;\n        return Status::BackendNotAvailable;", "        return Status::BackendNotAvailable;"),
 ('fc: encrypt reports Ok after a failure', K, "        out_mac[0] = 0;\n        out_mac[1] = 0;\n        return Status::BackendNotAvailable;", "        out_mac[0] = 0;\n        out_mac[1] = 0;\n        return Status::Ok;"),
 ('fc: decrypt compares a tag that was not computed', K, "    if (!be->hmac_sha256(secret_32, 32, ciphertext.data, ciphertext.size, full_mac)) {", "    if (!be->hmac_sha256(secret_32, 32, ciphertext.data, ciphertext.size, full_mac) && false) {"),
 ('fc: decrypt calls a backend failure a forgery', K, "        secure_zero(full_mac, sizeof full_mac);\n        return Status::BackendNotAvailable;\n    }\n    const bool mac_ok", "        secure_zero(full_mac, sizeof full_mac);\n        return Status::MacMismatch;\n    }\n    const bool mac_ok"),
 ('fc: decrypt block failure ignored', K, "                            /*encrypt=*/false)) {", "                            /*encrypt=*/false) && false) {"),
 ('fc: decrypt leaves part of the plaintext', K, "        secure_zero(out_padded_plaintext.data, ciphertext.size);\n        return Status::BackendNotAvailable;", "        return Status::BackendNotAvailable;"),
 ('fc: failed key agreement always blamed on the key', K, "    return be->sha256(kNothing, 0, digest) ? Status::KeyRejected\n                                           : Status::BackendNotAvailable;", "    return be->sha256(kNothing, 0, digest) ? Status::KeyRejected\n                                           : Status::KeyRejected;"),
 ('fc: failed key agreement always blamed on the backend', K, "    return be->sha256(kNothing, 0, digest) ? Status::KeyRejected\n                                           : Status::BackendNotAvailable;", "    return be->sha256(kNothing, 0, digest) ? Status::BackendNotAvailable\n                                           : Status::BackendNotAvailable;"),
 ('fc: transport key from a failed hash', T, "    if (!detail::current_backend()->sha256(scope_name.data, scope_name.size, digest)) {", "    if (!detail::current_backend()->sha256(scope_name.data, scope_name.size, digest) && false) {"),
 ('fc: transport key not zeroed', T, "        std::memset(out_key, 0, kTransportKeySize);\n        return Status::BackendNotAvailable;", "        return Status::BackendNotAvailable;"),
 ('fc: transport key failure reported Ok', T, "        std::memset(out_key, 0, kTransportKeySize);\n        return Status::BackendNotAvailable;", "        std::memset(out_key, 0, kTransportKeySize);\n        return Status::Ok;"),
 ('fc: transport code from a failed HMAC', T, "            mac)) {\n        return kTransportCodeReservedLow;\n    }", "            mac) && false) {\n        return kTransportCodeReservedLow;\n    }"),
 ('fc: packet hash from a failed hash', W, "    if (!detail::current_backend()->sha256(buf, n, digest)) {", "    if (!detail::current_backend()->sha256(buf, n, digest) && false) {"),
 ('fc: packet hash failure reported Ok', W, "        return Status::BackendNotAvailable;     // `out` is already zero", "        return Status::Ok;"),
 ('fc: channel hash from a failed hash', CH, "    if (!detail::current_backend()->sha256(psk.data, psk.size, digest)) {", "    if (!detail::current_backend()->sha256(psk.data, psk.size, digest) && false) {"),
 ('fc: channel hash failure reported Ok', CH, "        secure_zero(digest, sizeof digest);\n        return Status::BackendNotAvailable;", "        secure_zero(digest, sizeof digest);\n        return Status::Ok;"),
 ('fc: plain CRC from a failed hash', TX, "    std::memcpy(buf + off, sender_pk, 32);\n    off += 32;\n\n    std::uint8_t digest[32];\n    const bool hashed = detail::current_backend()->sha256(buf, off, digest);\n    if (hashed) detail::take_first_4(digest, out);", "    std::memcpy(buf + off, sender_pk, 32);\n    off += 32;\n\n    std::uint8_t digest[32];\n    const bool hashed = detail::current_backend()->sha256(buf, off, digest);\n    detail::take_first_4(digest, out);"),
 ('fc: plain CRC failure reported Ok', TX, "    std::memcpy(buf + off, sender_pk, 32);\n    off += 32;\n\n    std::uint8_t digest[32];\n    const bool hashed = detail::current_backend()->sha256(buf, off, digest);\n    if (hashed) detail::take_first_4(digest, out);\n    secure_zero(buf, sizeof buf);\n    secure_zero(digest, sizeof digest);\n    return hashed ? Status::Ok : Status::BackendNotAvailable;", "    std::memcpy(buf + off, sender_pk, 32);\n    off += 32;\n\n    std::uint8_t digest[32];\n    const bool hashed = detail::current_backend()->sha256(buf, off, digest);\n    if (hashed) detail::take_first_4(digest, out);\n    secure_zero(buf, sizeof buf);\n    secure_zero(digest, sizeof digest);\n    return Status::Ok;"),
 ('fc: signed CRC from a failed hash', TX, "    std::memcpy(buf + off, receiver_pk, 32);\n    off += 32;\n\n    std::uint8_t digest[32];\n    const bool hashed = detail::current_backend()->sha256(buf, off, digest);\n    if (hashed) detail::take_first_4(digest, out);", "    std::memcpy(buf + off, receiver_pk, 32);\n    off += 32;\n\n    std::uint8_t digest[32];\n    const bool hashed = detail::current_backend()->sha256(buf, off, digest);\n    detail::take_first_4(digest, out);"),
 ('fc: signed CRC failure reported Ok', TX, "    std::memcpy(buf + off, receiver_pk, 32);\n    off += 32;\n\n    std::uint8_t digest[32];\n    const bool hashed = detail::current_backend()->sha256(buf, off, digest);\n    if (hashed) detail::take_first_4(digest, out);\n    secure_zero(buf, sizeof buf);\n    secure_zero(digest, sizeof digest);\n    return hashed ? Status::Ok : Status::BackendNotAvailable;", "    std::memcpy(buf + off, receiver_pk, 32);\n    off += 32;\n\n    std::uint8_t digest[32];\n    const bool hashed = detail::current_backend()->sha256(buf, off, digest);\n    if (hashed) detail::take_first_4(digest, out);\n    secure_zero(buf, sizeof buf);\n    secure_zero(digest, sizeof digest);\n    return Status::Ok;"),
 ('fc: keepalive CRC from a failed hash', TX, "    const bool hashed = detail::current_backend()->sha256(buf, sizeof buf, digest);\n    if (hashed) detail::take_first_4(digest, out);", "    const bool hashed = detail::current_backend()->sha256(buf, sizeof buf, digest);\n    detail::take_first_4(digest, out);"),
 ('fc: keepalive CRC failure reported Ok', TX, "    const bool hashed = detail::current_backend()->sha256(buf, sizeof buf, digest);\n    if (hashed) detail::take_first_4(digest, out);\n    secure_zero(buf, sizeof buf);\n    secure_zero(digest, sizeof digest);\n    return hashed ? Status::Ok : Status::BackendNotAvailable;", "    const bool hashed = detail::current_backend()->sha256(buf, sizeof buf, digest);\n    if (hashed) detail::take_first_4(digest, out);\n    secure_zero(buf, sizeof buf);\n    secure_zero(digest, sizeof digest);\n    return Status::Ok;"),
 ('fc: identity from a random source that failed', I, "        if (!be->random_secure(out.seed, 32) ||\n            !be->ed25519_pubkey_from_seed(out.seed, out.pubkey)) {", "        (void)be->random_secure(out.seed, 32);\n        if (!be->ed25519_pubkey_from_seed(out.seed, out.pubkey)) {"),
]
# The NULL backend: each primitive must refuse, and (where it has an output)
# must zero it.  Two mutations per primitive, built from its signature's
# last line so every pattern is unique.
for prim, tail, zero in [
    ('sha256',                   "inline bool sha256(const std::uint8_t*, std::size_t, std::uint8_t out[32]) {\n",  "    zero_out(out, 32);\n"),
    ('hmac_sha256',              "                        std::uint8_t out[32]) {\n",                               "    zero_out(out, 32);\n"),
    ('aes128_ecb_encrypt',       "inline bool aes128_ecb_encrypt(const std::uint8_t[16],\n                               const std::uint8_t[16],\n                               std::uint8_t out[16]) {\n", "    zero_out(out, 16);\n"),
    ('aes128_ecb_decrypt',       "inline bool aes128_ecb_decrypt(const std::uint8_t[16],\n                               const std::uint8_t[16],\n                               std::uint8_t out[16]) {\n", "    zero_out(out, 16);\n"),
    ('ed25519_sign',             "                         std::uint8_t sig[64]) {\n",                              "    zero_out(sig, 64);\n"),
    ('ed25519_verify',           "                           const std::uint8_t*, std::size_t) {\n",                None),
    ('ed25519_pubkey_from_seed', "                                     std::uint8_t pubkey[32]) {\n",               "    zero_out(pubkey, 32);\n"),
    ('x25519_ecdh_from_ed25519', "                                     std::uint8_t shared_secret[32]) {\n",        "    zero_out(shared_secret, 32);\n"),
    ('random_secure',            "inline bool random_secure(std::uint8_t* out, std::size_t n) {\n",                 "    zero_out(out, n);\n"),
    ('random_fast',              "inline bool random_fast(std::uint8_t* out, std::size_t n) {\n",                   "    zero_out(out, n);\n"),
]:
    body = (zero or "") + "    return false;\n"
    MUT.append((f'null: {prim} claims success', NB, tail + body, tail + (zero or "") + "    return true;\n"))
    if zero:
        MUT.append((f'null: {prim} leaves its output', NB, tail + body, tail + "    return false;\n"))

# ---- Where a text ends (after 1.0.1) ---------------------------------------
#
# The specification author's ruling of 2026-12-18 (docs/meshcore/CORRECTIONS.md):
# a receiver takes a text to the first zero byte or to the end of the
# plaintext; a sender writes no zero byte after it for attempt 0..3, and
# text, zero byte, attempt for 4..255.  Each of these puts one part of the
# old rule back or breaks one part of the new one.  test_payload_txt_msg and
# test_payload_grp must notice (the last one through the address sanitizer
# this script builds with: it reads one byte past the plaintext).
MUT += [
 ('txt: a text with no zero byte is refused', TX, "    while (null_pos < padded_pt.size && padded_pt.data[null_pos] != 0u) ++null_pos;\n", "    while (null_pos < padded_pt.size && padded_pt.data[null_pos] != 0u) ++null_pos;\n    if (null_pos >= padded_pt.size) return Status::MalformedFrame;\n"),
 ('txt: a signed text is scanned from its prefix', TX, "    std::size_t null_pos = body_off + (is_signed ? kTxtSignedPrefixSize : 0u);", "    std::size_t null_pos = body_off;"),
 ('txt: an attempt is read past the end of the plaintext', TX, "        null_pos + 1u < padded_pt.size &&\n", ""),
 ('txt: a zero byte is written after every text', TX, "    if (extended) {\n        out.data[off++] = 0u;           // ends the text\n        out.data[off++] = pt.attempt;\n    }\n", "    out.data[off++] = 0u;\n    if (extended) {\n        out.data[off++] = pt.attempt;\n    }\n"),
 ('txt: the extended form loses its zero byte', TX, "        out.data[off++] = 0u;           // ends the text\n", ""),
 ('txt: size check forgets the extended form', TX, "        (extended ? 2u : 0u);       // zero byte and attempt, extended form only", "        0u;"),
 ('txt: size check still counts a zero byte', TX, "        (extended ? 2u : 0u);       // zero byte and attempt, extended form only", "        (extended ? 2u : 1u);"),
]

TESTS = ['test_pipeline', 'test_routing', 'test_payload_multipart', 'test_payload_control', 'test_payload_keepalive',
         'test_backend_failure', 'test_payload_txt_msg', 'test_payload_grp']
BACKEND_ARGS = ['-DMESHY_MESHCORE_CRYPTO_BACKEND=OPENSSL']
EQUIVALENT = {'drr: no self_pk null guard'}

# ---- Ed25519 on the mbedTLS backend (0.9.1) --------------------------------
#
# The signature arithmetic is Monocypher's, vendored unchanged and held to
# its release by a hash check (tests/check_third_party.sh); it is not
# mutated here.  What is meshy's is the glue around it: the seed handed in,
# the key copied out, the lengths passed on, the result believed.  Each of
# these breaks one of those, and test_ed25519 (RFC 8032's vectors, and what
# OpenSSL signs and refuses) must notice.
G = 'src/meshcore_ed25519_monocypher.cpp'
MB = inc + 'crypto_mbedtls.h'
MUT_MBEDTLS = [
 ('ed: verify believes a refusal', G, "    return mono::crypto_ed25519_check(sig, pubkey, msg, msg_len) == 0;", "    return mono::crypto_ed25519_check(sig, pubkey, msg, msg_len) <= 0;"),
 ('ed: verify result inverted', G, "    return mono::crypto_ed25519_check(sig, pubkey, msg, msg_len) == 0;", "    return mono::crypto_ed25519_check(sig, pubkey, msg, msg_len) != 0;"),
 ('ed: verify drops the last message byte', G, "    return mono::crypto_ed25519_check(sig, pubkey, msg, msg_len) == 0;", "    return mono::crypto_ed25519_check(sig, pubkey, msg, msg_len ? msg_len - 1 : 0) == 0;"),
 ('ed: every seed treated as zeros', G, "    std::memcpy(seed_copy, seed, 32);\n    mono::crypto_ed25519_key_pair(secret_key, pubkey, seed_copy);", "    std::memset(seed_copy, 0, 32);\n    mono::crypto_ed25519_key_pair(secret_key, pubkey, seed_copy);"),
 ('ed: public key never copied out', G, "    expand_seed(seed, secret_key, pub);\n    std::memcpy(pubkey, pub, 32);\n", "    expand_seed(seed, secret_key, pub);\n"),
 ('ed: sign drops the last message byte', G, "    mono::crypto_ed25519_sign(sig, secret_key, msg, msg_len);", "    mono::crypto_ed25519_sign(sig, secret_key, msg, msg_len ? msg_len - 1 : 0);"),
 ('ed: sign commits to a public key of zeros', G, "    mono::crypto_ed25519_sign(sig, secret_key, msg, msg_len);", "    std::memset(secret_key + 32, 0, 32);\n    mono::crypto_ed25519_sign(sig, secret_key, msg, msg_len);"),
 ('ed: sign reports failure', G, "    mono::crypto_wipe(secret_key, sizeof secret_key);\n    return true;\n}\n\nbool monocypher_ed25519_verify", "    mono::crypto_wipe(secret_key, sizeof secret_key);\n    return false;\n}\n\nbool monocypher_ed25519_verify"),
 ('ed: backend sign never reaches Monocypher', MB, "    return monocypher_ed25519_sign(seed, msg, msg_len, sig);", "    (void)seed; (void)msg; (void)msg_len; (void)sig; return true;"),
 ('ed: backend verify always refuses', MB, "    return monocypher_ed25519_verify(pubkey, sig, msg, msg_len);", "    (void)pubkey; (void)sig; (void)msg; (void)msg_len; return false;"),
 ('ed: backend verify always accepts', MB, "    return monocypher_ed25519_verify(pubkey, sig, msg, msg_len);", "    (void)pubkey; (void)sig; (void)msg; (void)msg_len; return true;"),
 ('ed: backend public key from another seed', MB, "    return monocypher_ed25519_pubkey_from_seed(seed, pubkey);", "    static const std::uint8_t other[32] = { 1 };\n    (void)seed; return monocypher_ed25519_pubkey_from_seed(other, pubkey);"),
]
if MBEDTLS_PREFIX is not None:
    MUT = MUT_MBEDTLS
    TESTS = ['test_ed25519', 'test_crypto_primitives', 'test_identity', 'test_payload_advert']
    BACKEND_ARGS = ['-DMESHY_MESHCORE_CRYPTO_BACKEND=MBEDTLS', '-DMBEDTLS_DIR=' + MBEDTLS_PREFIX]
    EQUIVALENT = set()
    os.environ['LD_LIBRARY_PATH'] = MBEDTLS_PREFIX + '/lib:' + os.environ.get('LD_LIBRARY_PATH', '')

def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)

tree = os.path.join(WORK, 'src')
bld = os.path.join(WORK, 'bld')
if os.path.exists(tree):
    shutil.rmtree(tree)
os.makedirs(tree)
shutil.copy(os.path.join(SRC, 'CMakeLists.txt'), tree)
shutil.copy(os.path.join(SRC, 'VERSION'), tree)
for part in ('include', 'src', os.path.join('tests', 'meshcore'), os.path.join('examples', 'meshcore')):
    shutil.copytree(os.path.join(SRC, part), os.path.join(tree, part),
                    ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
r = run(['cmake', '-S', tree, '-B', bld, '-G', 'Ninja', '-DMESHY_BUILD_TESTS=OFF',
         '-DMESHY_BUILD_MESHCORE=ON', '-DMESHY_BUILD_KESTREL=OFF', *BACKEND_ARGS,
         '-DCMAKE_CXX_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -g -O1'])
assert r.returncode == 0, r.stderr
r = run(['cmake', '--build', bld, '--target'] + TESTS)
assert r.returncode == 0, r.stdout[-3000:]
for t in TESTS:
    r = run([os.path.join(bld, 'tests', 'meshcore', t)])
    assert r.returncode == 0, (t, r.stdout[-2000:], r.stderr[-2000:])

survivors = []
for name, rel, old, new in MUT:
    path = os.path.join(tree, rel)
    orig = open(path).read()
    if orig.count(old) != 1:
        print(f'!! {name}: pattern found {orig.count(old)} times'); survivors.append(name + ' (pattern)'); continue
    open(path, 'w').write(orig.replace(old, new))
    try:
        r = run(['cmake', '--build', bld, '--target'] + TESTS)
        if r.returncode != 0:
            print(f'   {name}: does not compile'); survivors.append(name + ' (no compile)'); continue
        caught = []
        for t in TESTS:
            rr = run([os.path.join(bld, 'tests', 'meshcore', t)], timeout=120)
            if rr.returncode != 0:
                caught.append(t)
        if caught:
            print(f'ok {name}: caught by {", ".join(caught)}')
        else:
            print(f'!! {name}: SURVIVED'); survivors.append(name)
    finally:
        open(path, 'w').write(orig)
print('\nsurvivors:', survivors if survivors else 'none', f'({len(MUT)} mutations)')

# Exit status.  A mutation stopped by the compiler is caught.  One mutation
# is known to change nothing (see the header); it must survive, and if it
# stops surviving this list is out of date.  Anything else that survives, and
# any pattern that no longer matches, fails the run.
real = [s for s in survivors if not s.endswith(' (no compile)')]
unexpected = sorted(s for s in real if s not in EQUIVALENT)
now_caught = sorted(s for s in EQUIVALENT if s not in real)
if unexpected:
    print('NOT CAUGHT:', unexpected)
if now_caught:
    print('listed as equivalent but caught now (update EQUIVALENT):', now_caught)
sys.exit(1 if unexpected or now_caught else 0)
