// SPDX-License-Identifier: BSD-3-Clause
//
// tests/meshcore/fuzz/fuzz_frames.cpp
//
// Deterministic mutation fuzzer for the meshy-meshcore decoders, encoders
// and in-place frame mutators.  No libFuzzer dependency (the toolchains
// this project targets do not all ship it): a fixed xorshift RNG drives
// the mutations, so a run is reproduced exactly by its iteration count
// and RNG seed.
//
// Build and run (from the repository root):
//
//   tests/meshcore/fuzz/run_fuzz.sh [iterations] [rng_seed]       one command:
//                                                         configure, build, run
// or by hand:
//   cmake -S . -B build/fuzz -G Ninja -DMESHY_MESHCORE_CRYPTO_BACKEND=OPENSSL -DMESHY_MESHCORE_BUILD_FUZZ=ON
//   cmake --build build/fuzz --target fuzz_frames
//   build/fuzz/tests/fuzz/fuzz_frames <iterations> <rng_seed> [ecdh_every]
//
// The target is always built with ASan + UBSan (-fno-sanitize-recover),
// so a memory or UB error aborts the run with a non-zero status.  ctest
// runs a short fixed-seed pass as `fuzz_smoke` when MESHY_MESHCORE_BUILD_FUZZ
// is ON.
//
// Each iteration takes a seed frame (every raw_frame_hex in the JSON
// packs, via tests/meshcore/fuzz/extract_seeds.py -> fuzz_seeds.inc) or a random
// string, applies 1..8 stacked mutations, copies it into an EXACT-SIZE
// heap allocation (nullptr when empty) so ASan sees any 1-byte
// over-read, and drives:
//
//   decode_frame -> span containment -> full re-initialisation of a
//   reused Frame -> encode_frame round trip
//   packet_hash, direct_route_role, matches_any_transport_scope,
//   should_forward_flood, is_flood_trace_drop
//   every payload decoder for the decoded type, PLUS every payload and
//   plaintext decoder on the raw payload regardless of type (an attacker
//   who knows a channel PSK controls decrypted plaintext bytes)
//   composite_decrypt with fixture secrets (alice->bob, public and
//   private channel) and the plaintext decoders on the result when the
//   2-byte MAC happens to verify
//   ACK-CRC helpers on decoded bodies
//   verify_advert (every 8th advert-typed input)
//   the forward mutators on a heap copy with 0..64 bytes of slack, then
//   re-decode and check the §9 effect (hop count, size code, path bytes,
//   payload unchanged, size limits)
//   path_pop_first / path_append / path_match_first on a 64-byte heap path
//   trace_* helpers incl. trace_path_append on a 64-byte heap copy
//   hex_decode / base64_decode on the raw bytes: no partial output on
//   error, and an accepted input re-encodes to itself (base64 is
//   canonical; hex up to letter case)
//   AdvertMonotonicityTable / dedup tables keyed from the input
//   anon_enc_decrypt with real ECDH on every `ecdh_every`-th ANON_REQ
//   (default 16; 0 disables)
//
// Invariant violations are printed (first 40) and counted, not aborted
// on, so one run reports all of them; the exit status is non-zero if
// there was any.  Two encoder behaviours are known to be lossy and are
// counted separately rather than as violations (see run_payload_decoders).

#define MESHY_MESHCORE_IMPLEMENTATION
#include <meshy/meshcore/meshcore.h>

#include "fuzz_seeds.inc"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

using namespace meshy::meshcore;

namespace {

std::uint64_t g_rng;
inline std::uint64_t rnd() {
    g_rng ^= g_rng << 13; g_rng ^= g_rng >> 7; g_rng ^= g_rng << 17; return g_rng;
}
inline std::size_t rndn(std::size_t n) { return n ? static_cast<std::size_t>(rnd() % n) : 0; }

unsigned long g_invariant = 0;
unsigned long g_known_lossy_appdata = 0, g_known_lossy_dreq = 0;
std::size_t   g_cov[64] = {};   // crude counters for "what got exercised"
enum CovIdx {
    C_DECODE_OK, C_DECODE_ERR, C_PAIR_ENV, C_ANON_ENV, C_CHAN_ENV, C_ADVERT, C_APPDATA_OK,
    C_VERIFY, C_TRACE_OK, C_MULTI, C_DREQ_OK, C_DRESP_OK, C_ACK_OK, C_TXT_OK, C_PATH_OK,
    C_GRPDATA_OK, C_KA_OK, C_LOGIN_OK, C_MAC_OK, C_DIRECT_FWD_OK, C_FLOOD_FWD_OK,
    C_DIRECT_FWD_ERR, C_FLOOD_FWD_ERR, C_POP_OK, C_APPEND_OK, C_TRACE_APPEND_OK,
    C_HEX_OK, C_B64_OK, C_ECDH, C_ROUNDTRIP, C_TRACE_FRAME, C_TC_FRAME, C_TRACE_FWD_OK, C_N
};
const char* kCovName[] = {
    "decode_frame Ok", "decode_frame error", "pair-enc envelope Ok", "anon-enc envelope Ok",
    "chan-enc envelope Ok", "decode_advert Ok", "decode_advert_app_data Ok", "verify_advert called",
    "decode_trace_payload Ok", "decode_multipart Ok", "decode_discover_req Ok", "decode_discover_resp Ok",
    "decode_ack(_lenient) Ok", "decode_txt_msg_plaintext Ok", "decode_path_return Ok",
    "decode_grp_data Ok", "decode_keepalive Ok", "decode_anon login Ok", "composite MAC verified",
    "prepare_direct_forward Ok", "prepare_flood_forward Ok", "prepare_direct_forward err",
    "prepare_flood_forward err", "path_pop_first Ok", "path_append Ok", "trace_path_append Ok",
    "hex_decode Ok", "base64_decode Ok", "anon ECDH run", "encode_frame round-trip",
    "TRACE frames decoded", "transport-code frames decoded", "prepare_trace_forward Ok",
};
static_assert(sizeof kCovName / sizeof kCovName[0] == C_N, "one name per counter");

#define INV(cond, ...) do { if (!(cond)) { ++g_invariant; \
    if (g_invariant <= 40) { std::fprintf(stderr, "INVARIANT %s:%d: %s :: ", __FILE__, __LINE__, #cond); \
    std::fprintf(stderr, __VA_ARGS__); std::fprintf(stderr, "\n"); } } } while (0)

bool within(const_byte_span inner, const std::uint8_t* base, std::size_t n) {
    if (inner.size == 0) return true;
    if (base == nullptr) return false;
    return inner.data >= base && inner.data + inner.size <= base + n;
}

bool same_bytes(const_byte_span a, const_byte_span b) {
    if (a.size != b.size) return false;
    return a.size == 0 || std::memcmp(a.data, b.data, a.size) == 0;
}

bool same_frame(const Frame& a, const Frame& b) {
    return a.route_type == b.route_type && a.payload_type == b.payload_type
        && a.payload_version == b.payload_version
        && a.has_transport_codes == b.has_transport_codes
        && a.transport_code_1 == b.transport_code_1 && a.transport_code_2 == b.transport_code_2
        && a.path_length_byte == b.path_length_byte
        && a.path.data == b.path.data && a.path.size == b.path.size
        && a.payload.data == b.payload.data && a.payload.size == b.payload.size;
}

bool all_equal(const std::uint8_t* p, std::size_t n, std::uint8_t v) {
    for (std::size_t i = 0; i < n; ++i) if (p[i] != v) return false;
    return true;
}

std::vector<std::vector<std::uint8_t>> load_seeds() {
    std::vector<std::vector<std::uint8_t>> out;
    for (std::size_t i = 0; i < fuzz_seeds::kSeeds_count; ++i) {
        const auto& s = fuzz_seeds::kSeeds[i];
        out.emplace_back(s.data, s.data + s.size);
    }
    return out;
}

const std::uint8_t kInteresting[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x07, 0x08, 0x09, 0x0F, 0x10,
    0x15, 0x3E, 0x3F, 0x40, 0x41, 0x7F, 0x80, 0x81, 0xBF, 0xC0, 0xFE, 0xFF, 0x24, 0x26, 0x8F};

void mutate(std::vector<std::uint8_t>& b, const std::vector<std::vector<std::uint8_t>>& seeds) {
    const int nmut = 1 + static_cast<int>(rndn(8));
    for (int m = 0; m < nmut; ++m) {
        switch (rndn(11)) {
        case 0: if (!b.empty()) b[rndn(b.size())] ^= static_cast<std::uint8_t>(1u << rndn(8)); break;
        case 1: if (!b.empty()) b[rndn(b.size())] = static_cast<std::uint8_t>(rnd()); break;
        case 2: if (!b.empty()) b[rndn(b.size())] = kInteresting[rndn(sizeof kInteresting)]; break;
        case 3: if (b.size() < 300) b.insert(b.begin() + static_cast<long>(rndn(b.size() + 1)), static_cast<std::uint8_t>(rnd())); break;
        case 4: if (!b.empty()) b.erase(b.begin() + static_cast<long>(rndn(b.size()))); break;
        case 5: b.resize(rndn(b.size() + 1)); break;                                  // truncate
        case 6: { std::size_t k = 1 + rndn(64); for (std::size_t i = 0; i < k && b.size() < 300; ++i) b.push_back(static_cast<std::uint8_t>(rnd())); } break;
        case 7: if (!b.empty()) b[0] = static_cast<std::uint8_t>(rnd()); break;        // header
        case 8: { std::size_t o = (b.size() > 5 && (b[0] & 3) != 1 && (b[0] & 3) != 2) ? 5 : 1;  // plb
                  if (b.size() > o) b[o] = kInteresting[rndn(sizeof kInteresting)] ^ (rndn(2) ? 0 : static_cast<std::uint8_t>(rndn(64))); } break;
        case 9: { const auto& s = seeds[rndn(seeds.size())]; std::size_t cut = rndn(b.size() + 1), from = rndn(s.size() + 1);
                  b.resize(cut); b.insert(b.end(), s.begin() + static_cast<long>(from), s.end()); } break;  // splice
        case 10: { std::size_t want = rndn(256); b.resize(want, static_cast<std::uint8_t>(rnd())); } break; // set length (boundary sizes)
        }
    }
}

AdvertMonotonicityTable<16> g_mono;
PacketHashDedup g_dedup;
AckCrcDedup g_ackdedup;

void run_plaintext_decoders(const_byte_span pt) {
    TxtMsgPlaintext t;
    if (decode_txt_msg_plaintext(pt, t) == Status::Ok) {
        ++g_cov[C_TXT_OK];
        INV(within(t.body, pt.data, pt.size), "txt body outside plaintext");
        std::uint8_t crc[4], pk[32] = {1};
        {
            // Refused only for a body the 184-byte payload cannot carry;
            // on refusal the output is zeroed.
            std::memset(crc, 0xEE, 4);
            const Status cs = compute_ack_crc_txt_plain(t.timestamp, 0, t.body, pk, crc);
            INV(cs == Status::Ok || all_equal(crc, 4, 0x00), "ACK CRC left output on error");
        }
        {
            std::memset(crc, 0xEE, 4);
            const Status cs = compute_ack_crc_txt_signed(t.timestamp, 0, t.sender_prefix, t.body, pk, crc);
            INV(cs == Status::Ok || all_equal(crc, 4, 0x00), "signed ACK CRC left output on error");
        }
        // round trip
        std::uint8_t enc[300]; std::size_t n = 0;
        if (encode_txt_msg_plaintext(t, {enc, sizeof enc}, &n) == Status::Ok) {
            TxtMsgPlaintext t2;
            INV(decode_txt_msg_plaintext({enc, n}, t2) == Status::Ok, "txt re-decode failed");
        }
    }
    PathReturnPlaintext p;
    if (decode_path_return_plaintext(pt, p) == Status::Ok) {
        ++g_cov[C_PATH_OK];
        INV(within(p.path, pt.data, pt.size) && within(p.extra_data, pt.data, pt.size), "path spans outside");
        std::uint8_t enc[300]; std::size_t n = 0;
        if (encode_path_return_plaintext(p, {enc, sizeof enc}, &n) == Status::Ok)
            INV(n == pt.size && std::memcmp(enc, pt.data, n) == 0, "path round-trip mismatch");
    }
    GrpDataPlaintext g;
    if (decode_grp_data_plaintext(pt, g) == Status::Ok) {
        ++g_cov[C_GRPDATA_OK];
        INV(within(g.data, pt.data, pt.size), "grp data outside");
    }
    KeepAliveReqPlaintext k;
    if (decode_keepalive_req_plaintext(pt, k) == Status::Ok) {
        ++g_cov[C_KA_OK];
        std::uint8_t crc[4], pk[32] = {2};
        std::memset(crc, 0xEE, 4);
        const Status cs = compute_ack_crc_keepalive(pt, pk, crc);
        INV(cs == Status::Ok || all_equal(crc, 4, 0x00), "keepalive ACK CRC left output on error");
    }
    AnonReqRoomLoginPlaintext rl;
    if (decode_anon_req_room_login(pt, rl) == Status::Ok) { ++g_cov[C_LOGIN_OK]; INV(within(rl.password, pt.data, pt.size), "pw outside"); }
    AnonReqRepeaterLoginPlaintext rp;
    if (decode_anon_req_repeater_login(pt, rp) == Status::Ok) { ++g_cov[C_LOGIN_OK]; INV(within(rp.password, pt.data, pt.size), "pw outside"); }
}

void try_composite(const std::uint8_t secret[32], const_byte_span ct, const std::uint8_t mac[2]) {
    std::uint8_t* out = ct.size ? new std::uint8_t[ct.size] : nullptr;
    std::size_t n = 0;
    Status s = composite_decrypt(secret, ct, mac, {out, ct.size}, &n);
    if (s == Status::Ok) { ++g_cov[C_MAC_OK]; run_plaintext_decoders({out, n}); }
    delete[] out;
}

void run_payload_decoders(const Frame& f, const std::uint8_t* base, std::size_t n, bool all) {
    const_byte_span pl = f.payload;
    const std::uint8_t t = f.payload_type;
    if (all || t <= 2 || t == 8) {
        PairEncEnvelope e;
        if (decode_pair_enc_envelope(pl, e) == Status::Ok) {
            ++g_cov[C_PAIR_ENV];
            INV(within(e.ciphertext, base, n), "pair ct outside");
            try_composite(fuzz_seeds::kAliceBobSecret, e.ciphertext, e.mac);
            std::uint8_t o[256]; std::size_t w = 0;
            if (encode_pair_enc_envelope(e, {o, sizeof o}, &w) == Status::Ok)
                INV(w == pl.size && std::memcmp(o, pl.data, w) == 0, "pair env round-trip");
        }
    }
    if (all || t == 7) {
        AnonEncEnvelope e;
        if (decode_anon_enc_envelope(pl, e) == Status::Ok) {
            ++g_cov[C_ANON_ENV];
            INV(within(e.ciphertext, base, n), "anon ct outside");
            try_composite(fuzz_seeds::kAliceBobSecret, e.ciphertext, e.mac);
        }
    }
    if (all || t == 5 || t == 6) {
        ChanEncEnvelope e;
        if (decode_chan_enc_envelope(pl, e) == Status::Ok) {
            ++g_cov[C_CHAN_ENV];
            INV(within(e.ciphertext, base, n), "chan ct outside");
            try_composite(fuzz_seeds::kPublicChannelSecret, e.ciphertext, e.mac);
            try_composite(fuzz_seeds::kPrivateChannelSecret, e.ciphertext, e.mac);
        }
    }
    if (all || t == 4) {
        Advert a;
        if (decode_advert(pl, a) == Status::Ok) {
            ++g_cov[C_ADVERT];
            INV(within(a.app_data, base, n), "app_data outside");
            AdvertAppData ad;
            if (decode_advert_app_data(a.app_data, ad) == Status::Ok) {
                ++g_cov[C_APPDATA_OK];
                INV(within(ad.name, base, n), "name outside");
                std::uint8_t o[64]; std::size_t w = 0;
                if (encode_advert_app_data(ad, {o, sizeof o}, &w) == Status::Ok) {
                    // Two decodes are lossy by design and counted, not
                    // flagged: empty app_data re-encodes as a 1-byte 0x00
                    // flags byte, and bytes after the fixed fields are
                    // ignored when has_name is clear (the decoder is
                    // lenient there, so the re-encoding is the input
                    // minus that tail).
                    if (a.app_data.size == 0) {
                        ++g_known_lossy_appdata;
                    } else if (!ad.has_name && w < a.app_data.size) {
                        ++g_known_lossy_appdata;
                        INV(std::memcmp(o, a.app_data.data, w) == 0,
                            "app_data re-encode is not a prefix of the input (w=%zu in=%zu)",
                            w, a.app_data.size);
                    } else {
                        INV(w == a.app_data.size && std::memcmp(o, a.app_data.data, w) == 0,
                            "app_data round-trip (w=%zu in=%zu)", w, a.app_data.size);
                    }
                }
            }
            if (t == 4 && rndn(8) == 0) {
                ++g_cov[C_VERIFY];
                if (verify_advert(a)) g_mono.admit(a.pubkey, a.timestamp);
            }
            std::uint8_t o[200]; std::size_t w = 0;
            if (encode_advert(a, {o, sizeof o}, &w) == Status::Ok)
                INV(w == pl.size && std::memcmp(o, pl.data, w) == 0, "advert round-trip");
        }
    }
    if (all || t == 9) {
        TracePayload tp;
        if (decode_trace_payload(pl, tp) == Status::Ok) {
            ++g_cov[C_TRACE_OK];
            INV(within(tp.forward_path, base, n), "fwd path outside");
            std::uint8_t pk[32]; std::memset(pk, f.path_length_byte, 32);
            (void)trace_at_destination(f.path_length_byte, tp);
            (void)trace_match_next(f.path_length_byte, tp, pk);
            {
                // trace_role agrees with the §11.12 predicates it is built
                // from, and is Invalid for anything but a direct TRACE.
                const TraceRole role = trace_role(f, pk);
                const bool direct_trace =
                    f.payload_type == static_cast<std::uint8_t>(PayloadType::Trace) &&
                    is_direct(static_cast<RouteType>(f.route_type));
                if (!direct_trace) {
                    INV(role == TraceRole::Invalid, "trace_role on a non-direct-TRACE frame");
                } else if (trace_at_destination(f.path_length_byte, tp)) {
                    INV(role == TraceRole::Destination, "trace_role missed the destination");
                } else if (trace_match_next(f.path_length_byte, tp, pk)) {
                    INV(role == TraceRole::Relay, "trace_role missed a relay match");
                } else {
                    INV(role == TraceRole::NotForMe, "trace_role invented a match");
                }
            }
            for (unsigned k = 0; k < 256; k += 37) { (void)trace_match_next(static_cast<std::uint8_t>(k), tp, pk); (void)trace_at_destination(static_cast<std::uint8_t>(k), tp); }
            std::uint8_t* path = new std::uint8_t[kMaxPath];
            if (f.path.size) std::memcpy(path, f.path.data, f.path.size);
            std::uint8_t k = f.path_length_byte;
            if (trace_path_append(path, kMaxPath, k, -5) == Status::Ok) { ++g_cov[C_TRACE_APPEND_OK]; INV(k <= kMaxPath, "K>64"); }
            delete[] path;
            std::uint8_t o[200]; std::size_t w = 0;
            if (encode_trace_payload(tp, {o, sizeof o}, &w) == Status::Ok)
                INV(w == pl.size && std::memcmp(o, pl.data, w) == 0, "trace round-trip");
        }
    }
    if (all || t == 10) {
        MultipartHeader mh;
        if (decode_multipart(pl, mh) == Status::Ok) {
            ++g_cov[C_MULTI];
            INV(within(mh.inner_payload, base, n), "mp inner outside");
            Ack a; (void)decode_ack(mh.inner_payload, a);
        }
    }
    if (all || t == 11) {
        DiscoverReq rq; if (decode_discover_req(pl, rq) == Status::Ok) {
            ++g_cov[C_DREQ_OK];
            std::uint8_t o[16]; std::size_t w = 0;
            if (encode_discover_req(rq, {o, sizeof o}, &w) == Status::Ok)
            {   // Known lossy: flags bits 1..3 are documented-unused and dropped.
                if (w == pl.size && (o[0] != pl.data[0])) ++g_known_lossy_dreq;
                INV(w == pl.size && (o[0] & 0xF1) == (pl.data[0] & 0xF1) && std::memcmp(o + 1, pl.data + 1, w - 1) == 0,
                    "dreq round-trip in0=%02x out0=%02x", pl.data[0], o[0]);
            }
        }
        DiscoverResp rs; if (decode_discover_resp(pl, rs) == Status::Ok) { ++g_cov[C_DRESP_OK]; INV(within(rs.pubkey, base, n), "resp pk outside"); }
    }
    if (all || t == 3) {
        Ack a; AckDecoded ad;
        if (decode_ack(pl, a) == Status::Ok) { ++g_cov[C_ACK_OK]; (void)g_ackdedup.check_and_mark(a.crc); }
        if (decode_ack_lenient(pl, ad) == Status::Ok) ++g_cov[C_ACK_OK];
    }
    if (all) run_plaintext_decoders(pl);
}

// The §9 effect of a forward on the decoded frame: `before` is the input,
// `after` the forwarded bytes, `delta` +1 (append) or -1 (pop).
void check_forward_effect(const Frame& before, const Frame& after, int delta,
                          const std::uint8_t self_pk[32], int which) {
    const std::uint8_t hb = hop_count_from_path_byte(before.path_length_byte);
    const std::uint8_t ha = hop_count_from_path_byte(after.path_length_byte);
    const std::uint8_t sc = size_code_from_path_byte(before.path_length_byte);
    const std::size_t  hs = hash_size_for_code(sc);
    INV(size_code_from_path_byte(after.path_length_byte) == sc,
        "forward changed the hash-size code (which=%d)", which);   // §6.5: relays MUST NOT
    INV(static_cast<int>(ha) == static_cast<int>(hb) + delta, "hop %u -> %u (which=%d)",
        static_cast<unsigned>(hb), static_cast<unsigned>(ha), which);
    INV(same_bytes(after.payload, before.payload), "payload changed by forward (which=%d)", which);
    INV(after.route_type == before.route_type && after.payload_type == before.payload_type &&
        after.has_transport_codes == before.has_transport_codes &&
        after.transport_code_1 == before.transport_code_1 &&
        after.transport_code_2 == before.transport_code_2, "header/codes changed (which=%d)", which);
    if (delta < 0) {
        INV(after.path.size + hs == before.path.size &&
            same_bytes(after.path, const_byte_span{ before.path.data + hs, after.path.size }),
            "pop did not remove exactly the first hop");
    } else {
        INV(after.path.size == before.path.size + hs &&
            same_bytes(const_byte_span{ after.path.data, before.path.size }, before.path) &&
            std::memcmp(after.path.data + before.path.size, self_pk, hs) == 0,
            "append did not add exactly our hash");
    }
}

void run_mutators(const std::vector<std::uint8_t>& in, const Frame& f) {
    std::uint8_t pk[32]; std::memset(pk, 0x5C, 32);
    const bool trace = f.payload_type == static_cast<std::uint8_t>(PayloadType::Trace);
    // Direct and flood forward, also deliberately on TRACE and on the
    // "wrong" route type, to see how the raw-buffer API copes.
    for (int which = 0; which < 2; ++which) {
        const std::size_t slack = rndn(65);
        const std::size_t cap = in.size() + slack;
        std::uint8_t* buf = new std::uint8_t[cap];
        std::memcpy(buf, in.data(), in.size());
        std::size_t len = in.size();
        Status s = which == 0
            ? prepare_direct_forward({buf, cap}, &len)
            : prepare_flood_forward({buf, cap}, &len, pk);
        if (s == Status::Ok) {
            ++g_cov[which == 0 ? C_DIRECT_FWD_OK : C_FLOOD_FWD_OK];
            INV(len <= cap && len <= kMaxFrameSize, "len %zu cap %zu", len, cap);
            Frame g; Status ds = decode_frame({buf, len}, g);
            // TRACE's path-length byte is a cursor, which these
            // bit-packed forwarders do not understand, so they must
            // refuse it (reviewer r04 trace_direct / trace_flood); its
            // forward goes through prepare_trace_forward below.
            INV(!trace, "bit-packed forwarder accepted a TRACE (which=%d)", which);
            INV(ds == Status::Ok, "forwarded frame no longer decodes: %s (which=%d)", to_string(ds), which);
            if (ds == Status::Ok && !trace) check_forward_effect(f, g, which == 0 ? -1 : +1, pk, which);
        } else {
            ++g_cov[which == 0 ? C_DIRECT_FWD_ERR : C_FLOOD_FWD_ERR];
            INV(len == in.size(), "len changed on error");
            INV(std::memcmp(buf, in.data(), in.size()) == 0, "buffer changed on error (which=%d)", which);
        }
        delete[] buf;
    }
    if (trace) {
        // Half the time, be the node the forward path names next, so the
        // Relay branch is reached; otherwise keep the fixed key.
        std::uint8_t tpk[32]; std::memcpy(tpk, pk, 32);
        TracePayload tp;
        if (rndn(2) == 0 && decode_trace_payload(f.payload, tp) == Status::Ok &&
            !trace_at_destination(f.path_length_byte, tp)) {
            const std::size_t es  = trace_hash_size_for_code(tp.hash_size_code);
            const std::size_t off = static_cast<std::size_t>(f.path_length_byte) * es;
            if (es != 0 && off + es <= tp.forward_path.size) {
                std::memcpy(tpk, tp.forward_path.data + off, es);
            }
        }
        const TraceRole role = trace_role(f, tpk);
        const std::size_t cap = in.size() + rndn(4);
        std::uint8_t* buf = new std::uint8_t[cap];
        std::memcpy(buf, in.data(), in.size());
        std::size_t len = in.size();
        const std::int8_t snr = static_cast<std::int8_t>(rnd());
        const Status s = prepare_trace_forward({buf, cap}, &len, tpk, snr);
        if (s == Status::Ok) {
            ++g_cov[C_TRACE_FWD_OK];
            Frame g;
            INV(role == TraceRole::Relay, "TRACE forwarded by a node that is not the next hop");
            INV(len == in.size() + 1 && len <= cap && len <= kMaxFrameSize, "trace len %zu cap %zu", len, cap);
            INV(decode_frame({buf, len}, g) == Status::Ok, "forwarded TRACE no longer decodes");
            INV(g.path_length_byte == f.path_length_byte + 1 && g.path.size == f.path.size + 1 &&
                same_bytes(const_byte_span{ g.path.data, f.path.size }, f.path) &&
                g.path.data[f.path.size] == static_cast<std::uint8_t>(snr),
                "TRACE forward must append exactly one SNR byte (R1)");
            INV(same_bytes(g.payload, f.payload), "TRACE payload changed by forward (R1)");
            INV(g.route_type == f.route_type && g.has_transport_codes == f.has_transport_codes &&
                g.transport_code_1 == f.transport_code_1 && g.transport_code_2 == f.transport_code_2,
                "TRACE header/codes changed by forward");
        } else {
            INV(len == in.size(), "trace len changed on error");
            INV(std::memcmp(buf, in.data(), in.size()) == 0, "trace buffer changed on error");
            INV(role != TraceRole::NotForMe || s == Status::DropAsNotForMe,
                "NotForMe TRACE gave %s", to_string(s));
            INV(role != TraceRole::Relay || s == Status::PathTooLong || s == Status::BufferTooSmall,
                "Relay TRACE refused with %s", to_string(s));
        }
        delete[] buf;
    }
    // Path helpers on an exact 64-byte heap path buffer (bit-packed
    // path-length byte, so not for TRACE).
    if (!trace) {
        std::uint8_t* path = new std::uint8_t[kMaxPath];
        // The decoded byte, then an arbitrary one: the helpers take the
        // path-length byte from the caller and must bound the path by it
        // before touching the 64-byte buffer (reviewer r04 pop_overlong).
        const std::uint8_t plbs[2] = { f.path_length_byte, static_cast<std::uint8_t>(rnd()) };
        for (const std::uint8_t plb0 : plbs) {
            const std::size_t hs0 = hash_size_for_code(size_code_from_path_byte(plb0));
            const std::size_t bytes0 = static_cast<std::size_t>(hop_count_from_path_byte(plb0)) * hs0;
            std::memset(path, 0, kMaxPath);
            if (f.path.size) std::memcpy(path, f.path.data, f.path.size);
            std::uint8_t plb = plb0;
            (void)path_match_first(path, plb, pk);
            Status s = path_pop_first(path, plb);
            if (s == Status::Ok) {
                ++g_cov[C_POP_OK];
                INV(hop_count_from_path_byte(plb) + 1 == hop_count_from_path_byte(plb0) &&
                    size_code_from_path_byte(plb) == size_code_from_path_byte(plb0),
                    "pop: plb %02x -> %02x", static_cast<unsigned>(plb0), static_cast<unsigned>(plb));
                INV(bytes0 <= kMaxPath, "pop accepted a %zu-byte path", bytes0);
            } else {
                INV(plb == plb0, "pop changed plb on error");
            }
            plb = plb0;
            s = path_append(path, kMaxPath, plb, pk);
            if (s == Status::Ok) {
                ++g_cov[C_APPEND_OK];
                INV(static_cast<std::size_t>(hop_count_from_path_byte(plb)) * hs0 <= kMaxPath,
                    "append produced a path over 64 bytes");
                INV(hop_count_from_path_byte(plb) == hop_count_from_path_byte(plb0) + 1 &&
                    size_code_from_path_byte(plb) == size_code_from_path_byte(plb0),
                    "append: plb %02x -> %02x", static_cast<unsigned>(plb0), static_cast<unsigned>(plb));
                INV(std::memcmp(path + bytes0, pk, hs0) == 0, "append wrote the wrong bytes");
            } else {
                INV(plb == plb0, "append changed plb on error");
            }
        }
        delete[] path;
    }
}

// hex / base64 decoders on raw attacker bytes.  On error nothing may be
// written; an accepted input must re-encode to itself (base64 exactly,
// hex up to letter case since the encoder emits lowercase).
void run_text_codecs(const_byte_span span) {
    const std::uint8_t* in = span.data;
    const std::size_t   n  = span.size;
    {
        std::uint8_t o[256]; std::memset(o, 0xEE, sizeof o);
        std::size_t w = 99;
        if (hex_decode(span, {o, sizeof o}, &w) == Status::Ok) {
            ++g_cov[C_HEX_OK];
            std::uint8_t e[512]; std::size_t w2 = 0;
            INV(hex_encode({o, w}, {e, sizeof e}, &w2) == Status::Ok && w2 == n, "hex len");
            bool same = true;
            for (std::size_t i = 0; i < n && same; ++i) {
                const std::uint8_t c = in[i];
                const std::uint8_t lower = (c >= 'A' && c <= 'F') ? static_cast<std::uint8_t>(c + 32) : c;
                same = e[i] == lower;
            }
            INV(same, "hex re-encode differs beyond letter case");
        } else {
            INV(w == 0 && all_equal(o, sizeof o, 0xEE), "hex_decode wrote on error");
        }
    }
    {
        std::uint8_t o[256]; std::memset(o, 0xEE, sizeof o);
        std::size_t w = 99;
        if (base64_decode(span, {o, sizeof o}, &w) == Status::Ok) {
            ++g_cov[C_B64_OK];
            std::uint8_t e[512]; std::size_t w2 = 0;
            INV(base64_encode({o, w}, {e, sizeof e}, &w2) == Status::Ok, "b64 enc");
            INV(w2 == n && (n == 0 || std::memcmp(e, in, n) == 0),
                "base64 accepted a non-canonical spelling (n=%zu)", n);
        } else {
            INV(w == 0 && all_equal(o, sizeof o, 0xEE), "base64_decode wrote on error");
        }
    }
}

void one_input(const std::vector<std::uint8_t>& v, unsigned long ecdh_every, unsigned long iter) {
    // exact-size heap copy; nullptr for empty to exercise null-with-size-0
    const std::size_t n = v.size();
    std::uint8_t* in = n ? new std::uint8_t[n] : nullptr;
    if (n) std::memcpy(in, v.data(), n);
    const_byte_span span{in, n};

    run_text_codecs(span);

    Frame f;
    Status s = decode_frame(span, f);
    if (s != Status::Ok) {
        ++g_cov[C_DECODE_ERR];
        // decoders must still be safe on arbitrary bytes treated as payload
        Frame raw; raw.payload = span; raw.payload_type = n ? static_cast<std::uint8_t>(in[0] & 0x0F) : 0;
        if (n <= kMaxPacketPayload) run_payload_decoders(raw, in, n, true);
        delete[] in;
        return;
    }
    ++g_cov[C_DECODE_OK];
    if (f.payload_type == 9) ++g_cov[C_TRACE_FRAME];
    if (f.has_transport_codes) ++g_cov[C_TC_FRAME];
    INV(within(f.path, in, n) && within(f.payload, in, n), "frame spans outside input");
    INV(f.path.size <= kMaxPath && f.payload.size <= kMaxPacketPayload, "limits");
    INV((f.has_transport_codes ? 6u : 2u) + f.path.size + f.payload.size == n, "sizes don't add up");

    // decode_frame writes every field: decoding into a Frame full of
    // junk gives the same result as decoding into a fresh one.
    {
        Frame junk;
        junk.route_type = 0xEE; junk.payload_type = 0xEE; junk.payload_version = 0xEE;
        junk.has_transport_codes = !f.has_transport_codes;
        junk.transport_code_1 = 0xEEEE; junk.transport_code_2 = 0xEEEE;
        junk.path_length_byte = static_cast<std::uint8_t>(~f.path_length_byte);
        junk.path = const_byte_span{ fuzz_seeds::kAliceBobSecret, 3 };
        junk.payload = const_byte_span{ fuzz_seeds::kAliceBobSecret, 5 };
        INV(decode_frame(span, junk) == Status::Ok && same_frame(junk, f), "stale field after re-decode");
    }

    // encode round-trip: encode_frame refuses exactly what decode_frame
    // would not hand back, so every accepted frame must round-trip.
    {
        std::uint8_t o[300]; std::size_t w = 0;
        Status es = encode_frame(f, {o, sizeof o}, &w);
        INV(es == Status::Ok && w == n && std::memcmp(o, in, n) == 0, "encode_frame round-trip: %s", to_string(es));
        ++g_cov[C_ROUNDTRIP];
    }

    std::uint8_t h[8];
    INV(packet_hash(f, h) == Status::Ok, "packet_hash refused a decoded frame");
    (void)direct_route_role(f, fuzz_seeds::kRelayPubkey);
    std::uint8_t transport_keys[2 * kTransportKeySize];
    for (std::size_t i = 0; i < sizeof transport_keys; ++i) transport_keys[i] = static_cast<std::uint8_t>(i * 7u);
    (void)matches_any_transport_scope(f, transport_keys, 2);
    (void)should_forward_flood(f, true, h, g_dedup, g_ackdedup);   // before marking seen (§18 step 9 order)
    INV(!should_forward_flood(f, false, h, g_dedup, g_ackdedup), "flood forward with forwarding disallowed");
    (void)mark_seen(f, h, g_dedup, g_ackdedup);
    INV(already_seen(f, h, g_dedup, g_ackdedup), "frame not seen right after mark_seen");
    INV(!should_forward_flood(f, true, h, g_dedup, g_ackdedup), "re-flood of a packet just marked seen");
    (void)is_flood_trace_drop(f);

    run_payload_decoders(f, in, n, false);
    run_payload_decoders(f, in, n, true);
    run_mutators(v, f);

    if (ecdh_every && f.payload_type == 7 && iter % ecdh_every == 0) {
        std::uint8_t pt[256];
        ++g_cov[C_ECDH];
        (void)anon_enc_decrypt(fuzz_seeds::kBobSeed, f.payload, {pt, sizeof pt});
    }
    delete[] in;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 3 || argc > 4) {
        std::fprintf(stderr, "usage: %s <iterations> <rng_seed> [ecdh_every]\n", argv[0]);
        return 2;
    }
    const unsigned long iters = std::strtoul(argv[1], nullptr, 10);
    g_rng = std::strtoull(argv[2], nullptr, 10) | 1;
    const unsigned long ecdh_every = argc > 3 ? std::strtoul(argv[3], nullptr, 10) : 16;

    const auto seeds = load_seeds();
    if (seeds.empty()) { std::fprintf(stderr, "no seed frames\n"); return 2; }

    std::fprintf(stderr, "%zu seeds, %lu iterations, rng seed %s, ecdh every %lu\n",
                 seeds.size(), iters, argv[2], ecdh_every);
    // seeds verbatim first
    for (const auto& sd : seeds) one_input(sd, ecdh_every, 0);
    for (unsigned long it = 1; it <= iters; ++it) {
        std::vector<std::uint8_t> v;
        if (rndn(16) == 0) { v.resize(rndn(260)); for (auto& b : v) b = static_cast<std::uint8_t>(rnd()); }
        else { v = seeds[rndn(seeds.size())]; mutate(v, seeds); }
        one_input(v, ecdh_every, it);
        if (it % 500000 == 0) std::fprintf(stderr, "  %lu iterations, %lu invariant violations\n", it, g_invariant);
    }
    std::fprintf(stderr, "done: %lu iterations, %lu invariant violations\ncoverage counters:\n", iters, g_invariant);
    std::fprintf(stderr, "known-lossy (not counted as violations): app_data empty or with an ignored tail %lu, DISCOVER_REQ reserved flag bits %lu\n",
                 g_known_lossy_appdata, g_known_lossy_dreq);
    for (int i = 0; i < C_N; ++i) std::fprintf(stderr, "  %-32s %zu\n", kCovName[i], g_cov[i]);
    return g_invariant ? 1 : 0;
}
