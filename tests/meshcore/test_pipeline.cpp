// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_pipeline.cpp
//
// §7 dedup rings, §11.7 ADVERT replay table, and the §18 forwarding
// helpers in pipeline.h: ring selection, ACK early delivery, direct
// route role, the flood-forwarding rules, the three in-place frame
// mutators, and the TRACE relay step.
//
// Purely structural: no hashing or encryption is called, so this runs
// under every backend including NULL.  Where a packet hash is needed as
// a dedup key, the value pinned in the JSON (`packet_hash_hex`) is used.
// test_routing.cpp covers the parts that need SHA-256 / HMAC.
//
// Every vector (frames, packet hashes, identities, TRACE SNRs and the
// TRACE in-flight / at-destination frames) comes from
// tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json through
// tests/meshcore/scripts/gen_pipeline_vectors_inc.py.  The remaining frames are
// hand-built micro-vectors; each says how it was derived.
//
// Every mutator call runs on an exact-size heap buffer, so a sanitizer
// build reports any read or write past the capacity the call was given.
// Every error case also checks that the buffer and the length are
// byte-for-byte unchanged.
//
// The cases of the review reproducers
// agent-safety/repro/r04_pipeline_mutators.cpp and r05_misc.cpp
// (control_forward) are ported here and marked "regression r04/r05".

#include "test_main.h"
#include "meshy/meshcore/meshcore.h"
#include "pipeline_vectors.inc"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using namespace meshy::meshcore;
namespace pv = pipeline_vectors;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

struct Buf { std::uint8_t data[300]; std::size_t size = 0; };

Buf hex(const char* h) {
    Buf b;
    const std::size_t hlen = std::strlen(h);
    if (hlen > 2 * sizeof b.data) { std::fprintf(stderr, "hex too long\n"); std::abort(); }
    const Status s = hex_decode(
        const_byte_span{ reinterpret_cast<const std::uint8_t*>(h), hlen },
        byte_span      { b.data, sizeof b.data }, &b.size);
    if (s != Status::Ok) { std::fprintf(stderr, "hex_decode fail: %s\n", h); std::abort(); }
    return b;
}

const pv::FrameVec& frame_vec(const char* label) {
    for (std::size_t i = 0; i < pv::kFrames_count; ++i) {
        if (std::strcmp(pv::kFrames[i].label, label) == 0) return pv::kFrames[i];
    }
    std::fprintf(stderr, "vector %s not in pipeline_vectors.inc\n", label);
    std::abort();
}

Buf raw(const char* label) { return hex(frame_vec(label).raw_frame_hex); }
Buf phash(const char* label) { return hex(frame_vec(label).packet_hash_hex); }

Buf pk_of(const char* name) {
    for (std::size_t i = 0; i < pv::kIdentities_count; ++i) {
        if (std::strcmp(pv::kIdentities[i].name, name) == 0) {
            return hex(pv::kIdentities[i].pubkey_hex);
        }
    }
    std::fprintf(stderr, "identity %s not in pipeline_vectors.inc\n", name);
    std::abort();
}

Frame decode_ok(const std::uint8_t* p, std::size_t n) {
    Frame f;
    const Status s = decode_frame(const_byte_span{ p, n }, f);
    if (s != Status::Ok) {
        std::fprintf(stderr, "decode_frame(%zu bytes) -> %s\n", n, to_string(s));
        std::abort();
    }
    return f;
}
Frame decode_ok(const Buf& b) { return decode_ok(b.data, b.size); }

// Byte builder for hand-made micro-vectors.
struct Bytes {
    std::uint8_t b[300] = {};
    std::size_t  n = 0;
    Bytes& u8(unsigned v) { b[n++] = static_cast<std::uint8_t>(v); return *this; }
    Bytes& rep(unsigned v, std::size_t count) {
        for (std::size_t i = 0; i < count; ++i) u8(v);
        return *this;
    }
    Bytes& put(const std::uint8_t* p, std::size_t count) {
        if (count > 0) std::memcpy(b + n, p, count);
        n += count;
        return *this;
    }
    Bytes& put(const Buf& x) { return put(x.data, x.size); }
};

// Exact-size heap buffer: a sanitizer build flags any access past `n`.
struct HeapBuf {
    std::uint8_t* p;
    std::size_t   n;
    explicit HeapBuf(std::size_t cap) : p(new std::uint8_t[cap == 0 ? 1 : cap]), n(cap) {
        std::memset(p, 0xA5, cap == 0 ? 1 : cap);
    }
    ~HeapBuf() { delete[] p; }
    HeapBuf(const HeapBuf&) = delete;
    HeapBuf& operator=(const HeapBuf&) = delete;
    byte_span span() const { return byte_span{ p, n }; }
};

// Reports which case failed: MCT_* print this file's line, which inside
// a helper is not enough to find the caller.
struct CaseScope {
    const char* what;
    int         failed_before;
    explicit CaseScope(const char* w) : what(w), failed_before(mctest::stats().failed) {}
    ~CaseScope() {
        if (mctest::stats().failed != failed_before) {
            std::fprintf(stderr, "    ^ in case: %s\n", what);
        }
    }
};

// Puts `fill` bytes of `frame` at the start of an exact-size heap buffer
// of `cap` bytes (the rest 0xA5), calls op(span, &len) with
// len = `claimed_len`, and checks the status is `want` and that neither
// the buffer nor the length changed.
template <typename Op>
void check_rejected(const char* what, const std::uint8_t* frame, std::size_t fill,
                    std::size_t claimed_len, std::size_t cap, Status want, Op op) {
    CaseScope cs(what);
    HeapBuf buf(cap);
    const std::size_t n = fill < cap ? fill : cap;
    if (n > 0) std::memcpy(buf.p, frame, n);
    Buf before;
    std::memcpy(before.data, buf.p, cap);
    std::size_t len = claimed_len;
    MCT_CHECK_STATUS(op(buf.span(), &len), want);
    MCT_CHECK_EQ(len, claimed_len);
    MCT_CHECK_BYTES_EQ(buf.p, cap, before.data, cap);
}
template <typename Op>
void check_rejected(const char* what, const Bytes& fr, Status want, Op op) {
    check_rejected(what, fr.b, fr.n, fr.n, 255, want, op);
}

// Runs op on `frame` in an exact-size heap buffer of `cap` bytes and
// checks Ok, the resulting bytes, and that the result decodes.
template <typename Op>
void check_ok(const char* what, const std::uint8_t* frame, std::size_t len, std::size_t cap,
              Op op, const std::uint8_t* want, std::size_t want_len) {
    CaseScope cs(what);
    HeapBuf buf(cap);
    std::memcpy(buf.p, frame, len);
    std::size_t l = len;
    MCT_CHECK_STATUS(op(buf.span(), &l), Status::Ok);
    MCT_CHECK_BYTES_EQ(buf.p, l, want, want_len);
    Frame g;
    MCT_CHECK_STATUS(decode_frame(const_byte_span{ buf.p, l }, g), Status::Ok);
}

// Null-pointer and length-argument checks shared by all three mutators.
template <typename Op>
void check_argument_errors(const char* name, const Bytes& good, Op op) {
    char what[96];

    // frame_len_io == nullptr.
    {
        std::snprintf(what, sizeof what, "%s: null frame_len_io", name);
        CaseScope cs(what);
        HeapBuf buf(good.n);
        std::memcpy(buf.p, good.b, good.n);
        MCT_CHECK_STATUS(op(buf.span(), nullptr), Status::InvalidArgument);
        MCT_CHECK_BYTES_EQ(buf.p, good.n, good.b, good.n);
    }
    // Null buffer, with and without a claimed size.
    {
        std::snprintf(what, sizeof what, "%s: null buffer", name);
        CaseScope cs(what);
        std::size_t len = good.n;
        MCT_CHECK_STATUS(op(byte_span{ nullptr, 0 }, &len), Status::InvalidArgument);
        MCT_CHECK_EQ(len, good.n);
        MCT_CHECK_STATUS(op(byte_span{ nullptr, 255 }, &len), Status::InvalidArgument);
        MCT_CHECK_EQ(len, good.n);
        // A null buffer is a caller error even when the claimed frame is
        // empty; it must not be reported as a short frame.
        std::size_t zero = 0;
        MCT_CHECK_STATUS(op(byte_span{ nullptr, 255 }, &zero), Status::InvalidArgument);
        MCT_CHECK_STATUS(op(byte_span{ nullptr, 0 },   &zero), Status::InvalidArgument);
        MCT_CHECK_EQ(zero, std::size_t{0});
    }
    // *frame_len_io > frame_buf.size: the frame claims one byte more than
    // the buffer holds.
    std::snprintf(what, sizeof what, "%s: len > buffer size", name);
    check_rejected(what, good.b, good.n, good.n + 1, good.n, Status::InvalidArgument, op);
    // *frame_len_io > 255 with a buffer that large.
    std::snprintf(what, sizeof what, "%s: len > 255", name);
    check_rejected(what, good.b, good.n, 256, 256, Status::InvalidArgument, op);
}

// Frames decode_frame rejects, each with the status it rejects it with.
// The mutators must return that same status and touch nothing.
template <typename Op>
void check_decode_errors(const char* name, Op op) {
    char what[96];
    // 1 byte: shorter than header + path-length byte.
    {
        const std::uint8_t one[1] = { pack_header(1, 2) };
        std::snprintf(what, sizeof what, "%s: 1-byte frame", name);
        check_rejected(what, one, 1, 1, 16, Status::BufferTooSmall, op);
    }
    // payload_version 1.
    {
        Bytes f; f.u8(pack_header(2, 2, 1)).u8(0x01).u8(0x68).rep(0x11, 4);
        std::snprintf(what, sizeof what, "%s: version 1", name);
        check_rejected(what, f, Status::UnsupportedVersion, op);
        Bytes g; g.u8(pack_header(1, 2, 1)).u8(0x00).rep(0x11, 4);
        check_rejected(what, g, Status::UnsupportedVersion, op);
    }
    // Reserved size code 3 on a non-TRACE frame.
    {
        Bytes f; f.u8(pack_header(2, 2)).u8(pack_path_length_byte(1, 3)).rep(0x68, 3).rep(0x11, 4);
        std::snprintf(what, sizeof what, "%s: size code 3", name);
        check_rejected(what, f, Status::ReservedSizeCode, op);
    }
    // regression r04 pop_overlong at frame level: 63 hops x 3 bytes = 189
    // claimed path bytes, in a frame that has room for all of them.
    {
        Bytes f; f.u8(pack_header(2, 2)).u8(pack_path_length_byte(63, 2)).rep(0x68, 200);
        std::snprintf(what, sizeof what, "%s: 63x3 path (r04 pop_overlong)", name);
        check_rejected(what, f, Status::PathTooLong, op);
        Bytes g; g.u8(pack_header(1, 2)).u8(pack_path_length_byte(63, 2)).rep(0x68, 200);
        check_rejected(what, g, Status::PathTooLong, op);
    }
    // Path claims more bytes than the frame has (r04 flood_underflow:
    // 62 hops claimed in a 10-byte frame).
    {
        Bytes f; f.u8(pack_header(1, 2)).u8(0x3E).rep(0x00, 8);
        std::snprintf(what, sizeof what, "%s: truncated path (r04 flood_underflow)", name);
        check_rejected(what, f, Status::MalformedFrame, op);
        Bytes g; g.u8(pack_header(2, 2)).u8(0x3E).rep(0x68, 8);
        check_rejected(what, g, Status::MalformedFrame, op);
    }
    // Transport-coded header with the frame ending inside the codes.
    {
        Bytes f; f.u8(pack_header(3, 2)).u8(0x34).u8(0x12);
        std::snprintf(what, sizeof what, "%s: truncated transport codes", name);
        check_rejected(what, f, Status::MalformedFrame, op);
    }
    // 185-byte payload.
    {
        Bytes f; f.u8(pack_header(2, 2)).u8(0x01).u8(0x68).rep(0x11, 185);
        std::snprintf(what, sizeof what, "%s: 185-byte payload", name);
        check_rejected(what, f, Status::PayloadTooLong, op);
        Bytes g; g.u8(pack_header(1, 2)).u8(0x00).rep(0x11, 185);
        check_rejected(what, g, Status::PayloadTooLong, op);
    }
    // TRACE whose cursor claims more SNR bytes than the frame has.
    {
        Bytes f; f.u8(pack_header(2, 9)).u8(10).rep(0x20, 3);
        std::snprintf(what, sizeof what, "%s: truncated TRACE SNR log", name);
        check_rejected(what, f, Status::MalformedFrame, op);
    }
}

// ---------------------------------------------------------------------------
// §7 ring eviction, for one instantiation.
// ---------------------------------------------------------------------------

template <typename Table, std::size_t KEY>
void ring_eviction(const char* name) {
    CaseScope cs(name);
    Table t;
    const std::size_t C = t.capacity();
    auto key = [](std::size_t i, std::uint8_t (&k)[KEY]) {
        std::memset(k, 0x5A, KEY);
        k[0] = static_cast<std::uint8_t>(i & 0xFFu);
        k[1] = static_cast<std::uint8_t>((i >> 8) & 0xFFu);
    };
    std::uint8_t k[KEY];

    MCT_CHECK_EQ(t.size(), std::size_t{0});
    key(0, k);
    MCT_CHECK(!t.contains(k));

    // Fill to exactly CAPACITY: every key is new, nothing is evicted.
    for (std::size_t i = 0; i < C; ++i) {
        key(i, k);
        MCT_CHECK(!t.check_and_mark(k));
    }
    MCT_CHECK_EQ(t.size(), C);
    std::size_t present = 0;
    for (std::size_t i = 0; i < C; ++i) { key(i, k); if (t.contains(k)) ++present; }
    MCT_CHECK_EQ(present, C);

    // A duplicate reports true and changes nothing; in particular it
    // does not move key 0 to the back (FIFO by insertion, not LRU).
    key(0, k);
    MCT_CHECK(t.check_and_mark(k));
    MCT_CHECK_EQ(t.size(), C);

    // CAPACITY + 2 distinct keys in total: the first two are gone, the
    // third and the last are still there.
    key(C, k);     MCT_CHECK(!t.check_and_mark(k));
    key(C + 1, k); MCT_CHECK(!t.check_and_mark(k));
    MCT_CHECK_EQ(t.size(), C);
    key(0, k);     MCT_CHECK(!t.contains(k));
    key(1, k);     MCT_CHECK(!t.contains(k));
    key(2, k);     MCT_CHECK( t.contains(k));
    key(C + 1, k); MCT_CHECK( t.contains(k));
    present = 0;
    for (std::size_t i = 0; i < C + 2; ++i) { key(i, k); if (t.contains(k)) ++present; }
    MCT_CHECK_EQ(present, C);

    // The evicted key is accepted as new again: the replay the header
    // comment describes.  Marking it evicts the next-oldest (key 2).
    key(0, k); MCT_CHECK(!t.check_and_mark(k));
    key(2, k); MCT_CHECK(!t.contains(k));
    key(3, k); MCT_CHECK( t.contains(k));

    t.clear();
    MCT_CHECK_EQ(t.size(), std::size_t{0});
    key(C + 1, k); MCT_CHECK(!t.contains(k));
}

}  // namespace

int main() {
    // ---- the generated tables are what we expect ----------------------
    MCT_CHECK_EQ(pv::kIdentities_count,    std::size_t{4});
    MCT_CHECK_EQ(pv::kFrames_count,        std::size_t{45});
    MCT_CHECK_EQ(pv::kTraceChains_count,   std::size_t{2});
    MCT_CHECK_EQ(pv::kDiscoverReqs_count,  std::size_t{2});
    MCT_CHECK_EQ(pv::kDiscoverResps_count, std::size_t{2});
    MCT_CHECK_EQ(pv::kMultiparts_count,    std::size_t{5});
    MCT_CHECK_EQ(pv::kTransport_count,     std::size_t{1});

    const Buf pk_alice = pk_of("alice");
    const Buf pk_bob   = pk_of("bob");
    const Buf pk_carl  = pk_of("carl");
    const Buf pk_relay = pk_of("relay");

    // ====================================================================
    // §7 dedup rings
    // ====================================================================
    ring_eviction<PacketHashDedup, kPacketHashKeySize>("PacketHashDedup eviction");
    ring_eviction<AckCrcDedup,     kAckCrcKeySize>    ("AckCrcDedup eviction");
    {
        PacketHashDedup p;
        AckCrcDedup     a;
        MCT_CHECK_EQ(p.capacity(), std::size_t{128});
        MCT_CHECK_EQ(a.capacity(), std::size_t{64});
    }

    // ====================================================================
    // §11.7 ADVERT strict monotonicity, and eviction-then-replay
    // ====================================================================
    {
        CaseScope cs("advert monotonicity basics");
        AdvertMonotonicityTable<8> tbl;
        std::uint8_t pk1[32] = { 0xe7 };
        std::uint8_t pk2[32] = { 0x7d };
        std::uint32_t got = 0;
        MCT_CHECK(!tbl.lookup(pk1, got));
        MCT_CHECK( tbl.admit(pk1, 1000));
        MCT_CHECK( tbl.lookup(pk1, got));
        MCT_CHECK_EQ(got, std::uint32_t{1000u});
        MCT_CHECK(!tbl.admit(pk1, 1000));       // equal: rejected
        MCT_CHECK(!tbl.admit(pk1, 999));        // older: rejected
        MCT_CHECK( tbl.lookup(pk1, got));
        MCT_CHECK_EQ(got, std::uint32_t{1000u});
        MCT_CHECK( tbl.admit(pk1, 1001));
        MCT_CHECK( tbl.admit(pk2, 500));        // independent entry
        MCT_CHECK( tbl.lookup(pk1, got));
        MCT_CHECK_EQ(got, std::uint32_t{1001u});
        MCT_CHECK( tbl.admit(pk1, 0xFFFFFFF0u)); // no future-window check (R3.Q3)
    }
    {
        // The documented attack: victim's v2 is admitted, the attacker
        // gets CAPACITY fresh identities admitted, and the victim's older
        // v1 is then accepted again.  With one identity fewer the victim
        // survives and the replay is still refused.
        constexpr std::size_t N = 8;
        std::uint8_t victim[32];
        std::memset(victim, 0xE7, sizeof victim);
        auto attacker = [](std::size_t i, std::uint8_t (&pk)[32]) {
            std::memset(pk, 0x00, sizeof pk);
            pk[0] = 0xA0;
            pk[31] = static_cast<std::uint8_t>(i);
        };
        std::uint8_t pk[32];
        std::uint32_t got = 0;

        {
            CaseScope cs("advert: CAPACITY-1 fresh identities do not evict");
            AdvertMonotonicityTable<N> tbl;
            MCT_CHECK( tbl.admit(victim, 100));
            MCT_CHECK( tbl.admit(victim, 200));
            MCT_CHECK(!tbl.admit(victim, 100));
            for (std::size_t i = 0; i < N - 1; ++i) { attacker(i, pk); MCT_CHECK(tbl.admit(pk, 1)); }
            MCT_CHECK( tbl.lookup(victim, got));
            MCT_CHECK_EQ(got, std::uint32_t{200u});
            MCT_CHECK(!tbl.admit(victim, 100));
        }
        {
            CaseScope cs("advert: CAPACITY fresh identities evict, replay admitted");
            AdvertMonotonicityTable<N> tbl;
            MCT_CHECK( tbl.admit(victim, 100));
            MCT_CHECK( tbl.admit(victim, 200));
            for (std::size_t i = 0; i < N; ++i) { attacker(i, pk); MCT_CHECK(tbl.admit(pk, 1)); }
            MCT_CHECK(!tbl.lookup(victim, got));
            MCT_CHECK( tbl.admit(victim, 100));      // rollback to the older advert
            MCT_CHECK( tbl.lookup(victim, got));
            MCT_CHECK_EQ(got, std::uint32_t{100u});
            MCT_CHECK_EQ(tbl.size(), N);
        }
        {
            // An update in place does not refresh the entry's position:
            // the victim re-advertising does not protect it (FIFO).
            CaseScope cs("advert: FIFO by first insertion");
            AdvertMonotonicityTable<N> tbl;
            MCT_CHECK(tbl.admit(victim, 100));
            for (std::size_t i = 0; i < N - 1; ++i) { attacker(i, pk); MCT_CHECK(tbl.admit(pk, 1)); }
            MCT_CHECK(tbl.admit(victim, 300));
            attacker(N, pk);
            MCT_CHECK(tbl.admit(pk, 1));
            MCT_CHECK(!tbl.lookup(victim, got));
        }
    }

    // ====================================================================
    // §7 ring selection: already_seen / mark_seen
    // ====================================================================
    {
        CaseScope cs("ring selection");
        const Buf ack = raw("ack_flood_4byte");
        const Buf ack_h = phash("ack_flood_4byte");
        const Buf crc = hex(frame_vec("ack_flood_4byte").ack_crc_hex);
        const Frame fa = decode_ok(ack);

        PacketHashDedup seen;
        AckCrcDedup     acks;
        MCT_CHECK(!already_seen(fa, ack_h.data, seen, acks));
        MCT_CHECK(!mark_seen(fa, ack_h.data, seen, acks));
        // Keyed by the CRC in the ACK ring; nothing in the packet ring.
        MCT_CHECK_EQ(acks.size(), std::size_t{1});
        MCT_CHECK_EQ(seen.size(), std::size_t{0});
        MCT_CHECK(acks.contains(crc.data));
        MCT_CHECK( already_seen(fa, ack_h.data, seen, acks));
        MCT_CHECK( mark_seen(fa, ack_h.data, seen, acks));
        MCT_CHECK_EQ(acks.size(), std::size_t{1});

        // An ACK frame never consults the packet ring: a ring holding its
        // packet hash does not make it "seen".
        PacketHashDedup seen2;
        AckCrcDedup     acks2;
        MCT_CHECK(!seen2.check_and_mark(ack_h.data));
        MCT_CHECK(!already_seen(fa, ack_h.data, seen2, acks2));
        // ...and its packet-hash argument is not even read.
        MCT_CHECK(!already_seen(fa, nullptr, seen2, acks2));

        // 5-byte form of the same ACK (ack_flood_4byte's frame with one byte,
        // 0x07, appended to the payload): the same key.
        Bytes five; five.put(ack).u8(0x07);
        const Frame f5 = decode_ok(five.b, five.n);
        MCT_CHECK(already_seen(f5, ack_h.data, seen, acks));
        // A different CRC (last CRC byte flipped): not seen.
        Bytes other; other.put(ack); other.b[other.n - 1] ^= 0x01u;
        const Frame fo = decode_ok(other.b, other.n);
        MCT_CHECK(!already_seen(fo, ack_h.data, seen, acks));

        // A non-ACK frame is keyed by its packet hash.
        const Buf txt = raw("txt_msg_flood_alice_to_bob_short");
        const Buf txt_h = phash("txt_msg_flood_alice_to_bob_short");
        const Frame ft = decode_ok(txt);
        MCT_CHECK(!already_seen(ft, txt_h.data, seen, acks));
        MCT_CHECK(!mark_seen(ft, txt_h.data, seen, acks));
        MCT_CHECK_EQ(seen.size(), std::size_t{1});
        MCT_CHECK_EQ(acks.size(), std::size_t{1});
        MCT_CHECK(seen.contains(txt_h.data));
        MCT_CHECK(already_seen(ft, txt_h.data, seen, acks));
        // A CRC ring holding the same leading bytes does not matter.
        AckCrcDedup acks3;
        MCT_CHECK(!acks3.check_and_mark(ft.payload.data));
        PacketHashDedup seen3;
        MCT_CHECK(!already_seen(ft, txt_h.data, seen3, acks3));

        // An ACK shorter than 4 bytes has no CRC: packet ring.  (ack_flood
        // with its last payload byte removed; arbitrary 8-byte key.)
        const Frame f3 = decode_ok(ack.data, ack.size - 1);
        const std::uint8_t k3[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        PacketHashDedup seen4;
        AckCrcDedup     acks4;
        MCT_CHECK(!mark_seen(f3, k3, seen4, acks4));
        MCT_CHECK_EQ(seen4.size(), std::size_t{1});
        MCT_CHECK_EQ(acks4.size(), std::size_t{0});

        // MULTIPART is keyed by its packet hash (its inner ACK is handled
        // through decode_multipart_ack by the caller).
        const Buf mp = raw("multipart_ack_remaining_2");
        const Buf mp_h = phash("multipart_ack_remaining_2");
        const Frame fm = decode_ok(mp);
        PacketHashDedup seen5;
        AckCrcDedup     acks5;
        MCT_CHECK(!mark_seen(fm, mp_h.data, seen5, acks5));
        MCT_CHECK_EQ(seen5.size(), std::size_t{1});
        MCT_CHECK_EQ(acks5.size(), std::size_t{0});

        // No packet hash for a packet-ring frame: "seen", nothing recorded.
        PacketHashDedup seen6;
        AckCrcDedup     acks6;
        MCT_CHECK(already_seen(ft, nullptr, seen6, acks6));
        MCT_CHECK(mark_seen(ft, nullptr, seen6, acks6));
        MCT_CHECK_EQ(seen6.size(), std::size_t{0});
        MCT_CHECK_EQ(acks6.size(), std::size_t{0});
    }

    // ====================================================================
    // §18 step 5, R1.E1, R3.Q1: is_direct_ack_early_delivery
    // ====================================================================
    {
        CaseScope cs("ACK early delivery");
        const Buf d = raw("ack_direct_via_relay_to_alice");
        const Frame fd = decode_ok(d);
        MCT_CHECK(is_direct_ack_early_delivery(fd));

        // Not gated by dedup: after the CRC is marked, still true.
        PacketHashDedup seen;
        AckCrcDedup     acks;
        const Buf dh = phash("ack_direct_via_relay_to_alice");
        MCT_CHECK(!mark_seen(fd, dh.data, seen, acks));
        MCT_CHECK(is_direct_ack_early_delivery(fd));
        // Nor by this node's position: relay is the head, alice is not.
        MCT_CHECK(direct_route_role(fd, pk_relay.data) == DirectRouteRole::Relay);
        MCT_CHECK(direct_route_role(fd, pk_alice.data) == DirectRouteRole::OffPath);

        // Flood ACK: no, with or without hops.  (With hops: the
        // direct vector's path and payload under a flood header, and the
        // same under a transport-flood header with codes 0x1234 / 0x0000.)
        MCT_CHECK(!is_direct_ack_early_delivery(decode_ok(raw("ack_flood_4byte"))));
        {
            Bytes fh; fh.u8(pack_header(1, 3)).put(d.data + 1, d.size - 1);
            MCT_CHECK(!is_direct_ack_early_delivery(decode_ok(fh.b, fh.n)));
            Bytes tfh; tfh.u8(pack_header(0, 3)).u8(0x34).u8(0x12).u8(0).u8(0).put(d.data + 1, d.size - 1);
            MCT_CHECK(!is_direct_ack_early_delivery(decode_ok(tfh.b, tfh.n)));
        }
        // Direct ACK with hop_count 0 (header and CRC of the vector, path
        // removed): no, it goes through dedup-gated dispatch.
        const Buf crc = hex(frame_vec("ack_direct_via_relay_to_alice").ack_crc_hex);
        Bytes z; z.u8(d.data[0]).u8(0x00).put(crc);
        MCT_CHECK(!is_direct_ack_early_delivery(decode_ok(z.b, z.n)));
        // Direct ACK, hop_count > 0, only 3 payload bytes: no.
        MCT_CHECK(!is_direct_ack_early_delivery(decode_ok(d.data, d.size - 1)));
        // 5-byte direct ACK: yes.
        Bytes five; five.put(d).u8(0x07);
        MCT_CHECK(is_direct_ack_early_delivery(decode_ok(five.b, five.n)));
        // Transport-direct ACK (codes 0x1234 / 0x0000 inserted): yes.
        Bytes td; td.u8(pack_header(3, 3)).u8(0x34).u8(0x12).u8(0).u8(0)
                    .put(d.data + 1, d.size - 1);
        MCT_CHECK(is_direct_ack_early_delivery(decode_ok(td.b, td.n)));
        // Direct non-ACK with a path: no.
        MCT_CHECK(!is_direct_ack_early_delivery(decode_ok(raw("txt_msg_direct_alice_to_bob_via_relay"))));
    }

    // ====================================================================
    // §18 steps 4-5: direct_route_role
    // ====================================================================
    {
        CaseScope cs("direct_route_role");
        const Buf d = raw("ack_direct_via_relay_to_alice");                 // path 68: the relay alone (§8.2)
        const Frame fd = decode_ok(d);                                      // views into d
        MCT_CHECK(direct_route_role(fd, pk_relay.data) == DirectRouteRole::Relay);
        MCT_CHECK(direct_route_role(fd, pk_alice.data) == DirectRouteRole::OffPath);
        MCT_CHECK(direct_route_role(fd, pk_bob.data)   == DirectRouteRole::OffPath);
        MCT_CHECK(direct_route_role(fd, nullptr)       == DirectRouteRole::OffPath);

        MCT_CHECK(direct_route_role(decode_ok(raw("ack_flood_4byte")), pk_relay.data)
                  == DirectRouteRole::NotDirect);
        // TRACE has its own helper.
        MCT_CHECK(direct_route_role(decode_ok(raw("trace_originator_3hop_1byte_hashes")),
                                    pk_relay.data) == DirectRouteRole::NotDirect);

        // 2-byte hashes (hand-built: direct TXT_MSG header, path = first two
        // bytes of relay's key then alice's, 4 payload bytes): the whole
        // 2-byte entry must match, not just its first byte.
        Bytes two; two.u8(pack_header(2, 2)).u8(pack_path_length_byte(2, 1))
                      .put(pk_relay.data, 2).put(pk_alice.data, 2).rep(0x11, 4);
        const Frame f2 = decode_ok(two.b, two.n);
        MCT_CHECK(direct_route_role(f2, pk_relay.data) == DirectRouteRole::Relay);
        std::uint8_t near[32] = {};
        near[0] = pk_relay.data[0];
        MCT_CHECK(direct_route_role(f2, near) == DirectRouteRole::OffPath);

        // regression r05 control_forward: direct DISCOVER_REQ, hop 1 with
        // self at the head: Drop, never Relay (§11.14, §18 step 4).
        {
            Bytes c; c.u8(pack_header(2, 0x0B)).u8(0x01).u8(pk_relay.data[0])
                      .u8(0x80).u8(0xFF).u8(1).u8(2).u8(3).u8(4);
            MCT_CHECK(direct_route_role(decode_ok(c.b, c.n), pk_relay.data)
                      == DirectRouteRole::Drop);
        }
        // The DISCOVER_REQ vectors (zero-hop direct): Destination.
        for (std::size_t i = 0; i < pv::kDiscoverReqs_count; ++i) {
            MCT_CHECK(direct_route_role(decode_ok(hex(pv::kDiscoverReqs[i].raw_frame_hex)),
                                        pk_relay.data) == DirectRouteRole::Destination);
        }
        // Every high-bit sub-type 8..15 is zero-hop only, at any hop count
        // and whoever is at the head; 0..7 are routed normally.
        for (unsigned st = 0; st < 16; ++st) {
            Bytes c; c.u8(pack_header(2, 0x0B)).u8(0x02).u8(pk_relay.data[0]).u8(0x33)
                      .u8(pack_control_first_byte(static_cast<std::uint8_t>(st), 0x5)).u8(0x00);
            const DirectRouteRole r = direct_route_role(decode_ok(c.b, c.n), pk_relay.data);
            if (st >= 8) MCT_CHECK(r == DirectRouteRole::Drop);
            else         MCT_CHECK(r == DirectRouteRole::Relay);
            Bytes z; z.u8(pack_header(3, 0x0B)).u8(0).u8(0).u8(0).u8(0).u8(0x00)
                      .u8(pack_control_first_byte(static_cast<std::uint8_t>(st), 0)).u8(0);
            MCT_CHECK(direct_route_role(decode_ok(z.b, z.n), pk_relay.data)
                      == DirectRouteRole::Destination);
        }
        // CONTROL with an empty payload: Drop with hops, Destination without.
        {
            Bytes c; c.u8(pack_header(2, 0x0B)).u8(0x01).u8(pk_relay.data[0]);
            MCT_CHECK(direct_route_role(decode_ok(c.b, c.n), pk_relay.data) == DirectRouteRole::Drop);
            Bytes z; z.u8(pack_header(2, 0x0B)).u8(0x00);
            MCT_CHECK(direct_route_role(decode_ok(z.b, z.n), pk_relay.data) == DirectRouteRole::Destination);
        }
        // RAW_CUSTOM is sent direct and relayed normally (§11.15).
        {
            Bytes c; c.u8(pack_header(2, 0x0F)).u8(0x01).u8(pk_relay.data[0]).rep(0x42, 3);
            MCT_CHECK(direct_route_role(decode_ok(c.b, c.n), pk_relay.data) == DirectRouteRole::Relay);
        }
    }

    // ====================================================================
    // §18 step 8: should_forward_flood, one rule at a time
    // ====================================================================
    {
        CaseScope cs("should_forward_flood");
        const std::uint8_t k[8] = { 0xC0, 0xFF, 0xEE, 0, 0, 0, 0, 1 };   // arbitrary key
        PacketHashDedup none;
        AckCrcDedup     no_acks;

        // A flood frame of `type` with `payload` and an empty path.
        auto flood_of = [](unsigned type, const std::uint8_t* p, std::size_t n) {
            Bytes b; b.u8(pack_header(1, static_cast<std::uint8_t>(type))).u8(0x00).put(p, n);
            return b;
        };
        const std::uint8_t body[6] = { 0x10, 0x22, 0x33, 0x44, 0x55, 0x66 };

        // Baseline: ack_flood_4byte with empty rings forwards; with forwarding
        // disabled it does not.
        const Buf ack = raw("ack_flood_4byte");
        const Frame fa = decode_ok(ack);
        const Buf ack_h = phash("ack_flood_4byte");
        MCT_CHECK( should_forward_flood(fa, true,  ack_h.data, none, no_acks));
        MCT_CHECK(!should_forward_flood(fa, false, ack_h.data, none, no_acks));

        // Not a flood route type.
        MCT_CHECK(!should_forward_flood(decode_ok(raw("ack_direct_via_relay_to_alice")), true,
                                        k, none, no_acks));
        // Transport flood is a flood route type.
        MCT_CHECK( should_forward_flood(decode_ok(raw("transport_flood_txt_msg_scoped")), true,
                                        k, none, no_acks));

        // Payload types: TRACE (R3.Q2) and RAW_CUSTOM (§11.15) never;
        // every other type with the same bytes does.
        for (unsigned t = 0; t < 16; ++t) {
            if (t == 0x0B || t == 0x03) continue;   // CONTROL / ACK have their own rules below
            const Bytes b = flood_of(t, body, sizeof body);
            const bool fwd = should_forward_flood(decode_ok(b.b, b.n), true, k, none, no_acks);
            if (t == 0x09 || t == 0x0F) MCT_CHECK(!fwd);
            else                        MCT_CHECK(fwd);
        }
        // The TRACE vector itself re-headed as flood (r04 trace_flood's
        // concern at decision level) and as transport flood.
        {
            Buf tr = raw("trace_originator_3hop_1byte_hashes");
            tr.data[0] = pack_header(1, 9);
            MCT_CHECK(!should_forward_flood(decode_ok(tr), true, k, none, no_acks));
            Bytes tf; tf.u8(pack_header(0, 9)).u8(0x34).u8(0x12).u8(0).u8(0).put(tr.data + 1, tr.size - 1);
            MCT_CHECK(!should_forward_flood(decode_ok(tf.b, tf.n), true, k, none, no_acks));
        }

        // CONTROL: high bit of the first payload byte set -> never; clear
        // -> forwarded; empty payload -> never.
        for (unsigned fb = 0; fb < 256; fb += 0x0F) {
            std::uint8_t p[6];
            std::memcpy(p, body, sizeof p);
            p[0] = static_cast<std::uint8_t>(fb);
            const Bytes b = flood_of(0x0B, p, sizeof p);
            const bool fwd = should_forward_flood(decode_ok(b.b, b.n), true, k, none, no_acks);
            if (fb & 0x80u) MCT_CHECK(!fwd);
            else            MCT_CHECK(fwd);
        }
        {
            // regression r05 control_forward: flood DISCOVER_REQ.
            const std::uint8_t dreq[6] = { 0x80, 0xFF, 1, 2, 3, 4 };
            const Bytes b = flood_of(0x0B, dreq, sizeof dreq);
            MCT_CHECK(!should_forward_flood(decode_ok(b.b, b.n), true, k, none, no_acks));
            const Bytes e = flood_of(0x0B, nullptr, 0);
            MCT_CHECK(!should_forward_flood(decode_ok(e.b, e.n), true, k, none, no_acks));
            // The DISCOVER vectors re-headed as flood.
            for (std::size_t i = 0; i < pv::kDiscoverResps_count; ++i) {
                Buf v = hex(pv::kDiscoverResps[i].raw_frame_hex);
                v.data[0] = pack_header(1, 0x0B);
                MCT_CHECK(!should_forward_flood(decode_ok(v), true, k, none, no_acks));
            }
        }

        // ACK length: 3 bytes never; 4 and 5 bytes yes.
        {
            const Bytes a3 = flood_of(0x03, body, 3);
            const Bytes a4 = flood_of(0x03, body, 4);
            const Bytes a5 = flood_of(0x03, body, 5);
            MCT_CHECK(!should_forward_flood(decode_ok(a3.b, a3.n), true, k, none, no_acks));
            MCT_CHECK( should_forward_flood(decode_ok(a4.b, a4.n), true, k, none, no_acks));
            MCT_CHECK( should_forward_flood(decode_ok(a5.b, a5.n), true, k, none, no_acks));
        }

        // Packet-hash ring: a seen non-ACK frame is not forwarded.
        {
            const Buf txt = raw("txt_msg_flood_alice_to_bob_short");
            const Buf h = phash("txt_msg_flood_alice_to_bob_short");
            const Frame ft = decode_ok(txt);
            PacketHashDedup seen;
            AckCrcDedup     acks;
            MCT_CHECK( should_forward_flood(ft, true, h.data, seen, acks));
            MCT_CHECK(!mark_seen(ft, h.data, seen, acks));
            MCT_CHECK(!should_forward_flood(ft, true, h.data, seen, acks));
            // No hash available: treated as seen.
            PacketHashDedup s2;
            MCT_CHECK(!should_forward_flood(ft, true, nullptr, s2, acks));
        }

        // ACK dedup by CRC (§7, R4.Q3): the 4-byte flood ACK is marked
        // seen; the 5-byte form with the same CRC is then not forwarded,
        // and an ACK with a different CRC is.  The packet hashes passed
        // are deliberately all the same, so only the CRC can decide.
        {
            PacketHashDedup seen;
            AckCrcDedup     acks;
            MCT_CHECK(!mark_seen(fa, k, seen, acks));
            MCT_CHECK(!should_forward_flood(fa, true, k, seen, acks));
            Bytes five; five.put(ack).u8(0x07);
            MCT_CHECK(!should_forward_flood(decode_ok(five.b, five.n), true, k, seen, acks));
            Bytes other; other.put(ack); other.b[2] ^= 0x80u;
            MCT_CHECK( should_forward_flood(decode_ok(other.b, other.n), true, k, seen, acks));
            Bytes other5; other5.put(other.b, other.n).u8(0x07);
            MCT_CHECK( should_forward_flood(decode_ok(other5.b, other5.n), true, k, seen, acks));
            MCT_CHECK_EQ(seen.size(), std::size_t{0});
        }

        // Path room (§8.1): (hop_count + 1) x hash_size <= 64 and
        // hop_count < 63.  Hand-built flood TXT_MSG frames with a path of
        // 0x11 bytes and a 4-byte payload.
        struct Room { unsigned hops; unsigned code; bool fwd; };
        const Room rooms[] = {
            { 62, 0, true  }, { 63, 0, false },          // 6-bit hop field
            { 31, 1, true  }, { 32, 1, false },          // 62+2 = 64 ok; 64+2 no
            { 20, 2, true  }, { 21, 2, false },          // 60+3 = 63 ok; 63+3 no
            {  0, 2, true  },
        };
        for (const Room& r : rooms) {
            const unsigned hs = hash_size_for_code(static_cast<std::uint8_t>(r.code));
            Bytes b; b.u8(pack_header(1, 2))
                      .u8(pack_path_length_byte(static_cast<std::uint8_t>(r.hops),
                                                static_cast<std::uint8_t>(r.code)))
                      .rep(0x11, r.hops * hs).rep(0x22, 4);
            MCT_CHECK(should_forward_flood(decode_ok(b.b, b.n), true, k, none, no_acks) == r.fwd);
        }
        // Reserved size code (only reachable with a hand-built Frame).
        {
            Frame f = fa;
            f.path_length_byte = pack_path_length_byte(0, 3);
            MCT_CHECK(!should_forward_flood(f, true, k, none, no_acks));
        }
    }

    // ====================================================================
    // prepare_direct_forward
    // ====================================================================
    {
        auto direct = [](byte_span b, std::size_t* l) { return prepare_direct_forward(b, l); };

        // The two direct vectors with a stated path: the relay pops its own
        // entry.  Expected bytes are assembled from the JSON ground truth
        // (header, hop_count - 1, path minus its first entry, payload).
        const char* labels[] = { "ack_direct_via_relay_to_alice",
                                 "txt_msg_direct_alice_to_bob_via_relay" };
        for (const char* label : labels) {
            const pv::FrameVec& v = frame_vec(label);
            const Buf r = hex(v.raw_frame_hex);
            const Buf path = hex(v.path_hex);
            MCT_CHECK(v.has_path_gt);
            MCT_CHECK_EQ(path.size, std::size_t{v.hop_count} * v.hash_size);
            const std::size_t pl_off = 2 + path.size;
            Bytes want; want.u8(r.data[0])
                            .u8(pack_path_length_byte(static_cast<std::uint8_t>(v.hop_count - 1u),
                                                      static_cast<std::uint8_t>(v.hash_size - 1u)))
                            .put(path.data + v.hash_size, path.size - v.hash_size)
                            .put(r.data + pl_off, r.size - pl_off);
            check_ok(label, r.data, r.size, r.size, direct, want.b, want.n);
        }

        // Pop all the way down, then once more.  The pack's direct path
        // holds the relay alone (§8.2, v1.2), so one pop empties it and the
        // frame is then the one its destination receives.
        {
            CaseScope cs("direct: pop to zero");
            const Buf r = raw("ack_direct_via_relay_to_alice");
            const Buf crc = hex(frame_vec("ack_direct_via_relay_to_alice").ack_crc_hex);
            MCT_CHECK_EQ(static_cast<int>(frame_vec("ack_direct_via_relay_to_alice").hop_count), 1);
            HeapBuf buf(r.size);
            std::memcpy(buf.p, r.data, r.size);
            std::size_t len = r.size;
            MCT_CHECK_STATUS(prepare_direct_forward(buf.span(), &len), Status::Ok);
            Bytes want; want.u8(r.data[0]).u8(0x00).put(crc);
            MCT_CHECK_BYTES_EQ(buf.p, len, want.b, want.n);
            // hop_count 0: at its destination, nothing to pop.
            check_rejected("direct: hop_count 0", buf.p, len, len, len,
                           Status::InvalidArgument, direct);
        }
        // regression r04 limits: one hop, no payload -> {hdr, 0x00}.
        {
            Bytes in; in.u8(pack_header(2, 2)).u8(0x01).u8(0x68);
            Bytes want; want.u8(pack_header(2, 2)).u8(0x00);
            check_ok("direct: 1 hop, empty payload (r04 limits)", in.b, in.n, in.n, direct, want.b, want.n);
        }
        // 2- and 3-byte hashes, and the 64-byte maximum path.
        for (unsigned code = 1; code <= 2; ++code) {
            const unsigned hs = code + 1;
            const unsigned hops = 64 / hs;
            Bytes in; in.u8(pack_header(2, 2))
                         .u8(pack_path_length_byte(static_cast<std::uint8_t>(hops),
                                                   static_cast<std::uint8_t>(code)));
            for (unsigned i = 0; i < hops * hs; ++i) in.u8(i);
            in.rep(0x77, 184);
            Bytes want; want.u8(pack_header(2, 2))
                           .u8(pack_path_length_byte(static_cast<std::uint8_t>(hops - 1),
                                                     static_cast<std::uint8_t>(code)));
            for (unsigned i = hs; i < hops * hs; ++i) want.u8(i);
            want.rep(0x77, 184);
            check_ok(code == 1 ? "direct: 2-byte hashes, 184-byte payload"
                               : "direct: 3-byte hashes, 184-byte payload",
                     in.b, in.n, in.n, direct, want.b, want.n);
        }
        // Transport-direct: route type from the header, codes untouched.
        // The vector's path is the relay alone, so none is left after it.
        {
            const Buf r = raw("ack_direct_via_relay_to_alice");
            Bytes in; in.u8(pack_header(3, 3)).u8(0x34).u8(0x12).u8(0x78).u8(0x56)
                         .put(r.data + 1, r.size - 1);
            Bytes want; want.u8(pack_header(3, 3)).u8(0x34).u8(0x12).u8(0x78).u8(0x56)
                           .u8(0x00).put(r.data + 3, r.size - 3);
            check_ok("direct: transport-direct", in.b, in.n, in.n, direct, want.b, want.n);
        }
        // RAW_CUSTOM and a low-sub-type CONTROL are relayed normally.
        {
            Bytes in; in.u8(pack_header(2, 0x0F)).u8(0x02).u8(0x68).u8(0xe7).rep(0x42, 3);
            Bytes want; want.u8(pack_header(2, 0x0F)).u8(0x01).u8(0xe7).rep(0x42, 3);
            check_ok("direct: RAW_CUSTOM", in.b, in.n, in.n, direct, want.b, want.n);
            Bytes c; c.u8(pack_header(2, 0x0B)).u8(0x01).u8(0x68).u8(0x7F).u8(0x01);
            Bytes cw; cw.u8(pack_header(2, 0x0B)).u8(0x00).u8(0x7F).u8(0x01);
            check_ok("direct: CONTROL sub_type 7", c.b, c.n, c.n, direct, cw.b, cw.n);
        }

        // Errors.
        {
            const Buf r = raw("ack_direct_via_relay_to_alice");
            Bytes good; good.put(r);
            check_argument_errors("direct", good, direct);
            check_decode_errors("direct", direct);

            // regression r04 direct_len_gt_buf: claims 40 bytes, buffer is 8.
            check_rejected("direct: len 40 > buffer 8 (r04 direct_len_gt_buf)",
                           r.data, r.size, 40, 8, Status::InvalidArgument, direct);

            // Flood frames (route type 1 and 0).
            check_rejected("direct: flood frame", raw("ack_flood_4byte").data, 6, 6, 6,
                           Status::InvalidArgument, direct);
            const Buf tf = raw("transport_flood_txt_msg_scoped");
            check_rejected("direct: transport-flood frame", tf.data, tf.size, tf.size, tf.size,
                           Status::InvalidArgument, direct);
            // A flood frame with hops (one entry, 0x68).
            Bytes fh; fh.u8(pack_header(1, 2)).u8(0x01).u8(0x68).rep(0x11, 4);
            check_rejected("direct: flood frame with a path", fh, Status::InvalidArgument, direct);

            // regression r04 trace_direct: a direct TRACE with K = 3 SNR
            // bytes would lose one; refused instead.
            Bytes tr; tr.u8(pack_header(2, 9)).u8(0x03).u8(0xF1).u8(0xF2).u8(0xF3)
                         .u8(0x78).u8(0x56).u8(0x34).u8(0x12).u8(0xEF).u8(0xBE).u8(0xAD).u8(0xDE)
                         .u8(0x00).u8(0x68).u8(0xCA).u8(0x7D).u8(0xE7);
            check_rejected("direct: TRACE (r04 trace_direct)", tr, Status::InvalidArgument, direct);
            const Buf to = raw("trace_inflight_after_1hop");
            check_rejected("direct: TRACE vector", to.data, to.size, to.size, to.size,
                           Status::InvalidArgument, direct);

            // Zero-hop-only CONTROL with a hop (r05 control_forward), and
            // an empty CONTROL with a hop.
            Bytes c; c.u8(pack_header(2, 0x0B)).u8(0x01).u8(0x68).u8(0x80).u8(0xFF).u8(1).u8(2).u8(3).u8(4);
            check_rejected("direct: DISCOVER_REQ with a hop (r05)", c, Status::InvalidArgument, direct);
            Bytes ce; ce.u8(pack_header(2, 0x0B)).u8(0x01).u8(0x68);
            check_rejected("direct: empty CONTROL with a hop", ce, Status::InvalidArgument, direct);
        }
    }

    // ====================================================================
    // prepare_flood_forward
    // ====================================================================
    {
        const Buf& self = pk_relay;
        auto flood = [&self](byte_span b, std::size_t* l) {
            return prepare_flood_forward(b, l, self.data);
        };

        // Every flood vector in the pack: the relay's hash_size-byte
        // prefix is appended after the existing path.  Expected bytes are
        // built from the frame layout (header, codes, path-length byte with
        // hop_count + 1, old path, relay prefix, payload).
        std::size_t flood_vectors = 0;
        for (std::size_t i = 0; i < pv::kFrames_count; ++i) {
            const pv::FrameVec& v = pv::kFrames[i];
            if (v.route_type > 1) continue;
            if (v.payload_type == 0x09 || v.payload_type == 0x0F) continue;
            ++flood_vectors;
            const Buf r = hex(v.raw_frame_hex);
            const Frame f = decode_ok(r);
            const std::size_t pre = v.route_type == 0 ? 5u : 1u;     // header + codes
            const std::uint8_t hops = hop_count_from_path_byte(f.path_length_byte);
            const std::uint8_t code = size_code_from_path_byte(f.path_length_byte);
            const std::size_t hs = hash_size_for_code(code);
            Bytes want; want.put(r.data, pre)
                           .u8(pack_path_length_byte(static_cast<std::uint8_t>(hops + 1u), code))
                           .put(f.path.data, f.path.size)
                           .put(self.data, hs)
                           .put(f.payload.data, f.payload.size);
            check_ok(v.label, r.data, r.size, r.size + hs, flood, want.b, want.n);
        }
        MCT_CHECK_EQ(flood_vectors, std::size_t{23});

        // Two relays in turn (relay then carl) on ack_flood_4byte.
        {
            CaseScope cs("flood: two hops");
            const Buf r = raw("ack_flood_4byte");
            const Buf crc = hex(frame_vec("ack_flood_4byte").ack_crc_hex);
            HeapBuf buf(r.size + 2);
            std::memcpy(buf.p, r.data, r.size);
            std::size_t len = r.size;
            MCT_CHECK_STATUS(prepare_flood_forward(buf.span(), &len, pk_relay.data), Status::Ok);
            MCT_CHECK_STATUS(prepare_flood_forward(buf.span(), &len, pk_carl.data), Status::Ok);
            Bytes want; want.u8(r.data[0]).u8(0x02).u8(pk_relay.data[0]).u8(pk_carl.data[0]).put(crc);
            MCT_CHECK_BYTES_EQ(buf.p, len, want.b, want.n);
            // Buffer full now: BufferTooSmall, untouched.
            check_rejected("flood: buffer full", buf.p, len, len, len, Status::BufferTooSmall, flood);
        }

        // regression r04 flood_tcflag: a valid FLOOD frame whose payload
        // byte at offset 5 is 0x3E.  The path-length byte comes from the
        // header's route type (offset 1), never from the payload.
        {
            Bytes in; in.u8(pack_header(1, 2)).u8(0x00).u8(0xAA).u8(0xBB).u8(0xCC).u8(0x3E).u8(0x01).u8(0x02);
            Bytes want; want.u8(pack_header(1, 2)).u8(0x01).u8(self.data[0])
                           .u8(0xAA).u8(0xBB).u8(0xCC).u8(0x3E).u8(0x01).u8(0x02);
            check_ok("flood: payload byte 0x3E (r04 flood_tcflag)", in.b, in.n, 255, flood, want.b, want.n);
        }

        // regression r04 flood_len_gt_buf.
        {
            Bytes in; in.u8(pack_header(1, 2)).u8(0x00).rep(0x11, 6);    // 8 bytes
            check_rejected("flood: len == size (r04 flood_len_gt_buf)", in.b, 8, 8, 8,
                           Status::BufferTooSmall, flood);
            check_rejected("flood: len 20 > size 8 (r04 flood_len_gt_buf)", in.b, 8, 20, 8,
                           Status::InvalidArgument, flood);
            // One byte of room is enough for a 1-byte hash.
            Bytes want; want.u8(pack_header(1, 2)).u8(0x01).u8(self.data[0]).rep(0x11, 6);
            check_ok("flood: exactly one byte of room", in.b, 8, 9, flood, want.b, want.n);
            // A 3-byte hash needs 3.
            Bytes in3; in3.u8(pack_header(1, 2)).u8(pack_path_length_byte(0, 2)).rep(0x11, 6);
            check_rejected("flood: 2 bytes of room for a 3-byte hash", in3.b, 8, 8, 10,
                           Status::BufferTooSmall, flood);
        }

        // regression r04 limits.
        {
            Bytes h63; h63.u8(pack_header(1, 2)).u8(pack_path_length_byte(63, 0)).rep(0x11, 63).rep(0x22, 10);
            check_rejected("flood: 63 hops x1 (r04 limits)", h63, Status::HopCountOverflow, flood);
            Bytes h21; h21.u8(pack_header(1, 2)).u8(pack_path_length_byte(21, 2)).rep(0x11, 63).rep(0x22, 10);
            check_rejected("flood: 21 hops x3 (r04 limits)", h21, Status::PathTooLong, flood);
            Bytes h32; h32.u8(pack_header(1, 2)).u8(pack_path_length_byte(32, 1)).rep(0x11, 64).rep(0x22, 10);
            check_rejected("flood: 32 hops x2", h32, Status::PathTooLong, flood);

            Bytes h31; h31.u8(pack_header(1, 2)).u8(pack_path_length_byte(31, 1)).rep(0x11, 62).rep(0x22, 10);
            Bytes w31; w31.u8(pack_header(1, 2)).u8(pack_path_length_byte(32, 1)).rep(0x11, 62)
                          .put(self.data, 2).rep(0x22, 10);
            check_ok("flood: 31 hops x2 -> 64-byte path (r04 limits)", h31.b, h31.n, 255, flood, w31.b, w31.n);

            // Largest legal result: transport flood, 62-byte path, 184-byte
            // payload = 252 bytes in, 254 out.
            Bytes big; big.u8(pack_header(0, 2)).u8(0x34).u8(0x12).u8(0).u8(0)
                          .u8(pack_path_length_byte(31, 1)).rep(0x11, 62).rep(0x22, 184);
            Bytes wbig; wbig.u8(pack_header(0, 2)).u8(0x34).u8(0x12).u8(0).u8(0)
                           .u8(pack_path_length_byte(32, 1)).rep(0x11, 62).put(self.data, 2).rep(0x22, 184);
            MCT_CHECK_EQ(big.n, std::size_t{252});
            check_ok("flood: 252 -> 254 bytes (r04 limits)", big.b, big.n, 254, flood, wbig.b, wbig.n);
        }

        // Errors.
        {
            const Buf r = raw("ack_flood_4byte");
            Bytes good; good.put(r);
            check_argument_errors("flood", good, flood);
            check_decode_errors("flood", flood);

            // Null self_pk.
            check_rejected("flood: null self_pk", good.b, good.n, good.n, 255,
                           Status::InvalidArgument,
                           [](byte_span b, std::size_t* l) { return prepare_flood_forward(b, l, nullptr); });

            // Direct frames.
            const Buf d = raw("ack_direct_via_relay_to_alice");
            check_rejected("flood: direct frame", d.data, d.size, d.size, 255, Status::InvalidArgument, flood);
            Bytes z; z.u8(pack_header(2, 3)).u8(0x00).put(d.data + 4, 4);
            check_rejected("flood: zero-hop direct frame", z, Status::InvalidArgument, flood);

            // regression r04 trace_flood: a direct TRACE with K = 64.
            Bytes t64; t64.u8(pack_header(2, 9)).u8(64).rep(0x10, 64)
                          .u8(0x78).u8(0x56).u8(0x34).u8(0x12).u8(0xEF).u8(0xBE).u8(0xAD).u8(0xDE)
                          .u8(0x00).u8(0x68);
            check_rejected("flood: direct TRACE K=64 (r04 trace_flood)", t64, Status::InvalidArgument, flood);
            // Flood and transport-flood TRACE (R3.Q2).
            Buf tr = raw("trace_originator_3hop_1byte_hashes");
            tr.data[0] = pack_header(1, 9);
            check_rejected("flood: flood TRACE", tr.data, tr.size, tr.size, 255, Status::InvalidArgument, flood);
            Bytes tft; tft.u8(pack_header(0, 9)).u8(0x34).u8(0x12).u8(0).u8(0).put(tr.data + 1, tr.size - 1);
            check_rejected("flood: transport-flood TRACE", tft, Status::InvalidArgument, flood);

            // RAW_CUSTOM (§11.15).
            Bytes rc; rc.u8(pack_header(1, 0x0F)).u8(0x00).rep(0x42, 5);
            check_rejected("flood: RAW_CUSTOM", rc, Status::InvalidArgument, flood);
            // Zero-hop-only and empty CONTROL (§11.14, r05 control_forward).
            Bytes c; c.u8(pack_header(1, 0x0B)).u8(0x00).u8(0x80).u8(0xFF).u8(1).u8(2).u8(3).u8(4);
            check_rejected("flood: flood DISCOVER_REQ (r05)", c, Status::InvalidArgument, flood);
            Bytes ce; ce.u8(pack_header(1, 0x0B)).u8(0x00);
            check_rejected("flood: empty CONTROL", ce, Status::InvalidArgument, flood);
            // ...but a low sub-type CONTROL floods.
            Bytes cl; cl.u8(pack_header(1, 0x0B)).u8(0x00).u8(0x70).u8(0x01);
            Bytes clw; clw.u8(pack_header(1, 0x0B)).u8(0x01).u8(self.data[0]).u8(0x70).u8(0x01);
            check_ok("flood: CONTROL sub_type 7", cl.b, cl.n, 255, flood, clw.b, clw.n);
            // ACK shorter than 4 bytes.
            check_rejected("flood: 3-byte ACK", r.data, r.size - 1, r.size - 1, 255,
                           Status::InvalidArgument, flood);
        }
    }

    // ====================================================================
    // §11.12, §18 step 3: trace_role / prepare_trace_forward
    // ====================================================================
    {
        // Both chains: role of each identity before each hop.
        for (std::size_t c = 0; c < pv::kTraceChains_count; ++c) {
            const pv::TraceChain& ch = pv::kTraceChains[c];
            CaseScope cs(ch.origin_label);
            const Buf origin = hex(ch.origin_raw_frame_hex);
            const Frame fo = decode_ok(origin);

            // The originator frame states what the chain says.
            TracePayload tp;
            MCT_CHECK_STATUS(decode_trace_payload(fo.payload, tp), Status::Ok);
            MCT_CHECK_EQ(tp.tag, ch.tag);
            MCT_CHECK_EQ(tp.auth_code, ch.auth_code);
            MCT_CHECK_EQ(unsigned{tp.flags}, ch.flags);
            MCT_CHECK_EQ(unsigned{tp.hash_size_bytes}, ch.hash_size_bytes);
            const Buf fp = hex(ch.forward_path_hex);
            MCT_CHECK_BYTES_EQ(tp.forward_path.data, tp.forward_path.size, fp.data, fp.size);
            MCT_CHECK_EQ(fo.path_length_byte, std::uint8_t{0});
            MCT_CHECK_EQ(ch.hop_count * ch.hash_size_bytes, fp.size);

            // Each hop identity in turn: Relay for the one at the cursor,
            // NotForMe for every other fixture identity.  SNRs: the pack's
            // when stated (chain 0), else a spread of int8 values.
            const std::int8_t fallback_snr[] = { -40, 0, 127, -128 };
            HeapBuf buf(origin.size + ch.hop_count);
            std::memcpy(buf.p, origin.data, origin.size);
            std::size_t len = origin.size;
            std::size_t checkpoints_seen = 0;
            Buf snr_log;
            for (std::size_t hop = 0; hop < ch.hop_count; ++hop) {
                const Frame f = decode_ok(buf.p, len);
                const Buf me = hex(ch.hops[hop].pubkey_hex);
                MCT_CHECK(trace_role(f, me.data) == TraceRole::Relay);
                for (std::size_t i = 0; i < pv::kIdentities_count; ++i) {
                    if (std::strcmp(pv::kIdentities[i].name, ch.hops[hop].identity) == 0) continue;
                    const Buf other = hex(pv::kIdentities[i].pubkey_hex);
                    MCT_CHECK(trace_role(f, other.data) == TraceRole::NotForMe);
                    // NotForMe: DropAsNotForMe, nothing written.
                    check_rejected("trace: another identity", buf.p, len, len, buf.n,
                                   Status::DropAsNotForMe,
                                   [&other](byte_span b, std::size_t* l) {
                                       return prepare_trace_forward(b, l, other.data, 9);
                                   });
                }
                // Only the first byte of a multi-byte entry matching is not enough.
                if (ch.hash_size_bytes > 1) {
                    std::uint8_t near[32] = {};
                    near[0] = me.data[0];
                    MCT_CHECK(trace_role(f, near) == TraceRole::NotForMe);
                }
                MCT_CHECK(trace_role(f, nullptr) == TraceRole::NotForMe);

                const std::int8_t snr = hop < ch.snr_count
                    ? static_cast<std::int8_t>(ch.snr_x4[hop])
                    : fallback_snr[hop % 4];
                snr_log.data[snr_log.size++] = static_cast<std::uint8_t>(snr);

                MCT_CHECK_STATUS(prepare_trace_forward(buf.span(), &len, me.data, snr), Status::Ok);

                // Structure after the hop: cursor, SNR log, unchanged payload.
                const Frame g = decode_ok(buf.p, len);
                MCT_CHECK_EQ(len, origin.size + hop + 1);
                MCT_CHECK_EQ(std::size_t{g.path_length_byte}, hop + 1);
                MCT_CHECK_BYTES_EQ(g.path.data, g.path.size, snr_log.data, snr_log.size);
                MCT_CHECK_BYTES_EQ(g.payload.data, g.payload.size, fo.payload.data, fo.payload.size);
                MCT_CHECK_EQ(buf.p[0], origin.data[0]);

                // Byte-for-byte against every pack frame of this trace
                // after the same number of hops.
                for (std::size_t k = 0; k < ch.checkpoint_count; ++k) {
                    const pv::TraceCheckpoint& cp = ch.checkpoints[k];
                    if (cp.hops != hop + 1) continue;
                    ++checkpoints_seen;
                    const Buf want = hex(cp.raw_frame_hex);
                    {
                        CaseScope cs2(cp.label);
                        MCT_CHECK_BYTES_EQ(buf.p, len, want.data, want.size);
                        if (cp.at_destination == 1) {
                            MCT_CHECK(trace_role(g, pk_alice.data) == TraceRole::Destination);
                        }
                    }
                }
            }
            MCT_CHECK_EQ(checkpoints_seen, ch.checkpoint_count);

            // After the last hop: Destination for everyone, and a further
            // prepare_trace_forward is refused without touching anything.
            const Frame end = decode_ok(buf.p, len);
            for (std::size_t i = 0; i < pv::kIdentities_count; ++i) {
                const Buf who = hex(pv::kIdentities[i].pubkey_hex);
                MCT_CHECK(trace_role(end, who.data) == TraceRole::Destination);
            }
            MCT_CHECK(trace_role(end, nullptr) == TraceRole::Destination);
            const Buf last = hex(ch.hops[ch.hop_count - 1].pubkey_hex);
            check_rejected("trace: at destination", buf.p, len, len, len + 1,
                           Status::InvalidArgument,
                           [&last](byte_span b, std::size_t* l) {
                               return prepare_trace_forward(b, l, last.data, 1);
                           });
        }
        // The 1-byte chain must have both pack checkpoints.
        MCT_CHECK_EQ(pv::kTraceChains[0].checkpoint_count, std::size_t{2});
        MCT_CHECK_EQ(pv::kTraceChains[0].snr_count, pv::kTraceChains[0].hop_count);

        // trace_role: Invalid cases.
        {
            CaseScope cs("trace_role Invalid");
            const Buf o = raw("trace_originator_3hop_1byte_hashes");
            const Frame fo = decode_ok(o);
            // Flood and transport-flood TRACE.
            Buf fl = o; fl.data[0] = pack_header(1, 9);
            MCT_CHECK(trace_role(decode_ok(fl), pk_relay.data) == TraceRole::Invalid);
            Bytes tf; tf.u8(pack_header(0, 9)).u8(0x34).u8(0x12).u8(0).u8(0).put(o.data + 1, o.size - 1);
            MCT_CHECK(trace_role(decode_ok(tf.b, tf.n), pk_relay.data) == TraceRole::Invalid);
            // Transport-direct TRACE is valid.
            Bytes td; td.u8(pack_header(3, 9)).u8(0x34).u8(0x12).u8(0).u8(0).put(o.data + 1, o.size - 1);
            MCT_CHECK(trace_role(decode_ok(td.b, td.n), pk_relay.data) == TraceRole::Relay);
            // Not TRACE.
            MCT_CHECK(trace_role(decode_ok(raw("ack_direct_via_relay_to_alice")), pk_relay.data)
                      == TraceRole::Invalid);
            // Payloads decode_trace_payload refuses: 8 bytes; size code 3;
            // a ragged 2-byte-entry forward path (3 bytes).
            Bytes p8; p8.put(o.data, 2).put(fo.payload.data, 8);
            MCT_CHECK(trace_role(decode_ok(p8.b, p8.n), pk_relay.data) == TraceRole::Invalid);
            Bytes c3; c3.put(o); c3.b[2 + 8] = 0x03;
            MCT_CHECK(trace_role(decode_ok(c3.b, c3.n), pk_relay.data) == TraceRole::Invalid);
            Bytes rg; rg.put(o); rg.b[2 + 8] = 0x01;
            MCT_CHECK(trace_role(decode_ok(rg.b, rg.n), pk_relay.data) == TraceRole::Invalid);
            // Hand-built Frame whose path disagrees with the cursor.
            Frame bad = fo;
            bad.path_length_byte = 1;
            MCT_CHECK(trace_role(bad, pk_relay.data) == TraceRole::Invalid);
            // An empty forward path is complete at once.
            MCT_CHECK(trace_role(decode_ok(o.data, 2 + 9), pk_relay.data) == TraceRole::Destination);
        }

        auto trace_relay = [&pk_relay](byte_span b, std::size_t* l) {
            return prepare_trace_forward(b, l, pk_relay.data, 32);
        };
        // regression r04 trace_append_inframe: forwarding in the frame
        // buffer keeps the tag (the first payload byte) intact; the SNR
        // goes before the payload.
        {
            CaseScope cs("trace: tag preserved (r04 trace_append_inframe)");
            Bytes in; in.u8(pack_header(2, 9)).u8(0x00)
                         .u8(0x78).u8(0x56).u8(0x34).u8(0x12).u8(0xEF).u8(0xBE).u8(0xAD).u8(0xDE)
                         .u8(0x00).u8(pk_relay.data[0]).u8(0xCA);
            HeapBuf buf(64);
            std::memcpy(buf.p, in.b, in.n);
            std::size_t len = in.n;
            MCT_CHECK_STATUS(prepare_trace_forward(buf.span(), &len, pk_relay.data, -20), Status::Ok);
            const Frame g = decode_ok(buf.p, len);
            TracePayload tp;
            MCT_CHECK_STATUS(decode_trace_payload(g.payload, tp), Status::Ok);
            MCT_CHECK_EQ(tp.tag, std::uint32_t{0x12345678u});
            MCT_CHECK_EQ(g.payload.size, in.n - 2);
            MCT_CHECK_EQ(g.path.size, std::size_t{1});
            MCT_CHECK_EQ(g.path.data[0], std::uint8_t{0xEC});   // -20
        }
        // Transport-direct TRACE: cursor at offset 5, codes untouched.
        {
            const Buf o = raw("trace_originator_3hop_1byte_hashes");
            const Buf inflight = raw("trace_inflight_after_1hop");
            Bytes in; in.u8(pack_header(3, 9)).u8(0x34).u8(0x12).u8(0x78).u8(0x56).put(o.data + 1, o.size - 1);
            Bytes want; want.u8(pack_header(3, 9)).u8(0x34).u8(0x12).u8(0x78).u8(0x56)
                           .put(inflight.data + 1, inflight.size - 1);
            check_ok("trace: transport-direct", in.b, in.n, in.n + 1, trace_relay, want.b, want.n);
        }
        // Largest TRACE growth: K = 63 SNR bytes, 184-byte payload whose
        // forward path has relay's byte at entry 63: 1+1+63+184 = 249 -> 250.
        {
            Bytes in; in.u8(pack_header(2, 9)).u8(63).rep(0x10, 63)
                         .u8(1).u8(2).u8(3).u8(4).u8(5).u8(6).u8(7).u8(8).u8(0x00)
                         .rep(0x99, 63).u8(pk_relay.data[0]).rep(0x99, 175 - 64);
            MCT_CHECK_EQ(in.n, std::size_t{1 + 1 + 63 + 184});
            Bytes want; want.u8(pack_header(2, 9)).u8(64).rep(0x10, 63).u8(32).put(in.b + 65, 184);
            check_ok("trace: K 63 -> 64", in.b, in.n, in.n + 1, trace_relay, want.b, want.n);
        }

        // Errors.
        {
            const Buf o = raw("trace_originator_3hop_1byte_hashes");
            Bytes good; good.put(o);
            check_argument_errors("trace", good, trace_relay);
            check_decode_errors("trace", trace_relay);

            check_rejected("trace: null self_pk", o.data, o.size, o.size, 255, Status::InvalidArgument,
                           [](byte_span b, std::size_t* l) { return prepare_trace_forward(b, l, nullptr, 0); });
            // No room for the one extra byte.
            check_rejected("trace: buffer full", o.data, o.size, o.size, o.size,
                           Status::BufferTooSmall, trace_relay);
            // Not the next hop.
            check_rejected("trace: not for me", o.data, o.size, o.size, 255, Status::DropAsNotForMe,
                           [&pk_carl](byte_span b, std::size_t* l) {
                               return prepare_trace_forward(b, l, pk_carl.data, 0);
                           });
            // Destination.
            const Buf dst = raw("trace_at_destination_3hops_complete");
            check_rejected("trace: at destination", dst.data, dst.size, dst.size, 255,
                           Status::InvalidArgument, trace_relay);
            // Non-TRACE, flood TRACE, invalid TRACE payload.
            const Buf a = raw("ack_direct_via_relay_to_alice");
            check_rejected("trace: not TRACE", a.data, a.size, a.size, 255, Status::InvalidArgument, trace_relay);
            Buf fl = o; fl.data[0] = pack_header(1, 9);
            check_rejected("trace: flood TRACE", fl.data, fl.size, fl.size, 255, Status::InvalidArgument, trace_relay);
            check_rejected("trace: 8-byte payload", o.data, 2 + 8, 2 + 8, 255, Status::InvalidArgument, trace_relay);
            // K = 64: the SNR log is full (§6.5), relay still matches entry 64.
            Bytes k64; k64.u8(pack_header(2, 9)).u8(64).rep(0x10, 64)
                          .u8(1).u8(2).u8(3).u8(4).u8(5).u8(6).u8(7).u8(8).u8(0x00)
                          .rep(0x99, 64).u8(pk_relay.data[0]);
            MCT_CHECK(trace_role(decode_ok(k64.b, k64.n), pk_relay.data) == TraceRole::Relay);
            check_rejected("trace: K = 64", k64, Status::PathTooLong, trace_relay);
        }
    }

    // ====================================================================
    // §18 step 1, R3.Q2: is_flood_trace_drop
    // ====================================================================
    {
        CaseScope cs("is_flood_trace_drop");
        const Buf o = raw("trace_originator_3hop_1byte_hashes");
        MCT_CHECK(!is_flood_trace_drop(decode_ok(o)));
        Buf fl = o; fl.data[0] = pack_header(1, 9);
        MCT_CHECK(is_flood_trace_drop(decode_ok(fl)));
        // Transport flood / transport direct, with transport code 0x1234
        // (not one of the §6.3 reserved values 0x0000 / 0xFFFF).
        Bytes tf; tf.u8(pack_header(0, 9)).u8(0x34).u8(0x12).u8(0).u8(0).put(o.data + 1, o.size - 1);
        MCT_CHECK(is_flood_trace_drop(decode_ok(tf.b, tf.n)));
        tf.b[0] = pack_header(3, 9);
        MCT_CHECK(!is_flood_trace_drop(decode_ok(tf.b, tf.n)));
        MCT_CHECK(!is_flood_trace_drop(decode_ok(raw("ack_flood_4byte"))));
    }

    return mctest::report();
}
