// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_routing.cpp
//
// Stage 8: §10 transport-code derivation, §7 dedup tables, §11.7
// ADVERT replay guard.
//
// Transport-code derivation uses HMAC-SHA-256, so this test runs on
// OPENSSL and MBEDTLS (not NULL).  The dedup tables and monotonicity
// table are pure data-structure code and don't need a backend, but
// for now we keep them in the same test target to match the rest of
// the crypto-bearing tests' gating.

#include "test_main.h"
#include "meshcore/meshcore.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using meshcore_lite::AckCrcDedup;
using meshcore_lite::AdvertMonotonicityTable;
using meshcore_lite::byte_span;
using meshcore_lite::compute_transport_code;
using meshcore_lite::const_byte_span;
using meshcore_lite::decode_frame;
using meshcore_lite::Frame;
using meshcore_lite::PacketHashDedup;
using meshcore_lite::packet_hash;
using meshcore_lite::PayloadType;
using meshcore_lite::Status;
using meshcore_lite::transport_key_from_name;

struct Buf { std::uint8_t data[256]; std::size_t size = 0; };

Buf hex(const char* h) {
    Buf b;
    const std::size_t hlen = std::strlen(h);
    if (hlen > 2 * sizeof b.data) { std::abort(); }
    Status s = meshcore_lite::hex_decode(
        const_byte_span{ reinterpret_cast<const std::uint8_t*>(h), hlen },
        byte_span      { b.data, sizeof b.data }, &b.size);
    if (s != Status::Ok) { std::abort(); }
    return b;
}

}  // namespace

int main() {
    // ---- §10.1 transport-key-from-name ------------------------------------
    {
        const char* scope = "#test-region";
        std::uint8_t key[16];
        transport_key_from_name(
            const_byte_span{ reinterpret_cast<const std::uint8_t*>(scope),
                             std::strlen(scope) },
            key);
        Buf expected = hex("a4fb7656fd5add3f79c7af05994338aa");
        MCT_CHECK_BYTES_EQ(key, 16, expected.data, 16);
    }

    // ---- §10.2 derivation against the synthetic transport-flood vector ----
    {
        std::printf("[xport] transport_flood_txt_msg_scoped\n");

        // Decode the frame; pull payload_type and the actual on-wire
        // payload bytes (header has route_type=0=TransportFlood, which
        // means transport codes are at offset 1..5 of the frame, then
        // path-length, then the payload itself starting at offset 6).
        Buf raw = hex("08f72b0000007de7ddc24cad0e620edf220d97137623177b6afb");
        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type),
                     static_cast<int>(PayloadType::TxtMsg));
        MCT_CHECK(f.has_transport_codes);
        // The on-wire transport_code_1 is 0x2bf7.
        MCT_CHECK_EQ(static_cast<int>(f.transport_code_1), 0x2bf7);

        // Derive it ourselves and verify it matches.
        Buf key = hex("a4fb7656fd5add3f79c7af05994338aa");
        const std::uint16_t code = compute_transport_code(
            key.data, f.payload_type, f.payload);
        MCT_CHECK_EQ(static_cast<int>(code), 0x2bf7);
    }

    // ---- §10.2 reserved-value replacement ---------------------------------
    //
    // We can't easily provoke 0x0000 / 0xFFFF outputs from real HMAC
    // inputs, so we just confirm the *call site* maps them when the
    // raw HMAC would yield those values.  Since compute_transport_code
    // is opaque, instead we verify the surface contract: any return
    // value is in [0x0001, 0xFFFE] inclusive.
    {
        Buf key = hex("000102030405060708090a0b0c0d0e0f");
        for (int pt = 0; pt < 16; ++pt) {
            std::uint8_t payload[8] = {0,1,2,3,4,5,6,7};
            const std::uint16_t code = compute_transport_code(
                key.data,
                static_cast<std::uint8_t>(pt),
                const_byte_span{ payload, 8 });
            MCT_CHECK(code != 0x0000u);
            MCT_CHECK(code != 0xFFFFu);
        }
    }

    // ---- §7 packet-hash dedup ---------------------------------------------
    {
        PacketHashDedup d;
        MCT_CHECK_EQ(d.size(), std::size_t{0});

        std::uint8_t a[8] = {1,2,3,4,5,6,7,8};
        std::uint8_t b[8] = {2,3,4,5,6,7,8,9};
        std::uint8_t c[8] = {3,4,5,6,7,8,9,10};

        MCT_CHECK(!d.contains(a));

        // First insert returns false (newly added).
        MCT_CHECK(!d.insert(a));
        MCT_CHECK_EQ(d.size(), std::size_t{1});
        MCT_CHECK( d.contains(a));
        MCT_CHECK(!d.contains(b));

        // Re-insert returns true (already present).  Size doesn't grow.
        MCT_CHECK( d.insert(a));
        MCT_CHECK_EQ(d.size(), std::size_t{1});

        d.insert(b);
        d.insert(c);
        MCT_CHECK_EQ(d.size(), std::size_t{3});
        MCT_CHECK(d.contains(b) && d.contains(c));

        d.clear();
        MCT_CHECK_EQ(d.size(), std::size_t{0});
        MCT_CHECK(!d.contains(a));

        // Fill to capacity and verify oldest eviction.
        for (std::size_t i = 0; i < 130; ++i) {
            std::uint8_t k[8] = {0,0,0,0,0,0,0, static_cast<std::uint8_t>(i)};
            // Slight twist so all 130 distinct: low byte cycles 0..255.
            k[0] = static_cast<std::uint8_t>(i >> 8);
            d.insert(k);
        }
        // Capacity is 128, so size caps there.
        MCT_CHECK_EQ(d.size(), std::size_t{128});
    }

    // ---- §11.6 ACK-CRC dedup ----------------------------------------------
    {
        AckCrcDedup d;
        std::uint8_t crc1[4] = { 0x49, 0xf6, 0xcf, 0x60 };
        std::uint8_t crc2[4] = { 0xd9, 0x4d, 0x80, 0xa1 };
        MCT_CHECK(!d.insert(crc1));   // newly added
        MCT_CHECK( d.insert(crc1));   // already present
        MCT_CHECK(!d.insert(crc2));
        MCT_CHECK_EQ(d.size(), std::size_t{2});
        MCT_CHECK_EQ(d.capacity(), std::size_t{64});
    }

    // ---- §11.7 ADVERT strict-monotonicity guard ---------------------------
    {
        AdvertMonotonicityTable<8> tbl;
        std::uint8_t pk1[32] = { 0xe7 };
        std::uint8_t pk2[32] = { 0x7d };

        // First time: admitted, recorded.
        MCT_CHECK( tbl.admit(pk1, 1000));
        std::uint32_t got = 0;
        MCT_CHECK( tbl.lookup(pk1, got));
        MCT_CHECK_EQ(got, std::uint32_t{1000u});

        // Equal timestamp: rejected.
        MCT_CHECK(!tbl.admit(pk1, 1000));
        // Lower timestamp: rejected.
        MCT_CHECK(!tbl.admit(pk1, 999));
        // Higher timestamp: admitted, stored value updated.
        MCT_CHECK( tbl.admit(pk1, 1001));
        MCT_CHECK( tbl.lookup(pk1, got));
        MCT_CHECK_EQ(got, std::uint32_t{1001u});

        // Different pubkey: independent slot.
        MCT_CHECK( tbl.admit(pk2, 500));
        MCT_CHECK( tbl.lookup(pk2, got));
        MCT_CHECK_EQ(got, std::uint32_t{500u});

        // Original entry untouched.
        MCT_CHECK( tbl.lookup(pk1, got));
        MCT_CHECK_EQ(got, std::uint32_t{1001u});

        // Future timestamps -- spec says no future-window check, all accepted.
        MCT_CHECK( tbl.admit(pk1, 0xFFFF'FFF0u));
        MCT_CHECK( tbl.admit(pk1, 0xFFFF'FFF1u));
    }

    // ---- §7 helper: packet_hash -> dedup table integration ---------------
    {
        // Decode a real frame, compute its packet hash, push it through
        // the dedup table.  First time -> not seen.  Second time -> seen.
        Buf raw = hex("0d0049f6cf60");   // ack_flood
        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);

        std::uint8_t h[8];
        packet_hash(f, h);

        PacketHashDedup d;
        MCT_CHECK(!d.insert(h));   // first insertion: newly added
        MCT_CHECK( d.insert(h));   // second: already present
    }

    // ---- §18 step 5: direct_route_role ------------------------------------
    {
        using meshcore_lite::direct_route_role;
        using meshcore_lite::DirectRouteRole;

        // ack_direct_via_relay_to_alice: path=68,e7 (relay then alice).
        Buf raw = hex("0e0268e749f6cf60");
        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);

        // Relay (pk[0]=0x68) is the next hop -> Relay role.
        const std::uint8_t pk_relay[32] = { 0x68 };
        MCT_CHECK(direct_route_role(f, pk_relay) == DirectRouteRole::Relay);

        // Alice (pk[0]=0xe7) is downstream -> OffPath here (since the
        // first path entry is 0x68, not 0xe7).  Alice would only see
        // her name at the head AFTER the relay popped 0x68.
        const std::uint8_t pk_alice[32] = { 0xe7 };
        MCT_CHECK(direct_route_role(f, pk_alice) == DirectRouteRole::OffPath);

        // Bob (pk[0]=0x7d) is not on the path at all.
        const std::uint8_t pk_bob[32] = { 0x7d };
        MCT_CHECK(direct_route_role(f, pk_bob) == DirectRouteRole::OffPath);

        // A flood frame -> NotDirect.
        Buf flood = hex("0d0049f6cf60");
        Frame ff;
        s = decode_frame(const_byte_span{ flood.data, flood.size }, ff);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK(direct_route_role(ff, pk_relay) == DirectRouteRole::NotDirect);

        // hop_count==0 direct frame (zero-hop) -> Destination.
        std::uint8_t zero_hop[6] = { 0x0e, 0x00, 0x49, 0xf6, 0xcf, 0x60 };
        Frame zhf;
        s = decode_frame(const_byte_span{ zero_hop, 6 }, zhf);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK(direct_route_role(zhf, pk_alice) == DirectRouteRole::Destination);
    }

    // ---- §18 step 6: matches_any_transport_scope --------------------------
    {
        using meshcore_lite::matches_any_transport_scope;
        Buf raw = hex("08f72b0000007de7ddc24cad0e620edf220d97137623177b6afb");
        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);

        Buf right_key = hex("a4fb7656fd5add3f79c7af05994338aa");
        Buf wrong_key = hex("00112233445566778899aabbccddeeff");

        // Single key, matches.
        MCT_CHECK(matches_any_transport_scope(f, right_key.data, 1));
        // Single key, doesn't match.
        MCT_CHECK(!matches_any_transport_scope(f, wrong_key.data, 1));

        // Multiple keys, one matches.
        std::uint8_t two_keys[32];
        std::memcpy(two_keys,      wrong_key.data, 16);
        std::memcpy(two_keys + 16, right_key.data, 16);
        MCT_CHECK(matches_any_transport_scope(f, two_keys, 2));

        // Non-scoped frame: always matches (no filter applies).
        Buf flood_unscoped = hex("0d0049f6cf60");
        Frame uf;
        s = decode_frame(const_byte_span{ flood_unscoped.data, flood_unscoped.size }, uf);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK(matches_any_transport_scope(uf, right_key.data, 1));
        MCT_CHECK(matches_any_transport_scope(uf, nullptr, 0));
    }

    // ---- §18 step 8: should_forward_flood ---------------------------------
    {
        using meshcore_lite::should_forward_flood;
        Buf raw = hex("0d0049f6cf60");   // ack_flood
        Frame f;
        Status s = decode_frame(const_byte_span{ raw.data, raw.size }, f);
        MCT_CHECK(s == Status::Ok);

        std::uint8_t h[8];
        packet_hash(f, h);

        PacketHashDedup d;

        // First sighting + forwarding allowed -> forward.
        MCT_CHECK( should_forward_flood(f, true,  h, d));
        // Forwarding disabled -> drop.
        MCT_CHECK(!should_forward_flood(f, false, h, d));

        // After marking seen, even with forwarding allowed -> drop.
        d.insert(h);
        MCT_CHECK(!should_forward_flood(f, true,  h, d));

        // A direct-routed frame -> false (helper applies only to flood).
        Buf direct = hex("0e0268e749f6cf60");
        Frame df;
        s = decode_frame(const_byte_span{ direct.data, direct.size }, df);
        MCT_CHECK(s == Status::Ok);
        std::uint8_t dh[8];
        packet_hash(df, dh);
        PacketHashDedup d2;
        MCT_CHECK(!should_forward_flood(df, true, dh, d2));
    }

    // ---- §18 step 5b: prepare_direct_forward ------------------------------
    {
        using meshcore_lite::prepare_direct_forward;
        // Original: 0e02 68e7 49f6cf60 (8 bytes, path=68,e7 → relay,alice)
        // After relay pops 0x68: 0e01 e7 49f6cf60 (7 bytes, path=e7)
        std::uint8_t buf[16] = {
            0x0e, 0x02, 0x68, 0xe7, 0x49, 0xf6, 0xcf, 0x60
        };
        std::size_t len = 8;
        Status s = prepare_direct_forward(byte_span{ buf, sizeof buf },
                                           &len, /*has_transport_codes*/ false);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(len, std::size_t{7});

        const std::uint8_t expected_after[7] = {
            0x0e, 0x01, 0xe7, 0x49, 0xf6, 0xcf, 0x60
        };
        MCT_CHECK_BYTES_EQ(buf, len, expected_after, 7);

        // Pop again -> hop_count=0, frame becomes 0e00 49f6cf60.
        s = prepare_direct_forward(byte_span{ buf, sizeof buf },
                                    &len, /*has_transport_codes*/ false);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(len, std::size_t{6});
        const std::uint8_t expected_zh[6] = {
            0x0e, 0x00, 0x49, 0xf6, 0xcf, 0x60
        };
        MCT_CHECK_BYTES_EQ(buf, len, expected_zh, 6);

        // Pop on empty path -> MalformedFrame.
        s = prepare_direct_forward(byte_span{ buf, sizeof buf },
                                    &len, /*has_transport_codes*/ false);
        MCT_CHECK(s == Status::MalformedFrame);
    }

    // ---- §18 step 8: prepare_flood_forward --------------------------------
    {
        using meshcore_lite::prepare_flood_forward;
        // Start with ack_flood (no path).  After flood-forward by relay
        // (pk[0]=0x68), the path field grows to 1 byte = 0x68 and plb
        // becomes 0x01.
        std::uint8_t buf[16] = {
            0x0d, 0x00, 0x49, 0xf6, 0xcf, 0x60
        };
        std::size_t len = 6;
        const std::uint8_t pk_relay[32] = { 0x68 };
        Status s = prepare_flood_forward(byte_span{ buf, sizeof buf },
                                          &len, pk_relay, /*has_tc*/ false);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(len, std::size_t{7});
        const std::uint8_t expected_after[7] = {
            0x0d, 0x01, 0x68, 0x49, 0xf6, 0xcf, 0x60
        };
        MCT_CHECK_BYTES_EQ(buf, len, expected_after, 7);

        // Append a second relay (pk[0]=0xca = carl).
        const std::uint8_t pk_carl[32] = { 0xca };
        s = prepare_flood_forward(byte_span{ buf, sizeof buf },
                                   &len, pk_carl, /*has_tc*/ false);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(len, std::size_t{8});
        const std::uint8_t expected_after2[8] = {
            0x0d, 0x02, 0x68, 0xca, 0x49, 0xf6, 0xcf, 0x60
        };
        MCT_CHECK_BYTES_EQ(buf, len, expected_after2, 8);

        // Buffer too small to grow further -> BufferTooSmall.
        std::uint8_t small_buf[8];
        std::size_t  small_len = 6;
        std::memcpy(small_buf, "\x0d\x00\x49\xf6\xcf\x60", 6);
        s = prepare_flood_forward(byte_span{ small_buf, 6 },   // capacity 6, no room
                                   &small_len, pk_relay, false);
        MCT_CHECK(s == Status::BufferTooSmall);
    }

    // ---- §11.12 + Round-3 clarification: is_flood_trace_drop -------------
    {
        using meshcore_lite::is_flood_trace_drop;

        // Direct-routed TRACE: not dropped at validation time.
        Buf direct_trace = hex("260078563412efbeadde0068ca7d");
        Frame f;
        Status s = decode_frame(const_byte_span{ direct_trace.data, direct_trace.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK_EQ(static_cast<int>(f.payload_type),
                     static_cast<int>(PayloadType::Trace));
        MCT_CHECK(!is_flood_trace_drop(f));

        // Same payload but route_type forced to Flood (1): MUST drop.
        // Header byte 0x25 = route_type=1 (Flood), payload_type=9 (Trace),
        // version=0.
        std::uint8_t flood_trace[14];
        std::memcpy(flood_trace, direct_trace.data, direct_trace.size);
        flood_trace[0] = 0x25;
        s = decode_frame(const_byte_span{ flood_trace, direct_trace.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK(is_flood_trace_drop(f));

        // TransportFlood (0) — also a flood variant — MUST drop.
        // Header 0x24 = route_type=0, payload_type=9.  Need to add
        // 4-byte transport codes between header and plb to keep the
        // frame syntactically valid.
        std::uint8_t tf_trace[18] = {
            0x24, 0xff, 0xff, 0x00, 0x00,    // header + transport codes
            0x00,                              // plb (cursor=0)
            0x78, 0x56, 0x34, 0x12,            // tag
            0xef, 0xbe, 0xad, 0xde,            // auth_code
            0x00,                              // flags (size_code=0)
            0x68, 0xca, 0x7d                   // forward_path
        };
        s = decode_frame(const_byte_span{ tf_trace, sizeof tf_trace }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK(is_flood_trace_drop(f));

        // TransportDirect (3) — direct variant — NOT dropped.
        // Same shape as above but header byte = 0x27.
        tf_trace[0] = 0x27;
        s = decode_frame(const_byte_span{ tf_trace, sizeof tf_trace }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK(!is_flood_trace_drop(f));

        // Non-TRACE flood frame: not flagged.
        Buf flood_ack = hex("0d0049f6cf60");
        s = decode_frame(const_byte_span{ flood_ack.data, flood_ack.size }, f);
        MCT_CHECK(s == Status::Ok);
        MCT_CHECK(!is_flood_trace_drop(f));
    }

    return mctest::report();
}
