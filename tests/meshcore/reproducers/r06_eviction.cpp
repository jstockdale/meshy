// SPDX-License-Identifier: BSD-3-Clause
// R06: dedup and advert-monotonicity tables.
//  1. Ring correctness at exactly capacity and on wraparound.
//  2. Attacker-driven eviction defeats replay protection:
//     a) PacketHashDedup (128): one legit flood packet, then 128 cheap
//        distinct junk frames, then a replay of the legit packet is "new".
//     b) AckCrcDedup (64): same with 64 junk ACK frames.
//     c) AdvertMonotonicityTable<N>: victim advert v2 admitted, attacker
//        admits N fresh self-generated identities, then replays victim
//        advert v1 (older timestamp) -> accepted (rollback).
#define MESHY_MESHCORE_IMPLEMENTATION
#include <meshy/meshcore/meshcore.h>
#include <cstdio>
#include <cstring>

using namespace meshy::meshcore;

int main() {
    // ---- 1. ring correctness -------------------------------------------
    {
        PacketHashDedup t;
        std::uint8_t k[8] = {};
        bool ok = true;
        for (unsigned i = 0; i < 128; ++i) { store_le_u32(k, i); ok &= !t.check_and_mark(k); }
        for (unsigned i = 0; i < 128; ++i) { store_le_u32(k, i); ok &= t.contains(k); }
        ok &= t.size() == 128;
        store_le_u32(k, 1000); ok &= !t.check_and_mark(k);                 // evicts key 0 only
        store_le_u32(k, 0);    ok &= !t.contains(k);
        store_le_u32(k, 1);    ok &= t.contains(k);
        store_le_u32(k, 127);  ok &= t.contains(k);
        for (unsigned i = 0; i < 1000; ++i) { store_le_u32(k, 5000 + i); t.check_and_mark(k); }
        // last 128 inserted must all be present, the 129th-last absent
        for (unsigned i = 1000 - 128; i < 1000; ++i) { store_le_u32(k, 5000 + i); ok &= t.contains(k); }
        store_le_u32(k, 5000 + 1000 - 129); ok &= !t.contains(k);
        std::printf("ring correctness at/over capacity: %s\n", ok ? "OK" : "BROKEN");
    }

    // ---- 2a. packet-hash eviction ---------------------------------------
    {
        PacketHashDedup seen;
        std::uint8_t legit[] = { pack_header(1, 2), 0x00, 0x7d, 0xe7, 0x11, 0x22, 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        Frame f; decode_frame({legit, sizeof legit}, f);
        std::uint8_t h[8]; packet_hash(f, h);
        seen.check_and_mark(h);
        std::printf("legit packet seen: %d\n", seen.contains(h));
        // 128 junk frames: 3 bytes on air each (header, plb=0, 1-byte payload)
        // varied over payload_type (16 values) x payload byte (256 values).
        unsigned sent = 0;
        for (unsigned t = 0; t < 16 && sent < 128; ++t)
            for (unsigned b = 0; b < 256 && sent < 128; ++b) {
                if (t == 9) continue;  // TRACE has different hash input; skip for clarity
                std::uint8_t j[3] = { pack_header(1, static_cast<std::uint8_t>(t)), 0x00, static_cast<std::uint8_t>(b) };
                Frame jf; if (decode_frame({j, 3}, jf) != Status::Ok) continue;
                std::uint8_t jh[8]; packet_hash(jf, jh);
                if (!seen.check_and_mark(jh)) ++sent;
            }
        std::printf("after %u junk 3-byte frames, replay of legit packet considered seen: %d  -> should_forward_flood=%d\n",
                    sent, seen.contains(h), should_forward_flood(f, true, h, seen, AckCrcDedup{}));
    }

    // ---- 2b. ACK CRC eviction --------------------------------------------
    {
        AckCrcDedup acks;
        std::uint8_t crc[4] = {0xDE, 0xAD, 0xBE, 0xEF};
        acks.check_and_mark(crc);
        for (unsigned i = 0; i < 64; ++i) { std::uint8_t j[4]; store_le_u32(j, i); acks.check_and_mark(j); }
        std::printf("after 64 junk ACKs, original ACK CRC still deduped: %d\n", acks.contains(crc));
    }

    // ---- 2c. advert monotonicity rollback --------------------------------
    {
        constexpr std::size_t N = 32;
        AdvertMonotonicityTable<N> tbl;
        std::uint8_t victim_pk[32]; std::memset(victim_pk, 0xE7, 32);
        std::printf("victim v1 (ts=100) admitted: %d\n", tbl.admit(victim_pk, 100));
        std::printf("victim v2 (ts=200) admitted: %d\n", tbl.admit(victim_pk, 200));
        std::printf("replay v1 now: %d (correctly rejected)\n", tbl.admit(victim_pk, 100));
        // attacker: N fresh identities, each a validly self-signed advert
        for (std::size_t i = 0; i < N; ++i) {
            Identity id; generate_identity(id);
            Advert a; std::memcpy(a.pubkey, id.pubkey, 32); a.timestamp = 1;
            sign_advert(id.seed, a);
            if (verify_advert(a)) tbl.admit(a.pubkey, a.timestamp);
        }
        std::printf("after %zu attacker adverts, replay of victim v1 (ts=100) admitted: %d  <- rollback\n",
                    N, tbl.admit(victim_pk, 100));
    }
    return 0;
}
