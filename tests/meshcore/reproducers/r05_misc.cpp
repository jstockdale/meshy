// SPDX-License-Identifier: BSD-3-Clause
// R05: smaller UB and wrong-result cases.
//   ./r05 keepalive_null    compute_ack_crc_keepalive({nullptr,0}, ...) -> memcpy(dst, NULL, 0)
//   ./r05 keepalive_short   compute_ack_crc_keepalive with a 3-byte span is silently accepted
//   ./r05 control_forward   flood / direct CONTROL DISCOVER_REQ is approved for forwarding
//   ./r05 base64            non-canonical base64 accepted; partial output on error
//   ./r05 identity          generate_identity failure leaves seed material in `out`
//   ./r05 encoder_wrap      encode_advert_app_data with name.size = SIZE_MAX (need wraps to 0)
//   ./r05 signed_wrap       verify_advert with app_data.size = SIZE_MAX-35 (need wraps to 0)
//   ./r05 encode_frame_inconsistent  encode_frame emits a frame whose plb disagrees with path.size
#define MESHY_MESHCORE_IMPLEMENTATION
#include <meshy/meshcore/meshcore.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

using namespace meshy::meshcore;

static bool rng_always_ff(std::uint8_t* o, std::size_t n) { std::memset(o, 0x5A, n); return true; }
static bool pk_always_ff(const std::uint8_t*, std::uint8_t pk[32]) { std::memset(pk, 0xFF, 32); return true; }

int main(int argc, char** argv) {
    std::string c = argc > 1 ? argv[1] : "";
    std::uint8_t pk[32]; std::memset(pk, 0x68, 32);
    std::uint8_t out4[4];

    if (c == "keepalive_null") {
        compute_ack_crc_keepalive(const_byte_span{}, pk, out4);
        std::puts("returned");
    } else if (c == "keepalive_short") {
        const std::uint8_t three[3] = {1, 2, 3};
        compute_ack_crc_keepalive({three, 3}, pk, out4);
        std::printf("3-byte 'plaintext_9' accepted, crc=%02x%02x%02x%02x (no error path exists)\n",
                    out4[0], out4[1], out4[2], out4[3]);
    } else if (c == "control_forward") {
        // Flood DISCOVER_REQ (sub_type 8, high bit set): spec 11.14 says MUST be
        // zero-hop direct and relays MUST drop.
        std::uint8_t fr[] = { pack_header(1, 0x0B), 0x00, 0x80, 0xFF, 1, 2, 3, 4 };
        Frame f; decode_frame({fr, sizeof fr}, f);
        std::uint8_t h[8]; packet_hash(f, h);
        PacketHashDedup seen; AckCrcDedup acks;
        std::printf("should_forward_flood(flood DISCOVER_REQ) = %d (spec: must not forward)\n",
                    should_forward_flood(f, true, h, seen, acks));
        std::uint8_t fr2[] = { pack_header(2, 0x0B), 0x01, 0x68, 0x80, 0xFF, 1, 2, 3, 4 };
        decode_frame({fr2, sizeof fr2}, f);
        std::printf("direct_route_role(direct DISCOVER_REQ hop=1, head=self) = %d (1=Relay; spec: never forward)\n",
                    (int)direct_route_role(f, pk));
    } else if (c == "base64") {
        const char* cases[] = { "QQ==", "QR==", "QQ=", "QQ", "QQQQ==", "=", "==", "QUJD=", "AAAAAAAAAAAAAAAAAAAAAA==", "AAAAAAAAAAAAAAAAAAAAAB==" };
        for (const char* s : cases) {
            std::uint8_t o[32]; std::size_t w = 0;
            Status st = base64_decode({reinterpret_cast<const std::uint8_t*>(s), std::strlen(s)}, {o, sizeof o}, &w);
            std::printf("  %-28s -> %-14s len=%zu first=%02x\n", s, to_string(st), w, w ? o[0] : 0);
        }
        std::uint8_t o[16]; std::memset(o, 0xEE, sizeof o);
        const char* bad = "QUJDREVG!!!!";
        Status st = base64_decode({reinterpret_cast<const std::uint8_t*>(bad), std::strlen(bad)}, {o, sizeof o});
        std::printf("  partial-on-error: %s, out = %02x %02x %02x %02x %02x %02x (6 bytes written before failure)\n",
                    to_string(st), o[0], o[1], o[2], o[3], o[4], o[5]);
    } else if (c == "identity") {
        detail::CryptoBackend be = *detail::default_backend();
        be.random_secure = rng_always_ff;
        be.ed25519_pubkey_from_seed = pk_always_ff;
        detail::set_test_backend(&be);
        Identity id;
        Status st = generate_identity(id, 3);
        std::printf("generate_identity -> %s, but id.seed[0..4] = %02x%02x%02x%02x (secret left in out, not wiped)\n",
                    to_string(st), id.seed[0], id.seed[1], id.seed[2], id.seed[3]);
        detail::set_test_backend(nullptr);
        Identity id2;  // no initialisers on Identity
        st = generate_identity(id2, 0);
        std::printf("generate_identity(max_attempts=0) -> %s, out left uninitialised\n", to_string(st));
    } else if (c == "encoder_wrap") {
        static std::uint8_t src[16];
        AdvertAppData ad; ad.has_name = true; ad.name = {src, SIZE_MAX};
        std::uint8_t out[32];
        std::size_t n = 0;
        Status st = encode_advert_app_data(ad, {out, sizeof out}, &n);
        std::printf("returned %s\n", to_string(st));
    } else if (c == "signed_wrap") {
        static std::uint8_t src[16];
        Advert a; a.app_data = {src, SIZE_MAX - 35};
        std::printf("verify_advert -> %d\n", verify_advert(a));
    } else if (c == "encode_frame_inconsistent") {
        Frame f; f.route_type = 1; f.payload_type = 2;
        std::uint8_t path[3] = {1, 2, 3}, pl[4] = {9, 9, 9, 9};
        f.path_length_byte = pack_path_length_byte(1, 0);   // says 1 hop
        f.path = {path, 3};                                  // but 3 bytes
        f.payload = {pl, 4};
        std::uint8_t out[64]; std::size_t n = 0;
        Status st = encode_frame(f, {out, sizeof out}, &n);
        Frame g; decode_frame({out, n}, g);
        std::printf("encode_frame -> %s (%zu bytes); re-decoded payload size %zu (was 4)\n",
                    to_string(st), n, g.payload.size);
    } else {
        std::puts("unknown case"); return 2;
    }
    return 0;
}
