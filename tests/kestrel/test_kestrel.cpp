// SPDX-License-Identifier: BSD-3-Clause
// MESHY-MIGRATE-IGNORE (tests three-protocol front door naming Meshtastic/MeshCore/Kestrel)
//
// tests/kestrel/test_kestrel.cpp
//
// Comprehensive conformance & security test suite for meshy::kestrel
// (Kestrel v1, RFC-0001..RFC-0006). Verifies every official Kestrel v1
// test vector byte-for-byte (01_wire_headers, 02_deterministic_cbor,
// 03_identity_beacons, 04_noise_ik_and_ratchet, 05_sender_key_groups,
// 09_ble_piconet_and_gateway), out-of-order DM ratcheting, Mode A 32-step
// loss recovery, KeyStore security invariants, fail-closed NULL backend,
// and three-protocol front-door identify()/dispatch().

#include <meshy/kestrel/kestrel.h>

#if defined(__GNUC__) || defined(__clang__)
  #pragma GCC diagnostic push
  #pragma GCC diagnostic ignored "-Wold-style-cast"
  #pragma GCC diagnostic ignored "-Wconversion"
  #pragma GCC diagnostic ignored "-Wsign-conversion"
#endif
#include <meshy/identify.h>
#if defined(__GNUC__) || defined(__clang__)
  #pragma GCC diagnostic pop
#endif

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

using namespace meshy::kestrel;

int g_pass = 0;
int g_fail = 0;

void check_impl(bool cond, const char* suite, const char* expr, int line) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "FAIL [%s] line %d: %s\n", suite, line, expr);
    }
}

#define CHECK(suite, cond) check_impl((cond), (suite), #cond, __LINE__)

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::vector<std::uint8_t> hex_decode(const char* hex) {
    const std::size_t n = std::strlen(hex);
    if ((n & 1u) != 0u) std::abort();
    std::vector<std::uint8_t> out(n / 2u);
    for (std::size_t i = 0; i < out.size(); ++i) {
        const int hi = hex_nibble(hex[2u * i]);
        const int lo = hex_nibble(hex[2u * i + 1u]);
        if (hi < 0 || lo < 0) std::abort();
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return out;
}

const_byte_span span_of(const std::vector<std::uint8_t>& v) noexcept {
    return const_byte_span{ v.empty() ? nullptr : v.data(), v.size() };
}

template <std::size_t N>
const_byte_span span_of(const std::uint8_t (&a)[N]) noexcept {
    return const_byte_span{ a, N };
}

bool bytes_eq(const std::uint8_t* a, std::size_t a_len,
              const std::vector<std::uint8_t>& b) noexcept {
    return a_len == b.size() && (a_len == 0u || std::memcmp(a, b.data(), a_len) == 0);
}

bool crypto_available() noexcept {
    const std::uint8_t dummy_seed[32] = { 1 };
    std::uint8_t pub[32] = {};
    const detail::CryptoBackend* be = detail::current_backend();
    return be != nullptr && be->ed25519_pubkey_from_seed != nullptr &&
           be->ed25519_pubkey_from_seed(dummy_seed, pub);
}

// ---------------------------------------------------------------------------
// 01_wire_headers.json
// ---------------------------------------------------------------------------
void test_01_wire_headers() {
    const char* S = "01_wire_headers";

    // Valid headers
    {
        auto raw = hex_decode("030034120000128b0102030405060708aabbccdd07002a000000");
        Frame f{};
        CHECK(S, decode_frame(span_of(raw), f) == Status::Ok);
        CHECK(S, f.header.frame_type == FrameType::DmData);
        CHECK(S, f.header.hop_limit == 3u && f.header.hop_start == 3u);
        CHECK(S, f.header.want_ack && !f.header.ok_to_bridge && !f.header.is_broadcast);
        CHECK(S, f.header.epoch == 7u && f.header.seq == 42u);
        auto exp_imm = hex_decode("128b0102030405060708aabbccdd07002a000000");
        CHECK(S, bytes_eq(f.immutable_header.data, f.immutable_header.size, exp_imm));

        auto full_dst = hex_decode("aabbccdd11223344");
        std::uint8_t aad[14 + 20 + 8 + 36];
        std::size_t aad_len = 0;
        CHECK(S, detail::build_unicast_aad(f.immutable_header, full_dst.data(),
                                           const_byte_span{}, aad, &aad_len) == Status::Ok);
        auto exp_aad = hex_decode("6b65737472656c2d76312d756e69128b0102030405060708aabbccdd07002a000000aabbccdd11223344");
        CHECK(S, bytes_eq(aad, aad_len, exp_aad));

        std::uint8_t nonce[12];
        build_nonce(kDomainDmData, kDirInitToResp, f.header.epoch, f.header.seq, nonce);
        auto exp_nonce = hex_decode("0100010007002a0000000000");
        CHECK(S, bytes_eq(nonce, 12, exp_nonce));

        std::uint8_t reenc[26];
        CHECK(S, encode_header(f.header, byte_span{ reenc, sizeof reenc }) == Status::Ok);
        CHECK(S, bytes_eq(reenc, 26, raw));

        // Relay build decrements hop_limit, sets relay_id/next_hop/transit_flags, preserves imm_hdr
        // (raw has ok_to_bridge=false, so use kTransitFallbackFlood; kTransitViaBridge is rejected by Axiom G3)
        std::uint8_t relayed[26];
        std::size_t relayed_len = 0;
        CHECK(S, build_relay(span_of(raw), 0x5678u, 0x9ABCu, kTransitFallbackFlood,
                             byte_span{ relayed, sizeof relayed }, &relayed_len) == Status::Ok);
        CHECK(S, relayed_len == 26u);
        Frame rf{};
        CHECK(S, decode_frame(const_byte_span{ relayed, relayed_len }, rf) == Status::Ok);
        CHECK(S, rf.header.hop_limit == 2u && rf.header.relay_id == 0x5678u &&
                 rf.header.next_hop == 0x9ABCu && rf.header.transit_flags == kTransitFallbackFlood);
        CHECK(S, bytes_eq(rf.immutable_header.data, rf.immutable_header.size, exp_imm));
    }
    {
        auto raw = hex_decode("02010000785610731122334455667788deadbeef010001000000");
        Frame f{};
        CHECK(S, decode_frame(span_of(raw), f) == Status::Ok);
        CHECK(S, f.header.frame_type == FrameType::GroupData);
        CHECK(S, f.header.hop_limit == 2u && f.header.hop_start == 3u);
        CHECK(S, f.header.ok_to_bridge && !f.header.want_ack && f.header.is_broadcast);
        CHECK(S, f.header.epoch == 1u && f.header.seq == 1u);
    }
    {
        auto raw = hex_decode("00004200000015c0abcdef012345678901020304050063000000");
        Frame f{};
        CHECK(S, decode_frame(span_of(raw), f) == Status::Ok);
        CHECK(S, f.header.frame_type == FrameType::LinkControl);
        CHECK(S, f.header.hop_limit == 0u && f.header.hop_start == 0u);
        CHECK(S, f.header.epoch == 5u && f.header.seq == 99u);
    }

    // Node handles
    {
        auto id1 = hex_decode("0000112233445566");
        auto id2 = hex_decode("341256789abcdef0");
        CHECK(S, node_handle(id1.data()) == 1u);
        CHECK(S, node_handle(id2.data()) == 4660u);
    }

    // All 13 invalid headers
    struct InvalidHdr { const char* hex; Status exp; };
    const InvalidHdr bad[] = {
        { "030034120000128b0102030405060708aabbccdd07002a0000", Status::InvalidLength },
        { "040034120000128b0102030405060708aabbccdd07002a000000", Status::InvalidHopCounts },
        { "130034120000128b0102030405060708aabbccdd07002a000000", Status::ReservedBitsSet },
        { "030434120000128b0102030405060708aabbccdd07002a000000", Status::ReservedBitsSet },
        { "030034120000228b0102030405060708aabbccdd07002a000000", Status::UnsupportedVersion },
        { "030034120000168b0102030405060708aabbccdd07002a000000", Status::UnknownFrameType },
        { "030034120000128b0000000000000000aabbccdd07002a000000", Status::InvalidSourceId },
        { "030034120000128b0102030405060708aabbccdd00002a000000", Status::ZeroReplayCounter },
        { "030034120000128b0102030405060708aabbccdd070000000000", Status::ZeroReplayCounter },
        { "030034120000148b0102030405060708aabbccdd07002a000000", Status::InvalidFieldCombination },
        { "03003412000012ab0102030405060708aabbccdd07002a000000", Status::InvalidFieldCombination },
        { "01004200000015c1abcdef012345678901020304050063000000", Status::InvalidFieldCombination },
    };
    for (const auto& c : bad) {
        auto raw = hex_decode(c.hex);
        Frame f{};
        CHECK(S, decode_frame(span_of(raw), f) == c.exp);
    }
    // 256-byte oversize LoRa frame
    std::vector<std::uint8_t> oversize = hex_decode("030034120000128b0102030405060708aabbccdd07002a000000");
    oversize.resize(256u, 0u);
    Frame f{};
    CHECK(S, decode_frame(span_of(oversize), f) == Status::InvalidLength);
}

// ---------------------------------------------------------------------------
// 02_deterministic_cbor.json
// ---------------------------------------------------------------------------
void test_02_deterministic_cbor() {
    const char* S = "02_deterministic_cbor";

    auto v_text = hex_decode("a30000016e48656c6c6f204b65737472656c21031a6935dcc0");
    CHECK(S, validate_deterministic_cbor(span_of(v_text)) == Status::Ok);
    const_byte_span txt{};
    CHECK(S, decode_text_payload(span_of(v_text), txt) == Status::Ok);
    CHECK(S, txt.size == 14u && std::memcmp(txt.data, "Hello Kestrel!", 14) == 0);

    auto v_pos = hex_decode("a2000101a4001a1683fe08013a48f7b7cf0210031832");
    CHECK(S, validate_deterministic_cbor(span_of(v_pos)) == Status::Ok);

    // Round-trip encode_text_payload
    std::uint8_t buf[64];
    std::size_t n = 0;
    CHECK(S, encode_text_payload("Hi!", 3u, byte_span{ buf, sizeof buf }, &n) == Status::Ok);
    CHECK(S, decode_text_payload(const_byte_span{ buf, n }, txt) == Status::Ok);
    CHECK(S, txt.size == 3u && std::memcmp(txt.data, "Hi!", 3) == 0);

    // All 11 invalid CBOR vectors
    struct InvalidCbor { const char* hex; Status exp; };
    const InvalidCbor bad[] = {
        { "1805",         Status::CborNonMinimalInteger },
        { "1900ff",       Status::CborNonMinimalInteger },
        { "bfff",         Status::CborIndefiniteForbidden },
        { "9fff",         Status::CborIndefiniteForbidden },
        { "a201020001",   Status::CborUnsortedMapKeys },
        { "a200010002",   Status::CborDuplicateMapKey },
        { "a1616101",     Status::CborNonUintMapKey },
        { "62c328",       Status::CborInvalidUtf8 },
        { "0000",         Status::CborTrailingBytes },
        { "818181818100", Status::CborDepthExceeded },
        { "450102",       Status::CborTruncated },
    };
    for (const auto& c : bad) {
        auto raw = hex_decode(c.hex);
        CHECK(S, validate_deterministic_cbor(span_of(raw)) == c.exp);
    }
}

// ---------------------------------------------------------------------------
// 03_identity_beacons.json
// ---------------------------------------------------------------------------
void test_03_identity_beacons() {
    const char* S = "03_identity_beacons";

    auto alice_ed = hex_decode("4b7e604fd782e222febe1c8e4a430e393b6522bebc92b03218aa9d989d0f3178");
    auto alice_x  = hex_decode("cd402eae2931eb7ec4d5e70b992d864d14ff044e8f1f34afc72ec77c30633144");
    auto bob_ed   = hex_decode("04b2e80c6f0c886757fb77e3e1c1649affd8e54c9c7ad65fa2a52d11ae291f6b");
    auto bob_x    = hex_decode("3b29b4b3cf39e5f340865b26b66759a3cb28dd10d9bd7e577f45363201aa25e3");

    NodeIdentity alice{}, bob{};
    CHECK(S, NodeIdentity::from_seeds(alice_ed.data(), alice_ed.data(), alice) == Status::KeyReuseForbidden);
    CHECK(S, NodeIdentity::from_seeds(alice_ed.data(), alice_x.data(), alice) == Status::Ok);
    CHECK(S, NodeIdentity::from_seeds(bob_ed.data(),   bob_x.data(),   bob)   == Status::Ok);

    CHECK(S, bytes_eq(alice.ed_pub,  32, hex_decode("869847d73b845bdc4f41a28705c9cdef4b6f7d919e329726d7936ff22bfd6ea6")));
    CHECK(S, bytes_eq(alice.x_pub,   32, hex_decode("975ae24da4992d88caed0daa07cb192e973608a447a1dec5cf5c29c36c01d526")));
    CHECK(S, bytes_eq(alice.node_id,  8, hex_decode("223e598e8b47c422")));

    CHECK(S, bytes_eq(bob.ed_pub,  32, hex_decode("606a309e39e87281e59d4d358faab13397abcc97af7268123baa3b4a0f3e08c7")));
    CHECK(S, bytes_eq(bob.x_pub,   32, hex_decode("44ce24da3405404af64be47144c1d738fbec713ae869520f4c02a345c639443e")));
    CHECK(S, bytes_eq(bob.node_id,  8, hex_decode("9b85140c916b71b2")));

    // Verify official 164-byte valid beacon
    auto valid_beacon = hex_decode(
        "0300000000001323223e598e8b47c422ffffffff010001000000"
        "869847d73b845bdc4f41a28705c9cdef4b6f7d919e329726d7936ff22bfd6ea6"
        "975ae24da4992d88caed0daa07cb192e973608a447a1dec5cf5c29c36c01d526"
        "a20065416c6963650101"
        "8721f7ff632275636d00b223e2cc135d63bf00bdedef6ef5c98fcfd7e03ad7d5"
        "bc9f18f1e1966342b8c1801f0740bc6313740ebf6ed2eefa8bf88099b94d570b");
    CHECK(S, valid_beacon.size() == 164u);

    VerifiedBeacon vb{};
    CHECK(S, verify_beacon(span_of(valid_beacon), vb) == Status::Ok);
    CHECK(S, bytes_eq(vb.header.src_id, 8, hex_decode("223e598e8b47c422")));
    CHECK(S, bytes_eq(vb.ed_pub, 32, hex_decode("869847d73b845bdc4f41a28705c9cdef4b6f7d919e329726d7936ff22bfd6ea6")));
    CHECK(S, vb.meta_cbor.size == 10u);

    // Rebuild the exact same beacon from Alice's identity and verify byte-for-byte identity
    std::uint8_t built[kMaxLoraFrameLen];
    std::size_t  built_len = 0;
    CHECK(S, build_beacon(alice, 1u, 1u, vb.meta_cbor, 3u, false,
                          byte_span{ built, sizeof built }, &built_len) == Status::Ok);
    CHECK(S, bytes_eq(built, built_len, valid_beacon));

    // All 3 invalid beacons
    auto inv1 = hex_decode(
        "0300000000001333223e598e8b47c422ffffffff010001000000"
        "869847d73b845bdc4f41a28705c9cdef4b6f7d919e329726d7936ff22bfd6ea6"
        "975ae24da4992d88caed0daa07cb192e973608a447a1dec5cf5c29c36c01d526"
        "a20065416c6963650101"
        "8721f7ff632275636d00b223e2cc135d63bf00bdedef6ef5c98fcfd7e03ad7d5"
        "bc9f18f1e1966342b8c1801f0740bc6313740ebf6ed2eefa8bf88099b94d570b");
    auto inv2 = hex_decode(
        "0300000000001323233e598e8b47c422ffffffff010001000000"
        "869847d73b845bdc4f41a28705c9cdef4b6f7d919e329726d7936ff22bfd6ea6"
        "975ae24da4992d88caed0daa07cb192e973608a447a1dec5cf5c29c36c01d526"
        "a20065416c6963650101"
        "8721f7ff632275636d00b223e2cc135d63bf00bdedef6ef5c98fcfd7e03ad7d5"
        "bc9f18f1e1966342b8c1801f0740bc6313740ebf6ed2eefa8bf88099b94d570b");
    auto inv3 = hex_decode(
        "0300000000001323223e598e8b47c422ffffffff010002000000"
        "869847d73b845bdc4f41a28705c9cdef4b6f7d919e329726d7936ff22bfd6ea6"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "a1006442616458"
        "f25aafa19f5369434628e0c0898ad8dbe5f65a78b8aa554e4ecf6e4b5123cd12"
        "97a77acf176b5a232a107eb88a9234fc0ef163ecaa714b56677f0ea3e1581102");
    CHECK(S, verify_beacon(span_of(inv1), vb) == Status::InvalidSignature);
    CHECK(S, verify_beacon(span_of(inv2), vb) == Status::NodeIdMismatch);
    CHECK(S, verify_beacon(span_of(inv3), vb) == Status::WeakX25519Key);

    // KeyStore + LinkProbe round-trip
    KeyStore<4, 4> ks;
    CHECK(S, verify_beacon(span_of(valid_beacon), vb) == Status::Ok);
    CHECK(S, ks.observe_beacon(vb) == KeyStoreStatus::Ok);
    CHECK(S, ks.observe_beacon(vb) == KeyStoreStatus::StaleBeacon);
    CHECK(S, ks.pin_peer(bob.node_id, bob.ed_pub, bob.x_pub) == KeyStoreStatus::Ok);

    std::uint8_t probe[kMaxLoraFrameLen];
    std::size_t  probe_len = 0;
    CHECK(S, build_link_probe(alice, 1u, 10u, 2u, byte_span{ probe, sizeof probe }, &probe_len) == Status::Ok);
    CHECK(S, probe_len == 91u);
    FrameHeader phdr{};
    std::uint8_t prole = 0;
    CHECK(S, verify_link_probe(const_byte_span{ probe, probe_len }, ks, phdr, prole) == Status::Ok);
    CHECK(S, prole == 2u && phdr.seq == 10u);
    // Replaying identical probe must fail with ReplayOrMissingKey.
    CHECK(S, verify_link_probe(const_byte_span{ probe, probe_len }, ks, phdr, prole) == Status::ReplayOrMissingKey);
    // Fresh seq=11 probe with 1-bit tamper must fail with InvalidSignature
    std::uint8_t probe2[kMaxLoraFrameLen];
    std::size_t  probe2_len = 0;
    CHECK(S, build_link_probe(alice, 1u, 11u, 2u, byte_span{ probe2, sizeof probe2 }, &probe2_len) == Status::Ok);
    probe2[kHeaderLen] ^= 0x01u;
    CHECK(S, verify_link_probe(const_byte_span{ probe2, probe2_len }, ks, phdr, prole) == Status::InvalidSignature);
}

// ---------------------------------------------------------------------------
// 04_noise_ik_and_ratchet.json
// ---------------------------------------------------------------------------
void test_04_noise_ik_and_ratchet() {
    const char* S = "04_noise_ik_and_ratchet";

    auto alice_ed = hex_decode("4b7e604fd782e222febe1c8e4a430e393b6522bebc92b03218aa9d989d0f3178");
    auto alice_x  = hex_decode("cd402eae2931eb7ec4d5e70b992d864d14ff044e8f1f34afc72ec77c30633144");
    auto bob_ed   = hex_decode("04b2e80c6f0c886757fb77e3e1c1649affd8e54c9c7ad65fa2a52d11ae291f6b");
    auto bob_x    = hex_decode("3b29b4b3cf39e5f340865b26b66759a3cb28dd10d9bd7e577f45363201aa25e3");
    auto e_alice  = hex_decode("f57794ba3ba0048f1e6826ce0e6fbb38eb49a4af872f4458e25e262194196077");
    auto e_bob    = hex_decode("5b97c8d8d17a28409eaca724f1bf72e71921b8ab98e033c34116cad8ff2a228d");
    auto dh_a2    = hex_decode("6fac973d289353c876d38d400863d8340567a23029934a5ed6e5e82377d15aa5");
    auto psk      = hex_decode("5f36715785344914d7c873331d0a9f9fc84ece12356c8396c1796b7d3c70a3df");

    NodeIdentity alice{}, bob{};
    CHECK(S, NodeIdentity::from_seeds(alice_ed.data(), alice_x.data(), alice) == Status::Ok);
    CHECK(S, NodeIdentity::from_seeds(bob_ed.data(),   bob_x.data(),   bob)   == Status::Ok);

    // --- Noise_IK (without PSK) ---
    NoiseHandshake hs_a, hs_b;
    CHECK(S, hs_a.init(alice, bob.node_id, bob.ed_pub, bob.x_pub, true, e_alice.data()) == Status::Ok);
    CHECK(S, hs_b.init(bob, alice.node_id, alice.ed_pub, alice.x_pub, false, e_bob.data()) == Status::Ok);

    // Verify msg1 & msg2 against official vector bytes!
    auto exp_msg1 = hex_decode(
        "7d5fb392a7a4fb60693fcbb463f0415b575261494e90a471a0f333778c704d75"
        "e6bc1caa47a0a9c03b8d0b56b9600016f8b76e07b09ee00e516f3d5216a5286b"
        "5111b179483077185a70a2a9dc85d468238d41a339ffe10ba3b58d13cb4ee36d"
        "773dc35ad0a29120d066");
    auto exp_msg2 = hex_decode(
        "b2cbca903785a7c0c6370e1bc8e77b9076288fc74862f7f913d69884f1f6a97f"
        "2cb832cef18947374a31dd81a690629b5f207a10f75d55b6b87b");

    // First read official msg1 on Bob to recover the exact handshake payload, then verify Alice builds the exact same bytes.
    std::uint8_t hs1_pt[64], hs2_pt[64];
    std::size_t  hs1_pt_len = 0, hs2_pt_len = 0;
    CHECK(S, hs_b.read_msg1(span_of(exp_msg1), byte_span{ hs1_pt, sizeof hs1_pt }, &hs1_pt_len) == Status::Ok);

    std::uint8_t built_msg1[256];
    std::size_t  built_msg1_len = 0;
    CHECK(S, hs_a.write_msg1(const_byte_span{ hs1_pt, hs1_pt_len },
                             byte_span{ built_msg1, sizeof built_msg1 }, &built_msg1_len) == Status::Ok);
    CHECK(S, bytes_eq(built_msg1, built_msg1_len, exp_msg1));

    DmSession sess_a, sess_b;
    CHECK(S, hs_a.read_msg2(span_of(exp_msg2), byte_span{ hs2_pt, sizeof hs2_pt }, &hs2_pt_len, sess_a) == Status::Ok);
    std::uint8_t built_msg2[256];
    std::size_t  built_msg2_len = 0;
    CHECK(S, hs_b.write_msg2(const_byte_span{ hs2_pt, hs2_pt_len },
                             byte_span{ built_msg2, sizeof built_msg2 }, &built_msg2_len, sess_b) == Status::Ok);
    CHECK(S, bytes_eq(built_msg2, built_msg2_len, exp_msg2));

    CHECK(S, sess_a.sas_code() == 471640u);
    CHECK(S, sess_b.sas_code() == 471640u);
    auto exp_h = hex_decode("5ea84f2421355c0b562e12f41d7f08df148967eb5e6557d1979385760a4fea81");
    CHECK(S, bytes_eq(sess_a.handshake_hash(), 32, exp_h));
    CHECK(S, bytes_eq(sess_b.handshake_hash(), 32, exp_h));

    // Decrypt official DM1, DM2, DM3 (with DH ratchet) on Bob AND verify Alice re-encrypts byte-for-byte!
    auto exp_dm1 = hex_decode("030000000000128b223e598e8b47c4229b85140c0100010000000000000070f93175fc93e2cff61b16f00dc5d96fba0e93070c7e50f1baa84f3523");
    auto exp_dm2 = hex_decode("030000000000128b223e598e8b47c4229b85140c0100020000000000010094cf38ebc138ffd9efac37bc2f0992ad898d110a2cbd033205b281eb5b035d1c162dc5d7699b2f9e3d8efae2313dba");
    auto exp_dm3 = hex_decode("030000000000128b223e598e8b47c4229b85140c010003000000010100004bfdee460422d4e02bbeb128b5d35351cfc277f9d2d65b24ce69c651d716e52bef439963c53e6b054a5177c51ad85a6f66e50ad4b608ebd42db575407be43f0658ee5906c62f79");
    auto exp_ack = hex_decode("02000000000014c29b85140c916b71b2223e598e0100010000001d7eef2fd5a3da3957633aebd2f4076c99c9bcb3fa0eca1ebfe1");

    std::uint8_t pt[256], frame_out[256];
    std::size_t  pt_len = 0, out_len = 0;
    FrameHeader  hdr{};

    // Out-of-order test: decrypt DM2 BEFORE DM1 on Bob (verifies skipped-key cache!), then DM1!
    CHECK(S, sess_b.decrypt_dm(span_of(exp_dm2), byte_span{ pt, sizeof pt }, hdr, &pt_len) == Status::Ok);
    std::vector<std::uint8_t> dm2_pt(pt, pt + pt_len);
    CHECK(S, sess_b.decrypt_dm(span_of(exp_dm1), byte_span{ pt, sizeof pt }, hdr, &pt_len) == Status::Ok);
    std::vector<std::uint8_t> dm1_pt(pt, pt + pt_len);
    // Replaying DM1 must fail
    CHECK(S, sess_b.decrypt_dm(span_of(exp_dm1), byte_span{ pt, sizeof pt }, hdr, &pt_len) == Status::ReplayOrMissingKey);

    // Tampered DM3 must fail WITHOUT mutating Bob's ratchet state!
    auto bad_dm3 = exp_dm3;
    bad_dm3.back() ^= 0x80u;
    CHECK(S, sess_b.decrypt_dm(span_of(bad_dm3), byte_span{ pt, sizeof pt }, hdr, &pt_len) == Status::AuthFailed);
    // Legitimate DM3 (DH ratchet gen 1) then succeeds!
    CHECK(S, sess_b.decrypt_dm(span_of(exp_dm3), byte_span{ pt, sizeof pt }, hdr, &pt_len) == Status::Ok);
    std::vector<std::uint8_t> dm3_pt(pt, pt + pt_len);

    // Verify Alice re-encrypts DM1, DM2, DM3 byte-for-byte identical to the official vectors
    CHECK(S, sess_a.encrypt_dm(1u, 1u, span_of(dm1_pt), 3u, true, false, nullptr,
                               byte_span{ frame_out, sizeof frame_out }, &out_len) == Status::Ok);
    CHECK(S, bytes_eq(frame_out, out_len, exp_dm1));

    CHECK(S, sess_a.encrypt_dm(1u, 2u, span_of(dm2_pt), 3u, true, false, nullptr,
                               byte_span{ frame_out, sizeof frame_out }, &out_len) == Status::Ok);
    CHECK(S, bytes_eq(frame_out, out_len, exp_dm2));

    CHECK(S, sess_a.encrypt_dm(1u, 3u, span_of(dm3_pt), 3u, true, false, dh_a2.data(),
                               byte_span{ frame_out, sizeof frame_out }, &out_len) == Status::Ok);
    CHECK(S, bytes_eq(frame_out, out_len, exp_dm3));

    // Verify official ACK_RECEIPT on Alice and rebuild byte-for-byte on Bob
    VerifiedAck ack{};
    CHECK(S, sess_a.verify_ack_receipt(span_of(exp_ack), ack) == Status::Ok);
    CHECK(S, ack.acked_epoch == 1u && ack.acked_seq == 3u && ack.status_code == 0u);
    CHECK(S, sess_b.build_ack_receipt(1u, 1u, ack.acked_epoch, ack.acked_seq,
                                      ack.status_code, ack.hops_observed, 2u,
                                      byte_span{ frame_out, sizeof frame_out }, &out_len) == Status::Ok);
    CHECK(S, bytes_eq(frame_out, out_len, exp_ack));

    // --- Noise_IKpsk2 (with 32-byte PSK) ---
    NoiseHandshake hs_pa, hs_pb;
    CHECK(S, hs_pa.init(alice, bob.node_id, bob.ed_pub, bob.x_pub, true,  e_alice.data(), psk.data()) == Status::Ok);
    CHECK(S, hs_pb.init(bob, alice.node_id, alice.ed_pub, alice.x_pub, false, e_bob.data(), psk.data()) == Status::Ok);

    auto exp_pmsg1 = hex_decode(
        "7d5fb392a7a4fb60693fcbb463f0415b575261494e90a471a0f333778c704d75"
        "a149e57ab3e5cac321ca9fbb33d1076bd02b4a20b7ed6a15840e74ae91c0d0b9"
        "93aaa92705096605629b30fcab48233203ffb4e306e42c79b2facb8119287a13"
        "073ceb0befbca9");
    auto exp_pmsg2 = hex_decode(
        "b2cbca903785a7c0c6370e1bc8e77b9076288fc74862f7f913d69884f1f6a97f"
        "f76c82dd4f360cb4902c9faf3b539215e0f76d80a802d9");

    CHECK(S, hs_pb.read_msg1(span_of(exp_pmsg1), byte_span{ hs1_pt, sizeof hs1_pt }, &hs1_pt_len) == Status::Ok);
    CHECK(S, hs_pa.write_msg1(const_byte_span{ hs1_pt, hs1_pt_len },
                              byte_span{ built_msg1, sizeof built_msg1 }, &built_msg1_len) == Status::Ok);
    CHECK(S, bytes_eq(built_msg1, built_msg1_len, exp_pmsg1));

    DmSession psess_a, psess_b;
    CHECK(S, hs_pa.read_msg2(span_of(exp_pmsg2), byte_span{ hs2_pt, sizeof hs2_pt }, &hs2_pt_len, psess_a) == Status::Ok);
    CHECK(S, hs_pb.write_msg2(const_byte_span{ hs2_pt, hs2_pt_len },
                              byte_span{ built_msg2, sizeof built_msg2 }, &built_msg2_len, psess_b) == Status::Ok);
    CHECK(S, bytes_eq(built_msg2, built_msg2_len, exp_pmsg2));
    CHECK(S, psess_a.sas_code() == 588218u && psess_b.sas_code() == 588218u);
}

// ---------------------------------------------------------------------------
// 05_sender_key_groups.json
// ---------------------------------------------------------------------------
void test_05_sender_key_groups() {
    const char* S = "05_sender_key_groups";

    auto alice_ed = hex_decode("4b7e604fd782e222febe1c8e4a430e393b6522bebc92b03218aa9d989d0f3178");
    auto alice_x  = hex_decode("cd402eae2931eb7ec4d5e70b992d864d14ff044e8f1f34afc72ec77c30633144");
    auto bob_ed   = hex_decode("04b2e80c6f0c886757fb77e3e1c1649affd8e54c9c7ad65fa2a52d11ae291f6b");
    auto bob_x    = hex_decode("3b29b4b3cf39e5f340865b26b66759a3cb28dd10d9bd7e577f45363201aa25e3");
    auto gid      = hex_decode("8972815b63f3fe46792a8b18ca15f405b9feecbbf73d464ecacdda2f297e090d");
    auto gid_b    = hex_decode("65e3b41bafb3a2c8166be42ff355ed2f2097e1325e8ac9d217042beb6a8878ca");
    auto a_chain  = hex_decode("a83cbb587d31dd5ae66bd1846179c74e0d3e63d1385e8a0e0ed08e6d3a38a3e5");
    auto sym_sec  = hex_decode("2da6bdacbfb3a88f097de33cab6b794a0b469510acca35b60124fe565c466d92");

    NodeIdentity alice{}, bob{};
    CHECK(S, NodeIdentity::from_seeds(alice_ed.data(), alice_x.data(), alice) == Status::Ok);
    CHECK(S, NodeIdentity::from_seeds(bob_ed.data(),   bob_x.data(),   bob)   == Status::Ok);

    KeyStore<4, 4> ks;
    CHECK(S, ks.pin_peer(alice.node_id, alice.ed_pub, alice.x_pub) == KeyStoreStatus::Ok);
    CHECK(S, ks.pin_peer(bob.node_id,   bob.ed_pub,   bob.x_pub)   == KeyStoreStatus::Ok);

    // Mode A (Ed25519-Signed Sender Keys)
    GroupChannel<8> grp_tx, grp_rx;
    CHECK(S, grp_tx.init(gid.data(), GroupMode::SignedSenderKeys) == Status::Ok);
    CHECK(S, grp_rx.init(gid.data(), GroupMode::SignedSenderKeys) == Status::Ok);
    CHECK(S, bytes_eq(grp_tx.group_tag(), 4, hex_decode("dee52553")));
    CHECK(S, grp_tx.set_sender_chain(alice.node_id, a_chain.data()) == Status::Ok);
    CHECK(S, grp_rx.set_sender_chain(alice.node_id, a_chain.data()) == Status::Ok);

    auto exp_mode_a = hex_decode(
        "0300000000001063223e598e8b47c422dee52553010001000000"
        "762acf46db56be569cc3157f8acf3bcd0501550f5468bfc4c07bb0b3839edd9b5084"
        "da4c4b6b7b102fa1221840c968f0f777278cc8ef3951d383a3692838d1a4238b"
        "03175361acb02747e0300a88b779c422d486daf5788caa0a065e1282e4c75002");
    CHECK(S, exp_mode_a.size() == 124u);

    auto forged_b = hex_decode(
        "0300000000001063223e598e8b47c422dee52553010001000000"
        "762acf46db56be569cc3157f8acf3bcd0501550f5468bfc4c07bb0b3839edd9b5084"
        "6da928bc986aa1ed9d1c21c945a5dacd93f417032b1d53c4d9c3a4db49bcb0a7"
        "ed6bdc60f41ce515806547b5ea60b4f4123f9ccad762d89cacb80f444b813f09");

    std::uint8_t pt[256];
    DecryptedGroupFrame res{};
    // Member B forgery MUST fail Ed25519 verification before touching chain!
    CHECK(S, grp_rx.decrypt_group(span_of(forged_b), ks, byte_span{ pt, sizeof pt }, res) == Status::InvalidSignature);
    // Authentic Alice frame succeeds!
    CHECK(S, grp_rx.decrypt_group(span_of(exp_mode_a), ks, byte_span{ pt, sizeof pt }, res) == Status::Ok);
    CHECK(S, res.individually_signed);

    // Re-encrypt on Alice and verify byte-for-byte match with official Mode A vector!
    std::uint8_t enc[kMaxLoraFrameLen];
    std::size_t  enc_len = 0;
    CHECK(S, grp_tx.encrypt_group(alice, 1u, 1u, const_byte_span{ pt, res.plaintext_len },
                                  3u, false, byte_span{ enc, sizeof enc }, &enc_len) == Status::Ok);
    CHECK(S, bytes_eq(enc, enc_len, exp_mode_a));

    // Bounded packet-loss recovery (skip 5 group packets, receiver catches up seamlessly!)
    std::uint8_t text_cbor[64];
    std::size_t  text_len = 0;
    CHECK(S, encode_text_payload("after loss", 10u, byte_span{ text_cbor, sizeof text_cbor }, &text_len) == Status::Ok);
    for (std::uint32_t seq = 2u; seq <= 7u; ++seq) {
        CHECK(S, grp_tx.encrypt_group(alice, 1u, seq, const_byte_span{ text_cbor, text_len },
                                      3u, false, byte_span{ enc, sizeof enc }, &enc_len) == Status::Ok);
    }
    CHECK(S, grp_rx.decrypt_group(const_byte_span{ enc, enc_len }, ks, byte_span{ pt, sizeof pt }, res) == Status::Ok);
    CHECK(S, res.header.seq == 7u && res.plaintext_len == text_len);

    // DM-only ports (3, 4, 7) MUST be rejected in group channels
    SenderKeyDist skd{};
    std::memcpy(skd.group_id, gid.data(), 32);
    skd.sender_epoch = 1u;
    std::memcpy(skd.chain_key, a_chain.data(), 32);
    skd.chain_seq = 7u;
    std::uint8_t skd_cbor[kMaxSenderKeyDistCborLen];
    std::size_t  skd_len = 0;
    CHECK(S, skd.encode_cbor(byte_span{ skd_cbor, sizeof skd_cbor }, &skd_len) == Status::Ok);
    SenderKeyDist skd_dec{};
    CHECK(S, SenderKeyDist::decode_cbor(const_byte_span{ skd_cbor, skd_len }, skd_dec) == Status::Ok);
    CHECK(S, skd_dec.sender_epoch == 1u && skd_dec.chain_seq == 7u &&
             !skd_dec.has_epoch_root && ct_equal(skd_dec.chain_key, a_chain.data(), 32));
    // KC-05: 6-key SenderKeyDist (0xA6) with optional key 5 = epoch_root round-trips cleanly
    skd.has_epoch_root = true;
    std::memset(skd.epoch_root, 0x5Au, 32);
    CHECK(S, skd.encode_cbor(byte_span{ skd_cbor, sizeof skd_cbor }, &skd_len) == Status::Ok);
    CHECK(S, skd_cbor[0] == 0xA6u);
    SenderKeyDist skd_dec6{};
    CHECK(S, SenderKeyDist::decode_cbor(const_byte_span{ skd_cbor, skd_len }, skd_dec6) == Status::Ok);
    CHECK(S, skd_dec6.has_epoch_root && ct_equal(skd_dec6.epoch_root, skd.epoch_root, 32));
    CHECK(S, grp_tx.encrypt_group(alice, 1u, 8u, const_byte_span{ skd_cbor, skd_len },
                                  3u, false, byte_span{ enc, sizeof enc }, &enc_len) == Status::DmOnlyPortForbidden);

    // Mode B (Symmetric Group)
    GroupChannel<8> sym_tx, sym_rx;
    CHECK(S, sym_tx.init(gid_b.data(), GroupMode::SymmetricGroup, sym_sec.data()) == Status::Ok);
    CHECK(S, sym_rx.init(gid_b.data(), GroupMode::SymmetricGroup, sym_sec.data()) == Status::Ok);

    auto exp_mode_b = hex_decode(
        "0300000000001063223e598e8b47c4221719e674020005000000"
        "17365605df580ce0ea62a324172a5f5eee3eedd48315edbd1bc9f29f9305");
    CHECK(S, sym_rx.decrypt_group(span_of(exp_mode_b), ks, byte_span{ pt, sizeof pt }, res) == Status::Ok);
    CHECK(S, !res.individually_signed);
    CHECK(S, sym_tx.encrypt_group(alice, 2u, 5u, const_byte_span{ pt, res.plaintext_len },
                                  3u, false, byte_span{ enc, sizeof enc }, &enc_len) == Status::Ok);
    CHECK(S, bytes_eq(enc, enc_len, exp_mode_b));
}

// ---------------------------------------------------------------------------
// 09_ble_piconet_and_gateway.json
// ---------------------------------------------------------------------------
void test_09_ble_piconet_and_gateway() {
    const char* S = "09_ble_piconet_and_gateway";

    CHECK(S, bytes_eq(kBleServiceUuid, 16, hex_decode("61006c13f5e04462a5b04142258f333c")));
    CHECK(S, bytes_eq(kBleTxUuid,      16, hex_decode("206804d94dff4267b23b33dba003c9a5")));
    CHECK(S, bytes_eq(kBleRxUuid,      16, hex_decode("196fb5e0405444608d7385570c63feed")));
    CHECK(S, bytes_eq(kBleInfoUuid,    16, hex_decode("0e5873c9e0744da495f1919645649b10")));

    // 40-byte PiconetInfoRecord
    PiconetInfoRecord info{};
    info.proto_ver      = 1u;
    auto nid            = hex_decode("1122334455667788");
    std::memcpy(info.node_id, nid.data(), 8);
    info.role_flags     = 21u;
    info.gw_family_mask = 10u;
    info.max_frame_len  = 512u;
    std::uint8_t info_bytes[kPiconetInfoLen];
    CHECK(S, encode_piconet_info(info, byte_span{ info_bytes, kPiconetInfoLen }) == Status::Ok);
    auto exp_info = hex_decode("01112233445566778815000a00000000020000000000000000000000000000000000000000000000");
    CHECK(S, bytes_eq(info_bytes, kPiconetInfoLen, exp_info));
    PiconetInfoRecord info_dec{};
    CHECK(S, decode_piconet_info(const_byte_span{ info_bytes, kPiconetInfoLen }, info_dec) == Status::Ok);
    CHECK(S, info_dec.role_flags == 21u && info_dec.gw_family_mask == 10u && info_dec.max_frame_len == 512u);

    // BLE chunk framing & reassembly
    auto frame = hex_decode("05182b3e5164778a9db0c3d6e9fc0f2235485b6e8194a7bacde0f306192c3f5265788b9eb1c4d7eafd102336495c6f82");
    const std::vector<std::uint8_t> exp_chunks[3] = {
        hex_decode("0109300005182b3e5164778a9db0c3d6e9fc0f22"),
        hex_decode("0009100035485b6e8194a7bacde0f306192c3f52"),
        hex_decode("0209200065788b9eb1c4d7eafd102336495c6f82"),
    };
    BleChunkFramer framer;
    CHECK(S, framer.init(BleChannel::KestrelWire, 9u, span_of(frame), 20u) == Status::Ok);
    BleChunkReassembler reasm;
    std::uint8_t out_frame[kMaxBleFrameLen];
    BleCompletedFrame meta{};
    for (int i = 0; i < 3; ++i) {
        std::uint8_t chunk[32];
        std::size_t chunk_len = 0;
        CHECK(S, framer.next_chunk(byte_span{ chunk, sizeof chunk }, &chunk_len) == Status::Ok);
        CHECK(S, bytes_eq(chunk, chunk_len, exp_chunks[i]));
        bool complete = false;
        CHECK(S, reasm.push_chunk(const_byte_span{ chunk, chunk_len },
                                  1000u + static_cast<std::uint64_t>(i),
                                  byte_span{ out_frame, sizeof out_frame },
                                  &complete, &meta) == Status::Ok);
        CHECK(S, complete == (i == 2));
    }
    CHECK(S, meta.len == frame.size() && bytes_eq(out_frame, meta.len, frame));

    // GatewayEnvelope CBOR + Axiom G1 non-downgrade trust tier enforcement
    auto gw_cbor = hex_decode("a2000601af0000010102666578742d6c66030004686b732d62656e636805020644deadbeef0769616c6963652d6578740848010203040506070809000a000b000c781968656c6c6f2066726f6d2065787465726e616c20726164696f0d384d0e1855");
    GatewayEnvelope env{};
    CHECK(S, decode_gateway_envelope_cbor(span_of(gw_cbor), env) == Status::Ok);
    CHECK(S, env.dir == GatewayDir::InboundFromExternal);
    CHECK(S, env.src_net_family == net_family::kExtLoraPsk);
    CHECK(S, env.trust_tier == TrustTier::ExternalSharedSecret);
    CHECK(S, env.has_ext_rssi && env.ext_rssi_dbm == -78);
    CHECK(S, env.has_ext_snr  && env.ext_snr_tenths == 85);

    std::uint8_t dedup[16];
    gateway_dedup_key(env, dedup);
    CHECK(S, bytes_eq(dedup, 16, hex_decode("c2bff1ba0e833c5c4ac01a0f8c8d72a6")));

    std::uint8_t reenc[256];
    std::size_t  reenc_len = 0;
    CHECK(S, encode_gateway_envelope_cbor(env, byte_span{ reenc, sizeof reenc }, &reenc_len) == Status::Ok);
    CHECK(S, bytes_eq(reenc, reenc_len, gw_cbor));

    // Forged trust_tier = 0 (NativeKestrelVerified) inside GatewayEnvelope MUST be rejected (Axiom G1)!
    auto forged_gw = hex_decode("a2000601af0000010102666578742d6c66030004686b732d62656e636805000644deadbeef0769616c6963652d6578740848010203040506070809000a000b000c781968656c6c6f2066726f6d2065787465726e616c20726164696f0d384d0e1855");
    CHECK(S, decode_gateway_envelope_cbor(span_of(forged_gw), env) == Status::GatewayInvalidTrustTier);
}

// ---------------------------------------------------------------------------
// Three-protocol front door: meshy::identify() & 4-handler meshy::dispatch()
// ---------------------------------------------------------------------------
void test_three_protocol_front_door() {
    const char* S = "front_door";

    std::uint8_t sw = 0;
    CHECK(S, meshy::protocol_for_sync_word(0x56u) == meshy::Protocol::Kestrel);
    CHECK(S, meshy::sync_word_for(meshy::Protocol::Kestrel, &sw) && sw == 0x56u);
    CHECK(S, std::strcmp(meshy::to_string(meshy::Protocol::Kestrel), "Kestrel") == 0);

    auto ks_frame = hex_decode("030034120000128b0102030405060708aabbccdd07002a000000");
    meshy::Identified id = meshy::identify(ks_frame.data(), ks_frame.size(), meshy::kSyncWordKestrel);
    CHECK(S, id.protocol() == meshy::Protocol::Kestrel);
    CHECK(S, id.basis() == meshy::Basis::SyncWord);
    CHECK(S, id.fits_kestrel() && id.well_formed());
    CHECK(S, id.kestrel() != nullptr && id.meshtastic() == nullptr && id.meshcore() == nullptr);

    int ran_kestrel = 0, ran_other = 0;
    meshy::dispatch(id,
        [&](meshy::MeshtasticBytes) { ++ran_other; },
        [&](meshy::MeshCoreBytes)   { ++ran_other; },
        [&](meshy::KestrelBytes kb) {
            ++ran_kestrel;
            Frame f{};
            CHECK(S, decode_frame(kb, f) == Status::Ok);
            CHECK(S, f.header.frame_type == FrameType::DmData && f.header.seq == 42u);
        },
        [&](const meshy::Identified&) { ++ran_other; });
    CHECK(S, ran_kestrel == 1 && ran_other == 0);

    // Without sync word, a 26-byte Kestrel frame also fits Meshtastic (16..255 B), so it's ambiguous
    meshy::Identified no_sw = meshy::identify(ks_frame.data(), ks_frame.size());
    CHECK(S, no_sw.fits_kestrel() && no_sw.fits_meshtastic() && no_sw.ambiguous());
    CHECK(S, no_sw.protocol() == meshy::Protocol::Unknown);

    // Malformed bytes on Kestrel sync word still tag as Kestrel (sync word authority), well_formed() == false
    const std::uint8_t bad[4] = { 0xFF, 0xFF, 0xFF, 0xFF };
    meshy::Identified bad_id = meshy::identify(bad, sizeof bad, meshy::kSyncWordKestrel);
    CHECK(S, bad_id.protocol() == meshy::Protocol::Kestrel && !bad_id.well_formed());
}

// ---------------------------------------------------------------------------
// Zero-dep JSON vector pack loader (reads official Kestrel JSON packs from
// MESHY_KESTREL_VECTORS_DIR so tampering with checked-in vectors is caught).
// ---------------------------------------------------------------------------
std::string read_vector_file(const char* filename) {
#ifdef MESHY_KESTREL_VECTORS_DIR
    const std::string path = std::string(MESHY_KESTREL_VECTORS_DIR) + "/" + filename;
#else
    const std::string path = std::string("vectors/") + filename;
#endif
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return {};
    return std::string(std::istreambuf_iterator<char>(ifs),
                       std::istreambuf_iterator<char>());
}

std::string json_string_field(const std::string& doc, const char* key,
                              std::size_t start_pos = 0) {
    const std::string needle = std::string("\"") + key + "\"";
    std::size_t pos = doc.find(needle, start_pos);
    if (pos == std::string::npos) return {};
    pos = doc.find(':', pos + needle.size());
    if (pos == std::string::npos) return {};
    pos = doc.find('"', pos + 1);
    if (pos == std::string::npos) return {};
    const std::size_t end = doc.find('"', pos + 1);
    if (end == std::string::npos) return {};
    return doc.substr(pos + 1, end - pos - 1);
}

void test_checked_in_vector_packs() {
    const char* S = "json_vector_packs";

    // 01_wire_headers.json: decode valid header directly from disk
    const std::string d01 = read_vector_file("01_wire_headers.json");
    CHECK(S, !d01.empty());
    if (!d01.empty()) {
        const std::size_t vh = d01.find("\"valid_headers\"");
        const std::string hex = (vh != std::string::npos) ? json_string_field(d01, "encoded_hex", vh) : "";
        CHECK(S, !hex.empty());
        const auto raw = hex_decode(hex.c_str());
        Frame f{};
        CHECK(S, decode_frame(span_of(raw), f) == Status::Ok);
        CHECK(S, f.header.epoch > 0u);
    }

    // 02_deterministic_cbor.json: validate valid item directly from disk
    const std::string d02 = read_vector_file("02_deterministic_cbor.json");
    CHECK(S, !d02.empty());
    if (!d02.empty()) {
        const std::size_t vi = d02.find("\"valid_items\"");
        const std::string hex = (vi != std::string::npos) ? json_string_field(d02, "expected_hex", vi) : "";
        CHECK(S, !hex.empty());
        const auto raw = hex_decode(hex.c_str());
        CHECK(S, validate_deterministic_cbor(span_of(raw)) == Status::Ok);
    }

    // 09_ble_piconet_and_gateway.json: decode checked-in GatewayEnvelope CBOR
    const std::string d09 = read_vector_file("09_ble_piconet_and_gateway.json");
    CHECK(S, !d09.empty());
    if (!d09.empty()) {
        const std::string hex = json_string_field(d09, "cbor_hex");
        CHECK(S, !hex.empty());
        const auto raw = hex_decode(hex.c_str());
        GatewayEnvelope env{};
        CHECK(S, decode_gateway_envelope_cbor(span_of(raw), env) == Status::Ok);
        CHECK(S, env.dir == GatewayDir::InboundFromExternal);
        CHECK(S, env.trust_tier == TrustTier::ExternalSharedSecret);
    }

    if (crypto_available()) {
        // 03_identity_beacons.json: verify checked-in beacon directly from disk
        const std::string d03 = read_vector_file("03_identity_beacons.json");
        CHECK(S, !d03.empty());
        if (!d03.empty()) {
            const std::size_t vb_pos = d03.find("\"valid_beacon\"");
            const std::string bhex = (vb_pos != std::string::npos) ? json_string_field(d03, "frame_hex", vb_pos) : "";
            CHECK(S, !bhex.empty());
            const auto braw = hex_decode(bhex.c_str());
            VerifiedBeacon vb{};
            CHECK(S, verify_beacon(span_of(braw), vb) == Status::Ok);
        }

        // 04_noise_ik_and_ratchet.json: verify Noise_IK vectors directly from disk
        const std::string d04 = read_vector_file("04_noise_ik_and_ratchet.json");
        CHECK(S, !d04.empty());
        if (!d04.empty()) {
            const auto a_ed  = hex_decode(json_string_field(d04, "alice_ed_seed_hex").c_str());
            const auto a_x   = hex_decode(json_string_field(d04, "alice_x_seed_hex").c_str());
            const auto b_ed  = hex_decode(json_string_field(d04, "bob_ed_seed_hex").c_str());
            const auto b_x   = hex_decode(json_string_field(d04, "bob_x_seed_hex").c_str());
            const auto e_a   = hex_decode(json_string_field(d04, "e_alice_hex").c_str());
            const auto e_b   = hex_decode(json_string_field(d04, "e_bob_hex").c_str());
            const auto exp_m1 = hex_decode(json_string_field(d04, "expected_msg1_hex").c_str());
            const auto exp_m2 = hex_decode(json_string_field(d04, "expected_msg2_hex").c_str());
            const auto exp_hh = hex_decode(json_string_field(d04, "expected_handshake_hash_hex").c_str());
            NodeIdentity alice{}, bob{};
            CHECK(S, NodeIdentity::from_seeds(a_ed.data(), a_x.data(), alice) == Status::Ok);
            CHECK(S, NodeIdentity::from_seeds(b_ed.data(), b_x.data(), bob) == Status::Ok);
            NoiseHandshake hs_a{}, hs_b{};
            CHECK(S, hs_a.init(alice, bob.node_id, bob.ed_pub, bob.x_pub, true, e_a.data()) == Status::Ok);
            CHECK(S, hs_b.init(bob, alice.node_id, alice.ed_pub, alice.x_pub, false, e_b.data()) == Status::Ok);
            std::uint8_t dec1[64] = {}, dec2[64] = {}, m1[128] = {}, m2[128] = {};
            std::size_t dec1_len = 0, dec2_len = 0, m1_len = 0, m2_len = 0;
            CHECK(S, hs_b.read_msg1(span_of(exp_m1), byte_span{ dec1, sizeof dec1 }, &dec1_len) == Status::Ok);
            CHECK(S, hs_a.write_msg1(const_byte_span{ dec1, dec1_len }, byte_span{ m1, sizeof m1 }, &m1_len) == Status::Ok);
            CHECK(S, m1_len == exp_m1.size() && std::memcmp(m1, exp_m1.data(), m1_len) == 0);
            DmSession sb{}, sa{};
            CHECK(S, hs_a.read_msg2(span_of(exp_m2), byte_span{ dec2, sizeof dec2 }, &dec2_len, sa) == Status::Ok);
            CHECK(S, hs_b.write_msg2(const_byte_span{ dec2, dec2_len }, byte_span{ m2, sizeof m2 }, &m2_len, sb) == Status::Ok);
            CHECK(S, m2_len == exp_m2.size() && std::memcmp(m2, exp_m2.data(), m2_len) == 0);
            CHECK(S, std::memcmp(sa.handshake_hash(), exp_hh.data(), 32) == 0);
            CHECK(S, std::memcmp(sb.handshake_hash(), exp_hh.data(), 32) == 0);
        }

        // 05_sender_key_groups.json: verify Mode A & Mode B group vectors from disk
        const std::string d05 = read_vector_file("05_sender_key_groups.json");
        CHECK(S, !d05.empty());
        if (!d05.empty()) {
            const auto gid = hex_decode(json_string_field(d05, "group_id_hex").c_str());
            const auto exp_tag = hex_decode(json_string_field(d05, "expected_group_tag_hex").c_str());
            std::uint8_t tag[4] = {};
            derive_group_tag(gid.data(), tag);
            CHECK(S, exp_tag.size() == 4u && std::memcmp(tag, exp_tag.data(), 4) == 0);
        }
    }
}

// ---------------------------------------------------------------------------
// Security regression tests (PR #9 review hardening)
// ---------------------------------------------------------------------------
void test_security_gateway_trust_tier_bypass() {
    const char* S = "sec_gateway_trust";

    GatewayEnvelope env{};
    env.dir               = GatewayDir::InboundFromExternal;
    env.src_net_family    = net_family::kKestrel;  // forged family 0 on inbound!
    env.src_net_tag_len   = 2u;
    std::memcpy(env.src_net_tag, "MC", 2);
    env.dst_net_family    = net_family::kKestrel;
    env.dst_net_tag_len   = 2u;
    std::memcpy(env.dst_net_tag, "KS", 2);
    env.trust_tier        = TrustTier::NativeKestrelVerified;  // forged tier 0!
    env.origin_addr_len   = 4u;
    env.origin_addr[0]    = 0xAA;
    env.origin_msg_id_len = 4u;
    env.origin_msg_id[0]  = 0x01;
    env.payload_kind      = GatewayPayloadKind::Text;
    env.payload_len       = 2u;
    std::memcpy(env.payload, "hi", 2);

    // Must refuse InboundFromExternal claiming NativeKestrelVerified even with family 0
    CHECK(S, validate_gateway_envelope(env) == Status::GatewayInvalidTrustTier);

    // Must refuse InboundFromExternal with src_net_family == 0 even with lower trust tier
    env.trust_tier = TrustTier::ExternalUnauthenticated;
    CHECK(S, validate_gateway_envelope(env) == Status::GatewayInvalidField);

    // Must refuse CrossNetworkBridge claiming NativeKestrelVerified even with family 0
    env.dir        = GatewayDir::CrossNetworkBridge;
    env.trust_tier = TrustTier::NativeKestrelVerified;
    CHECK(S, validate_gateway_envelope(env) == Status::GatewayInvalidTrustTier);

    // Legitimate OutboundToExternal with family 0 + NativeKestrelVerified stays valid
    env.dir        = GatewayDir::OutboundToExternal;
    env.trust_tier = TrustTier::NativeKestrelVerified;
    CHECK(S, validate_gateway_envelope(env) == Status::Ok);
}

void test_security_crypto_hardening() {
    const char* S = "sec_crypto";

    // Helper: create two identities and an established Noise_IK session pair
    const std::uint8_t a_ed[32] = { 0x11, 0x22, 0x33, 0x44 };
    const std::uint8_t a_x[32]  = { 0x12, 0x23, 0x34, 0x45 };
    const std::uint8_t b_ed[32] = { 0x55, 0x66, 0x77, 0x88 };
    const std::uint8_t b_x[32]  = { 0x56, 0x67, 0x78, 0x89 };
    const std::uint8_t e_a[32]  = { 0x91, 0x92, 0x93, 0x94 };
    const std::uint8_t e_b[32]  = { 0xa1, 0xa2, 0xa3, 0xa4 };
    NodeIdentity alice{}, bob{};
    CHECK(S, NodeIdentity::from_seeds(a_ed, a_x, alice) == Status::Ok);
    CHECK(S, NodeIdentity::from_seeds(b_ed, b_x, bob) == Status::Ok);

    auto make_pair = [&](DmSession& sa, DmSession& sb) {
        NoiseHandshake ha{}, hb{};
        CHECK(S, ha.init(alice, bob.node_id, bob.ed_pub, bob.x_pub, true, e_a) == Status::Ok);
        CHECK(S, hb.init(bob, alice.node_id, alice.ed_pub, alice.x_pub, false, e_b) == Status::Ok);
        std::uint8_t m1[128] = {}, m2[128] = {}, dec[32] = {};
        std::size_t m1l = 0, m2l = 0, dl = 0;
        const std::uint8_t p1[] = { 0xa1, 0x00, 0x01 };
        CHECK(S, ha.write_msg1(span_of(p1), byte_span{ m1, sizeof m1 }, &m1l) == Status::Ok);
        CHECK(S, hb.read_msg1(const_byte_span{ m1, m1l }, byte_span{ dec, sizeof dec }, &dl) == Status::Ok);
        CHECK(S, hb.write_msg2(span_of(p1), byte_span{ m2, sizeof m2 }, &m2l, sb) == Status::Ok);
        CHECK(S, ha.read_msg2(const_byte_span{ m2, m2l }, byte_span{ dec, sizeof dec }, &dl, sa) == Status::Ok);
    };

    // 1. Atomic encrypt_dm: refused FrameTooLarge + 40 refused hop_start=9 sends
    //    must NOT advance ratchet or chain state.
    {
        DmSession sa{}, sb{};
        make_pair(sa, sb);
        const std::uint8_t dh_new[32] = { 0x41, 0x42, 0x43, 0x44 };
        std::uint8_t big_pt[206] = {};
        std::uint8_t frame[255]  = {};
        std::size_t flen = 0;
        CHECK(S, sa.encrypt_dm(1u, 1u, const_byte_span{ big_pt, sizeof big_pt }, 3u, false, false,
                               dh_new, byte_span{ frame, sizeof frame }, &flen) == Status::FrameTooLarge);
        const std::uint8_t ok_pt[] = { 0xa1, 0x00, 0x01 };
        for (int i = 0; i < 40; ++i) {
            CHECK(S, sa.encrypt_dm(1u, static_cast<std::uint32_t>(i + 2), span_of(ok_pt), 9u, false, false,
                                   nullptr, byte_span{ frame, sizeof frame }, &flen) == Status::InvalidHopCounts);
        }
        // Next valid send MUST still decrypt cleanly at Bob!
        CHECK(S, sa.encrypt_dm(1u, 50u, span_of(ok_pt), 3u, false, false,
                               nullptr, byte_span{ frame, sizeof frame }, &flen) == Status::Ok);
        FrameHeader hdr{};
        std::uint8_t pt[64] = {};
        std::size_t ptl = 0;
        CHECK(S, sb.decrypt_dm(const_byte_span{ frame, flen }, byte_span{ pt, sizeof pt }, hdr, &ptl) == Status::Ok);
        CHECK(S, ptl == sizeof ok_pt && std::memcmp(pt, ok_pt, ptl) == 0);
    }

    // 2. Crossing DH ratchet steps: both Alice and Bob step concurrently before
    //    receiving each other's frame -> both decrypt, converge to same root key,
    //    and subsequent messages + another DH step succeed in both directions!
    {
        DmSession sa{}, sb{};
        make_pair(sa, sb);
        const std::uint8_t dh_a1[32] = { 0x31, 0x32, 0x33, 0x34 };
        const std::uint8_t dh_b1[32] = { 0x61, 0x62, 0x63, 0x64 };
        const std::uint8_t dh_a2[32] = { 0x71, 0x72, 0x73, 0x74 };
        const std::uint8_t pt_a[] = { 0xa1, 0x00, 0x01 };
        const std::uint8_t pt_b[] = { 0xa1, 0x00, 0x02 };
        std::uint8_t fa[255] = {}, fb[255] = {}, out[64] = {};
        std::size_t fal = 0, fbl = 0, ol = 0;
        FrameHeader hdr{};

        CHECK(S, sa.encrypt_dm(1u, 1u, span_of(pt_a), 3u, false, false, dh_a1, byte_span{ fa, sizeof fa }, &fal) == Status::Ok);
        CHECK(S, sb.encrypt_dm(1u, 1u, span_of(pt_b), 3u, false, false, dh_b1, byte_span{ fb, sizeof fb }, &fbl) == Status::Ok);

        // Back-to-back unacked local DH step must be refused cleanly
        CHECK(S, sa.encrypt_dm(1u, 2u, span_of(pt_a), 3u, false, false, dh_a2, byte_span{ out, sizeof out }, &ol) == Status::InvalidHandshakeState);

        // Exchange crossing frames: BOTH must decrypt!
        CHECK(S, sb.decrypt_dm(const_byte_span{ fa, fal }, byte_span{ out, sizeof out }, hdr, &ol) == Status::Ok);
        CHECK(S, ol == sizeof pt_a && std::memcmp(out, pt_a, ol) == 0);
        CHECK(S, sa.decrypt_dm(const_byte_span{ fb, fbl }, byte_span{ out, sizeof out }, hdr, &ol) == Status::Ok);
        CHECK(S, ol == sizeof pt_b && std::memcmp(out, pt_b, ol) == 0);

        // Follow-up ordinary messages in the crossed generation work both ways
        CHECK(S, sa.encrypt_dm(1u, 2u, span_of(pt_a), 3u, false, false, nullptr, byte_span{ fa, sizeof fa }, &fal) == Status::Ok);
        CHECK(S, sb.decrypt_dm(const_byte_span{ fa, fal }, byte_span{ out, sizeof out }, hdr, &ol) == Status::Ok);
        CHECK(S, sb.encrypt_dm(1u, 2u, span_of(pt_b), 3u, false, false, nullptr, byte_span{ fb, sizeof fb }, &fbl) == Status::Ok);
        CHECK(S, sa.decrypt_dm(const_byte_span{ fb, fbl }, byte_span{ out, sizeof out }, hdr, &ol) == Status::Ok);

        // Next DH ratchet step after crossing reconciliation MUST converge!
        CHECK(S, sa.encrypt_dm(1u, 3u, span_of(pt_a), 3u, false, false, dh_a2, byte_span{ fa, sizeof fa }, &fal) == Status::Ok);
        CHECK(S, sb.decrypt_dm(const_byte_span{ fa, fal }, byte_span{ out, sizeof out }, hdr, &ol) == Status::Ok);
        CHECK(S, ol == sizeof pt_a && std::memcmp(out, pt_a, ol) == 0);
    }

    // 3. Lost DH-carrying frame: drop step 0 of new DH generation; subsequent
    //    frames carry dh_pub until ACKed, recover seamlessly, then shrink back to 4 B!
    {
        DmSession sa{}, sb{};
        make_pair(sa, sb);
        const std::uint8_t dh_a1[32] = { 0x81, 0x82, 0x83, 0x84 };
        const std::uint8_t pt[] = { 0xa1, 0x00, 0x01 };
        std::uint8_t f0[255] = {}, f1[255] = {}, f2[255] = {}, f3[255] = {}, out[64] = {};
        std::size_t f0l = 0, f1l = 0, f2l = 0, f3l = 0, ol = 0;
        FrameHeader hdr{};

        CHECK(S, sa.encrypt_dm(1u, 1u, span_of(pt), 3u, true, false, dh_a1, byte_span{ f0, sizeof f0 }, &f0l) == Status::Ok);
        // Simulate f0 lost over LoRa! Send f1 and f2 without new_dh_priv:
        CHECK(S, sa.encrypt_dm(1u, 2u, span_of(pt), 3u, true, false, nullptr, byte_span{ f1, sizeof f1 }, &f1l) == Status::Ok);
        CHECK(S, sa.encrypt_dm(1u, 3u, span_of(pt), 3u, true, false, nullptr, byte_span{ f2, sizeof f2 }, &f2l) == Status::Ok);
        // f1 and f2 should still carry the 36-byte DH header while unacked
        CHECK(S, f1l == f0l && f2l == f0l);

        // Bob decrypts f1 (recovering from dropped f0!) and f2 (idempotent repeated dh_pub!)
        CHECK(S, sb.decrypt_dm(const_byte_span{ f1, f1l }, byte_span{ out, sizeof out }, hdr, &ol) == Status::Ok);
        CHECK(S, sb.decrypt_dm(const_byte_span{ f2, f2l }, byte_span{ out, sizeof out }, hdr, &ol) == Status::Ok);

        // Bob sends ACK for f1 (epoch 1, seq 2) -> Alice verifies ACK -> f3 shrinks by 32 bytes!
        std::uint8_t ack_f[128] = {}, ack_dup[128] = {};
        std::size_t ack_l = 0, ack_l_dup = 0;
        CHECK(S, sb.build_ack_receipt(1u, 1u, 1u, 2u, 0u, 0u, 2u, byte_span{ ack_f, sizeof ack_f }, &ack_l) == Status::Ok);
        // Repeating ACK with same (epoch, seq) must be refused (nonce reuse prevention)!
        CHECK(S, sb.build_ack_receipt(1u, 1u, 1u, 3u, 0u, 0u, 2u, byte_span{ ack_dup, sizeof ack_dup }, &ack_l_dup) == Status::ReplayOrMissingKey);
        VerifiedAck vack{};
        CHECK(S, sa.verify_ack_receipt(const_byte_span{ ack_f, ack_l }, vack) == Status::Ok);
        CHECK(S, sa.encrypt_dm(1u, 4u, span_of(pt), 3u, false, false, nullptr, byte_span{ f3, sizeof f3 }, &f3l) == Status::Ok);
        CHECK(S, f3l + 32u == f0l);
        CHECK(S, sb.decrypt_dm(const_byte_span{ f3, f3l }, byte_span{ out, sizeof out }, hdr, &ol) == Status::Ok);
    }

    // 4. Mode B GroupChannel: refuse (epoch, seq) reuse on encrypt & reject replay on decrypt
    {
        const std::uint8_t gid[32] = { 0xaa, 0xbb, 0xcc };
        const std::uint8_t sec[32] = { 0x10, 0x20, 0x30, 0x40 };
        GroupChannel<8> g_tx{}, g_rx{};
        CHECK(S, g_tx.init(gid, GroupMode::SymmetricGroup, sec) == Status::Ok);
        CHECK(S, g_rx.init(gid, GroupMode::SymmetricGroup, sec) == Status::Ok);
        const std::uint8_t pt1[] = { 0xa1, 0x00, 0x01 };
        const std::uint8_t pt2[] = { 0xa1, 0x00, 0x02 };
        std::uint8_t f1[255] = {}, f2[255] = {}, out[64] = {};
        std::size_t f1l = 0, f2l = 0;
        CHECK(S, g_tx.encrypt_group(alice, 1u, 5u, span_of(pt1), 3u, false, byte_span{ f1, sizeof f1 }, &f1l) == Status::Ok);
        // Repeating (1, 5) or regressing to (1, 4) must fail!
        CHECK(S, g_tx.encrypt_group(alice, 1u, 5u, span_of(pt2), 3u, false, byte_span{ f2, sizeof f2 }, &f2l) == Status::ReplayOrMissingKey);
        CHECK(S, g_tx.encrypt_group(alice, 1u, 4u, span_of(pt2), 3u, false, byte_span{ f2, sizeof f2 }, &f2l) == Status::ReplayOrMissingKey);
        // Newer (1, 6) succeeds
        CHECK(S, g_tx.encrypt_group(alice, 1u, 6u, span_of(pt2), 3u, false, byte_span{ f2, sizeof f2 }, &f2l) == Status::Ok);

        // Mode B decrypt: out-of-order (1, 6) then (1, 5) accepted, replay rejected!
        KeyStore<4, 4> ks{};
        DecryptedGroupFrame res{};
        CHECK(S, g_rx.decrypt_group(const_byte_span{ f2, f2l }, ks, byte_span{ out, sizeof out }, res) == Status::Ok);
        CHECK(S, g_rx.decrypt_group(const_byte_span{ f2, f2l }, ks, byte_span{ out, sizeof out }, res) == Status::ReplayOrMissingKey);
        CHECK(S, g_rx.decrypt_group(const_byte_span{ f1, f1l }, ks, byte_span{ out, sizeof out }, res) == Status::Ok);
        CHECK(S, g_rx.decrypt_group(const_byte_span{ f1, f1l }, ks, byte_span{ out, sizeof out }, res) == Status::ReplayOrMissingKey);
    }

    // 5. Small-order Ed25519 public key forgery (01 00..00 with sig 01 00..00) MUST fail!
    {
        std::uint8_t small_pub[32] = {};
        small_pub[0] = 0x01u;
        std::uint8_t fake_sig[64] = {};
        fake_sig[0] = 0x01u;
        const std::uint8_t msg[] = { 'h', 'e', 'l', 'l', 'o' };
        CHECK(S, is_small_order_ed25519_pubkey(small_pub));
        CHECK(S, ed25519_verify_checked(small_pub, fake_sig, span_of(msg)) == Status::InvalidSignature);

        // Self-certifying beacon forged with small-order Ed25519 pubkey must be rejected!
        std::uint8_t forged_nid[8] = {};
        CHECK(S, derive_node_id(small_pub, forged_nid) == Status::Ok);
        FrameHeader hdr{};
        hdr.hop_limit    = 3u;
        hdr.frame_type   = FrameType::BeaconIdentity;
        hdr.hop_start    = 3u;
        hdr.is_broadcast = true;
        hdr.qos_class    = 0u;
        std::memcpy(hdr.src_id, forged_nid, 8);
        hdr.epoch = 1u;
        hdr.seq   = 1u;
        std::uint8_t bframe[kHeaderLen + 32u + 32u + 64u] = {};
        CHECK(S, encode_header(hdr, byte_span{ bframe, sizeof bframe }) == Status::Ok);
        std::memcpy(bframe + kHeaderLen, small_pub, 32);
        std::memcpy(bframe + kHeaderLen + 32, alice.x_pub, 32);
        std::memcpy(bframe + kHeaderLen + 64, fake_sig, 64);
        VerifiedBeacon vb{};
        CHECK(S, verify_beacon(const_byte_span{ bframe, sizeof bframe }, vb) == Status::InvalidSignature);
    }

    // 6. Transactional NoiseHandshake::read_msg1 and read_msg2 survive forged frames,
    //    and ACK_RECEIPT replay is rejected.
    {
        NoiseHandshake hsi{}, hsr{};
        const std::uint8_t e_i[32] = { 0x61, 0x62 };
        const std::uint8_t e_r[32] = { 0x63, 0x64 };
        CHECK(S, hsi.init(alice, bob.node_id, bob.ed_pub, bob.x_pub, true, e_i) == Status::Ok);
        CHECK(S, hsr.init(bob, alice.node_id, alice.ed_pub, alice.x_pub, false, e_r) == Status::Ok);
        // Phase guard: cannot read_msg2 before write_msg1!
        std::uint8_t dummy[64] = {}, pt[64] = {};
        std::size_t dummy_l = 0;
        DmSession tmp_s{};
        CHECK(S, hsi.read_msg2(const_byte_span{ dummy, 48 }, byte_span{ pt, sizeof pt }, &dummy_l, tmp_s) == Status::InvalidHandshakeState);
        // Write valid msg1
        std::uint8_t m1[160] = {}, m2[160] = {};
        std::size_t m1_l = 0, m2_l = 0;
        CHECK(S, hsi.write_msg1(const_byte_span{}, byte_span{ m1, sizeof m1 }, &m1_l) == Status::Ok);
        // Second write_msg1 must fail (phase guard)!
        CHECK(S, hsi.write_msg1(const_byte_span{}, byte_span{ m2, sizeof m2 }, &m2_l) == Status::InvalidHandshakeState);
        // Corrupt msg1 -> read_msg1 fails WITHOUT corrupting responder handshake state
        std::uint8_t bad_m1[160] = {};
        std::memcpy(bad_m1, m1, m1_l);
        bad_m1[m1_l - 1u] ^= 0xFFu;
        CHECK(S, hsr.read_msg1(const_byte_span{ bad_m1, m1_l }, byte_span{ pt, sizeof pt }, &dummy_l) != Status::Ok);
        // Genuine msg1 MUST still succeed!
        CHECK(S, hsr.read_msg1(const_byte_span{ m1, m1_l }, byte_span{ pt, sizeof pt }, &dummy_l) == Status::Ok);
        DmSession sb{};
        CHECK(S, hsr.write_msg2(const_byte_span{}, byte_span{ m2, sizeof m2 }, &m2_l, sb) == Status::Ok);
        // Corrupt msg2 -> read_msg2 fails WITHOUT corrupting initiator handshake state
        std::uint8_t bad_m2[160] = {};
        std::memcpy(bad_m2, m2, m2_l);
        bad_m2[m2_l - 1u] ^= 0xFFu;
        DmSession sa{};
        CHECK(S, hsi.read_msg2(const_byte_span{ bad_m2, m2_l }, byte_span{ pt, sizeof pt }, &dummy_l, sa) != Status::Ok);
        // Genuine msg2 MUST still succeed!
        CHECK(S, hsi.read_msg2(const_byte_span{ m2, m2_l }, byte_span{ pt, sizeof pt }, &dummy_l, sa) == Status::Ok);
        CHECK(S, sa.sas_code() == sb.sas_code());

        // Replayed ACK_RECEIPT MUST be rejected!
        std::uint8_t ack_f[128] = {};
        std::size_t ack_l = 0;
        CHECK(S, sb.build_ack_receipt(1u, 1u, 1u, 1u, 0u, 0u, 2u, byte_span{ ack_f, sizeof ack_f }, &ack_l) == Status::Ok);
        VerifiedAck vack{};
        CHECK(S, sa.verify_ack_receipt(const_byte_span{ ack_f, ack_l }, vack) == Status::Ok);
        CHECK(S, sa.verify_ack_receipt(const_byte_span{ ack_f, ack_l }, vack) == Status::ReplayOrMissingKey);

        // Crossing DH step with lost first frame from B + ACK from B in between:
        // A's verify_ack_receipt must NOT wipe prev_dh_priv_/prev_root_key_, so B's
        // repeated stepped frame still reconciles cleanly.
        std::uint8_t dh_a[32] = { 0xA1 }, dh_b[32] = { 0xB2 }, dh_b2[32] = { 0xB3 };
        const std::uint8_t msg_a[] = { 0xA1u, 0x00u, 0x01u };
        const std::uint8_t msg_b[] = { 0xA1u, 0x00u, 0x01u };
        std::uint8_t fa[255] = {}, fb1[255] = {}, fb2[255] = {}, fb3[255] = {}, ack_b[128] = {}, dec[128] = {};
        std::size_t fa_l = 0, fb1_l = 0, fb2_l = 0, fb3_l = 0, ack_bl = 0, dec_l = 0;
        FrameHeader dec_h{};
        CHECK(S, sa.encrypt_dm(1u, 10u, span_of(msg_a), 3u, true, false, dh_a, byte_span{ fa, sizeof fa }, &fa_l) == Status::Ok);
        CHECK(S, sb.encrypt_dm(1u, 10u, span_of(msg_b), 3u, true, false, dh_b, byte_span{ fb1, sizeof fb1 }, &fb1_l) == Status::Ok);
        // fb1 is lost on the air; B receives fa and sends ACK_RECEIPT back to A.
        CHECK(S, sb.decrypt_dm(const_byte_span{ fa, fa_l }, byte_span{ dec, sizeof dec }, dec_h, &dec_l) == Status::Ok);
        CHECK(S, sb.build_ack_receipt(1u, 11u, 1u, 10u, 0u, 0u, 2u, byte_span{ ack_b, sizeof ack_b }, &ack_bl) == Status::Ok);
        CHECK(S, sa.verify_ack_receipt(const_byte_span{ ack_b, ack_bl }, vack) == Status::Ok);
        // B sends its next frame of the same generation (repeating dh_b per RFC-0003 §3.3).
        CHECK(S, sb.encrypt_dm(1u, 12u, span_of(msg_b), 3u, false, false, nullptr, byte_span{ fb2, sizeof fb2 }, &fb2_l) == Status::Ok);
        CHECK(S, sa.decrypt_dm(const_byte_span{ fb2, fb2_l }, byte_span{ dec, sizeof dec }, dec_h, &dec_l) == Status::Ok);
        // And a subsequent DH step from B also succeeds cleanly.
        CHECK(S, sb.encrypt_dm(1u, 13u, span_of(msg_b), 3u, false, false, dh_b2, byte_span{ fb3, sizeof fb3 }, &fb3_l) == Status::Ok);
        CHECK(S, sa.decrypt_dm(const_byte_span{ fb3, fb3_l }, byte_span{ dec, sizeof dec }, dec_h, &dec_l) == Status::Ok);

        // Skipped-key staging buffer bounded to kMaxSkippedKeys (32) + out-of-order decrypt.
        std::uint8_t ooo_frames[4][255] = {};
        std::size_t ooo_lens[4] = {};
        for (int i = 0; i < 4; ++i) {
            CHECK(S, sa.encrypt_dm(1u, static_cast<std::uint32_t>(20 + i), span_of(msg_a), 3u, false, false, nullptr,
                                   byte_span{ ooo_frames[i], sizeof ooo_frames[i] }, &ooo_lens[i]) == Status::Ok);
        }
        CHECK(S, sb.decrypt_dm(const_byte_span{ ooo_frames[3], ooo_lens[3] }, byte_span{ dec, sizeof dec }, dec_h, &dec_l) == Status::Ok);
        CHECK(S, sb.decrypt_dm(const_byte_span{ ooo_frames[0], ooo_lens[0] }, byte_span{ dec, sizeof dec }, dec_h, &dec_l) == Status::Ok);
        // Skipping > kMaxSkippedKeys (16) within kMaxSkipAdvance (32) keeps only the
        // newest 16 skipped keys (oldest skipped frame evicted cleanly), while jumping
        // past kMaxSkipAdvance (32) returns SkipLimitExceeded without corrupting state.
        std::uint8_t first_skipped[255] = {}, newest_skipped[255] = {};
        std::size_t first_skipped_l = 0, newest_skipped_l = 0;
        for (int i = 0; i < 20; ++i) {
            CHECK(S, sa.encrypt_dm(1u, static_cast<std::uint32_t>(30 + i), span_of(msg_a), 3u, false, false, nullptr,
                                   byte_span{ fa, sizeof fa }, &fa_l) == Status::Ok);
            if (i == 0) {
                std::memcpy(first_skipped, fa, fa_l);
                first_skipped_l = fa_l;
            } else if (i == 18) {
                std::memcpy(newest_skipped, fa, fa_l);
                newest_skipped_l = fa_l;
            }
        }
        CHECK(S, sb.decrypt_dm(const_byte_span{ fa, fa_l }, byte_span{ dec, sizeof dec }, dec_h, &dec_l) == Status::Ok);
        CHECK(S, sb.decrypt_dm(const_byte_span{ newest_skipped, newest_skipped_l }, byte_span{ dec, sizeof dec }, dec_h, &dec_l) == Status::Ok);
        CHECK(S, sb.decrypt_dm(const_byte_span{ first_skipped, first_skipped_l }, byte_span{ dec, sizeof dec }, dec_h, &dec_l) == Status::ReplayOrMissingKey);
        for (int i = 0; i < 34; ++i) {
            CHECK(S, sa.encrypt_dm(1u, static_cast<std::uint32_t>(100 + i), span_of(msg_a), 3u, false, false, nullptr,
                                   byte_span{ fa, sizeof fa }, &fa_l) == Status::Ok);
        }
        CHECK(S, sb.decrypt_dm(const_byte_span{ fa, fa_l }, byte_span{ dec, sizeof dec }, dec_h, &dec_l) == Status::SkipLimitExceeded);
    }

    // 7. (nullptr, len > 0) MUST fail closed without over-read!
    {
        const std::uint8_t key[32] = { 0x11 };
        const std::uint8_t nonce[12] = { 0x22 };
        std::uint8_t out[32] = {};
        std::size_t ol = 0;
        CHECK(S, aead_encrypt_detached(key, nonce, const_byte_span{ nullptr, 8u }, const_byte_span{},
                                       byte_span{ out, sizeof out }, &ol) != Status::Ok);
        CHECK(S, ed25519_verify_checked(alice.ed_pub, out, const_byte_span{ nullptr, 8u }) == Status::InvalidSignature);
    }

    // 8. KeyStore: full pinned table preserves observed peer, FIFO eviction clears
    //    link-probe replay state, and pin_peer carries over link-probe replay state.
    {
        KeyStore<1, 4> ks{};
        CHECK(S, ks.pin_peer(alice.node_id, alice.ed_pub, alice.x_pub) == KeyStoreStatus::Ok);
        std::uint8_t b_frame[255] = {};
        std::size_t b_len = 0;
        CHECK(S, build_beacon(bob, 1u, 1u, const_byte_span{}, 3u, false, byte_span{ b_frame, sizeof b_frame }, &b_len) == Status::Ok);
        VerifiedBeacon vb{};
        CHECK(S, verify_beacon(const_byte_span{ b_frame, b_len }, vb) == Status::Ok);
        CHECK(S, ks.observe_beacon(vb) == KeyStoreStatus::Ok);
        CHECK(S, ks.pin_peer(bob.node_id, bob.ed_pub, bob.x_pub) == KeyStoreStatus::PinnedStoreFull);
        CHECK(S, ks.get(bob.node_id) != nullptr); // bob still preserved in observed!

        // Stateful verify_link_probe rejects replayed LINK_CONTROL probe!
        std::uint8_t lp[128] = {};
        std::size_t lp_l = 0;
        CHECK(S, build_link_probe(bob, 1u, 1u, 1u, byte_span{ lp, sizeof lp }, &lp_l) == Status::Ok);
        FrameHeader lh{};
        std::uint8_t rbyte = 0;
        CHECK(S, verify_link_probe(const_byte_span{ lp, lp_l }, ks, lh, rbyte) == Status::Ok);
        CHECK(S, verify_link_probe(const_byte_span{ lp, lp_l }, ks, lh, rbyte) == Status::ReplayOrMissingKey);

        // Pinning an observed peer MUST carry over (last_link_epoch, last_link_seq).
        KeyStore<2, 2> ks_pin{};
        CHECK(S, ks_pin.observe_beacon(vb) == KeyStoreStatus::Ok);
        CHECK(S, verify_link_probe(const_byte_span{ lp, lp_l }, ks_pin, lh, rbyte) == Status::Ok);
        CHECK(S, ks_pin.pin_peer(bob.node_id, bob.ed_pub, bob.x_pub) == KeyStoreStatus::Ok);
        CHECK(S, verify_link_probe(const_byte_span{ lp, lp_l }, ks_pin, lh, rbyte) == Status::ReplayOrMissingKey);

        // Evicting an observed peer MUST zero (last_link_epoch, last_link_seq) for the new occupant.
        NodeIdentity carol{};
        const std::uint8_t sc_ed[32] = { 0xC1, 0xC2 }, sc_x[32] = { 0xC3, 0xC4 };
        CHECK(S, NodeIdentity::from_seeds(sc_ed, sc_x, carol) == Status::Ok);
        KeyStore<1, 2> ks_ev{};
        std::uint8_t ba[255] = {}, bc[255] = {};
        std::size_t ba_l = 0, bc_l = 0;
        VerifiedBeacon vba{}, vbc{};
        CHECK(S, build_beacon(alice, 1u, 1u, const_byte_span{}, 3u, false, byte_span{ ba, sizeof ba }, &ba_l) == Status::Ok);
        CHECK(S, verify_beacon(const_byte_span{ ba, ba_l }, vba) == Status::Ok);
        CHECK(S, ks_ev.observe_beacon(vba) == KeyStoreStatus::Ok); // slot 0 = alice
        CHECK(S, ks_ev.observe_beacon(vb)  == KeyStoreStatus::Ok); // slot 1 = bob
        std::uint8_t lp_bob_hi[128] = {}, lp_carol[128] = {};
        std::size_t lp_bob_hi_l = 0, lp_carol_l = 0;
        CHECK(S, build_link_probe(bob, 5u, 1001u, 1u, byte_span{ lp_bob_hi, sizeof lp_bob_hi }, &lp_bob_hi_l) == Status::Ok);
        CHECK(S, verify_link_probe(const_byte_span{ lp_bob_hi, lp_bob_hi_l }, ks_ev, lh, rbyte) == Status::Ok);
        // Observe carol -> evicts alice, shifts bob to slot 0, installs carol in slot 1.
        CHECK(S, build_beacon(carol, 1u, 1u, const_byte_span{}, 3u, false, byte_span{ bc, sizeof bc }, &bc_l) == Status::Ok);
        CHECK(S, verify_beacon(const_byte_span{ bc, bc_l }, vbc) == Status::Ok);
        CHECK(S, ks_ev.observe_beacon(vbc) == KeyStoreStatus::Ok);
        CHECK(S, build_link_probe(carol, 1u, 2u, 1u, byte_span{ lp_carol, sizeof lp_carol }, &lp_carol_l) == Status::Ok);
        CHECK(S, verify_link_probe(const_byte_span{ lp_carol, lp_carol_l }, ks_ev, lh, rbyte) == Status::Ok);
    }

    // 9. Non-canonical y >= 2^255-19 MUST be rejected identically on all backends!
    {
        std::uint8_t non_canon[32];
        std::memset(non_canon, 0xFF, sizeof non_canon);
        non_canon[0]  = 0xEDu; // y = 2^255 - 19 = p
        non_canon[31] = 0x7Fu;
        CHECK(S, !is_canonical_ed25519_y(non_canon));
        std::uint8_t fake_sig[64] = {};
        const std::uint8_t msg[] = { 'x' };
        CHECK(S, ed25519_verify_checked(non_canon, fake_sig, span_of(msg)) == Status::InvalidSignature);
        // y = p + 2 is non-canonical and NOT in the small-order table -> KeyStore MUST reject via is_canonical_ed25519_y.
        std::uint8_t non_canon_p2[32];
        std::memset(non_canon_p2, 0xFF, sizeof non_canon_p2);
        non_canon_p2[0]  = 0xEFu;
        non_canon_p2[31] = 0x7Fu;
        CHECK(S, !is_canonical_ed25519_y(non_canon_p2));
        CHECK(S, !is_small_order_ed25519_pubkey(non_canon_p2));
        std::uint8_t nc_id[8] = {};
        CHECK(S, derive_node_id(non_canon_p2, nc_id) == Status::Ok);
        KeyStore<2, 2> ks_nc{};
        CHECK(S, ks_nc.pin_peer(nc_id, non_canon_p2, alice.x_pub) == KeyStoreStatus::NodeIdMismatch);
    }

    // 10. Wire, gateway, group, BLE piconet, and send-step exhaustion invariants.
    {
        std::uint8_t b_frame[255] = {};
        std::size_t b_len = 0;
        CHECK(S, build_beacon(alice, 1u, 1u, const_byte_span{}, 3u, false, byte_span{ b_frame, sizeof b_frame }, &b_len) == Status::Ok);

        std::uint8_t r_out[512] = {};
        std::size_t r_len = 0;
        CHECK(S, build_relay(const_byte_span{ b_frame, b_len }, 0x1234u, 0u, kTransitViaBridge,
                             byte_span{ r_out, sizeof r_out }, &r_len) == Status::InvalidFieldCombination);

        // build_relay max_mtu enforcement: default 255 rejects 300 B BLE frame; explicit 512 accepts it.
        std::uint8_t ble_frame[300] = {};
        std::memcpy(ble_frame, b_frame, kHeaderLen);
        CHECK(S, build_relay(const_byte_span{ ble_frame, sizeof ble_frame }, 0x1234u, 0u, 0u,
                             byte_span{ r_out, sizeof r_out }, &r_len) == Status::InvalidLength);
        CHECK(S, build_relay(const_byte_span{ ble_frame, sizeof ble_frame }, 0x1234u, 0u, 0u,
                             byte_span{ r_out, sizeof r_out }, &r_len, kMaxBleFrameLen) == Status::Ok);
        CHECK(S, r_len == sizeof ble_frame);

        // Empty CBOR map and forbidden admin/SKD ports rejected in GroupChannel.
        const std::uint8_t empty_map[] = { 0xA0u };
        CHECK(S, detail::check_group_allowed_port(span_of(empty_map)) != Status::Ok);
        const std::uint8_t admin_map[] = { 0xA1u, 0x00u, 0x04u };
        CHECK(S, detail::check_group_allowed_port(span_of(admin_map)) == Status::DmOnlyPortForbidden);

        // RFC-0006 §4.3 network tag character set: printable ASCII 0x21..=0x7E accepted, others rejected.
        const char* valid_tags[] = { "mc:us", "mt#public", "rns/0", "a+b", "ks@home", "*", "LongFast" };
        for (const char* t : valid_tags) {
            CHECK(S, validate_net_tag(reinterpret_cast<const std::uint8_t*>(t), std::strlen(t)) == Status::Ok);
        }
        const std::uint8_t bad_sp[]   = { 'a', ' ', 'b' };
        const std::uint8_t bad_ctrl[] = { 'a', 0x1Fu, 'b' };
        const std::uint8_t bad_del[]  = { 'a', 0x7Fu };
        const std::uint8_t bad_hi[]   = { 'a', 0x80u };
        CHECK(S, validate_net_tag(bad_sp, sizeof bad_sp)     == Status::GatewayInvalidNetTag);
        CHECK(S, validate_net_tag(bad_ctrl, sizeof bad_ctrl) == Status::GatewayInvalidNetTag);
        CHECK(S, validate_net_tag(bad_del, sizeof bad_del)   == Status::GatewayInvalidNetTag);
        CHECK(S, validate_net_tag(bad_hi, sizeof bad_hi)     == Status::GatewayInvalidNetTag);

        // GatewayEnvelope enum range validation: start from a valid envelope and corrupt only `dir`.
        GatewayEnvelope bad_env{};
        bad_env.dir = GatewayDir::InboundFromExternal;
        bad_env.src_net_family = net_family::kExtLoraPsk;
        bad_env.src_net_tag[0] = 'a'; bad_env.src_net_tag_len = 1u;
        bad_env.dst_net_tag[0] = 'b'; bad_env.dst_net_tag_len = 1u;
        bad_env.trust_tier = TrustTier::ExternalSharedSecret;
        bad_env.origin_addr[0] = 0x01u; bad_env.origin_addr_len = 1u;
        bad_env.origin_msg_id[0] = 1u; bad_env.origin_msg_id[1] = 2u;
        bad_env.origin_msg_id[2] = 3u; bad_env.origin_msg_id[3] = 4u;
        bad_env.origin_msg_id_len = 4u;
        bad_env.payload_kind = GatewayPayloadKind::Text;
        bad_env.payload[0] = 'x';     bad_env.payload_len = 1u;
        CHECK(S, validate_gateway_envelope(bad_env) == Status::Ok);
        bad_env.dir = static_cast<GatewayDir>(99);
        CHECK(S, validate_gateway_envelope(bad_env) == Status::GatewayInvalidField);

        // BLE piconet reassembler & framer hardening checks.
        BleChunkFramer framer{};
        std::uint8_t sample_f[32] = {};
        CHECK(S, framer.init(BleChannel::KestrelWire, 1u, const_byte_span{ sample_f, sizeof sample_f }, 20u) == Status::Ok);
        // Re-init with invalid MTU must clear ready_ so next_chunk fails cleanly.
        CHECK(S, framer.init(BleChannel::KestrelWire, 2u, const_byte_span{ sample_f, sizeof sample_f }, 10u) == Status::BleMtuTooSmall);
        std::uint8_t cbuf[32] = {};
        std::size_t clen = 99u;
        CHECK(S, framer.next_chunk(byte_span{ cbuf, sizeof cbuf }, &clen) == Status::Ok && clen == 0u);

        BleChunkReassembler reasm{};
        std::uint8_t fbuf[512] = {};
        bool done = false;
        BleCompletedFrame meta{};
        // START with total_len < kHeaderLen (5 < 26) must be rejected.
        const std::uint8_t short_start[9] = { 0x03u, 0x01u, 0x05u, 0x00u, 1, 2, 3, 4, 5 };
        CHECK(S, reasm.push_chunk(span_of(short_start), 1000u, byte_span{ fbuf, sizeof fbuf }, &done, &meta) == Status::InvalidLength);
        // START without END where payload.size == total_len (26) must be rejected.
        std::uint8_t full_no_end[30] = { 0x01u, 0x02u, 0x1Au, 0x00u };
        CHECK(S, reasm.push_chunk(span_of(full_no_end), 1000u, byte_span{ fbuf, sizeof fbuf }, &done, &meta) == Status::InvalidLength);
        // Backwards clock (now_ms < started_ms_) must trigger BleReassemblyTimeout.
        std::uint8_t valid_start[20] = { 0x01u, 0x03u, 0x20u, 0x00u };
        std::uint8_t valid_cont[20]  = { 0x02u, 0x03u, 0x10u, 0x00u };
        CHECK(S, reasm.push_chunk(span_of(valid_start), 5000u, byte_span{ fbuf, sizeof fbuf }, &done, &meta) == Status::Ok);
        CHECK(S, reasm.push_chunk(span_of(valid_cont),  4000u, byte_span{ fbuf, sizeof fbuf }, &done, &meta) == Status::BleReassemblyTimeout);

        // Send-step 0xFFFF exhaustion refusal in DmSession::encrypt_dm.
        NoiseHandshake hsi2{}, hsr2{};
        const std::uint8_t e1[32] = { 0x71 }, e2[32] = { 0x72 };
        CHECK(S, hsi2.init(alice, bob.node_id, bob.ed_pub, bob.x_pub, true, e1) == Status::Ok);
        CHECK(S, hsr2.init(bob, alice.node_id, alice.ed_pub, alice.x_pub, false, e2) == Status::Ok);
        std::uint8_t m1b[160] = {}, m2b[160] = {}, ptb[64] = {};
        std::size_t m1bl = 0, m2bl = 0, ptbl = 0;
        DmSession sa2{}, sb2{};
        CHECK(S, hsi2.write_msg1(const_byte_span{}, byte_span{ m1b, sizeof m1b }, &m1bl) == Status::Ok);
        CHECK(S, hsr2.read_msg1(const_byte_span{ m1b, m1bl }, byte_span{ ptb, sizeof ptb }, &ptbl) == Status::Ok);
        CHECK(S, hsr2.write_msg2(const_byte_span{}, byte_span{ m2b, sizeof m2b }, &m2bl, sb2) == Status::Ok);
        CHECK(S, hsi2.read_msg2(const_byte_span{ m2b, m2bl }, byte_span{ ptb, sizeof ptb }, &ptbl, sa2) == Status::Ok);
        const std::uint8_t tiny[] = { 0xA1u, 0x00u, 0x01u };
        std::uint8_t df[128] = {};
        std::size_t dfl = 0;
        for (std::uint32_t step = 0; step < 65535u; ++step) {
            const Status es = sa2.encrypt_dm(1u, step + 1u, span_of(tiny), 0u, false, false, nullptr,
                                             byte_span{ df, sizeof df }, &dfl);
            if (es != Status::Ok) {
                CHECK(S, false);
                break;
            }
        }
        CHECK(S, sa2.encrypt_dm(1u, 65536u, span_of(tiny), 0u, false, false, nullptr,
                                byte_span{ df, sizeof df }, &dfl) == Status::InvalidHandshakeState);

        // NoiseCipherState UINT64_MAX nonce exhaustion refusal (RFC Noise §5.1).
        detail::NoiseCipherState ncs{};
        const std::uint8_t nk[32] = { 0x5Au };
        ncs.initialize_key(nk);
        ncs.set_nonce_for_test(0xFFFFFFFFFFFFFFFFull);
        std::uint8_t ct_buf[32] = {};
        std::size_t ct_len = 0;
        CHECK(S, ncs.encrypt_with_ad(const_byte_span{}, span_of(tiny),
                                     byte_span{ ct_buf, sizeof ct_buf }, &ct_len) == Status::InvalidHandshakeState);
        CHECK(S, ncs.decrypt_with_ad(const_byte_span{}, const_byte_span{ ct_buf, 20u },
                                     byte_span{ df, sizeof df }, &dfl) == Status::InvalidHandshakeState);
    }
}

void test_rfc_wire_audit_sync() {
    const char* S = "rfc_wire_audit_sync";

    // 1. RFC-0004 §2.1 full-frame relay dedup digest covers frame[6..], catching tail mutations.
    {
        std::uint8_t f1[kHeaderLen + 64] = {};
        FrameHeader h{};
        h.hop_limit = 3; h.hop_start = 3;
        h.frame_type = FrameType::DmData;
        h.src_id[0] = 0x11; h.dst_tag[0] = 0x22;
        h.epoch = 1; h.seq = 7;
        CHECK(S, encode_header(h, byte_span{ f1, sizeof f1 }) == Status::Ok);
        for (std::size_t i = kHeaderLen; i < sizeof f1; ++i) f1[i] = static_cast<std::uint8_t>(i);
        std::uint8_t f2[sizeof f1];
        std::memcpy(f2, f1, sizeof f1);
        f2[sizeof f2 - 1u] ^= 0x80u;  // mutate tail byte well past first 32 body bytes
        std::uint8_t d1[12] = {}, d2[12] = {}, d3[12] = {};
        CHECK(S, frame_relay_digest(const_byte_span{ f1, sizeof f1 }, d1) == Status::Ok);
        CHECK(S, frame_relay_digest(const_byte_span{ f2, sizeof f2 }, d2) == Status::Ok);
        CHECK(S, !ct_equal(d1, d2, 12u));
        // Mutating mutable prefix [0..6] must NOT change relay digest.
        f1[0] = 2u; f1[4] = 0xAAu;
        CHECK(S, frame_relay_digest(const_byte_span{ f1, sizeof f1 }, d3) == Status::Ok);
        CHECK(S, ct_equal(d1, d3, 12u));
    }

    // 2. SX126x / AN1200.13 LDRO threshold parity (t_sym >= 16.38 ms).
    {
        CHECK(S, lora_should_enable_ldro(12u, 250.0f));
        CHECK(S, !lora_should_enable_ldro(11u, 250.0f));
        CHECK(S, lora_should_enable_ldro(11u, 125.0f));
        CHECK(S, !lora_should_enable_ldro(10u, 125.0f));
        CHECK(S, !lora_should_enable_ldro(9u, 250.0f));
        CHECK(S, !lora_should_enable_ldro(4u, 125.0f));
    }

    // 3. RFC-0006 §5.2 private gateway family transit bit (never 0 / never shifts >= 32).
    {
        CHECK(S, family_transit_bit(0u) == 1u);
        CHECK(S, family_transit_bit(1u) == 2u);
        CHECK(S, family_transit_bit(31u) == (std::uint32_t{1} << 31));
        CHECK(S, family_transit_bit(128u) == (std::uint32_t{1} << 31));
        CHECK(S, family_transit_bit(255u) == (std::uint32_t{1} << 31));
    }

    if (!crypto_available()) return;

    // 4. RFC-0003 §3.1 Noise_IK header-bound handshake (write/read_msg1_bound & msg2_bound).
    {
        const std::uint8_t a_ed[32] = { 0x11 }; const std::uint8_t a_x[32] = { 0x12 };
        const std::uint8_t b_ed[32] = { 0x21 }; const std::uint8_t b_x[32] = { 0x22 };
        NodeIdentity a{}, b{};
        CHECK(S, NodeIdentity::from_seeds(a_ed, a_x, a) == Status::Ok);
        CHECK(S, NodeIdentity::from_seeds(b_ed, b_x, b) == Status::Ok);

        const std::uint8_t hdr1[20] = { 0x11, 0x03, 1,2,3,4,5,6,7,8, 9,10,11,12, 1,0, 1,0,0,0 };
        std::uint8_t hdr1_bad[20];
        std::memcpy(hdr1_bad, hdr1, 20);
        hdr1_bad[16] = 2u;  // attacker rewrites seq 1 -> 2

        const std::uint8_t ea[32] = { 0x51 };
        const std::uint8_t eb[32] = { 0x52 };
        NoiseHandshake ha{}, hb_bad{}, hb{};
        CHECK(S, ha.init(a, b.node_id, b.ed_pub, b.x_pub, true, ea) == Status::Ok);
        CHECK(S, hb_bad.init(b, a.node_id, a.ed_pub, a.x_pub, false, eb) == Status::Ok);
        CHECK(S, hb.init(b, a.node_id, a.ed_pub, a.x_pub, false, eb) == Status::Ok);

        std::uint8_t m1[160] = {}, pt[64] = {};
        std::size_t n1 = 0, pn = 0;
        CHECK(S, ha.write_msg1_bound(const_byte_span{ hdr1, 20 }, const_byte_span{},
                                     byte_span{ m1, sizeof m1 }, &n1) == Status::Ok);
        CHECK(S, hb_bad.read_msg1_bound(const_byte_span{ hdr1_bad, 20 },
                                        const_byte_span{ m1, n1 },
                                        byte_span{ pt, sizeof pt }, &pn) == Status::AuthFailed);
        CHECK(S, hb.read_msg1_bound(const_byte_span{ hdr1, 20 },
                                    const_byte_span{ m1, n1 },
                                    byte_span{ pt, sizeof pt }, &pn) == Status::Ok);

        const std::uint8_t hdr2[20] = { 0x11, 0x03, 9,8,7,6,5,4,3,2, 1,2,3,4, 1,0, 5,0,0,0 };
        std::uint8_t hdr2_bad[20];
        std::memcpy(hdr2_bad, hdr2, 20);
        hdr2_bad[14] = 9u;  // attacker tampers epoch
        std::uint8_t m2[160] = {};
        std::size_t n2 = 0;
        DmSession sb{}, sa{};
        CHECK(S, hb.write_msg2_bound(const_byte_span{ hdr2, 20 }, const_byte_span{},
                                     byte_span{ m2, sizeof m2 }, &n2, sb) == Status::Ok);
        CHECK(S, ha.read_msg2_bound(const_byte_span{ hdr2_bad, 20 },
                                    const_byte_span{ m2, n2 },
                                    byte_span{ pt, sizeof pt }, &pn, sa) == Status::AuthFailed);
        CHECK(S, ha.read_msg2_bound(const_byte_span{ hdr2, 20 },
                                    const_byte_span{ m2, n2 },
                                    byte_span{ pt, sizeof pt }, &pn, sa) == Status::Ok);
        CHECK(S, sa.sas_code() == sb.sas_code());

        // 5. BLE 512-byte MTU DM round-trip (RFC-0006 §2.3).
        std::uint8_t big_cbor[300];
        CborWriter cw(byte_span{ big_cbor, sizeof big_cbor });
        CHECK(S, cw.write_map_header(2u) == Status::Ok);
        CHECK(S, cw.write_uint(0u) == Status::Ok);
        CHECK(S, cw.write_uint(kAppPortText) == Status::Ok);
        CHECK(S, cw.write_uint(1u) == Status::Ok);
        std::uint8_t big_txt[260];
        std::memset(big_txt, 'B', sizeof big_txt);
        CHECK(S, cw.write_bytes(const_byte_span{ big_txt, sizeof big_txt }) == Status::Ok);
        std::uint8_t big_frame[kMaxBleFrameLen] = {};
        std::size_t bf_len = 0;
        CHECK(S, sa.encrypt_dm(1u, 1u, const_byte_span{ big_cbor, cw.len() }, 0u, false, false,
                               nullptr, byte_span{ big_frame, sizeof big_frame }, &bf_len,
                               kMaxBleFrameLen) == Status::Ok);
        CHECK(S, bf_len > kMaxLoraFrameLen && bf_len <= kMaxBleFrameLen);
        std::uint8_t dec_buf[kMaxBleFrameLen] = {};
        FrameHeader dec_hdr{};
        std::size_t dec_len = 0;
        CHECK(S, sb.decrypt_dm(const_byte_span{ big_frame, bf_len },
                               byte_span{ dec_buf, sizeof dec_buf }, dec_hdr, &dec_len,
                               kMaxBleFrameLen) == Status::Ok);
        CHECK(S, dec_len == cw.len() && ct_equal(dec_buf, big_cbor, dec_len));
    }

    // 6. Mode A one-way epoch root reboot resync, out-of-order skipped keys, SkipLimitExceeded,
    //    explicit allowlist enforcement, and Mode B port-6 / restore_last_tx checks.
    {
        const std::uint8_t s_ed[32] = { 0x31 }; const std::uint8_t s_x[32] = { 0x32 };
        const std::uint8_t o_ed[32] = { 0x41 }; const std::uint8_t o_x[32] = { 0x42 };
        NodeIdentity alice{}, outsider{};
        CHECK(S, NodeIdentity::from_seeds(s_ed, s_x, alice) == Status::Ok);
        CHECK(S, NodeIdentity::from_seeds(o_ed, o_x, outsider) == Status::Ok);
        KeyStore<4, 8> ks{};
        CHECK(S, ks.pin_peer(alice.node_id, alice.ed_pub, alice.x_pub) == KeyStoreStatus::Ok);
        CHECK(S, ks.pin_peer(outsider.node_id, outsider.ed_pub, outsider.x_pub) == KeyStoreStatus::Ok);

        const std::uint8_t gid[32] = { 0x77 };
        const std::uint8_t init_ck[32] = { 0x33 };
        GroupChannel<8> tx{}, rx{};
        CHECK(S, tx.init(gid, GroupMode::SignedSenderKeys) == Status::Ok);
        CHECK(S, rx.init(gid, GroupMode::SignedSenderKeys) == Status::Ok);
        rx.set_require_allowlist(true);
        // Outsider blocked when allowlist is required.
        CHECK(S, rx.set_sender_chain(outsider.node_id, init_ck) == Status::UnauthorizedMember);
        CHECK(S, rx.allow_member(alice.node_id) == Status::Ok);
        CHECK(S, rx.set_sender_chain_for_epoch(alice.node_id, 1u, init_ck) == Status::Ok);
        CHECK(S, tx.set_sender_chain_for_epoch(alice.node_id, 1u, init_ck) == Status::Ok);

        const std::uint8_t p1[] = { 0xA2, 0x00, 0x00, 0x01, 0x62, 'm', '1' };
        const std::uint8_t p2[] = { 0xA2, 0x00, 0x00, 0x01, 0x62, 'm', '2' };
        const std::uint8_t p3[] = { 0xA2, 0x00, 0x00, 0x01, 0x62, 'm', '3' };
        std::uint8_t f1[255] = {}, f2[255] = {}, f3[255] = {}, pt[255] = {};
        std::size_t n1 = 0, n2 = 0, n3 = 0;
        CHECK(S, tx.encrypt_group(alice, 1u, 1u, const_byte_span{ p1, sizeof p1 }, 3u, false,
                                  byte_span{ f1, sizeof f1 }, &n1) == Status::Ok);
        CHECK(S, tx.encrypt_group(alice, 1u, 2u, const_byte_span{ p2, sizeof p2 }, 3u, false,
                                  byte_span{ f2, sizeof f2 }, &n2) == Status::Ok);
        // Out-of-order: deliver f2 then f1 via 8-slot skipped-key cache.
        DecryptedGroupFrame res{};
        CHECK(S, rx.decrypt_group(const_byte_span{ f2, n2 }, ks, byte_span{ pt, sizeof pt }, res) == Status::Ok);
        CHECK(S, res.plaintext_len == sizeof p2 && ct_equal(pt, p2, sizeof p2));
        CHECK(S, rx.decrypt_group(const_byte_span{ f1, n1 }, ks, byte_span{ pt, sizeof pt }, res) == Status::Ok);
        CHECK(S, res.plaintext_len == sizeof p1 && ct_equal(pt, p1, sizeof p1));

        // Sender reboots to epoch 2: advances one-way epoch root; receiver catches up cleanly!
        CHECK(S, tx.encrypt_group(alice, 2u, 1u, const_byte_span{ p3, sizeof p3 }, 3u, false,
                                  byte_span{ f3, sizeof f3 }, &n3) == Status::Ok);
        CHECK(S, rx.decrypt_group(const_byte_span{ f3, n3 }, ks, byte_span{ pt, sizeof pt }, res) == Status::Ok);
        CHECK(S, res.plaintext_len == sizeof p3 && ct_equal(pt, p3, sizeof p3));
        std::uint16_t rx_ep = 0u;
        CHECK(S, rx.get_sender_chain_full(alice.node_id, &rx_ep, nullptr, nullptr) && rx_ep == 2u);
        // Past epoch frame must return SkipLimitExceeded once epoch root advanced.
        CHECK(S, rx.decrypt_group(const_byte_span{ f1, n1 }, ks, byte_span{ pt, sizeof pt }, res) == Status::SkipLimitExceeded);

        // Revoking alice immediately blocks future frames with UnauthorizedMember.
        rx.revoke_member(alice.node_id);
        std::uint8_t f4[255] = {};
        std::size_t n4 = 0;
        CHECK(S, tx.encrypt_group(alice, 2u, 2u, const_byte_span{ p1, sizeof p1 }, 3u, false,
                                  byte_span{ f4, sizeof f4 }, &n4) == Status::Ok);
        CHECK(S, rx.decrypt_group(const_byte_span{ f4, n4 }, ks, byte_span{ pt, sizeof pt }, res) == Status::UnauthorizedMember);

        // Mode B: restore_last_tx blocks epoch/seq reuse, and port 6 (GatewayEnvelope) is forbidden.
        const std::uint8_t sec[32] = { 0x5C };
        GroupChannel<4> mb{};
        CHECK(S, mb.init(gid, GroupMode::SymmetricGroup, sec) == Status::Ok);
        mb.restore_last_tx(1u, 1u);
        CHECK(S, mb.encrypt_group(alice, 1u, 1u, const_byte_span{ p1, sizeof p1 }, 3u, false,
                                  byte_span{ f1, sizeof f1 }, &n1) == Status::ReplayOrMissingKey);
        const std::uint8_t gw_cbor[] = { 0xA2, 0x00, static_cast<std::uint8_t>(kAppPortGatewayEnvelope), 0x01, 0x62, 'g', 'w' };
        CHECK(S, mb.encrypt_group(alice, 2u, 1u, const_byte_span{ gw_cbor, sizeof gw_cbor }, 3u, false,
                                  byte_span{ f1, sizeof f1 }, &n1) == Status::DmOnlyPortForbidden);
    }
}

// ---------------------------------------------------------------------------
// Fail-closed NULL backend tests
// ---------------------------------------------------------------------------
void test_null_backend_fails_closed() {
    const char* S = "null_backend";

    const std::uint8_t seed_a[32] = { 1 };
    const std::uint8_t seed_b[32] = { 2 };
    NodeIdentity id{};
    CHECK(S, NodeIdentity::from_seeds(seed_a, seed_b, id) == Status::BackendNotAvailable);

    std::uint8_t pub[32];
    std::memset(pub, 0xAA, sizeof pub);
    CHECK(S, x25519_public_checked(seed_a, pub) == Status::BackendNotAvailable);
    CHECK(S, ct_is_zero(pub, 32));

    std::uint8_t rnd[16];
    std::memset(rnd, 0xBB, sizeof rnd);
    CHECK(S, random_bytes(byte_span{ rnd, sizeof rnd }) == Status::BackendNotAvailable);
    CHECK(S, ct_is_zero(rnd, 16));
}

}  // namespace

int main() {
    const bool have_crypto = crypto_available();
#ifdef MESHY_KESTREL_TEST_EXPECT_CRYPTO
    const bool expect_crypto = (MESHY_KESTREL_TEST_EXPECT_CRYPTO != 0);
    if (have_crypto != expect_crypto) {
        std::fprintf(stderr,
                     "FATAL: crypto_available()=%d but MESHY_KESTREL_TEST_EXPECT_CRYPTO=%d\n",
                     have_crypto ? 1 : 0, expect_crypto ? 1 : 0);
        return 1;
    }
#endif

    test_01_wire_headers();
    test_02_deterministic_cbor();
    test_09_ble_piconet_and_gateway();
    test_three_protocol_front_door();
    test_checked_in_vector_packs();
    test_security_gateway_trust_tier_bypass();
    test_rfc_wire_audit_sync();

    if (have_crypto) {
        test_03_identity_beacons();
        test_04_noise_ik_and_ratchet();
        test_05_sender_key_groups();
        test_security_crypto_hardening();
    } else {
        test_null_backend_fails_closed();
    }

    std::printf("meshy::kestrel tests: %d passed, %d failed (crypto=%s)\n",
                g_pass, g_fail, have_crypto ? "enabled" : "null");
    return (g_fail == 0) ? 0 : 1;
}
