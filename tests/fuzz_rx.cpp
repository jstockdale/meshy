// SPDX-License-Identifier: BSD-3-Clause
//
// fuzz_rx.cpp – fuzz target for every code path that handles bytes a remote
// node controls: the protobuf decoders, the frame parser, and the full
// MeshSession::processRx pipeline including auto-ACK and relay building.
//
// Two ways to build it, both wrapped by the Makefile:
//
//   make fuzz          libFuzzer target (needs clang), runs for FUZZ_SECONDS
//                      starting from tests/fuzz_corpus
//   make fuzz-replay   plain program built with $(CXX) under ASan + UBSan and
//                      -DFUZZ_STANDALONE; runs each corpus file once. Works
//                      where libFuzzer is not available.
//
// A finding is any crash, sanitizer report, hang (-timeout), or failed
// REQUIRE below. The first byte of the input picks what the rest is used for.

#include <meshy/meshy.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#define REQUIRE(cond)                                                          \
    do {                                                                       \
        if (!(cond)) {                                                         \
            std::fprintf(stderr, "fuzz invariant failed: %s (%s:%d)\n",        \
                         #cond, __FILE__, __LINE__);                           \
            std::abort();                                                      \
        }                                                                      \
    } while (0)

namespace {

constexpr uint32_t kUs   = 0x12345678u;
constexpr uint32_t kPeer = 0x87654321u;

struct Keys {
    uint8_t our_pub[32],  our_priv[32];
    uint8_t peer_pub[32], peer_priv[32];
    bool ok = false;
};

const Keys& keys() {
    static Keys k;
    if (!k.ok) {
        k.ok = meshGenerateKeyPair(k.our_pub, k.our_priv)
            && meshGenerateKeyPair(k.peer_pub, k.peer_priv);
        REQUIRE(k.ok);
    }
    return k;
}

uint32_t fixedRand() { return 0x5EEDF00Du; }

// A fresh node for every input, so a finding does not depend on what earlier
// inputs left behind. Three channels: the public default (AES-128), an
// unencrypted primary-less secondary the fuzzer can reach without guessing
// keystream, and a secondary that inherits the primary's key.
void setUp(MeshSession& s, MeshRole role) {
    s.init(REGION_US, MODEM_LONG_FAST, role, kUs);
    s.channels.addDefaultChannel();
    const uint8_t none = 0x00;
    s.channels.addChannel("fz", &none, 1, /*primary=*/false);   // hash 'f'^'z' = 0x1c, no key
    s.channels.addChannel("inherit", nullptr, 0, /*primary=*/false);
    s.pki.load(keys().our_pub, keys().our_priv);
    s.node_keys.setKey(kPeer, keys().peer_pub);
    // Packet ids start from a random value; pin them so a finding replays.
    s.id_gen.reseed(0x00010000u);
}

// Everything the library promises about a processRx result, checked on every
// input.
void checkRx(MeshSession& s, const uint8_t* raw, size_t raw_len, bool parsed, const MeshRxResult& r) {
    if (!parsed) {
        REQUIRE(raw_len < MESH_HEADER_LEN || raw_len > MESH_MAX_PAYLOAD);
        REQUIRE(s.pendingAckLen() == 0);
        return;
    }
    REQUIRE(raw_len >= MESH_HEADER_LEN && raw_len <= MESH_MAX_PAYLOAD);
    if (r.is_own_echo) {
        REQUIRE(r.is_duplicate && r.packet.from == kUs && !r.should_rebroadcast);
    }
    REQUIRE(r.packet.payload_len <= MESH_RX_PAYLOAD_CAPACITY);
    REQUIRE(s.pendingAckLen() <= MESH_MAX_PAYLOAD);

    if (r.decrypted) {
        REQUIRE(r.data.payload_len <= sizeof(r.data.payload));
        REQUIRE(r.data.portnum != PORT_UNKNOWN);
    } else {
        // Nothing may be ACKed, learned or reported from a frame we could not read.
        REQUIRE(s.pendingAckLen() == 0);
        REQUIRE(!r.is_pki && !r.is_ack_or_nak && !r.key_mismatch);
    }

    if (const uint8_t* ack = s.pendingAckBytes()) {
        MeshRxPacket a{};
        REQUIRE(meshParsePacket(ack, s.pendingAckLen(), &a));
        REQUIRE(a.to == r.packet.from && a.from == kUs);
        REQUIRE(!a.want_ack);
        REQUIRE(a.hop_limit == a.hop_start);
        REQUIRE(a.hop_limit == meshAckHopBudget(r.packet.hop_start, r.packet.hop_limit));
        REQUIRE(r.packet.to == kUs && r.packet.want_ack && !r.packet.via_mqtt);
    }

    if (r.should_rebroadcast) {
        REQUIRE(!r.is_duplicate);
        REQUIRE(r.packet.to != kUs && r.packet.from != kUs && r.packet.hop_limit > 0);
        uint8_t relay[MESH_MAX_PAYLOAD];
        size_t  n = s.buildRelay(relay, raw, raw_len);
        REQUIRE(n == raw_len);
        REQUIRE((relay[12] & MESH_FLAGS_HOP_LIMIT_MASK) == r.packet.hop_limit - 1);
        REQUIRE(relay[15] == static_cast<uint8_t>(kUs & 0xFFu));
    }
}

void feed(MeshSession& s, const uint8_t* raw, size_t raw_len) {
    MeshRxResult r{};
    bool parsed = s.processRx(raw, raw_len, -90.0f, 2.5f, &r);
    checkRx(s, raw, raw_len, parsed, r);
    // The same frame again: must now be a duplicate and must not be relayed.
    MeshRxResult again{};
    bool parsed2 = s.processRx(raw, raw_len, -90.0f, 2.5f, &again);
    REQUIRE(parsed2 == parsed);
    if (parsed && r.packet.id != 0) {
        REQUIRE(again.is_duplicate);
        REQUIRE(!again.should_rebroadcast);
    }
    checkRx(s, raw, raw_len, parsed2, again);
}

void fuzzDecoders(const uint8_t* data, size_t size) {
    { MeshData m;      meshDecodeData(data, size, &m); REQUIRE(m.payload_len <= sizeof(m.payload)); }
    { MeshUser m;      if (meshDecodeUser(data, size, &m)) REQUIRE(m.public_key_len <= sizeof(m.public_key)); }
    { MeshPosition m;  meshDecodePosition(data, size, &m); }
    { MeshTelemetry m; meshDecodeTelemetry(data, size, &m); }
    { MeshRouting m;   meshDecodeRouting(data, size, &m); }
    meshValidateData(data, size);
    MeshRxPacket p{};
    if (meshParsePacket(data, size, &p)) REQUIRE(p.payload_len <= MESH_RX_PAYLOAD_CAPACITY);
}

// The input is a raw frame as it would come off the radio.
void fuzzRawFrame(const uint8_t* data, size_t size, MeshRole role) {
    MeshSession s;
    setUp(s, role);
    feed(s, data, size);
}

// The input is a plaintext Data protobuf. Wrap it in a frame the node will
// accept (addressed to us, want_ack, on a channel it can decrypt) so the
// decoders run behind real decryption and the ACK path is exercised.
void fuzzDecryptedPayload(const uint8_t* data, size_t size, bool via_pki) {
    if (size < 2) return;
    uint8_t flags = data[0];
    uint32_t id   = 0x01000000u | data[1];
    data += 2; size -= 2;

    MeshSession s;
    setUp(s, ROLE_CLIENT);

    uint8_t body[MESH_MAX_FRAME_PAYLOAD];
    size_t  body_len = 0;
    uint8_t channel  = 0;
    if (via_pki) {
        if (size > MESH_PKI_MAX_PLAINTEXT) size = MESH_PKI_MAX_PLAINTEXT;
        body_len = meshPkiEncrypt(keys().peer_priv, keys().our_pub, kPeer, id,
                                  data, size, body, fixedRand);
        if (size == 0) { REQUIRE(body_len == MESH_PKI_OVERHEAD); }
        REQUIRE(body_len == size + MESH_PKI_OVERHEAD);
    } else {
        if (size > MESH_MAX_FRAME_PAYLOAD) size = MESH_MAX_FRAME_PAYLOAD;
        std::memcpy(body, data, size);
        body_len = size;
        const MeshChannel& ch = s.channels.channels[0];
        REQUIRE(meshEncrypt(&ch.key, kPeer, id, body, body_len));
        channel = ch.hash;
    }

    uint8_t frame[MESH_MAX_PAYLOAD];
    size_t  n = meshBuildPacket(frame, kUs, kPeer, id,
                                flags & 0x07, (flags >> 5) & 0x07,
                                /*want_ack=*/true, /*via_mqtt=*/(flags & 0x10) != 0,
                                channel, 0, 0, body, body_len);
    REQUIRE(n == MESH_HEADER_LEN + body_len);
    feed(s, frame, n);
}

// The input is application data. Whatever a builder accepts must fit in one
// frame and must come back out of a second node unchanged.
void fuzzTxRoundTrip(const uint8_t* data, size_t size, bool dm) {
    MeshSession a;
    setUp(a, ROLE_CLIENT);
    static uint8_t frame[1024];
    std::memset(frame, 0xEE, sizeof(frame));
    size_t n = dm
        ? a.buildDmTx(kPeer, PORT_TEXT_MESSAGE, data, size, /*want_ack=*/true, frame, fixedRand)
        : a.buildTx(0, MESH_ADDR_BROADCAST, PORT_TEXT_MESSAGE, data, size,
                    /*want_ack=*/false, /*ok_to_mqtt=*/false, frame);
    REQUIRE(n <= MESH_MAX_PAYLOAD);
    for (size_t i = n; i < sizeof(frame); ++i) REQUIRE(frame[i] == 0xEE);
    if (n == 0) return;

    // The sender hearing its own frame back must know it for its own.
    MeshRxResult own{};
    REQUIRE(a.processRx(frame, n, -80.0f, 5.0f, &own));
    REQUIRE(own.is_own_echo && own.is_duplicate && !own.should_rebroadcast);
    REQUIRE(a.pendingAckLen() == 0);

    // Receiver: for the DM case it is the peer, holding our public key.
    MeshSession b;
    b.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, dm ? kPeer : 0x0BADCAFEu);
    b.channels.addDefaultChannel();
    b.pki.load(keys().peer_pub, keys().peer_priv);
    b.node_keys.setKey(kUs, keys().our_pub);
    MeshRxResult r{};
    REQUIRE(b.processRx(frame, n, -80.0f, 5.0f, &r));
    REQUIRE(r.decrypted);
    REQUIRE(r.is_pki == dm);
    REQUIRE(r.data.portnum == PORT_TEXT_MESSAGE);
    REQUIRE(r.data.payload_len == size);
    REQUIRE(size == 0 || std::memcmp(r.data.payload, data, size) == 0);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;
    uint8_t mode = data[0];
    ++data; --size;

    switch (mode % 8) {
        case 0: fuzzDecoders(data, size); break;
        case 1: fuzzRawFrame(data, size, ROLE_CLIENT); break;
        case 2: fuzzRawFrame(data, size, ROLE_ROUTER_LATE); break;
        case 3: fuzzRawFrame(data, size, ROLE_CLIENT_MUTE); break;
        case 4: fuzzDecryptedPayload(data, size, /*via_pki=*/false); break;
        case 5: fuzzDecryptedPayload(data, size, /*via_pki=*/true); break;
        case 6: fuzzTxRoundTrip(data, size, /*dm=*/false); break;
        case 7: fuzzTxRoundTrip(data, size, /*dm=*/true); break;
    }
    return 0;
}

#ifdef FUZZ_STANDALONE
// Replay driver: run each file named on the command line through the target
// once. Used to run the checked-in corpus where libFuzzer is not available.
int main(int argc, char** argv) {
    int ran = 0;
    for (int i = 1; i < argc; ++i) {
        std::FILE* f = std::fopen(argv[i], "rb");
        if (f == nullptr) {
            std::fprintf(stderr, "cannot open %s\n", argv[i]);
            return 2;
        }
        static uint8_t buf[4096];
        size_t n = std::fread(buf, 1, sizeof(buf), f);
        std::fclose(f);
        LLVMFuzzerTestOneInput(buf, n);
        ++ran;
    }
    std::printf("replayed %d input(s) with no findings\n", ran);
    return ran > 0 ? 0 : 2;
}
#endif
