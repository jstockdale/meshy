// SPDX-License-Identifier: BSD-3-Clause
// MESHY-MIGRATE-IGNORE (names the Meshtastic-compatible side on purpose)
//
// fuzz_rx.cpp – fuzz target for every code path that handles bytes a remote
// node controls: the protobuf decoders, the frame parser, the full
// MeshSession::processRx pipeline including auto-ACK and relay building, and
// the routine that says which protocol a frame belongs to.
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
#include <meshy/identify.h>
#include <meshy/kestrel/detail/cbor.h>
#include <meshy/kestrel/detail/gateway.h>
#include <meshy/kestrel/detail/piconet.h>

#include <cmath>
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
        // Never for id 0, for our own address, or for an ACK. [SEC-08] [SEC-15]
        REQUIRE(r.packet.id != 0 && r.packet.from != kUs);
        REQUIRE(!(r.data.portnum == PORT_ROUTING && r.data.request_id != 0));
    }
    if (r.pki_downgraded) {
        REQUIRE(r.decrypted && !r.is_pki && r.packet.to == kUs);
    }
    // The key the application pinned is there whatever arrives. [SEC-02]
    REQUIRE(s.node_keys.isPinned(kPeer) && s.node_keys.count <= MESH_MAX_NODE_KEYS);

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

// The input is a script for one node that lives through all of it: a run of
// records, each a kind byte and a length byte followed by that many bytes.
// The single-frame targets above start from a fresh node every time, so
// nothing that depends on what came before (the three histories, the key
// store filling up and evicting, ids being used up) is reached by them.
//
//   kind 0  the bytes are a raw frame
//   kind 1  the bytes are a Data protobuf; sent to us on the public channel
//           by one of 16 senders picked by the first byte
//   kind 2  the same, as a PKI message from the peer whose key we hold
//   kind 3  we transmit a broadcast of the bytes and then hear a relay's copy
void fuzzSessionScript(const uint8_t* data, size_t size) {
    static MeshSession s;
    setUp(s, ROLE_CLIENT);
    uint32_t next_id = 0x02000000u;

    while (size >= 2) {
        uint8_t kind = data[0] & 0x03;
        size_t  len  = data[1];
        data += 2; size -= 2;
        if (len > size) len = size;
        const uint8_t* body = data;
        data += len; size -= len;

        uint8_t frame[MESH_MAX_PAYLOAD];
        if (kind == 0) {
            feed(s, body, len);
        } else if (kind == 1) {
            if (len < 2) continue;
            uint32_t from  = 0x87654300u | (body[0] & 0x0Fu);
            uint8_t  flags = body[1];
            const MeshChannel& ch = s.channels.channels[0];
            uint8_t enc[MESH_MAX_FRAME_PAYLOAD];
            size_t  n = len - 2;
            if (n > sizeof(enc)) n = sizeof(enc);
            std::memcpy(enc, body + 2, n);
            uint32_t id = next_id++;
            REQUIRE(meshEncrypt(&ch.key, from, id, enc, n));
            size_t fl = meshBuildPacket(frame, (flags & 0x40) ? MESH_ADDR_BROADCAST : kUs, from, id,
                                        flags & 0x07, (flags >> 3) & 0x07, (flags & 0x80) != 0, false,
                                        ch.hash, 0, 0, enc, n);
            REQUIRE(fl == MESH_HEADER_LEN + n);
            feed(s, frame, fl);
        } else if (kind == 2) {
            if (len > MESH_PKI_MAX_PLAINTEXT) len = MESH_PKI_MAX_PLAINTEXT;
            uint8_t enc[MESH_MAX_FRAME_PAYLOAD];
            uint32_t id = next_id++;
            size_t en = meshPkiEncrypt(keys().peer_priv, keys().our_pub, kPeer, id, body, len, enc, fixedRand);
            REQUIRE(en == len + MESH_PKI_OVERHEAD);
            size_t fl = meshBuildPacket(frame, kUs, kPeer, id, 3, 3, /*want_ack=*/true, false, 0, 0, 0, enc, en);
            feed(s, frame, fl);
        } else {
            size_t n = s.buildTx(0, MESH_ADDR_BROADCAST, PORT_TEXT_MESSAGE, body, len, false, false, frame);
            if (n == 0) continue;
            uint8_t relay[MESH_MAX_PAYLOAD];
            REQUIRE(meshBuildRelay(relay, frame, n, 0x000000A5u) == n);
            // However much has been thrown at the node, its own packet is
            // still its own. [SEC-03]
            MeshRxResult own{};
            REQUIRE(s.processRx(relay, n, -80.0f, 5.0f, &own));
            REQUIRE(own.is_own_echo && own.is_duplicate && !own.should_rebroadcast);
            REQUIRE(s.pendingAckLen() == 0);
        }
    }
}

// The input is numbers for the functions that take them from a radio driver
// or a caller: SNR, channel utilisation, a region's band edges, a length.
// Any bit pattern is a float, NaN and the infinities included. [SEC-14]
void fuzzNumbers(const uint8_t* data, size_t size) {
    if (size < 20) return;
    float f[4];
    std::memcpy(f, data, sizeof(f));
    uint32_t big;
    std::memcpy(&big, data + 16, sizeof(big));
    MeshModemPreset preset = MODEM_LONG_FAST;
    uint32_t slot = meshSlotTimeMs(preset);

    uint8_t cw = meshRebroadcastCw(f[0]);
    REQUIRE(cw >= MESH_CW_MIN && cw <= MESH_CW_MAX);
    const MeshRole relaying_roles[2] = { ROLE_CLIENT, ROLE_ROUTER_LATE };
    for (MeshRole role : relaying_roles) {
        MeshDelayWindow w = meshRebroadcastWindowMs(preset, role, f[0]);
        uint32_t d = meshRebroadcastDelayMs(preset, role, f[0]);
        REQUIRE(d >= w.min_ms && d <= w.max_ms && d % slot == 0);
    }
    REQUIRE(meshRebroadcastDelayMs(preset, ROLE_CLIENT_MUTE, f[0]) == UINT32_MAX);
    REQUIRE(meshTxDelayMs(preset, f[1]) <= ((1u << MESH_CW_MAX) - 1u) * slot);

    RegionDef region{ REGION_US, f[2], f[3], 100, 30, "fuzz" };
    MeshFreqConfig fc = meshCalcFrequency(&region, preset, "LongFast", static_cast<int32_t>(big));
    REQUIRE(fc.num_channels == 0 || fc.channel_num < fc.num_channels);

    REQUIRE(meshPacketAirtimeMs(preset, big) <= meshPacketAirtimeMs(preset, MESH_MAX_PAYLOAD));
    (void)meshResolveTxPower(static_cast<int8_t>(data[19]), &region);

    // A relay built in the frame's own buffer is the relay built beside it.
    const uint8_t* fr = data + 20;
    size_t fl = size - 20;
    if (fl > MESH_MAX_PAYLOAD) fl = MESH_MAX_PAYLOAD;
    uint8_t beside[MESH_MAX_PAYLOAD], inplace[MESH_MAX_PAYLOAD];
    std::memcpy(inplace, fr, fl);
    size_t a = meshBuildRelay(beside, fr, fl, kUs);
    size_t b = meshBuildRelay(inplace, inplace, fl, kUs);
    REQUIRE(a == b);
    REQUIRE(a == 0 || std::memcmp(beside, inplace, a) == 0);
}

// The input is a sync word and a frame of either protocol, or of neither.
// meshy::identify must agree with the two frame parsers it is built on, name
// a protocol only when it has a reason to, and hand the bytes to exactly one
// handler, tagged for the protocol it named.
void fuzzIdentify(const uint8_t* data, size_t size) {
    if (size < 1) return;
    uint8_t sync_word = data[0];
    const uint8_t* raw = data + 1;
    size_t len = size - 1;

    MeshRxPacket pkt;
    bool fits_mt = meshParsePacket(raw, len, &pkt);
    meshy::meshcore::Frame frame;
    bool fits_mc = meshy::meshcore::decode_frame(meshy::meshcore::const_byte_span{ raw, len }, frame)
                   == meshy::meshcore::Status::Ok;
    meshy::kestrel::Frame kframe;
    bool fits_ks = meshy::kestrel::decode_frame(meshy::kestrel::const_byte_span{ raw, len }, kframe)
                   == meshy::kestrel::Status::Ok;

    // What the header comment of identify.h promises about each framing.
    if (len < MESH_HEADER_LEN || len > MESH_MAX_PAYLOAD) REQUIRE(!fits_mt);
    if (len >= MESH_HEADER_LEN && len <= MESH_MAX_PAYLOAD) REQUIRE(fits_mt);
    if (len == 0 || len > meshy::meshcore::kMaxFrameSize || (raw[0] & 0xC0) != 0) REQUIRE(!fits_mc);
    if (len < meshy::kestrel::kHeaderLen || len > meshy::kestrel::kMaxLoraFrameLen) REQUIRE(!fits_ks);

    // From the bytes alone.
    meshy::Identified a = meshy::identify(raw, len);
    REQUIRE(a.data() == raw && a.size() == len);
    REQUIRE(a.fits_meshtastic() == fits_mt && a.fits_meshcore() == fits_mc && a.fits_kestrel() == fits_ks);
    int fit_count = (fits_mt ? 1 : 0) + (fits_mc ? 1 : 0) + (fits_ks ? 1 : 0);
    if (fit_count == 1) {
        meshy::Protocol exp = fits_mt ? meshy::Protocol::Meshtastic
                            : fits_mc ? meshy::Protocol::MeshCore
                            :           meshy::Protocol::Kestrel;
        REQUIRE(a.protocol() == exp && a.basis() == meshy::Basis::Structure);
    } else {
        REQUIRE(a.protocol() == meshy::Protocol::Unknown && a.basis() == meshy::Basis::None);
    }
    REQUIRE(a.ambiguous() == (fit_count > 1));
    REQUIRE(a.well_formed() == (a.protocol() != meshy::Protocol::Unknown));
    REQUIRE((a.meshtastic() != nullptr) == (a.protocol() == meshy::Protocol::Meshtastic));
    REQUIRE((a.meshcore()   != nullptr) == (a.protocol() == meshy::Protocol::MeshCore));
    REQUIRE((a.kestrel()    != nullptr) == (a.protocol() == meshy::Protocol::Kestrel));

    // From a radio: the sync word decides, and the bytes do not overrule it.
    meshy::Identified b = meshy::identify(raw, len, sync_word);
    meshy::Protocol want = sync_word == MESH_SYNC_WORD                 ? meshy::Protocol::Meshtastic
                         : sync_word == meshy::meshcore::kLoRaSyncWord ? meshy::Protocol::MeshCore
                         : sync_word == meshy::kestrel::kLoRaSyncWord  ? meshy::Protocol::Kestrel
                         :                                               meshy::Protocol::Unknown;
    REQUIRE(b.protocol() == want);
    REQUIRE(b.basis() == (want == meshy::Protocol::Unknown ? meshy::Basis::None : meshy::Basis::SyncWord));
    REQUIRE(b.fits_meshtastic() == fits_mt && b.fits_meshcore() == fits_mc && b.fits_kestrel() == fits_ks);
    REQUIRE(b.well_formed() == (want == meshy::Protocol::Meshtastic ? fits_mt
                              : want == meshy::Protocol::MeshCore   ? fits_mc
                              : want == meshy::Protocol::Kestrel    ? fits_ks : false));
    REQUIRE(!b.ambiguous() || want == meshy::Protocol::Unknown);

    // Exactly one handler runs, with the bytes it was given, and the tagged
    // entry points give the answers the untagged ones gave above.
    const meshy::Identified both[2] = { a, b };
    for (const meshy::Identified& id : both) {
        int ran_mt = 0, ran_mc = 0, ran_ks = 0, ran_unknown = 0;
        meshy::dispatch(id,
            [&](meshy::MeshtasticBytes m) {
                ++ran_mt;
                REQUIRE(m.data() == raw && m.size() == len);
                MeshRxPacket again;
                REQUIRE(meshParsePacket(m, &again) == fits_mt);
                if (fits_mt) {
                    REQUIRE(again.from == pkt.from && again.to == pkt.to && again.id == pkt.id);
                    REQUIRE(again.payload_len == pkt.payload_len && again.payload_len == len - MESH_HEADER_LEN);
                }
            },
            [&](meshy::MeshCoreBytes c) {
                ++ran_mc;
                REQUIRE(c.data() == raw && c.size() == len);
                meshy::meshcore::Frame again;
                REQUIRE((meshy::meshcore::decode_frame(c, again) == meshy::meshcore::Status::Ok) == fits_mc);
                if (fits_mc) {
                    REQUIRE(again.route_type == frame.route_type && again.payload_type == frame.payload_type);
                    REQUIRE(again.payload.data == frame.payload.data && again.payload.size == frame.payload.size);
                    // A frame that parses is a frame that can be built: the
                    // bytes come back the same.
                    uint8_t rebuilt[meshy::meshcore::kMaxFrameSize];
                    size_t rebuilt_len = 0;
                    REQUIRE(meshy::meshcore::encode_frame(again, meshy::meshcore::byte_span{ rebuilt, sizeof(rebuilt) },
                                                          &rebuilt_len) == meshy::meshcore::Status::Ok);
                    REQUIRE(rebuilt_len == len && std::memcmp(rebuilt, raw, len) == 0);
                }
            },
            [&](meshy::KestrelBytes k) {
                ++ran_ks;
                REQUIRE(k.data() == raw && k.size() == len);
                meshy::kestrel::Frame again;
                REQUIRE((meshy::kestrel::decode_frame(k, again) == meshy::kestrel::Status::Ok) == fits_ks);
                if (fits_ks) {
                    uint8_t hdr_rebuilt[meshy::kestrel::kHeaderLen];
                    REQUIRE(meshy::kestrel::encode_header(
                                again.header,
                                meshy::kestrel::byte_span{ hdr_rebuilt, sizeof(hdr_rebuilt) })
                            == meshy::kestrel::Status::Ok);
                    REQUIRE(std::memcmp(hdr_rebuilt, raw, meshy::kestrel::kHeaderLen) == 0);
                }
            },
            [&](const meshy::Identified& u) {
                ++ran_unknown;
                REQUIRE(u.protocol() == meshy::Protocol::Unknown);
                REQUIRE(u.meshtastic() == nullptr && u.meshcore() == nullptr && u.kestrel() == nullptr);
            });
        REQUIRE(ran_mt + ran_mc + ran_ks + ran_unknown == 1);
        REQUIRE(ran_mt == (id.protocol() == meshy::Protocol::Meshtastic));
        REQUIRE(ran_mc == (id.protocol() == meshy::Protocol::MeshCore));
        REQUIRE(ran_ks == (id.protocol() == meshy::Protocol::Kestrel));
    }
}

void fuzzKestrelDecoders(const uint8_t* data, size_t size) {
    using namespace meshy::kestrel;
    const const_byte_span in{ data, size };

    // 1. Wire frame decode + relay preparation
    Frame f{};
    if (decode_frame(in, f) == Status::Ok) {
        REQUIRE(f.header.hop_start <= 7u);
        REQUIRE(f.header.hop_limit <= f.header.hop_start);
        uint8_t relay_buf[kMaxLoraFrameLen] = {};
        std::size_t relay_len = 0;
        if (build_relay(in, 0x1234u, 0u, 0u, byte_span{ relay_buf, sizeof relay_buf }, &relay_len) == Status::Ok) {
            REQUIRE(relay_len == size);
            Frame rf{};
            REQUIRE(decode_frame(const_byte_span{ relay_buf, relay_len }, rf) == Status::Ok);
            REQUIRE(rf.header.hop_limit + 1u == f.header.hop_limit);
        }
    }

    // 2. Deterministic CBOR validator
    (void)validate_deterministic_cbor(in);

    // 3. GatewayEnvelope CBOR decoder (Axiom G1 & G4 invariants)
    GatewayEnvelope env{};
    if (decode_gateway_envelope_cbor(in, env) == Status::Ok) {
        REQUIRE(env.bridge_hops <= kMaxBridgeHops);
        if (env.dir == GatewayDir::InboundFromExternal) {
            REQUIRE(env.src_net_family != net_family::kKestrel);
            REQUIRE(env.trust_tier != TrustTier::NativeKestrelVerified);
        }
        if (env.dir == GatewayDir::CrossNetworkBridge) {
            REQUIRE(env.trust_tier != TrustTier::NativeKestrelVerified);
        }
    }

    // 4. BLE Piconet info & chunk reassembler
    PiconetInfoRecord info{};
    (void)decode_piconet_info(in, info);
    BleChunkReassembler reasm{};
    uint8_t frame_out[kMaxBleFrameLen] = {};
    bool completed = false;
    BleCompletedFrame meta{};
    if (reasm.push_chunk(in, 1000u, byte_span{ frame_out, sizeof frame_out }, &completed, &meta) == Status::Ok && completed) {
        REQUIRE(meta.len <= kMaxBleFrameLen);
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;
    uint8_t mode = data[0];
    ++data; --size;

    // Twelve modes. The checked-in corpus uses first bytes 0 to 11, which
    // select the same mode whatever the count grows to.
    switch (mode % 12) {
        case 0: fuzzDecoders(data, size); break;
        case 1: fuzzRawFrame(data, size, ROLE_CLIENT); break;
        case 2: fuzzRawFrame(data, size, ROLE_ROUTER_LATE); break;
        case 3: fuzzRawFrame(data, size, ROLE_CLIENT_MUTE); break;
        case 4: fuzzDecryptedPayload(data, size, /*via_pki=*/false); break;
        case 5: fuzzDecryptedPayload(data, size, /*via_pki=*/true); break;
        case 6: fuzzTxRoundTrip(data, size, /*dm=*/false); break;
        case 7: fuzzTxRoundTrip(data, size, /*dm=*/true); break;
        case 8: fuzzSessionScript(data, size); break;
        case 9: fuzzNumbers(data, size); break;
        case 10: fuzzIdentify(data, size); break;
        case 11: fuzzKestrelDecoders(data, size); break;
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
