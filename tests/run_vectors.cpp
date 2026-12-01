// SPDX-License-Identifier: BSD-3-Clause
//
// run_vectors.cpp — conformance runner for meshy.
//
// Usage:
//   ./run_vectors [path/to/test_vectors/]
//
// Loads every JSON file in the test_vectors directory, dispatches to the
// per-file handler that drives the matching API, and prints OK/FAIL per
// vector. Exits non-zero if any vector fails.
//
// Handlers for the crypto/session-level vectors are added incrementally as
// the corresponding library headers come online; unhandled files are
// reported as SKIPPED (not FAIL).

#include <meshy/meshy.h>

#include <nlohmann/json.hpp>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

using nlohmann::json;
namespace fs = std::filesystem;

// ---------- helpers ----------------------------------------------------------

static std::vector<uint8_t> hexDecode(const std::string& s) {
    std::vector<uint8_t> out;
    out.reserve(s.size() / 2);
    auto hexNibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i + 1 < s.size(); i += 2) {
        int hi = hexNibble(s[i]);
        int lo = hexNibble(s[i + 1]);
        if (hi < 0 || lo < 0) return {};
        out.push_back((uint8_t)((hi << 4) | lo));
    }
    return out;
}

struct Stats {
    int passed = 0;
    int failed = 0;
    int skipped = 0;
};

static void ok(const std::string& tag) {
    std::printf("OK   %s\n", tag.c_str());
}
static void fail(const std::string& tag, const std::string& why) {
    std::printf("FAIL %s  reason=%s\n", tag.c_str(), why.c_str());
}

#define CHECK(cond, why)                                                    \
    do {                                                                    \
        if (!(cond)) { fail(tag, why); ++stats.failed; return; }            \
    } while (0)

// ---------- protobuf_primitives ---------------------------------------------

static void runProtobufPrimitives(const json& j, Stats& stats) {
    for (const auto& v : j.at("varints")) {
        std::string tag = "protobuf_primitives:varint(" + std::to_string(v.at("value").get<uint64_t>()) + ")";
        uint64_t value = v.at("value").get<uint64_t>();
        auto expected  = hexDecode(v.at("encoded_hex").get<std::string>());

        uint8_t buf[16];
        PbWriter w = pbWriter(buf, sizeof(buf));
        CHECK(w.writeVarint(value), "writeVarint failed");
        CHECK(w.written() == expected.size(), "encoded length mismatch");
        CHECK(std::memcmp(buf, expected.data(), expected.size()) == 0, "encoded bytes mismatch");

        PbCursor c = pbCursor(expected.data(), expected.size());
        uint64_t back;
        CHECK(c.readVarint(&back), "readVarint failed");
        CHECK(back == value, "round-trip value mismatch");
        CHECK(c.exhausted(), "cursor not exhausted after readVarint");

        ok(tag); ++stats.passed;
    }

    for (const auto& v : j.at("zigzag_int32")) {
        std::string tag = "protobuf_primitives:zigzag(" + std::to_string(v.at("value_signed").get<int64_t>()) + ")";
        int32_t signed_v = (int32_t)v.at("value_signed").get<int64_t>();
        uint32_t expected_u = (uint32_t)v.at("encoded_unsigned").get<uint64_t>();

        uint32_t got_u = pbZigzagEncode32(signed_v);
        CHECK(got_u == expected_u, "zigzag encode mismatch");

        int32_t back = pbZigzagDecode32(expected_u);
        CHECK(back == signed_v, "zigzag decode mismatch");

        ok(tag); ++stats.passed;
    }

    for (const auto& v : j.at("tags")) {
        uint32_t field = v.at("field").get<uint32_t>();
        uint8_t  wire  = (uint8_t)v.at("wire").get<int>();
        std::string tag = "protobuf_primitives:tag(field=" + std::to_string(field)
                        + ",wire=" + std::to_string(wire) + ")";
        auto expected = hexDecode(v.at("expected_hex").get<std::string>());

        uint8_t buf[8];
        PbWriter w = pbWriter(buf, sizeof(buf));
        CHECK(w.writeTag(field, wire), "writeTag failed");
        CHECK(w.written() == expected.size(), "tag length mismatch");
        CHECK(std::memcmp(buf, expected.data(), expected.size()) == 0, "tag bytes mismatch");

        PbCursor c = pbCursor(expected.data(), expected.size());
        uint32_t got_field;
        uint8_t got_wire;
        CHECK(c.readTag(&got_field, &got_wire), "readTag failed");
        CHECK(got_field == field, "field number round-trip mismatch");
        CHECK(got_wire == wire, "wire type round-trip mismatch");

        ok(tag); ++stats.passed;
    }
}

// ---------- packet_header ----------------------------------------------------

static void runPacketHeader(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag = "packet_header:" + v.at("name").get<std::string>();

        // Truncated-frame case has a different shape.
        if (v.contains("parse_should_succeed") && !v["parse_should_succeed"].get<bool>()) {
            auto raw = hexDecode(v.at("raw_hex").get<std::string>());
            MeshRxPacket pkt{};
            bool ok_parse = meshParsePacket(raw.data(), raw.size(), &pkt);
            CHECK(!ok_parse, "expected parse to fail but it succeeded");
            ok(tag); ++stats.passed;
            continue;
        }

        uint32_t to        = v.at("to").get<uint32_t>();
        uint32_t from      = v.at("from").get<uint32_t>();
        uint32_t id        = v.at("id").get<uint32_t>();
        uint8_t  hop_limit = (uint8_t)v.at("hop_limit").get<int>();
        uint8_t  hop_start = (uint8_t)v.at("hop_start").get<int>();
        bool     want_ack  = v.at("want_ack").get<bool>();
        bool     via_mqtt  = v.at("via_mqtt").get<bool>();
        uint8_t  ch_hash   = (uint8_t)v.at("channel_hash").get<int>();
        uint8_t  next_hop  = (uint8_t)v.at("next_hop").get<int>();
        uint8_t  relay     = (uint8_t)v.at("relay_node").get<int>();
        auto     payload   = hexDecode(v.at("payload_hex").get<std::string>());
        auto     expected  = hexDecode(v.at("expected_frame_hex").get<std::string>());

        uint8_t out_buf[MESH_MAX_PAYLOAD];
        size_t built = meshBuildPacket(out_buf, to, from, id,
                                       hop_limit, hop_start,
                                       want_ack, via_mqtt,
                                       ch_hash, next_hop, relay,
                                       payload.data(), payload.size());
        CHECK(built == expected.size(), "built frame length != expected");
        CHECK(std::memcmp(out_buf, expected.data(), built) == 0, "built frame bytes != expected");

        // Round-trip parse the expected frame.
        MeshRxPacket pkt{};
        CHECK(meshParsePacket(expected.data(), expected.size(), &pkt), "parse failed");
        CHECK(pkt.to == to,                    "parsed to mismatch");
        CHECK(pkt.from == from,                "parsed from mismatch");
        CHECK(pkt.id == id,                    "parsed id mismatch");
        CHECK(pkt.hop_limit == hop_limit,      "parsed hop_limit mismatch");
        CHECK(pkt.hop_start == hop_start,      "parsed hop_start mismatch");
        CHECK(pkt.want_ack == want_ack,        "parsed want_ack mismatch");
        CHECK(pkt.via_mqtt == via_mqtt,        "parsed via_mqtt mismatch");
        CHECK(pkt.channel_hash == ch_hash,     "parsed channel_hash mismatch");
        CHECK(pkt.next_hop == next_hop,        "parsed next_hop mismatch");
        CHECK(pkt.relay_node == relay,         "parsed relay_node mismatch");
        CHECK(pkt.payload_len == payload.size(), "parsed payload_len mismatch");
        if (!payload.empty()) {
            CHECK(std::memcmp(pkt.payload, payload.data(), payload.size()) == 0, "parsed payload bytes mismatch");
        }

        if (v.contains("expected_payload_len_after_parse")) {
            size_t exp_len = v.at("expected_payload_len_after_parse").get<size_t>();
            CHECK(pkt.payload_len == exp_len, "parsed payload_len mismatch (header_only)");
        }

        ok(tag); ++stats.passed;
    }
}

// ---------- protobuf_data ----------------------------------------------------

static void runProtobufData(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag = "protobuf_data:" + v.at("name").get<std::string>();

        uint32_t portnum_u = v.at("portnum").get<uint32_t>();
        auto     payload   = hexDecode(v.at("payload_hex").get<std::string>());
        bool     want_resp = v.at("want_response").get<bool>();
        bool     ok_mqtt   = v.at("ok_to_mqtt").get<bool>();
        uint32_t req_id    = v.at("request_id").get<uint32_t>();
        auto     expected  = hexDecode(v.at("expected_hex").get<std::string>());

        bool decode_ok = v.value("decode_should_succeed", true);

        if (portnum_u != 0) {
            // Only encode for valid portnums; portnum=0 case is decode-only.
            uint8_t buf[256];
            size_t  n = meshEncodeData(buf, sizeof(buf),
                                       (MeshPortNum)portnum_u,
                                       payload.empty() ? nullptr : payload.data(),
                                       payload.size(),
                                       want_resp, ok_mqtt, req_id);
            CHECK(n == expected.size(), "encoded length mismatch");
            CHECK(std::memcmp(buf, expected.data(), n) == 0, "encoded bytes mismatch");
        }

        // Decode the expected bytes and check expected outcome.
        MeshData d{};
        bool got = meshDecodeData(expected.data(), expected.size(), &d);
        CHECK(got == decode_ok, "decode result mismatch (expected/actual)");

        if (decode_ok) {
            CHECK((uint32_t)d.portnum == portnum_u,         "decoded portnum mismatch");
            CHECK(d.payload_len == payload.size(),          "decoded payload_len mismatch");
            if (!payload.empty()) {
                CHECK(std::memcmp(d.payload, payload.data(), payload.size()) == 0, "decoded payload bytes mismatch");
            }
            CHECK(d.want_response == want_resp,             "decoded want_response mismatch");
            CHECK(((d.bitfield & 1u) != 0u) == ok_mqtt,     "decoded ok_to_mqtt mismatch");
            CHECK(d.request_id == req_id,                   "decoded request_id mismatch");
        }

        ok(tag); ++stats.passed;
    }
}

// ---------- protobuf_position -----------------------------------------------
//
// Every field below is required for every vector. Using v.at() (not
// v.contains+v[]) so that any vector regression — missing field, renamed
// field, accidental drop — fails loud instead of passing silently.
// In particular: locks [FIX-1] (altitude as plain int32 varint) and
// [FIX-2] (altitude_hae as field 9 sint32 zigzag).

static void runProtobufPosition(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag = "protobuf_position:" + v.at("name").get<std::string>();
        auto bytes = hexDecode(v.at("encoded_hex").get<std::string>());

        MeshPosition p{};
        CHECK(meshDecodePosition(bytes.data(), bytes.size(), &p), "decode failed");

        CHECK(p.latitude_i   == v.at("latitude_i").get<int32_t>(),
              "latitude_i mismatch");
        CHECK(p.longitude_i  == v.at("longitude_i").get<int32_t>(),
              "longitude_i mismatch");
        CHECK(p.altitude     == v.at("altitude").get<int32_t>(),
              "altitude mismatch (FIX-1: plain int32 varint, not zigzag)");
        CHECK(p.time         == v.at("time").get<uint32_t>(),
              "time mismatch");
        CHECK(p.altitude_hae == v.at("altitude_hae").get<int32_t>(),
              "altitude_hae mismatch (FIX-2: field 9 sint32 zigzag)");
        CHECK(p.precision_bits == v.at("precision_bits").get<uint32_t>(),
              "precision_bits mismatch");

        ok(tag); ++stats.passed;
    }
}

// ---------- protobuf_user ----------------------------------------------------
//
// Two vector shapes:
//   * decode-only: keyed by `encoded_hex`. Every `expected_*` field is
//     required when this branch fires. Used to lock [FIX-5].
//   * encode + round-trip: keyed by absence of `encoded_hex`. Encode inputs
//     are all required.

static void runProtobufUser(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag = "protobuf_user:" + v.at("name").get<std::string>();

        if (v.contains("encoded_hex")) {
            auto bytes = hexDecode(v.at("encoded_hex").get<std::string>());
            MeshUser u{};
            CHECK(meshDecodeUser(bytes.data(), bytes.size(), &u), "decode failed");

            CHECK(std::string(u.id)         == v.at("expected_id").get<std::string>(),
                  "id mismatch");
            CHECK(std::string(u.long_name)  == v.at("expected_long_name").get<std::string>(),
                  "long_name mismatch");
            CHECK(std::string(u.short_name) == v.at("expected_short_name").get<std::string>(),
                  "short_name mismatch");

            auto mac = hexDecode(v.at("expected_macaddr_hex").get<std::string>());
            CHECK(mac.size() == 6, "macaddr ref must be 6 bytes");
            CHECK(std::memcmp(u.macaddr, mac.data(), 6) == 0,
                  "macaddr mismatch (FIX-5: field 4)");
            CHECK(((bool)u.has_macaddr) == v.at("expected_has_macaddr").get<bool>(),
                  "has_macaddr mismatch");

            CHECK(u.hw_model    == v.at("expected_hw_model").get<uint16_t>(),
                  "hw_model mismatch");
            CHECK(u.is_licensed == v.at("expected_is_licensed").get<bool>(),
                  "is_licensed mismatch (FIX-5: field 6)");
            CHECK(u.role        == (uint8_t)v.at("expected_role").get<int>(),
                  "role mismatch (FIX-5: field 7)");

            auto pk = hexDecode(v.at("expected_public_key_hex").get<std::string>());
            CHECK(u.public_key_len == pk.size(), "public_key_len mismatch");
            CHECK(std::memcmp(u.public_key, pk.data(), pk.size()) == 0,
                  "public_key bytes mismatch");
            CHECK(u.public_key_len == (uint8_t)v.at("expected_public_key_len").get<int>(),
                  "public_key_len explicit value mismatch");

            CHECK(u.is_unmessagable == v.at("expected_is_unmessagable").get<bool>(),
                  "is_unmessagable mismatch (FIX-5: field 9)");
        } else {
            // Encode + round-trip: every input is required.
            std::string id       = v.at("id").get<std::string>();
            std::string ln       = v.at("long_name").get<std::string>();
            std::string sn       = v.at("short_name").get<std::string>();
            uint16_t    hw       = (uint16_t)v.at("hw_model").get<int>();
            auto        pk_bytes = hexDecode(v.at("public_key_hex").get<std::string>());
            auto        expected = hexDecode(v.at("expected_hex").get<std::string>());

            uint8_t buf[256];
            size_t  n = meshEncodeUser(buf, sizeof(buf),
                                       id.c_str(), ln.c_str(), sn.c_str(), hw,
                                       pk_bytes.empty() ? nullptr : pk_bytes.data(),
                                       (uint8_t)pk_bytes.size());
            CHECK(n == expected.size(), "encoded length mismatch");
            CHECK(std::memcmp(buf, expected.data(), n) == 0, "encoded bytes mismatch");

            MeshUser u{};
            CHECK(meshDecodeUser(buf, n, &u), "round-trip decode failed");
            CHECK(std::string(u.id)         == id, "round-trip id mismatch");
            CHECK(std::string(u.long_name)  == ln, "round-trip long_name mismatch");
            CHECK(std::string(u.short_name) == sn, "round-trip short_name mismatch");
            CHECK(u.hw_model       == hw,             "round-trip hw_model mismatch");
            CHECK(u.public_key_len == pk_bytes.size(), "round-trip public_key_len mismatch");
        }

        ok(tag); ++stats.passed;
    }
}

// ---------- protobuf_telemetry ----------------------------------------------

static void runProtobufTelemetry(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag = "protobuf_telemetry:" + v.at("name").get<std::string>();
        auto bytes = hexDecode(v.at("encoded_hex").get<std::string>());

        MeshTelemetry t{};
        CHECK(meshDecodeTelemetry(bytes.data(), bytes.size(), &t), "decode failed");

        CHECK(t.time == v.at("expected_time").get<uint32_t>(), "time mismatch");
        CHECK(t.has_device_metrics == v.at("expected_has_device_metrics").get<bool>(),
              "has_device_metrics mismatch");

        CHECK(t.device_metrics.battery_level
              == v.at("expected_battery_level").get<uint32_t>(),
              "battery_level mismatch");

        // Voltage is float — small tolerance for JSON decimal round-trip.
        float exp_v = v.at("expected_voltage").get<float>();
        float got_v = t.device_metrics.voltage;
        float diff  = got_v - exp_v;
        if (diff < 0) diff = -diff;
        CHECK(diff < 1e-3f, "voltage mismatch");

        CHECK(t.device_metrics.uptime_seconds
              == v.at("expected_uptime_seconds").get<uint32_t>(),
              "uptime_seconds mismatch");

        ok(tag); ++stats.passed;
    }
}

// ---------- routing ----------------------------------------------------------

static void runRouting(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag = "routing:" + v.at("name").get<std::string>();

        if (v.contains("error")) {
            // Encode + decode round-trip case
            uint8_t err = (uint8_t)v.at("error").get<int>();
            auto    expected = hexDecode(v.at("expected_hex").get<std::string>());

            MeshRouting r{ true, (MeshRoutingError)err };
            uint8_t buf[16];
            size_t  n = meshEncodeRouting(buf, sizeof(buf), &r);
            CHECK(n == expected.size(), "encoded length mismatch");
            CHECK(std::memcmp(buf, expected.data(), n) == 0, "encoded bytes mismatch");

            MeshRouting back{};
            CHECK(meshDecodeRouting(expected.data(), expected.size(), &back), "decode failed");
            CHECK(back.has_error, "decoded has_error should be true");
            CHECK((uint8_t)back.error == err, "decoded error mismatch");
        } else {
            // Decode-only skip-unknown case
            auto bytes = hexDecode(v.at("encoded_hex").get<std::string>());
            MeshRouting r{};
            CHECK(meshDecodeRouting(bytes.data(), bytes.size(), &r), "decode failed");
            bool exp_has = v.at("expected_has_error").get<bool>();
            CHECK(r.has_error == exp_has, "expected_has_error mismatch");
        }

        ok(tag); ++stats.passed;
    }
}

// ---------- tx_power ---------------------------------------------------------

static void runTxPower(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag = "tx_power:" + v.at("name").get<std::string>();
        int caller_in  = v.at("caller_tx_power").get<int>();
        int region_pl  = v.at("region_power_limit").get<int>();
        int expected   = v.at("expected_resolved_dbm").get<int>();

        // Build a synthetic RegionDef to feed the resolver — the function
        // only reads power_limit, not name/freq.
        RegionDef synthetic{ REGION_UNSET, 902.0f, 928.0f, 100, (uint8_t)region_pl, "synthetic" };
        int8_t got = meshResolveTxPower((int8_t)caller_in, &synthetic);
        CHECK(got == expected, "resolved tx_power mismatch");
        ok(tag); ++stats.passed;
    }
}

// ---------- aes_ctr ----------------------------------------------------------

static void runAesCtr(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag = "aes_ctr:" + v.at("name").get<std::string>();

        auto     key_bytes = hexDecode(v.at("key_hex").get<std::string>());
        int8_t   key_len   = (int8_t)v.at("key_len_bytes").get<int>();
        uint32_t from_node = v.at("from_node").get<uint32_t>();
        uint32_t packet_id = v.at("packet_id").get<uint32_t>();
        auto     plain     = hexDecode(v.at("plaintext_hex").get<std::string>());
        auto     cipher    = hexDecode(v.at("ciphertext_hex").get<std::string>());
        auto     expected_nonce = hexDecode(v.at("nonce_hex").get<std::string>());

        // Verify the nonce-construction primitive independently.
        uint8_t nonce[16];
        meshBuildNonce(nonce, from_node, packet_id);
        CHECK(expected_nonce.size() == 16, "vector nonce_hex must be 16 bytes");
        CHECK(std::memcmp(nonce, expected_nonce.data(), 16) == 0, "built nonce mismatch");

        // Build a key struct.
        MeshCryptoKey key{};
        key.length = key_len;
        for (size_t i = 0; i < key_bytes.size() && i < sizeof(key.bytes); ++i) {
            key.bytes[i] = key_bytes[i];
        }

        // Encrypt: plaintext → ciphertext.
        std::vector<uint8_t> work = plain;
        bool encrypt_ok = meshEncrypt(&key, from_node, packet_id,
                                      work.empty() ? nullptr : work.data(),
                                      work.size());
        CHECK(encrypt_ok, "meshEncrypt returned false");
        CHECK(work.size() == cipher.size(), "encrypt output size mismatch");
        if (!work.empty()) {
            CHECK(std::memcmp(work.data(), cipher.data(), work.size()) == 0,
                  "ciphertext bytes mismatch");
        }

        // Decrypt: ciphertext → plaintext (CTR is symmetric).
        std::vector<uint8_t> back = cipher;
        bool decrypt_ok = meshDecrypt(&key, from_node, packet_id,
                                      back.empty() ? nullptr : back.data(),
                                      back.size());
        CHECK(decrypt_ok, "meshDecrypt returned false");
        CHECK(back.size() == plain.size(), "decrypt output size mismatch");
        if (!back.empty()) {
            CHECK(std::memcmp(back.data(), plain.data(), back.size()) == 0,
                  "round-trip plaintext mismatch");
        }

        ok(tag); ++stats.passed;
    }
}

// ---------- psk_expansion ----------------------------------------------------

static void runPskExpansion(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag = "psk_expansion:" + v.at("name").get<std::string>();
        auto raw      = hexDecode(v.at("raw_hex").get<std::string>());
        auto exp_key  = hexDecode(v.at("expected_key_hex").get<std::string>());
        int  exp_len  = v.at("expected_length").get<int>();
        // raw_len in the vector may exceed raw.size() in synthetic edge cases;
        // expand using the declared raw_len.
        uint8_t raw_len = (uint8_t)v.at("raw_len").get<int>();

        MeshCryptoKey key = meshExpandPsk(raw.empty() ? nullptr : raw.data(), raw_len);
        CHECK((int)key.length == exp_len, "key.length mismatch");

        // The reference key buffer is always 32 bytes; compare bytes
        // depending on length (0/16/32).
        CHECK(exp_key.size() == 32, "vector expected_key_hex must be 32 bytes");
        CHECK(std::memcmp(key.bytes, exp_key.data(), 32) == 0, "key.bytes mismatch");

        ok(tag); ++stats.passed;
    }
}

// ---------- channel_hash -----------------------------------------------------

static void runChannelHash(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag = "channel_hash:" + v.at("name").get<std::string>();
        std::string name = v.at("effective_name").get<std::string>();
        auto key_bytes   = hexDecode(v.at("key_hex").get<std::string>());
        int  key_length  = v.at("key_length").get<int>();
        uint8_t expected = (uint8_t)v.at("expected_hash_byte").get<int>();

        MeshCryptoKey key{};
        key.length = (int8_t)key_length;
        for (size_t i = 0; i < key_bytes.size() && i < sizeof(key.bytes); ++i) {
            key.bytes[i] = key_bytes[i];
        }

        uint8_t got = meshComputeChannelHash(name.c_str(), &key);
        CHECK(got == expected, "channel hash mismatch (FIX-4)");
        ok(tag); ++stats.passed;
    }
}

// ---------- pki_dh -----------------------------------------------------------

static void runPkiDh(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag = "pki_dh:" + v.at("name").get<std::string>();
        auto alice_priv = hexDecode(v.at("alice_private_hex").get<std::string>());

        // Vector format: either alice<->bob, or alice->p2.
        std::string pub_key;
        if (v.contains("bob_public_hex"))      pub_key = "bob_public_hex";
        else if (v.contains("p2_public_hex"))  pub_key = "p2_public_hex";
        else { fail(tag, "no peer public key field"); ++stats.failed; continue; }

        auto peer_pub = hexDecode(v.at(pub_key).get<std::string>());
        auto exp_shared = hexDecode(v.at("shared_secret_hex").get<std::string>());
        auto exp_key    = hexDecode(v.at("sha256_derived_key_hex").get<std::string>());

        CHECK(alice_priv.size() == 32, "alice_priv must be 32 bytes");
        CHECK(peer_pub.size()   == 32, "peer pub must be 32 bytes");
        CHECK(exp_shared.size() == 32, "shared must be 32 bytes");
        CHECK(exp_key.size()    == 32, "derived key must be 32 bytes");

        uint8_t shared[32];
        CHECK(meshX25519DH(alice_priv.data(), peer_pub.data(), shared), "x25519 DH failed");
        CHECK(std::memcmp(shared, exp_shared.data(), 32) == 0, "shared secret mismatch");

        uint8_t derived[32];
        std::memcpy(derived, peer_pub.data(), 32);  // overwritten by derive
        CHECK(meshDeriveSharedKey(alice_priv.data(), peer_pub.data(), derived), "deriveSharedKey failed");
        CHECK(std::memcmp(derived, exp_key.data(), 32) == 0, "SHA-256-derived key mismatch");

        // Symmetry: bob_priv * alice_pub should produce the same shared.
        if (v.contains("bob_private_hex") && v.contains("alice_public_hex")) {
            auto bob_priv  = hexDecode(v["bob_private_hex"].get<std::string>());
            auto alice_pub = hexDecode(v["alice_public_hex"].get<std::string>());
            uint8_t shared_b[32];
            CHECK(meshX25519DH(bob_priv.data(), alice_pub.data(), shared_b), "reverse-DH failed");
            CHECK(std::memcmp(shared_b, exp_shared.data(), 32) == 0, "DH not commutative");

            // Public-from-private derivation (the code path meshGenerateKeyPair
            // uses) must reproduce both published public keys.
            uint8_t derived_pub[32];
            CHECK(meshy_detail::x25519PublicFromPrivate(alice_priv.data(), derived_pub),
                  "x25519PublicFromPrivate failed (alice)");
            CHECK(std::memcmp(derived_pub, alice_pub.data(), 32) == 0,
                  "derived public key mismatch (alice)");
            CHECK(meshy_detail::x25519PublicFromPrivate(bob_priv.data(), derived_pub),
                  "x25519PublicFromPrivate failed (bob)");
            CHECK(std::memcmp(derived_pub, peer_pub.data(), 32) == 0,
                  "derived public key mismatch (bob)");

            // A freshly generated keypair must agree with a known one.
            uint8_t gen_pub[32], gen_priv[32], s1[32], s2[32];
            CHECK(meshGenerateKeyPair(gen_pub, gen_priv), "meshGenerateKeyPair failed");
            CHECK(meshX25519DH(gen_priv, alice_pub.data(), s1), "DH(generated, alice) failed");
            CHECK(meshX25519DH(alice_priv.data(), gen_pub, s2), "DH(alice, generated) failed");
            CHECK(std::memcmp(s1, s2, 32) == 0, "generated keypair does not agree with alice");
        }

        ok(tag); ++stats.passed;
    }
}

// ---------- pki_ccm ----------------------------------------------------------

static void runPkiCcm(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag = "pki_ccm:" + v.at("name").get<std::string>();
        auto key       = hexDecode(v.at("key_hex").get<std::string>());
        auto nonce_13  = hexDecode(v.at("nonce_13_hex").get<std::string>());
        auto plain     = hexDecode(v.at("plaintext_hex").get<std::string>());
        auto cipher    = hexDecode(v.at("ciphertext_hex").get<std::string>());
        auto tag_b     = hexDecode(v.at("tag_hex").get<std::string>());

        CHECK(key.size() == 32, "key must be 32 bytes");
        CHECK(nonce_13.size() == 13, "nonce must be 13 bytes");
        CHECK(tag_b.size() == 8,  "tag must be 8 bytes");

        // Build the 16-byte buffer expected by meshCcm*: pack the 13-byte
        // nonce into [0..12] and zero [13..15].
        uint8_t nonce16[16] = {0};
        std::memcpy(nonce16, nonce_13.data(), 13);

        std::vector<uint8_t> got_cipher(plain.size());
        uint8_t got_tag[8];
        bool enc_ok = meshCcmEncrypt(key.data(), nonce16,
                                     plain.empty() ? nullptr : plain.data(),
                                     plain.size(),
                                     got_cipher.empty() ? nullptr : got_cipher.data(),
                                     got_tag, 8);
        CHECK(enc_ok, "CCM encrypt failed");
        if (!plain.empty()) {
            CHECK(std::memcmp(got_cipher.data(), cipher.data(), plain.size()) == 0,
                  "ciphertext mismatch");
        }
        CHECK(std::memcmp(got_tag, tag_b.data(), 8) == 0, "tag mismatch");

        std::vector<uint8_t> got_plain(plain.size());
        bool dec_ok = meshCcmDecrypt(key.data(), nonce16,
                                     cipher.empty() ? nullptr : cipher.data(),
                                     cipher.size(),
                                     tag_b.data(), 8,
                                     got_plain.empty() ? nullptr : got_plain.data());
        CHECK(dec_ok, "CCM decrypt failed");
        if (!plain.empty()) {
            CHECK(std::memcmp(got_plain.data(), plain.data(), plain.size()) == 0,
                  "round-trip plaintext mismatch");
        }

        ok(tag); ++stats.passed;
    }
}

// ---------- pki_end_to_end ---------------------------------------------------
//
// Each vector pins a fixed extra_nonce, so we drive meshPkiEncrypt with a
// rand_fn that returns that value. Compare the full wire payload bytes; then
// decrypt and compare plaintext.

static thread_local uint32_t g_pki_e2e_extra_nonce_value = 0;
static uint32_t pkiE2eRandFn() { return g_pki_e2e_extra_nonce_value; }

static void runPkiEndToEnd(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag = "pki_end_to_end:" + v.at("name").get<std::string>();
        auto alice_priv = hexDecode(v.at("alice_private_hex").get<std::string>());
        auto bob_pub    = hexDecode(v.at("bob_public_hex").get<std::string>());
        uint32_t from_node = v.at("from_node").get<uint32_t>();
        uint32_t packet_id = v.at("packet_id").get<uint32_t>();
        uint32_t extra_n   = v.at("extra_nonce").get<uint32_t>();
        auto plain    = hexDecode(v.at("plaintext_hex").get<std::string>());
        auto exp_wire = hexDecode(v.at("wire_payload_hex").get<std::string>());
        auto exp_nonce= hexDecode(v.at("nonce_16_hex").get<std::string>());

        // Verify the nonce-build primitive independently.
        uint8_t nonce[16];
        meshBuildPkiNonce(nonce, from_node, packet_id, extra_n);
        CHECK(exp_nonce.size() == 16, "nonce_16_hex must be 16 bytes");
        CHECK(std::memcmp(nonce, exp_nonce.data(), 16) == 0, "PKI nonce build mismatch");

        // Drive encrypt with our deterministic rand_fn.
        g_pki_e2e_extra_nonce_value = extra_n;
        std::vector<uint8_t> wire(plain.size() + MESH_PKI_OVERHEAD);
        size_t n = meshPkiEncrypt(alice_priv.data(), bob_pub.data(),
                                  from_node, packet_id,
                                  plain.empty() ? nullptr : plain.data(),
                                  plain.size(),
                                  wire.data(), pkiE2eRandFn);
        CHECK(n == exp_wire.size(), "encrypted wire length mismatch");
        CHECK(std::memcmp(wire.data(), exp_wire.data(), n) == 0, "encrypted wire bytes mismatch");

        // Round-trip decrypt: bob_priv (if present) + alice_pub (if present).
        // The vector only carries alice's private and bob's public, so verify
        // by re-deriving and decrypting with the same shared key path.
        std::vector<uint8_t> recovered(plain.size());
        size_t pn = meshPkiDecrypt(alice_priv.data(), bob_pub.data(),
                                   from_node, packet_id,
                                   wire.data(), n,
                                   recovered.empty() ? nullptr : recovered.data());
        CHECK(pn == plain.size(), "decrypt length mismatch");
        if (!plain.empty()) {
            CHECK(std::memcmp(recovered.data(), plain.data(), plain.size()) == 0,
                  "decrypt plaintext mismatch");
        }

        ok(tag); ++stats.passed;
    }
}

// ---------- string → enum helpers --------------------------------------------

static MeshRegion regionFromString(const std::string& s) {
    if (s == "REGION_US")      return REGION_US;
    if (s == "REGION_EU_433")  return REGION_EU_433;
    if (s == "REGION_EU_868")  return REGION_EU_868;
    if (s == "REGION_CN")      return REGION_CN;
    if (s == "REGION_JP")      return REGION_JP;
    if (s == "REGION_ANZ")     return REGION_ANZ;
    if (s == "REGION_ANZ_433") return REGION_ANZ_433;
    if (s == "REGION_KR")      return REGION_KR;
    if (s == "REGION_TW")      return REGION_TW;
    if (s == "REGION_IN")      return REGION_IN;
    if (s == "REGION_NZ_865")  return REGION_NZ_865;
    if (s == "REGION_TH")      return REGION_TH;
    if (s == "REGION_RU")      return REGION_RU;
    return REGION_UNSET;
}

static MeshModemPreset presetFromString(const std::string& s) {
    if (s == "MODEM_LONG_FAST")     return MODEM_LONG_FAST;
    if (s == "MODEM_LONG_SLOW")     return MODEM_LONG_SLOW;
    if (s == "MODEM_LONG_MODERATE") return MODEM_LONG_MODERATE;
    if (s == "MODEM_LONG_TURBO")    return MODEM_LONG_TURBO;
    if (s == "MODEM_MEDIUM_FAST")   return MODEM_MEDIUM_FAST;
    if (s == "MODEM_MEDIUM_SLOW")   return MODEM_MEDIUM_SLOW;
    if (s == "MODEM_SHORT_FAST")    return MODEM_SHORT_FAST;
    if (s == "MODEM_SHORT_SLOW")    return MODEM_SHORT_SLOW;
    if (s == "MODEM_SHORT_TURBO")   return MODEM_SHORT_TURBO;
    return MODEM_LONG_FAST;
}

static MeshRole roleFromString(const std::string& s) {
    if (s == "ROLE_CLIENT_MUTE") return ROLE_CLIENT_MUTE;
    if (s == "ROLE_ROUTER_LATE") return ROLE_ROUTER_LATE;
    return ROLE_CLIENT;
}

// ---------- djb2 -------------------------------------------------------------

static void runDjb2(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string in  = v.at("input").get<std::string>();
        uint32_t exp    = v.at("expected_djb2").get<uint32_t>();
        std::string tag = "djb2:" + (in.empty() ? "<empty>" : in);
        uint32_t got = meshDjb2Hash(in.c_str());
        CHECK(got == exp, "djb2 mismatch");
        ok(tag); ++stats.passed;
    }
}

// ---------- frequency_calc ---------------------------------------------------

static void runFrequencyCalc(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag = "frequency_calc:" + v.at("name").get<std::string>();
        MeshRegion      r = regionFromString(v.at("region").get<std::string>());
        MeshModemPreset p = presetFromString(v.at("preset").get<std::string>());
        std::string name  = v.at("channel_name").get<std::string>();
        int32_t slot      = v.at("slot_override").get<int32_t>();
        uint32_t exp_ch   = v.at("expected_channel_num").get<uint32_t>();
        uint32_t exp_n    = v.at("expected_num_channels").get<uint32_t>();
        float    exp_mhz  = v.at("expected_frequency_mhz").get<float>();

        MeshFreqConfig fc = meshCalcFrequency(meshGetRegion(r), p, name.c_str(), slot);
        CHECK(fc.channel_num  == exp_ch, "channel_num mismatch");
        CHECK(fc.num_channels == exp_n,  "num_channels mismatch");

        // Frequencies are computed in MHz floats — small rounding tolerance.
        float diff = fc.frequency_mhz - exp_mhz;
        if (diff < 0) diff = -diff;
        CHECK(diff < 0.001f, "frequency_mhz mismatch");
        ok(tag); ++stats.passed;
    }
}

// ---------- airtime ----------------------------------------------------------

static void runAirtime(const json& j, Stats& stats) {
    int idx = 0;
    for (const auto& v : j.at("vectors")) {
        MeshModemPreset p = presetFromString(v.at("preset").get<std::string>());
        size_t   n = v.at("total_bytes").get<size_t>();
        uint32_t exp = v.at("expected_airtime_ms").get<uint32_t>();
        std::string tag = "airtime:" + v.at("preset").get<std::string>()
                        + "/" + std::to_string(n)
                        + "[" + std::to_string(idx++) + "]";
        uint32_t got = meshPacketAirtimeMs(p, n);
        // Allow 1 ms slack for float rounding between the spec generator and us.
        uint32_t diff = (got > exp) ? (got - exp) : (exp - got);
        CHECK(diff <= 1, "airtime mismatch (got=" + std::to_string(got)
                          + " expected=" + std::to_string(exp) + ")");
        ok(tag); ++stats.passed;
    }
}

// ---------- packet_history ---------------------------------------------------

static void runPacketHistory(const json& j, Stats& stats) {
    for (const auto& sc : j.at("scenarios")) {
        std::string tag = "packet_history:" + sc.at("name").get<std::string>();
        MeshPacketHistory h{};
        h.init();

        bool failed = false;
        std::string why;
        for (const auto& op : sc.at("ops")) {
            std::string kind = op.at("op").get<std::string>();
            if (kind == "insert") {
                h.wasSeenRecently(op.at("sender").get<uint32_t>(),
                                  op.at("id").get<uint32_t>(),
                                  static_cast<uint8_t>(op.at("hop_limit").get<int>()),
                                  /*with_update=*/true);
            } else if (kind == "insert_many") {
                int      count       = op.at("count").get<int>();
                uint32_t sender_base = op.at("sender_base").get<uint32_t>();
                uint32_t id_base     = op.at("id_base").get<uint32_t>();
                for (int i = 0; i < count; ++i) {
                    h.wasSeenRecently(sender_base + static_cast<uint32_t>(i),
                                      id_base     + static_cast<uint32_t>(i),
                                      /*hop_limit=*/3, /*with_update=*/true);
                }
            } else if (kind == "lookup") {
                bool exp = op.at("expect_seen").get<bool>();
                bool got = h.wasSeenRecently(op.at("sender").get<uint32_t>(),
                                             op.at("id").get<uint32_t>(),
                                             /*hop_limit=*/0,
                                             /*with_update=*/false);
                if (got != exp) {
                    failed = true;
                    why = "lookup expected=" + std::string(exp ? "true" : "false")
                        + " got=" + std::string(got ? "true" : "false");
                    break;
                }
            } else {
                failed = true;
                why = "unknown op: " + kind;
                break;
            }
        }
        if (failed) { fail(tag, why); ++stats.failed; continue; }
        ok(tag); ++stats.passed;
    }
}

// ---------- rebroadcast ------------------------------------------------------

static void runRebroadcast(const json& j, Stats& stats) {
    uint32_t our_node = j.at("our_node").get<uint32_t>();
    for (const auto& sc : j.at("scenarios")) {
        std::string tag = "rebroadcast:" + sc.at("name").get<std::string>();
        const auto& pkt = sc.at("packet");

        MeshRxPacket p{};
        p.from      = pkt.at("from").get<uint32_t>();
        p.to        = pkt.at("to").get<uint32_t>();
        p.hop_limit = static_cast<uint8_t>(pkt.at("hop_limit").get<int>());
        p.id        = pkt.at("id").get<uint32_t>();
        MeshRole role  = roleFromString(sc.at("role").get<std::string>());
        bool seen      = sc.at("seen_before").get<bool>();
        bool exp_relay = sc.at("expected_should_rebroadcast").get<bool>();

        bool header_ok = shouldRebroadcast(&p, role, our_node);
        bool got_relay = !seen && header_ok;
        CHECK(got_relay == exp_relay, "rebroadcast expectation mismatch");

        if (exp_relay && sc.contains("expected_relay_hop_limit")) {
            uint8_t exp_hop = static_cast<uint8_t>(sc["expected_relay_hop_limit"].get<int>());
            uint8_t buf_in[MESH_HEADER_LEN] = {0};
            uint8_t buf_out[MESH_HEADER_LEN];
            // Build a minimal raw frame for the relay path.
            meshBuildPacket(buf_in, p.to, p.from, p.id,
                            p.hop_limit, p.hop_limit,
                            /*want_ack=*/false, /*via_mqtt=*/false,
                            /*channel_hash=*/0, 0, 0, nullptr, 0);
            size_t n = meshBuildRelay(buf_out, buf_in, sizeof(buf_in));
            CHECK(n == MESH_HEADER_LEN, "relay build returned wrong length");
            uint8_t got_hop = buf_out[12] & MESH_FLAGS_HOP_LIMIT_MASK;
            CHECK(got_hop == exp_hop, "relay hop_limit not decremented correctly");
        }
        ok(tag); ++stats.passed;
    }
}

// ---------- ack_round_trip ---------------------------------------------------
//
// This vector is a single scenario: their_node DMs us with want_ack on
// channel_hash 0x42 (no-encrypt vector for clarity), we receive it via
// MeshSession::processRx, the session synthesizes the auto-ACK, we check
// the bytes against ack.frame_no_encrypt_hex.
//
// Subtlety: the vector's channel_hash byte is 0x42 with PSK-encrypted
// payloads NOT in play (the field is "frame_no_encrypt_hex"). To exercise
// the whole MeshSession path we need a channel that actually hashes to
// 0x42 and has key.length == 0 — a plaintext channel named such that
// XOR-of-name bytes == 0x42. We construct one explicitly: the channel
// table accepts arbitrary names, and we don't need this to match a real
// canonical name on the wire.

static void runAckRoundTrip(const json& j, Stats& stats) {
    std::string tag = "ack_round_trip:" + j.at("scenario").get<std::string>();
    uint32_t our_node   = j.at("our_node").get<uint32_t>();
    uint32_t their_node = j.at("their_node").get<uint32_t>();
    uint8_t  ch_hash    = static_cast<uint8_t>(j.at("channel_hash_byte").get<int>());

    auto orig_frame = hexDecode(j.at("original").at("frame_no_encrypt_hex").get<std::string>());
    auto exp_ack    = hexDecode(j.at("ack").at("frame_no_encrypt_hex").get<std::string>());
    uint32_t exp_ack_id   = j.at("ack").at("id").get<uint32_t>();
    uint32_t exp_to       = j.at("ack").at("expected_to").get<uint32_t>();
    uint32_t exp_from     = j.at("ack").at("expected_from").get<uint32_t>();
    uint32_t exp_req_id   = j.at("ack").at("expected_request_id").get<uint32_t>();
    uint8_t  exp_hop_lim  = static_cast<uint8_t>(j.at("ack").at("expected_hop_limit").get<int>());
    uint8_t  exp_hop_st   = static_cast<uint8_t>(j.at("ack").at("expected_hop_start").get<int>());

    // Set up a session whose pkt_id_gen produces exactly exp_ack_id on first call.
    MeshSession s{};
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, our_node);
    s.id_gen.counter     = 0;
    s.id_gen.random_base = exp_ack_id;
    if (s.id_gen.random_base == 0) s.id_gen.random_base = 1;

    // Forge a plaintext channel with hash byte == ch_hash. A name made of a
    // single byte equal to ch_hash works: XOR of one byte with itself is
    // that byte. But channel names are NUL-terminated C strings, so we need
    // a printable representation; use two ASCII bytes that XOR to ch_hash.
    char name[3] = { 'A', static_cast<char>('A' ^ ch_hash), '\0' };
    int idx = s.channels.addChannel(name, /*psk=*/nullptr, /*psk_len=*/0,
                                    /*primary=*/true);
    CHECK(idx >= 0, "addChannel failed");
    CHECK(s.channels.channels[idx].hash == ch_hash, "synthetic channel hash mismatch");

    // Drive RX on the original frame.
    MeshRxResult rx{};
    bool got = s.processRx(orig_frame.data(), orig_frame.size(),
                           /*rssi=*/-50.0f, /*snr=*/8.0f, &rx);
    CHECK(got, "processRx returned false");
    CHECK(rx.decrypted, "RX did not decrypt the original frame");
    CHECK(rx.packet.from == their_node, "RX from != their_node");
    CHECK(rx.packet.to   == our_node,   "RX to   != our_node");
    CHECK(rx.packet.want_ack, "RX want_ack should be true");

    // Pending ACK should be queued.
    const uint8_t* ack_bytes = s.pendingAckBytes();
    size_t ack_len = s.pendingAckLen();
    CHECK(ack_bytes != nullptr && ack_len > 0, "no auto-ACK was queued");
    CHECK(ack_len == exp_ack.size(), "ACK length mismatch");
    CHECK(std::memcmp(ack_bytes, exp_ack.data(), ack_len) == 0, "ACK bytes mismatch");

    // Round-trip parse the ACK frame and confirm the JSON-stated fields.
    MeshRxPacket ack_parsed{};
    CHECK(meshParsePacket(ack_bytes, ack_len, &ack_parsed), "parse ACK frame failed");
    CHECK(ack_parsed.to        == exp_to,      "ACK to mismatch");
    CHECK(ack_parsed.from      == exp_from,    "ACK from mismatch");
    CHECK(ack_parsed.id        == exp_ack_id,  "ACK id mismatch");
    CHECK(ack_parsed.hop_limit == exp_hop_lim, "ACK hop_limit mismatch");
    CHECK(ack_parsed.hop_start == exp_hop_st,  "ACK hop_start mismatch");

    // Inner Data → request_id.
    MeshData inner_data{};
    CHECK(meshDecodeData(ack_parsed.payload, ack_parsed.payload_len, &inner_data),
          "decode ACK Data failed");
    CHECK(inner_data.portnum    == PORT_ROUTING, "ACK portnum != ROUTING");
    CHECK(inner_data.request_id == exp_req_id,   "ACK request_id mismatch");

    ok(tag); ++stats.passed;
}

// ---------- dispatcher -------------------------------------------------------

static void runFile(const fs::path& path, Stats& stats) {
    std::ifstream in(path);
    if (!in) {
        std::printf("FAIL %s  reason=could not open\n", path.string().c_str());
        ++stats.failed;
        return;
    }
    json j;
    try {
        in >> j;
    } catch (const std::exception& e) {
        std::printf("FAIL %s  reason=json parse: %s\n", path.string().c_str(), e.what());
        ++stats.failed;
        return;
    }

    const std::string name = path.filename().string();
    if      (name == "protobuf_primitives.json") runProtobufPrimitives(j, stats);
    else if (name == "packet_header.json")        runPacketHeader(j, stats);
    else if (name == "protobuf_data.json")        runProtobufData(j, stats);
    else if (name == "protobuf_position.json")    runProtobufPosition(j, stats);
    else if (name == "protobuf_user.json")        runProtobufUser(j, stats);
    else if (name == "protobuf_telemetry.json")   runProtobufTelemetry(j, stats);
    else if (name == "routing.json")              runRouting(j, stats);
    else if (name == "tx_power.json")             runTxPower(j, stats);
    else if (name == "aes_ctr.json")              runAesCtr(j, stats);
    else if (name == "psk_expansion.json")        runPskExpansion(j, stats);
    else if (name == "channel_hash.json")         runChannelHash(j, stats);
    else if (name == "pki_dh.json")               runPkiDh(j, stats);
    else if (name == "pki_ccm.json")              runPkiCcm(j, stats);
    else if (name == "pki_end_to_end.json")       runPkiEndToEnd(j, stats);
    else if (name == "djb2.json")                 runDjb2(j, stats);
    else if (name == "frequency_calc.json")       runFrequencyCalc(j, stats);
    else if (name == "airtime.json")              runAirtime(j, stats);
    else if (name == "packet_history.json")       runPacketHistory(j, stats);
    else if (name == "rebroadcast.json")          runRebroadcast(j, stats);
    else if (name == "ack_round_trip.json")       runAckRoundTrip(j, stats);
    else {
        std::printf("SKIP %s  (handler not yet wired)\n", name.c_str());
        ++stats.skipped;
    }
}

int main(int argc, char** argv) {
    fs::path dir = (argc > 1) ? argv[1] : "tests/test_vectors";
    if (!fs::exists(dir)) {
        std::fprintf(stderr, "test vectors directory not found: %s\n", dir.string().c_str());
        return 2;
    }

    Stats stats;
    std::vector<fs::path> files;
    for (auto& e : fs::directory_iterator(dir)) {
        if (e.path().extension() == ".json") files.push_back(e.path());
    }
    std::sort(files.begin(), files.end());
    for (auto& p : files) runFile(p, stats);

    std::printf("\n%d passed, %d failed, %d skipped\n",
                stats.passed, stats.failed, stats.skipped);
    return stats.failed == 0 ? 0 : 1;
}
