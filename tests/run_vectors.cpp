// SPDX-License-Identifier: BSD-3-Clause
// MESHY-MIGRATE-IGNORE (names the Meshtastic-compatible side on purpose)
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
// A vector file with no handler is a failure, and so is a run that executed
// no vectors at all. Both used to pass silently (a file was reported as
// SKIPPED and the exit code stayed 0), which let a new vector file ship
// without ever being run.
//
// Embedding: define RUN_VECTORS_NO_MAIN before including this file to get
// the handlers and dispatchVectors() without main() or any use of
// <filesystem>. tests/device/vectors does that to run the same handlers on
// an ESP32, feeding them JSON parsed from flash.

#include <meshy/meshy.h>
#include <meshy/protocols.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#ifndef RUN_VECTORS_NO_MAIN
  #include <filesystem>
  #include <fstream>
#endif
#include <string>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
  #include <unistd.h>
  #define RUNNER_HAVE_ALARM 1
#else
  #define RUNNER_HAVE_ALARM 0
#endif

using nlohmann::json;
#ifndef RUN_VECTORS_NO_MAIN
namespace fs = std::filesystem;
#endif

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

        // The vector also spells out the pieces of the wire layout,
        // [ciphertext][tag(8)][extra_nonce(4 LE)], and the derived key.
        // Check each one so none of them can drift from wire_payload_hex.
        auto   exp_key      = hexDecode(v.at("derived_key_hex").get<std::string>());
        auto   exp_ct       = hexDecode(v.at("ciphertext_only_hex").get<std::string>());
        auto   exp_tag      = hexDecode(v.at("tag_hex").get<std::string>());
        auto   exp_extra    = hexDecode(v.at("extra_nonce_le_hex").get<std::string>());
        size_t exp_wire_len = v.at("wire_payload_len").get<size_t>();
        size_t exp_overhead = v.at("expected_overhead").get<size_t>();

        uint8_t derived[32];
        CHECK(exp_key.size() == 32, "derived_key_hex must be 32 bytes");
        CHECK(meshDeriveSharedKey(alice_priv.data(), bob_pub.data(), derived), "deriveSharedKey failed");
        CHECK(std::memcmp(derived, exp_key.data(), 32) == 0, "derived key mismatch");
        CHECK(exp_overhead == MESH_PKI_OVERHEAD, "expected_overhead != MESH_PKI_OVERHEAD");
        CHECK(exp_wire_len == n, "wire_payload_len mismatch");
        CHECK(n == plain.size() + exp_overhead, "wire length != plaintext length + overhead");
        CHECK(exp_ct.size() == plain.size(), "ciphertext_only_hex length != plaintext length");
        CHECK(std::memcmp(wire.data(), exp_ct.data(), exp_ct.size()) == 0, "ciphertext segment mismatch");
        CHECK(exp_tag.size() == MESH_PKI_TAG_SIZE, "tag_hex must be 8 bytes");
        CHECK(std::memcmp(wire.data() + plain.size(), exp_tag.data(), exp_tag.size()) == 0,
              "tag segment mismatch");
        CHECK(exp_extra.size() == 4, "extra_nonce_le_hex must be 4 bytes");
        CHECK(std::memcmp(wire.data() + plain.size() + MESH_PKI_TAG_SIZE, exp_extra.data(), 4) == 0,
              "extra_nonce segment mismatch");
        CHECK(meshReadU32LE(exp_extra.data()) == extra_n, "extra_nonce_le_hex != extra_nonce");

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

// These return false on a string they do not recognize. They used to fall
// back to a default (REGION_UNSET, MODEM_LONG_FAST, ROLE_CLIENT), so a typo
// in a vector quietly tested the default instead of what the vector named.

static bool regionFromString(const std::string& s, MeshRegion* out) {
    if      (s == "REGION_US")      *out = REGION_US;
    else if (s == "REGION_EU_433")  *out = REGION_EU_433;
    else if (s == "REGION_EU_868")  *out = REGION_EU_868;
    else if (s == "REGION_CN")      *out = REGION_CN;
    else if (s == "REGION_JP")      *out = REGION_JP;
    else if (s == "REGION_ANZ")     *out = REGION_ANZ;
    else if (s == "REGION_ANZ_433") *out = REGION_ANZ_433;
    else if (s == "REGION_KR")      *out = REGION_KR;
    else if (s == "REGION_TW")      *out = REGION_TW;
    else if (s == "REGION_IN")      *out = REGION_IN;
    else if (s == "REGION_NZ_865")  *out = REGION_NZ_865;
    else if (s == "REGION_TH")      *out = REGION_TH;
    else if (s == "REGION_RU")      *out = REGION_RU;
    else if (s == "REGION_UNSET")   *out = REGION_UNSET;
    else return false;
    return true;
}

static bool presetFromString(const std::string& s, MeshModemPreset* out) {
    if      (s == "MODEM_LONG_FAST")     *out = MODEM_LONG_FAST;
    else if (s == "MODEM_LONG_SLOW")     *out = MODEM_LONG_SLOW;
    else if (s == "MODEM_LONG_MODERATE") *out = MODEM_LONG_MODERATE;
    else if (s == "MODEM_LONG_TURBO")    *out = MODEM_LONG_TURBO;
    else if (s == "MODEM_MEDIUM_FAST")   *out = MODEM_MEDIUM_FAST;
    else if (s == "MODEM_MEDIUM_SLOW")   *out = MODEM_MEDIUM_SLOW;
    else if (s == "MODEM_SHORT_FAST")    *out = MODEM_SHORT_FAST;
    else if (s == "MODEM_SHORT_SLOW")    *out = MODEM_SHORT_SLOW;
    else if (s == "MODEM_SHORT_TURBO")   *out = MODEM_SHORT_TURBO;
    else return false;
    return true;
}

static bool roleFromString(const std::string& s, MeshRole* out) {
    if      (s == "ROLE_CLIENT")      *out = ROLE_CLIENT;
    else if (s == "ROLE_CLIENT_MUTE") *out = ROLE_CLIENT_MUTE;
    else if (s == "ROLE_ROUTER_LATE") *out = ROLE_ROUTER_LATE;
    else return false;
    return true;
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
        MeshRegion      r = REGION_UNSET;
        MeshModemPreset p = MODEM_LONG_FAST;
        CHECK(regionFromString(v.at("region").get<std::string>(), &r), "unknown region string");
        CHECK(presetFromString(v.at("preset").get<std::string>(), &p), "unknown preset string");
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
        size_t   n = v.at("total_bytes").get<size_t>();
        uint32_t exp = v.at("expected_airtime_ms").get<uint32_t>();
        std::string tag = "airtime:" + v.at("preset").get<std::string>()
                        + "/" + std::to_string(n)
                        + "[" + std::to_string(idx++) + "]";
        MeshModemPreset p = MODEM_LONG_FAST;
        CHECK(presetFromString(v.at("preset").get<std::string>(), &p), "unknown preset string");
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
    {
        // The eviction scenario is written for this capacity.
        std::string tag = "packet_history:max_history";
        CHECK(j.at("max_history").get<int>() == MESH_CHANNELS_MAX_HISTORY,
              "max_history != MESH_CHANNELS_MAX_HISTORY");
    }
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
        MeshRole role  = ROLE_CLIENT;
        CHECK(roleFromString(sc.at("role").get<std::string>(), &role), "unknown role string");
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
            size_t n = meshBuildRelay(buf_out, buf_in, sizeof(buf_in), our_node);
            CHECK(n == MESH_HEADER_LEN, "relay build returned wrong length");
            uint8_t got_hop = buf_out[12] & MESH_FLAGS_HOP_LIMIT_MASK;
            CHECK(got_hop == exp_hop, "relay hop_limit not decremented correctly");
            CHECK(buf_out[15] == static_cast<uint8_t>(our_node & 0xFFu),
                  "relay_node not stamped with our low byte (AUD-04)");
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
    s.id_gen.reseed(exp_ack_id);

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

    // Fields the vector restates about the original frame.
    uint32_t orig_id   = j.at("original").at("id").get<uint32_t>();
    auto     orig_data = hexDecode(j.at("original").at("data_payload_hex").get<std::string>());
    CHECK(rx.packet.id == orig_id, "original id mismatch");
    CHECK(rx.packet.payload_len == orig_data.size(), "original data payload length mismatch");
    CHECK(std::memcmp(rx.packet.payload, orig_data.data(), orig_data.size()) == 0,
          "original data payload mismatch");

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

    // ...and about the ACK: its Data bytes and the Routing bytes inside.
    auto ack_data    = hexDecode(j.at("ack").at("data_payload_hex").get<std::string>());
    auto ack_routing = hexDecode(j.at("ack").at("routing_payload_hex").get<std::string>());
    CHECK(ack_parsed.payload_len == ack_data.size(), "ACK data payload length mismatch");
    CHECK(std::memcmp(ack_parsed.payload, ack_data.data(), ack_data.size()) == 0,
          "ACK data payload mismatch");
    CHECK(inner_data.payload_len == ack_routing.size(), "ACK routing payload length mismatch");
    CHECK(std::memcmp(inner_data.payload, ack_routing.data(), ack_routing.size()) == 0,
          "ACK routing payload mismatch");

    ok(tag); ++stats.passed;
}

// ---------- audit_findings ---------------------------------------------------
//
// Locks the fixes for the protocol and wire-compatibility audit (AUD-01 to
// AUD-11) and for the protobuf length-overflow bug found while validating it
// (VAL-1). One file, dispatched on each vector's `kind`.
//
// Same rule as everywhere else in this runner: every field a handler reads
// is required and read with v.at(). `kind` and `api` select between vector
// shapes; nothing here makes an assertion optional.

// A session with one unencrypted primary channel whose wire hash is
// `ch_hash`, and whose packet-id generator hands out `first_id` next. The
// channel name is two bytes that XOR to ch_hash (see runAckRoundTrip).
static bool auditPlainSession(MeshSession& s, uint32_t our_node, MeshRole role,
                              uint8_t ch_hash, uint32_t first_id) {
    s.init(REGION_US, MODEM_LONG_FAST, role, our_node);
    s.id_gen.reseed(first_id);
    char name[3] = { 'A', static_cast<char>('A' ^ ch_hash), '\0' };
    int idx = s.channels.addChannel(name, /*psk=*/nullptr, /*psk_len=*/0, /*primary=*/true);
    return idx >= 0 && s.channels.channels[idx].hash == ch_hash;
}

static uint32_t g_audit_rand_value = 0;
static uint32_t auditRandFn() { return g_audit_rand_value; }

// [AUD-01] Auto-ACK on the channel path carries a hop budget.
static void auditMultihopAck(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node   = v.at("our_node").get<uint32_t>();
    uint32_t their_node = v.at("their_node").get<uint32_t>();
    uint8_t  ch_hash    = static_cast<uint8_t>(v.at("channel_hash_byte").get<int>());
    uint32_t ack_id     = v.at("ack_id").get<uint32_t>();
    auto     rx         = hexDecode(v.at("rx_frame_hex").get<std::string>());
    auto     exp_ack    = hexDecode(v.at("expected_ack_frame_hex").get<std::string>());
    uint8_t  exp_limit  = static_cast<uint8_t>(v.at("expected_ack_hop_limit").get<int>());
    uint8_t  exp_start  = static_cast<uint8_t>(v.at("expected_ack_hop_start").get<int>());

    MeshSession s{};
    CHECK(auditPlainSession(s, our_node, ROLE_CLIENT, ch_hash, ack_id), "session setup failed");

    MeshRxResult rx_res{};
    CHECK(s.processRx(rx.data(), rx.size(), -50.0f, 8.0f, &rx_res), "processRx returned false");
    CHECK(rx_res.decrypted,                 "RX frame did not decrypt");
    CHECK(rx_res.packet.from == their_node, "RX from != their_node");
    CHECK(rx_res.packet.to   == our_node,   "RX to != our_node");

    const uint8_t* ack = s.pendingAckBytes();
    size_t         n   = s.pendingAckLen();
    CHECK(ack != nullptr && n > 0, "no auto-ACK was queued");

    MeshRxPacket p{};
    CHECK(meshParsePacket(ack, n, &p), "ACK frame did not parse");
    CHECK(p.hop_limit == exp_limit, "ACK hop_limit mismatch (AUD-01: hop budget)");
    CHECK(p.hop_start == exp_start, "ACK hop_start mismatch (AUD-01: hop budget)");
    CHECK(p.to == their_node && p.from == our_node, "ACK addressing mismatch");
    CHECK(n == exp_ack.size(), "ACK length mismatch");
    CHECK(std::memcmp(ack, exp_ack.data(), n) == 0, "ACK bytes mismatch (AUD-01)");

    ok(tag); ++stats.passed;
}

// [AUD-01] The budget rule itself.
static void auditAckHopBudget(const json& v, const std::string& tag, Stats& stats) {
    uint8_t hop_start = static_cast<uint8_t>(v.at("hop_start").get<int>());
    uint8_t hop_limit = static_cast<uint8_t>(v.at("hop_limit").get<int>());
    int     expected  = v.at("expected_budget").get<int>();
    int     got       = meshAckHopBudget(hop_start, hop_limit);
    CHECK(got == expected, "ACK hop budget mismatch (AUD-01): got " + std::to_string(got)
                           + " expected " + std::to_string(expected));
    ok(tag); ++stats.passed;
}

// [AUD-01] Auto-ACK on the PKI path carries the same hop budget. The ACK's
// extra nonce is random, so the header and the decrypted body are pinned.
static void auditPkiAckHopBudget(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node   = v.at("our_node").get<uint32_t>();
    uint32_t their_node = v.at("their_node").get<uint32_t>();
    auto our_priv   = hexDecode(v.at("our_private_hex").get<std::string>());
    auto our_pub    = hexDecode(v.at("our_public_hex").get<std::string>());
    auto their_priv = hexDecode(v.at("their_private_hex").get<std::string>());
    auto their_pub  = hexDecode(v.at("their_public_hex").get<std::string>());
    uint32_t ack_id = v.at("ack_id").get<uint32_t>();
    auto rx         = hexDecode(v.at("rx_frame_hex").get<std::string>());
    auto exp_plain  = hexDecode(v.at("expected_rx_plaintext_hex").get<std::string>());
    uint8_t exp_limit = static_cast<uint8_t>(v.at("expected_ack_hop_limit").get<int>());
    uint8_t exp_start = static_cast<uint8_t>(v.at("expected_ack_hop_start").get<int>());
    auto exp_ack_plain = hexDecode(v.at("expected_ack_plaintext_hex").get<std::string>());

    CHECK(our_priv.size() == 32 && our_pub.size() == 32
          && their_priv.size() == 32 && their_pub.size() == 32, "keys must be 32 bytes");

    MeshSession s{};
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, our_node);
    s.id_gen.reseed(ack_id);
    CHECK(s.channels.addDefaultChannel() >= 0, "addDefaultChannel failed");
    s.pki.load(our_pub.data(), our_priv.data());
    CHECK(s.node_keys.setKey(their_node, their_pub.data()), "could not pin the peer key");

    MeshRxResult rx_res{};
    CHECK(s.processRx(rx.data(), rx.size(), -50.0f, 8.0f, &rx_res), "processRx returned false");
    CHECK(rx_res.decrypted, "PKI DM did not decrypt");
    CHECK(rx_res.is_pki,    "PKI DM was not flagged is_pki");

    MeshData exp_data{};
    CHECK(meshDecodeData(exp_plain.data(), exp_plain.size(), &exp_data), "vector plaintext does not decode");
    CHECK(rx_res.data.portnum == exp_data.portnum,         "decrypted portnum mismatch");
    CHECK(rx_res.data.payload_len == exp_data.payload_len, "decrypted payload_len mismatch");
    CHECK(std::memcmp(rx_res.data.payload, exp_data.payload, exp_data.payload_len) == 0,
          "decrypted payload mismatch");

    const uint8_t* ack = s.pendingAckBytes();
    size_t         n   = s.pendingAckLen();
    CHECK(ack != nullptr && n > 0, "no PKI auto-ACK was queued");

    MeshRxPacket p{};
    CHECK(meshParsePacket(ack, n, &p), "ACK frame did not parse");
    CHECK(p.hop_limit == exp_limit, "PKI ACK hop_limit mismatch (AUD-01: hop budget)");
    CHECK(p.hop_start == exp_start, "PKI ACK hop_start mismatch (AUD-01: hop budget)");
    CHECK(p.to == their_node && p.from == our_node, "PKI ACK addressing mismatch");
    CHECK(p.id == ack_id,       "PKI ACK id mismatch");
    CHECK(p.channel_hash == 0,  "PKI ACK must use channel byte 0");
    CHECK(!p.want_ack,          "an ACK must not itself ask for an ACK");
    CHECK(p.payload_len == exp_ack_plain.size() + MESH_PKI_OVERHEAD, "PKI ACK payload length mismatch");

    // Open the ACK the way the original sender would.
    uint8_t opened[MESH_MAX_FRAME_PAYLOAD];
    size_t  on = meshPkiDecrypt(their_priv.data(), our_pub.data(), our_node, ack_id,
                                p.payload, p.payload_len, opened);
    CHECK(on == exp_ack_plain.size(), "PKI ACK did not decrypt for the original sender");
    CHECK(std::memcmp(opened, exp_ack_plain.data(), on) == 0, "PKI ACK body mismatch");

    ok(tag); ++stats.passed;
}

// [AUD-02] Relay eligibility does not depend on decryption. Also carries the
// duplicate-flag cases for [AUD-05] and the hostile-frame case for [VAL-1].
static void auditBlindRebroadcast(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node = v.at("our_node").get<uint32_t>();
    MeshRole role     = ROLE_CLIENT;
    CHECK(roleFromString(v.at("role").get<std::string>(), &role), "unknown role string");
    auto     rx       = hexDecode(v.at("rx_frame_hex").get<std::string>());
    int      feeds    = v.at("feed_count").get<int>();
    bool exp_ret   = v.at("expected_process_rx_returns").get<bool>();
    bool exp_dec   = v.at("expected_decrypted").get<bool>();
    bool exp_relay = v.at("expected_should_rebroadcast").get<bool>();
    bool exp_dup   = v.at("expected_is_duplicate").get<bool>();
    CHECK(feeds >= 1, "feed_count must be at least 1");

    MeshSession s{};
    s.init(REGION_US, MODEM_LONG_FAST, role, our_node);
    CHECK(s.channels.addDefaultChannel() >= 0, "addDefaultChannel failed");
    CHECK(s.pki.generate(), "pki.generate failed");

    // Expectations describe the last delivery of the frame.
    MeshRxResult r{};
    bool ret = false;
#if RUNNER_HAVE_ALARM
    alarm(20);   // a decode loop that never returns must fail the run, not hang it
#endif
    for (int i = 0; i < feeds; ++i) {
        ret = s.processRx(rx.data(), rx.size(), -50.0f, 8.0f, &r);
    }
#if RUNNER_HAVE_ALARM
    alarm(0);
#endif
    CHECK(ret == exp_ret, "processRx return value mismatch (AUD-02: true for any parsed frame)");
    CHECK(r.decrypted == exp_dec, "decrypted flag mismatch");
    CHECK(r.should_rebroadcast == exp_relay,
          "should_rebroadcast mismatch (AUD-02: decided from header, role and history, not decryption)");
    CHECK(r.is_duplicate == exp_dup, "is_duplicate mismatch (AUD-05)");

    uint8_t relay[MESH_MAX_PAYLOAD];
    size_t  rn = r.should_rebroadcast ? s.buildRelay(relay, rx.data(), rx.size()) : 0;
    if (exp_relay) {
        CHECK(rn == rx.size(), "buildRelay refused a frame marked for rebroadcast");
        CHECK(relay[15] == static_cast<uint8_t>(our_node & 0xFFu), "relay frame not stamped (AUD-04)");
    }

    ok(tag); ++stats.passed;
}

// [AUD-03] Trust on first use in the key store.
static void auditTofuKeyPinning(const json& v, const std::string& tag, Stats& stats) {
    uint32_t peer = v.at("peer_node").get<uint32_t>();
    auto first    = hexDecode(v.at("first_key_hex").get<std::string>());
    auto conflict = hexDecode(v.at("conflicting_key_hex").get<std::string>());
    bool exp_second   = v.at("expected_second_set_succeeds").get<bool>();
    auto exp_stored   = hexDecode(v.at("expected_stored_after_conflict_hex").get<std::string>());
    bool exp_repeat   = v.at("expected_repeat_first_set_succeeds").get<bool>();
    bool exp_replace  = v.at("expected_replace_succeeds").get<bool>();
    auto exp_replaced = hexDecode(v.at("expected_stored_after_replace_hex").get<std::string>());
    bool exp_remove   = v.at("expected_remove_succeeds").get<bool>();
    bool exp_reset    = v.at("expected_set_after_remove_succeeds").get<bool>();
    auto exp_final    = hexDecode(v.at("expected_stored_after_remove_and_set_hex").get<std::string>());
    CHECK(first.size() == 32 && conflict.size() == 32 && exp_stored.size() == 32
          && exp_replaced.size() == 32 && exp_final.size() == 32, "keys must be 32 bytes");

    MeshNodeKeyStore ks;
    ks.init();
    CHECK(ks.getKey(peer) == nullptr, "fresh store already has a key");
    CHECK(ks.setKey(peer, first.data()), "first setKey failed");

    bool second = ks.setKey(peer, conflict.data());
    CHECK(second == exp_second, "conflicting setKey result mismatch (AUD-03: must not overwrite a pinned key)");
    const uint8_t* k = ks.getKey(peer);
    CHECK(k != nullptr, "key vanished after a conflicting setKey");
    CHECK(std::memcmp(k, exp_stored.data(), 32) == 0, "stored key changed after a conflicting setKey (AUD-03)");
    CHECK(ks.pinKey(peer, conflict.data()) == MESH_KEY_PIN_CONFLICT, "pinKey did not report the conflict");
    CHECK(ks.count == 1, "a conflicting key must not add an entry");

    CHECK(ks.setKey(peer, first.data()) == exp_repeat, "re-offering the pinned key should succeed");
    CHECK(ks.pinKey(peer, first.data()) == MESH_KEY_PIN_UNCHANGED, "pinKey should report UNCHANGED");

    CHECK(ks.replaceKey(peer, conflict.data()) == exp_replace, "replaceKey result mismatch");
    k = ks.getKey(peer);
    CHECK(k != nullptr && std::memcmp(k, exp_replaced.data(), 32) == 0, "replaceKey did not install the new key");

    CHECK(ks.removeKey(peer) == exp_remove, "removeKey result mismatch");
    CHECK(ks.getKey(peer) == nullptr && !ks.hasKey(peer) && ks.count == 0, "removeKey left the key in place");
    CHECK(!ks.removeKey(peer), "removing an absent key should report false");
    CHECK(ks.setKey(peer, first.data()) == exp_reset, "setKey after removeKey result mismatch");
    k = ks.getKey(peer);
    CHECK(k != nullptr && std::memcmp(k, exp_final.data(), 32) == 0, "key after remove + set mismatch");

    ok(tag); ++stats.passed;
}

// [AUD-03] A NODEINFO carrying a different key does not replace a pinned one.
static void auditTofuNodeinfoSpoof(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node = v.at("our_node").get<uint32_t>();
    uint32_t peer     = v.at("peer_node").get<uint32_t>();
    uint8_t  ch_hash  = static_cast<uint8_t>(v.at("channel_hash_byte").get<int>());
    auto first   = hexDecode(v.at("first_nodeinfo_frame_hex").get<std::string>());
    auto spoofed = hexDecode(v.at("spoofed_nodeinfo_frame_hex").get<std::string>());
    auto repeat  = hexDecode(v.at("repeat_nodeinfo_frame_hex").get<std::string>());
    bool exp_first   = v.at("expected_first_key_mismatch").get<bool>();
    bool exp_spoofed = v.at("expected_spoofed_key_mismatch").get<bool>();
    bool exp_repeat  = v.at("expected_repeat_key_mismatch").get<bool>();
    auto exp_key     = hexDecode(v.at("expected_stored_key_hex").get<std::string>());
    CHECK(exp_key.size() == 32, "expected_stored_key_hex must be 32 bytes");

    MeshSession s{};
    CHECK(auditPlainSession(s, our_node, ROLE_CLIENT, ch_hash, 1), "session setup failed");

    struct Step { const std::vector<uint8_t>* frame; bool exp_mismatch; const char* what; };
    const Step steps[] = { { &first, exp_first, "first" }, { &spoofed, exp_spoofed, "spoofed" },
                           { &repeat, exp_repeat, "repeat" } };
    for (const Step& st : steps) {
        MeshRxResult r{};
        CHECK(s.processRx(st.frame->data(), st.frame->size(), -50.0f, 8.0f, &r),
              std::string("processRx returned false on the ") + st.what + " NODEINFO");
        CHECK(r.decrypted, std::string(st.what) + " NODEINFO did not decode");
        CHECK(r.data.portnum == PORT_NODEINFO, std::string(st.what) + " frame is not a NODEINFO");
        CHECK(r.key_mismatch == st.exp_mismatch,
              std::string("key_mismatch flag wrong on the ") + st.what + " NODEINFO (AUD-03)");
        const uint8_t* k = s.node_keys.getKey(peer);
        CHECK(k != nullptr, "no key stored for the peer");
        CHECK(std::memcmp(k, exp_key.data(), 32) == 0,
              std::string("pinned key changed after the ") + st.what + " NODEINFO (AUD-03)");
    }

    ok(tag); ++stats.passed;
}

// [AUD-04] A relayed frame carries our low byte in relay_node.
static void auditRelayNodeTag(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node = v.at("our_node").get<uint32_t>();
    auto rx       = hexDecode(v.at("rx_frame_hex").get<std::string>());
    auto expected = hexDecode(v.at("expected_relay_frame_hex").get<std::string>());
    uint8_t exp_relay_node = static_cast<uint8_t>(v.at("expected_relay_node").get<int>());
    uint8_t exp_hop        = static_cast<uint8_t>(v.at("expected_hop_limit").get<int>());

    uint8_t out[MESH_MAX_PAYLOAD];
    size_t  n = meshBuildRelay(out, rx.data(), rx.size(), our_node);
    CHECK(n == expected.size(), "relay frame length mismatch");
    CHECK(out[15] == exp_relay_node, "relay_node byte not set to our low byte (AUD-04)");
    CHECK((out[12] & MESH_FLAGS_HOP_LIMIT_MASK) == exp_hop, "relay hop_limit mismatch");
    CHECK(std::memcmp(out, expected.data(), n) == 0, "relay frame bytes mismatch (AUD-04)");

    // The session helper must produce the same frame.
    MeshSession s{};
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, our_node);
    uint8_t out2[MESH_MAX_PAYLOAD];
    size_t  n2 = s.buildRelay(out2, rx.data(), rx.size());
    CHECK(n2 == n && std::memcmp(out, out2, n) == 0, "MeshSession::buildRelay disagrees with meshBuildRelay");

    // The deprecated three-argument form still compiles and keeps its old
    // behavior: same frame, relay_node left as received.
#if defined(__GNUC__) || defined(__clang__)
  #pragma GCC diagnostic push
  #pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
    uint8_t out3[MESH_MAX_PAYLOAD];
    size_t  n3 = meshBuildRelay(out3, rx.data(), rx.size());
#if defined(__GNUC__) || defined(__clang__)
  #pragma GCC diagnostic pop
#endif
    CHECK(n3 == n, "deprecated meshBuildRelay length changed");
    CHECK(out3[15] == rx[15], "deprecated meshBuildRelay must leave relay_node untouched");
    CHECK(std::memcmp(out3, out, 15) == 0, "deprecated meshBuildRelay header bytes 0..14 differ");
    if (n > MESH_HEADER_LEN) {
        CHECK(std::memcmp(out3 + MESH_HEADER_LEN, out + MESH_HEADER_LEN, n - MESH_HEADER_LEN) == 0,
              "deprecated meshBuildRelay payload differs");
    }

    ok(tag); ++stats.passed;
}

static void auditRelayRefused(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node = v.at("our_node").get<uint32_t>();
    auto   rx      = hexDecode(v.at("rx_frame_hex").get<std::string>());
    size_t exp_len = v.at("expected_relay_len").get<size_t>();

    uint8_t out[MESH_MAX_PAYLOAD];
    CHECK(meshBuildRelay(out, rx.data(), rx.size(), our_node) == exp_len, "relay length mismatch");
    MeshSession s{};
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, our_node);
    CHECK(s.buildRelay(out, rx.data(), rx.size()) == exp_len, "MeshSession::buildRelay length mismatch");

    ok(tag); ++stats.passed;
}

// [AUD-05] A repeat of a want_ack packet is flagged and ACKed again.
static void auditDuplicateWantAckReack(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node   = v.at("our_node").get<uint32_t>();
    uint32_t their_node = v.at("their_node").get<uint32_t>();
    uint8_t  ch_hash    = static_cast<uint8_t>(v.at("channel_hash_byte").get<int>());
    uint32_t ack_id     = v.at("ack_id").get<uint32_t>();
    auto rx         = hexDecode(v.at("rx_frame_hex").get<std::string>());
    auto exp_first  = hexDecode(v.at("expected_first_ack_frame_hex").get<std::string>());
    auto exp_second = hexDecode(v.at("expected_second_ack_frame_hex").get<std::string>());
    bool exp_dup1   = v.at("expected_first_is_duplicate").get<bool>();
    bool exp_dup2   = v.at("expected_second_is_duplicate").get<bool>();

    MeshSession s{};
    CHECK(auditPlainSession(s, our_node, ROLE_CLIENT, ch_hash, ack_id), "session setup failed");

    MeshRxResult r{};
    CHECK(s.processRx(rx.data(), rx.size(), -50.0f, 8.0f, &r), "processRx (first) returned false");
    CHECK(r.decrypted && r.packet.from == their_node, "first copy did not decode");
    CHECK(r.is_duplicate == exp_dup1, "is_duplicate wrong on the first copy (AUD-05)");
    CHECK(s.pendingAckLen() == exp_first.size(), "first ACK length mismatch");
    CHECK(std::memcmp(s.pendingAckBytes(), exp_first.data(), exp_first.size()) == 0, "first ACK bytes mismatch");
    s.clearPendingAck();

    CHECK(s.processRx(rx.data(), rx.size(), -50.0f, 8.0f, &r), "processRx (repeat) returned false");
    CHECK(r.decrypted, "repeat did not decode");
    CHECK(r.is_duplicate == exp_dup2, "is_duplicate wrong on the repeat (AUD-05)");
    CHECK(!r.should_rebroadcast, "a packet addressed to us must not be relayed");
    CHECK(s.pendingAckBytes() != nullptr,
          "the repeat was not ACKed (AUD-05: a retransmission must be ACKed again)");
    CHECK(s.pendingAckLen() == exp_second.size(), "second ACK length mismatch");
    CHECK(std::memcmp(s.pendingAckBytes(), exp_second.data(), exp_second.size()) == 0,
          "second ACK bytes mismatch (AUD-05)");

    ok(tag); ++stats.passed;
}

// [AUD-05] The pending ACK is one slot; an undrained ACK is replaced.
static void auditPendingAckSingleSlot(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node = v.at("our_node").get<uint32_t>();
    uint8_t  ch_hash  = static_cast<uint8_t>(v.at("channel_hash_byte").get<int>());
    uint32_t ack_id   = v.at("ack_id").get<uint32_t>();
    auto first    = hexDecode(v.at("first_rx_frame_hex").get<std::string>());
    auto second   = hexDecode(v.at("second_rx_frame_hex").get<std::string>());
    auto expected = hexDecode(v.at("expected_pending_ack_frame_hex").get<std::string>());

    MeshSession s{};
    CHECK(auditPlainSession(s, our_node, ROLE_CLIENT, ch_hash, ack_id), "session setup failed");
    MeshRxResult r{};
    CHECK(s.processRx(first.data(), first.size(), -50.0f, 8.0f, &r) && r.decrypted, "first frame failed");
    CHECK(s.pendingAckLen() > 0, "first frame queued no ACK");
    CHECK(s.processRx(second.data(), second.size(), -50.0f, 8.0f, &r) && r.decrypted, "second frame failed");
    CHECK(s.pendingAckLen() == expected.size(), "pending ACK length mismatch");
    CHECK(std::memcmp(s.pendingAckBytes(), expected.data(), expected.size()) == 0,
          "pending ACK is not the one for the second frame");

    // A frame too short to parse also empties the slot.
    const uint8_t runt[4] = { 0, 0, 0, 0 };
    CHECK(!s.processRx(runt, sizeof(runt), -50.0f, 8.0f, &r), "a 4-byte frame should not parse");
    CHECK(s.pendingAckBytes() == nullptr && s.pendingAckLen() == 0, "pending ACK survived a later processRx");

    ok(tag); ++stats.passed;
}

// [AUD-06] ROLE_ROUTER_LATE relays strictly after every ROLE_CLIENT.
static void auditRouterLateBackoff(const json& v, const std::string& tag, Stats& stats) {
    MeshModemPreset preset = MODEM_LONG_FAST;
    CHECK(presetFromString(v.at("preset").get<std::string>(), &preset), "unknown preset string");
    float client_snr = v.at("client_snr").get<float>();
    float late_snr   = v.at("router_late_snr").get<float>();
    uint32_t exp_slot       = v.at("expected_slot_ms").get<uint32_t>();
    uint32_t exp_client_min = v.at("expected_client_min_ms").get<uint32_t>();
    uint32_t exp_client_max = v.at("expected_client_max_ms").get<uint32_t>();
    uint32_t exp_late_min   = v.at("expected_router_late_min_ms").get<uint32_t>();
    uint32_t exp_late_max   = v.at("expected_router_late_max_ms").get<uint32_t>();

    uint32_t slot = meshSlotTimeMs(preset);
    CHECK(slot == exp_slot, "slot time mismatch");
    MeshDelayWindow cw = meshRebroadcastWindowMs(preset, ROLE_CLIENT, client_snr);
    MeshDelayWindow lw = meshRebroadcastWindowMs(preset, ROLE_ROUTER_LATE, late_snr);
    CHECK(cw.min_ms == exp_client_min, "ROLE_CLIENT window start mismatch");
    CHECK(cw.max_ms == exp_client_max, "ROLE_CLIENT window end mismatch");
    CHECK(lw.min_ms == exp_late_min,   "ROLE_ROUTER_LATE window start mismatch (AUD-06)");
    CHECK(lw.max_ms == exp_late_max,   "ROLE_ROUTER_LATE window end mismatch (AUD-06)");
    CHECK(lw.min_ms > cw.max_ms,
          "ROLE_ROUTER_LATE window must start after the ROLE_CLIENT window ends (AUD-06)");

    // The draws must stay inside the published windows, on the slot grid,
    // and a late router must never beat a client.
    for (int i = 0; i < 4096; ++i) {
        uint32_t c = meshRebroadcastDelayMs(preset, ROLE_CLIENT, client_snr);
        uint32_t l = meshRebroadcastDelayMs(preset, ROLE_ROUTER_LATE, late_snr);
        CHECK(c >= cw.min_ms && c <= cw.max_ms && (c - cw.min_ms) % slot == 0,
              "ROLE_CLIENT delay outside its window: " + std::to_string(c));
        CHECK(l >= lw.min_ms && l <= lw.max_ms && (l - lw.min_ms) % slot == 0,
              "ROLE_ROUTER_LATE delay outside its window: " + std::to_string(l));
        CHECK(l > c, "ROLE_ROUTER_LATE delay did not exceed ROLE_CLIENT delay (AUD-06): late="
                     + std::to_string(l) + " client=" + std::to_string(c));
    }

    ok(tag); ++stats.passed;
}

static void auditRebroadcastWindow(const json& v, const std::string& tag, Stats& stats) {
    MeshModemPreset preset = MODEM_LONG_FAST;
    MeshRole        role   = ROLE_CLIENT;
    CHECK(presetFromString(v.at("preset").get<std::string>(), &preset), "unknown preset string");
    CHECK(roleFromString(v.at("role").get<std::string>(), &role), "unknown role string");
    float    snr     = v.at("snr").get<float>();
    uint32_t exp_min = v.at("expected_min_ms").get<uint32_t>();
    uint32_t exp_max = v.at("expected_max_ms").get<uint32_t>();

    MeshDelayWindow w = meshRebroadcastWindowMs(preset, role, snr);
    CHECK(w.min_ms == exp_min, "window start mismatch: got " + std::to_string(w.min_ms));
    CHECK(w.max_ms == exp_max, "window end mismatch: got " + std::to_string(w.max_ms));
    for (int i = 0; i < 1024; ++i) {
        uint32_t d = meshRebroadcastDelayMs(preset, role, snr);
        CHECK(d >= w.min_ms && d <= w.max_ms, "delay outside its window: " + std::to_string(d));
    }

    ok(tag); ++stats.passed;
}

// [AUD-07] meshBuildPacket refuses what cannot fit in one frame.
static void auditPacketMtuBounds(const json& v, const std::string& tag, Stats& stats) {
    size_t payload_len  = v.at("payload_len").get<size_t>();
    bool   null_payload = v.at("null_payload").get<bool>();
    size_t exp_len      = v.at("expected_built_len").get<size_t>();

    std::vector<uint8_t> payload(payload_len, 0xA5);
    // Oversized on purpose, so an overrun shows up as a changed canary byte
    // rather than as undefined behavior in the test itself.
    static uint8_t out[1024];
    std::memset(out, 0xEE, sizeof(out));
    size_t n = meshBuildPacket(out, 0x01020304u, 0x05060708u, 0x090A0B0Cu,
                               3, 3, false, false, 0x42, 0, 0,
                               null_payload ? nullptr : payload.data(), payload_len);
    CHECK(n == exp_len, "built length mismatch (AUD-07): got " + std::to_string(n));
    CHECK(n <= MESH_MAX_PAYLOAD, "built frame exceeds the 255-byte frame limit (AUD-07)");
    for (size_t i = n; i < sizeof(out); ++i) {
        CHECK(out[i] == 0xEE, "byte " + std::to_string(i) + " written past the returned length (AUD-07)");
    }
    if (n > 0) {
        CHECK(n == MESH_HEADER_LEN + payload_len, "accepted frame has the wrong length");
        for (size_t i = 0; i < payload_len; ++i) {
            CHECK(out[MESH_HEADER_LEN + i] == 0xA5, "payload byte not copied");
        }
    }

    ok(tag); ++stats.passed;
}

// [AUD-07] The session TX builders never produce more than one frame.
static void auditTxMtuBounds(const json& v, const std::string& tag, Stats& stats) {
    std::string api  = v.at("api").get<std::string>();
    size_t text_len  = v.at("text_len").get<size_t>();
    size_t exp_len   = v.at("expected_frame_len").get<size_t>();

    constexpr uint32_t kUs = 0x12345678u, kPeer = 0x87654321u;
    MeshSession s{};
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, kUs);
    CHECK(s.channels.addDefaultChannel() >= 0, "addDefaultChannel failed");

    std::vector<uint8_t> text(text_len, 'x');
    static uint8_t out[1024];
    std::memset(out, 0xEE, sizeof(out));
    size_t n = 0;
    if (api == "buildTx") {
        n = s.buildTx(0, MESH_ADDR_BROADCAST, PORT_TEXT_MESSAGE, text.data(), text.size(),
                      /*want_ack=*/false, /*ok_to_mqtt=*/false, out);
    } else if (api == "buildDmTx") {
        uint8_t peer_pub[32], peer_priv[32];
        CHECK(s.pki.generate(), "pki.generate failed");
        CHECK(meshGenerateKeyPair(peer_pub, peer_priv), "peer keypair generation failed");
        CHECK(s.node_keys.setKey(kPeer, peer_pub), "could not pin the peer key");
        g_audit_rand_value = 0x01020304u;
        n = s.buildDmTx(kPeer, PORT_TEXT_MESSAGE, text.data(), text.size(),
                        /*want_ack=*/false, out, auditRandFn);
    } else {
        CHECK(false, "unknown api: " + api);
    }
    CHECK(n == exp_len, "frame length mismatch (AUD-07): got " + std::to_string(n));
    CHECK(n <= MESH_MAX_PAYLOAD, "frame exceeds the 255-byte frame limit (AUD-07)");
    for (size_t i = n; i < sizeof(out); ++i) {
        CHECK(out[i] == 0xEE, "byte " + std::to_string(i) + " written past the returned length (AUD-07)");
    }
    if (n > 0) {
        MeshRxPacket p{};
        CHECK(meshParsePacket(out, n, &p), "built frame does not parse");
        CHECK(p.payload_len == n - MESH_HEADER_LEN, "built frame payload_len mismatch");
    }

    ok(tag); ++stats.passed;
}

static void auditPkiMtuBounds(const json& v, const std::string& tag, Stats& stats) {
    size_t plain_len = v.at("plaintext_len").get<size_t>();
    auto our_priv    = hexDecode(v.at("our_private_hex").get<std::string>());
    auto their_pub   = hexDecode(v.at("their_public_hex").get<std::string>());
    size_t exp_len   = v.at("expected_encrypted_len").get<size_t>();
    CHECK(our_priv.size() == 32 && their_pub.size() == 32, "keys must be 32 bytes");

    std::vector<uint8_t> plain(plain_len, 0x5A);
    static uint8_t out[1024];
    std::memset(out, 0xEE, sizeof(out));
    g_audit_rand_value = 0x0A0B0C0Du;
    size_t n = meshPkiEncrypt(our_priv.data(), their_pub.data(), 1, 2,
                              plain.data(), plain.size(), out, auditRandFn);
    CHECK(n == exp_len, "encrypted length mismatch (AUD-07): got " + std::to_string(n));
    CHECK(n <= MESH_MAX_FRAME_PAYLOAD, "PKI output exceeds one frame's payload (AUD-07)");
    for (size_t i = n; i < sizeof(out); ++i) {
        CHECK(out[i] == 0xEE, "byte " + std::to_string(i) + " written past the returned length (AUD-07)");
    }

    ok(tag); ++stats.passed;
}

// [AUD-08] Oversized bytes fields are rejected, not truncated.
static void auditOversizedData(const json& v, const std::string& tag, Stats& stats) {
    size_t payload_len = v.at("data_payload_len").get<size_t>();
    auto   enc         = hexDecode(v.at("encoded_hex").get<std::string>());
    bool   exp_ok      = v.at("expected_decode_succeeds").get<bool>();

    MeshData d{};
    bool got = meshDecodeData(enc.data(), enc.size(), &d);
    CHECK(got == exp_ok, "decode result mismatch (AUD-08: oversized payload must be rejected, not truncated)");
    CHECK(meshValidateData(enc.data(), enc.size()) == exp_ok, "meshValidateData disagrees with meshDecodeData");
    if (exp_ok) {
        CHECK(d.payload_len == payload_len, "decoded payload_len mismatch");
        for (size_t i = 0; i < payload_len; ++i) CHECK(d.payload[i] == 0x41, "decoded payload byte mismatch");
    }

    ok(tag); ++stats.passed;
}

static void auditOversizedUserKey(const json& v, const std::string& tag, Stats& stats) {
    size_t key_len  = v.at("pubkey_len").get<size_t>();
    auto   enc      = hexDecode(v.at("encoded_hex").get<std::string>());
    bool   exp_ok   = v.at("expected_decode_succeeds").get<bool>();
    int    exp_klen = v.at("expected_public_key_len").get<int>();

    MeshUser u{};
    bool got = meshDecodeUser(enc.data(), enc.size(), &u);
    CHECK(got == exp_ok, "decode result mismatch (AUD-08: oversized public_key must be rejected, not truncated)");
    // On rejection the vector states 0: no key is reported at all.
    CHECK(u.public_key_len == exp_klen, "public_key_len mismatch");
    if (exp_ok) {
        CHECK(static_cast<size_t>(u.public_key_len) == key_len, "public_key_len differs from the encoded length");
    }

    ok(tag); ++stats.passed;
}

// [AUD-09] Secondary-channel PSK: empty inherits, {0x00} does not, and
// registration order does not matter.
static void auditSecondaryPsk(const json& v, const std::string& tag, Stats& stats) {
    std::string primary_name   = v.at("primary_name").get<std::string>();
    auto        primary_psk    = hexDecode(v.at("primary_psk_hex").get<std::string>());
    std::string secondary_name = v.at("secondary_name").get<std::string>();
    auto        secondary_psk  = hexDecode(v.at("secondary_raw_psk_hex").get<std::string>());
    bool        secondary_first = v.at("add_secondary_first").get<bool>();
    int         exp_len        = v.at("expected_secondary_key_len").get<int>();
    auto        exp_key        = hexDecode(v.at("expected_secondary_key_hex").get<std::string>());
    uint8_t     exp_hash       = static_cast<uint8_t>(v.at("expected_secondary_hash_byte").get<int>());
    CHECK(exp_key.size() == 32, "expected_secondary_key_hex must be 32 bytes");

    MeshChannelTable t;
    t.init(MODEM_LONG_FAST);
    auto add = [&t](const std::string& name, const std::vector<uint8_t>& psk, bool primary) {
        return t.addChannel(name.c_str(), psk.empty() ? nullptr : psk.data(),
                            static_cast<uint8_t>(psk.size()), primary);
    };
    int sec = -1, prim = -1;
    if (secondary_first) {
        sec  = add(secondary_name, secondary_psk, false);
        prim = add(primary_name, primary_psk, true);
    } else {
        prim = add(primary_name, primary_psk, true);
        sec  = add(secondary_name, secondary_psk, false);
    }
    CHECK(sec >= 0 && prim >= 0, "addChannel failed");

    const MeshChannel& ch = t.channels[sec];
    CHECK(static_cast<int>(ch.key.length) == exp_len,
          "secondary key length mismatch (AUD-09): got " + std::to_string(ch.key.length));
    CHECK(std::memcmp(ch.key.bytes, exp_key.data(), 32) == 0, "secondary key bytes mismatch (AUD-09)");
    CHECK(ch.hash == exp_hash, "secondary channel hash mismatch (AUD-09)");

    ok(tag); ++stats.passed;
}

// [AUD-10] A key length other than 0, 16 or 32 is an error.
static void auditInvalidCtrKeyLen(const json& v, const std::string& tag, Stats& stats) {
    int  key_len       = v.at("invalid_key_len").get<int>();
    bool exp_ok        = v.at("expected_crypt_succeeds").get<bool>();
    bool exp_unchanged = v.at("expected_data_unchanged").get<bool>();

    MeshCryptoKey key{};
    std::memset(key.bytes, 0x11, sizeof(key.bytes));
    key.length = static_cast<int8_t>(key_len);

    uint8_t data[16], orig[16];
    for (int i = 0; i < 16; ++i) data[i] = orig[i] = static_cast<uint8_t>(i + 1);

    bool enc = meshEncrypt(&key, 0x11111111u, 0x22222222u, data, sizeof(data));
    CHECK(enc == exp_ok, "meshEncrypt result mismatch (AUD-10: invalid key length must be rejected)");
    CHECK((std::memcmp(data, orig, sizeof(data)) == 0) == exp_unchanged,
          "data buffer state mismatch after a rejected key (AUD-10)");
    bool dec = meshDecrypt(&key, 0x11111111u, 0x22222222u, data, sizeof(data));
    CHECK(dec == exp_ok, "meshDecrypt result mismatch (AUD-10)");
    CHECK(meshKeyLengthValid(key.length) == exp_ok, "meshKeyLengthValid disagrees");

    // The channel hash must not read past the 32-byte key buffer either.
    MeshCryptoKey full{};
    std::memset(full.bytes, 0x11, sizeof(full.bytes));
    full.length = 32;
    if (key_len > 32) {
        CHECK(meshComputeChannelHash("x", &key) == meshComputeChannelHash("x", &full),
              "channel hash read past the key buffer (AUD-10)");
    }

    ok(tag); ++stats.passed;
}

// [VAL-1] A length varint near 2^64 must be rejected by every decoder.
static void auditLengthOverflow(const json& v, const std::string& tag, Stats& stats) {
    std::string decoder = v.at("decoder").get<std::string>();
    auto        enc     = hexDecode(v.at("encoded_hex").get<std::string>());
    bool        exp_ok  = v.at("expected_decode_succeeds").get<bool>();

#if RUNNER_HAVE_ALARM
    alarm(20);   // the bug this guards against is a decode that never returns
#endif
    bool got = false;
    bool known = true;
    if (decoder == "data")           { MeshData m{};      got = meshDecodeData(enc.data(), enc.size(), &m); }
    else if (decoder == "user")      { MeshUser m{};      got = meshDecodeUser(enc.data(), enc.size(), &m); }
    else if (decoder == "position")  { MeshPosition m{};  got = meshDecodePosition(enc.data(), enc.size(), &m); }
    else if (decoder == "telemetry") { MeshTelemetry m{}; got = meshDecodeTelemetry(enc.data(), enc.size(), &m); }
    else if (decoder == "routing")   { MeshRouting m{};   got = meshDecodeRouting(enc.data(), enc.size(), &m); }
    else                             { known = false; }
#if RUNNER_HAVE_ALARM
    alarm(0);
#endif
    CHECK(known, "unknown decoder: " + decoder);
    CHECK(got == exp_ok, "decode result mismatch (VAL-1: an out-of-range length must be rejected)");

    ok(tag); ++stats.passed;
}

// [VAL-1] The cursor primitives themselves must refuse an out-of-range
// length. The bytes are copied into a larger zeroed buffer and the cursor is
// told the real length, so a regression that over-reads stays inside memory
// this test owns and shows up as a wrong result instead of a crash.
static void auditCursorLengthOverflow(const json& v, const std::string& tag, Stats& stats) {
    std::string prim  = v.at("primitive").get<std::string>();
    auto        enc   = hexDecode(v.at("encoded_hex").get<std::string>());
    bool        exp_ok        = v.at("expected_succeeds").get<bool>();
    size_t      exp_remaining = v.at("expected_remaining_after").get<size_t>();

    static uint8_t arena[1024];
    std::memset(arena, 0, sizeof(arena));
    CHECK(enc.size() <= 64, "vector too long for this handler");
    std::memcpy(arena, enc.data(), enc.size());
    PbCursor c = pbCursor(arena, enc.size());

    uint8_t out[300];
    char    str[300];
    size_t  n = 0;
    bool got = false, known = true;
    if      (prim == "readBytes")           got = c.readBytes(out, sizeof(out), &n);
    else if (prim == "readBytesStrict")     got = c.readBytesStrict(out, sizeof(out), &n);
    else if (prim == "readString")          got = c.readString(str, sizeof(str), &n);
    else if (prim == "readLengthDelimited") { PbCursor sub{}; got = c.readLengthDelimited(&sub); }
    else if (prim == "skipField")           got = c.skipField(2);
    else                                    known = false;
    CHECK(known, "unknown primitive: " + prim);
    CHECK(got == exp_ok, "result mismatch (VAL-1: length must be checked against the bytes remaining)");
    CHECK(c.pos <= c.len, "cursor moved past the end of the buffer (VAL-1)");
    CHECK(c.remaining() == exp_remaining,
          "bytes remaining after the call mismatch (VAL-1): got " + std::to_string(c.remaining()));

    ok(tag); ++stats.passed;
}

static void runAuditFindings(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag  = "audit_findings:" + v.at("name").get<std::string>();
        std::string kind = v.at("kind").get<std::string>();

        if      (kind == "multihop_ack")                auditMultihopAck(v, tag, stats);
        else if (kind == "ack_hop_budget")              auditAckHopBudget(v, tag, stats);
        else if (kind == "pki_ack_hop_budget")          auditPkiAckHopBudget(v, tag, stats);
        else if (kind == "blind_rebroadcast")           auditBlindRebroadcast(v, tag, stats);
        else if (kind == "tofu_key_pinning")            auditTofuKeyPinning(v, tag, stats);
        else if (kind == "tofu_nodeinfo_spoof")         auditTofuNodeinfoSpoof(v, tag, stats);
        else if (kind == "relay_node_tag")              auditRelayNodeTag(v, tag, stats);
        else if (kind == "relay_refused")               auditRelayRefused(v, tag, stats);
        else if (kind == "duplicate_want_ack_reack")    auditDuplicateWantAckReack(v, tag, stats);
        else if (kind == "pending_ack_single_slot")     auditPendingAckSingleSlot(v, tag, stats);
        else if (kind == "router_late_backoff")         auditRouterLateBackoff(v, tag, stats);
        else if (kind == "rebroadcast_window")          auditRebroadcastWindow(v, tag, stats);
        else if (kind == "packet_mtu_bounds")           auditPacketMtuBounds(v, tag, stats);
        else if (kind == "tx_mtu_bounds")               auditTxMtuBounds(v, tag, stats);
        else if (kind == "pki_mtu_bounds")              auditPkiMtuBounds(v, tag, stats);
        else if (kind == "protobuf_oversized_data")     auditOversizedData(v, tag, stats);
        else if (kind == "protobuf_oversized_user_key") auditOversizedUserKey(v, tag, stats);
        else if (kind == "secondary_zero_psk")          auditSecondaryPsk(v, tag, stats);
        else if (kind == "invalid_ctr_key_len")         auditInvalidCtrKeyLen(v, tag, stats);
        else if (kind == "protobuf_length_overflow")    auditLengthOverflow(v, tag, stats);
        else if (kind == "pb_cursor_length_overflow")   auditCursorLengthOverflow(v, tag, stats);
        else { fail(tag, "unknown vector kind: " + kind); ++stats.failed; }
    }
}

// ---------- validation_findings ----------------------------------------------
//
// Locks the fixes for the defects found by on-device and on-air validation
// (docs/VALIDATION.md) and the known issues carried over from the audit
// pass: VAL-3 random source, VAL-4 own echoes, VAL-5 key store under a
// flood, VAL-6 channel PSK bounds, VAL-7 oversize frames, VAL-8 RNG seeding
// failure. (VAL-2, the position precision field, is locked in
// protobuf_position.json.) Dispatched on `kind`, every field required.

// [VAL-3] The starting packet id must not be a function of std::rand().
static void valPacketIdSeeding(const json& v, const std::string& tag, Stats& stats) {
    unsigned seed      = v.at("srand_seed").get<unsigned>();
    int  generators    = v.at("generators").get<int>();
    bool exp_distinct  = v.at("expected_first_ids_distinct").get<bool>();
    bool exp_any_zero  = v.at("expected_any_first_id_zero").get<bool>();
    bool exp_same_base = v.at("expected_same_base_after_same_srand").get<bool>();
    CHECK(generators >= 2 && generators <= 4096, "generators out of range");

    // Reproduce "two boots": the C library generator is in the same state
    // before each init(). An id source built on std::rand() gives the same
    // base twice.
    MeshPacketIdGen a, b;
    std::srand(seed); a.init();
    std::srand(seed); b.init();
    CHECK((a.random_base == b.random_base) == exp_same_base,
          "packet id base repeats when std::rand() is in the same state (VAL-3)");

    std::vector<uint32_t> first;
    bool any_zero = false;
    for (int i = 0; i < generators; ++i) {
        MeshPacketIdGen g;
        std::srand(seed);
        g.init();
        uint32_t id = g.next();
        if (id == 0) any_zero = true;
        first.push_back(id);
    }
    std::sort(first.begin(), first.end());
    bool distinct = std::adjacent_find(first.begin(), first.end()) == first.end();
    CHECK(distinct == exp_distinct, "first packet ids of independent generators collide (VAL-3)");
    CHECK(any_zero == exp_any_zero, "a generator returned packet id 0");

    ok(tag); ++stats.passed;
}

static void valPacketIdSequence(const json& v, const std::string& tag, Stats& stats) {
    uint32_t base = v.at("reseed").get<uint32_t>();
    auto expected = v.at("expected_ids").get<std::vector<uint32_t>>();
    MeshPacketIdGen g;
    g.init();
    g.reseed(base);
    for (size_t i = 0; i < expected.size(); ++i) {
        uint32_t id = g.next();
        CHECK(id == expected[i], "packet id " + std::to_string(i) + " mismatch: got " + std::to_string(id)
                                 + " expected " + std::to_string(expected[i]));
    }
    ok(tag); ++stats.passed;
}

// [VAL-3] Backoff draws must not be a function of std::rand() either.
static void valBackoffSeeding(const json& v, const std::string& tag, Stats& stats) {
    std::string fn = v.at("function").get<std::string>();
    MeshModemPreset preset = MODEM_LONG_FAST;
    MeshRole        role   = ROLE_CLIENT;
    CHECK(presetFromString(v.at("preset").get<std::string>(), &preset), "unknown preset string");
    CHECK(roleFromString(v.at("role").get<std::string>(), &role), "unknown role string");
    float    snr      = v.at("snr").get<float>();
    unsigned seed     = v.at("srand_seed").get<unsigned>();
    int      draws    = v.at("draws").get<int>();
    bool     exp_same = v.at("expected_same_sequence_after_same_srand").get<bool>();
    CHECK(fn == "rebroadcast" || fn == "tx", "unknown function: " + fn);
    CHECK(draws >= 8 && draws <= 4096, "draws out of range");

    auto run = [&](std::vector<uint32_t>& out) {
        std::srand(seed);
        for (int i = 0; i < draws; ++i) {
            out.push_back(fn == "tx" ? meshTxDelayMs(preset, snr) : meshRebroadcastDelayMs(preset, role, snr));
        }
    };
    std::vector<uint32_t> first, second;
    run(first);
    run(second);
    CHECK((first == second) == exp_same,
          "backoff delays repeat when std::rand() is in the same state (VAL-3)");
    // They must still be spread out: a constant would also "not repeat" trivially only if it differed, so check variety.
    std::vector<uint32_t> sorted = first;
    std::sort(sorted.begin(), sorted.end());
    size_t distinct = static_cast<size_t>(std::unique(sorted.begin(), sorted.end()) - sorted.begin());
    CHECK(distinct >= 4, "backoff delays show almost no variety: " + std::to_string(distinct) + " distinct values");

    ok(tag); ++stats.passed;
}

// [VAL-4] A packet we built, heard back from a relay, is recognized as ours.
// The transmitted frame is pinned byte for byte on the way.
static void valOwnEcho(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node = v.at("our_node").get<uint32_t>();
    uint32_t first_id = v.at("first_packet_id").get<uint32_t>();
    std::string text  = v.at("text").get<std::string>();
    auto exp_tx  = hexDecode(v.at("expected_tx_frame_hex").get<std::string>());
    auto rxf     = hexDecode(v.at("rx_frame_hex").get<std::string>());
    bool exp_dec   = v.at("expected_decrypted").get<bool>();
    bool exp_echo  = v.at("expected_is_own_echo").get<bool>();
    bool exp_dup   = v.at("expected_is_duplicate").get<bool>();
    bool exp_relay = v.at("expected_should_rebroadcast").get<bool>();

    MeshSession s{};
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, our_node);
    CHECK(s.channels.addDefaultChannel() >= 0, "addDefaultChannel failed");
    s.id_gen.reseed(first_id);

    uint8_t tx[MESH_MAX_PAYLOAD];
    size_t  n = s.buildTextTx(0, MESH_ADDR_BROADCAST, text.c_str(), /*want_ack=*/false, /*ok_to_mqtt=*/false, tx);
    CHECK(n == exp_tx.size(), "transmitted frame length mismatch");
    CHECK(std::memcmp(tx, exp_tx.data(), n) == 0, "transmitted frame bytes mismatch");

    MeshRxResult r{};
    CHECK(s.processRx(rxf.data(), rxf.size(), -60.0f, 8.0f, &r), "processRx returned false");
    CHECK(r.decrypted == exp_dec, "decrypted flag mismatch");
    CHECK(r.is_own_echo == exp_echo, "is_own_echo mismatch (VAL-4)");
    CHECK(r.is_duplicate == exp_dup, "is_duplicate mismatch (VAL-4: our own packet must not look new)");
    CHECK(r.should_rebroadcast == exp_relay, "should_rebroadcast mismatch");
    CHECK(s.pendingAckLen() == 0, "nothing here should be ACKed");
    if (exp_dec) {
        CHECK(r.data.portnum == PORT_TEXT_MESSAGE, "decoded portnum mismatch");
        CHECK(r.data.payload_len == text.size()
              && std::memcmp(r.data.payload, text.data(), text.size()) == 0, "decoded text mismatch");
    }

    ok(tag); ++stats.passed;
}

static void valOwnEchoDm(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node  = v.at("our_node").get<uint32_t>();
    uint32_t peer_node = v.at("peer_node").get<uint32_t>();
    auto our_priv = hexDecode(v.at("our_private_hex").get<std::string>());
    auto our_pub  = hexDecode(v.at("our_public_hex").get<std::string>());
    auto peer_pub = hexDecode(v.at("peer_public_hex").get<std::string>());
    uint32_t first_id  = v.at("first_packet_id").get<uint32_t>();
    uint32_t manual_id = v.at("manual_packet_id").get<uint32_t>();
    bool exp_echo = v.at("expected_is_own_echo").get<bool>();
    bool exp_dup  = v.at("expected_is_duplicate").get<bool>();
    bool exp_dec  = v.at("expected_decrypted").get<bool>();
    CHECK(our_priv.size() == 32 && our_pub.size() == 32 && peer_pub.size() == 32, "keys must be 32 bytes");

    MeshSession s{};
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, our_node);
    CHECK(s.channels.addDefaultChannel() >= 0, "addDefaultChannel failed");
    s.pki.load(our_pub.data(), our_priv.data());
    CHECK(s.node_keys.setKey(peer_node, peer_pub.data()), "could not store the peer key");
    s.id_gen.reseed(first_id);

    uint8_t dm[MESH_MAX_PAYLOAD];
    g_audit_rand_value = 0x0D0E0F10u;
    size_t n = s.buildTextDm(peer_node, "dm", /*want_ack=*/true, dm, auditRandFn);
    CHECK(n > MESH_HEADER_LEN, "buildTextDm failed");
    CHECK(meshReadU32LE(dm + 8) == first_id, "DM did not use the expected packet id");

    // What a relay would send on: one hop used, its own relay_node.
    uint8_t echo[MESH_MAX_PAYLOAD];
    CHECK(meshBuildRelay(echo, dm, n, 0x000000A5u) == n, "could not build the relayed copy");
    MeshRxResult r{};
    CHECK(s.processRx(echo, n, -60.0f, 8.0f, &r), "processRx returned false on the relayed DM");
    CHECK(r.decrypted == exp_dec, "decrypted flag mismatch (the DM is encrypted to the peer, not to us)");
    CHECK(r.is_own_echo == exp_echo, "is_own_echo mismatch on a relayed DM (VAL-4)");
    CHECK(r.is_duplicate == exp_dup, "is_duplicate mismatch on a relayed DM (VAL-4)");
    CHECK(!r.should_rebroadcast, "our own packet must not be relayed by us");
    CHECK(s.pendingAckLen() == 0, "our own packet must not be ACKed by us");

    // Frames built with the low-level API are recognized once the session is told about them.
    const uint8_t body[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    uint8_t manual[MESH_MAX_PAYLOAD], other[MESH_MAX_PAYLOAD];
    size_t mn = meshBuildPacket(manual, MESH_ADDR_BROADCAST, our_node, manual_id, 2, 3, false, false, 0x99, 0, 0x55, body, sizeof(body));
    size_t on = meshBuildPacket(other,  MESH_ADDR_BROADCAST, our_node, manual_id + 1, 2, 3, false, false, 0x99, 0, 0x55, body, sizeof(body));
    CHECK(mn > 0 && on > 0, "meshBuildPacket failed");
    s.noteOutboundPacket(manual_id, 3);
    CHECK(s.processRx(manual, mn, -60.0f, 8.0f, &r), "processRx returned false on the noted frame");
    CHECK(r.is_own_echo && r.is_duplicate, "a frame recorded with noteOutboundPacket was not recognized (VAL-4)");
    CHECK(s.processRx(other, on, -60.0f, 8.0f, &r), "processRx returned false on the control frame");
    CHECK(!r.is_own_echo && !r.is_duplicate, "an id we never issued was taken for our own (VAL-4)");
    // A second copy of that foreign frame is a duplicate, but still not ours.
    CHECK(s.processRx(other, on, -60.0f, 8.0f, &r), "processRx returned false on the repeated control frame");
    CHECK(r.is_duplicate && !r.is_own_echo, "a repeated frame with our address but a foreign id became an echo (VAL-4)");

    ok(tag); ++stats.passed;
}

// Key bytes for flood entry i: never equal to a victim key of repeated bytes.
static void valFloodKey(uint32_t i, uint8_t out[32]) {
    for (int k = 0; k < 32; ++k) out[k] = static_cast<uint8_t>((i >> ((k % 4) * 8)) ^ (0xA5 + k));
}

// [VAL-5] A flood of unauthenticated keys must not push out a verified one.
static void valKeyStoreFlood(const json& v, const std::string& tag, Stats& stats) {
    size_t   capacity = v.at("capacity").get<size_t>();
    uint32_t victim   = v.at("victim_node").get<uint32_t>();
    auto     vkey     = hexDecode(v.at("victim_key_hex").get<std::string>());
    std::string how   = v.at("victim_added_by").get<std::string>();
    uint32_t base     = v.at("flood_node_base").get<uint32_t>();
    int      floods   = v.at("flood_count").get<int>();
    bool exp_present  = v.at("expected_victim_key_present").get<bool>();
    int  exp_learned  = v.at("expected_flood_learned").get<int>();
    size_t exp_count  = v.at("expected_count_after").get<size_t>();
    CHECK(capacity == MESH_MAX_NODE_KEYS, "vector written for a different MESH_MAX_NODE_KEYS");
    CHECK(vkey.size() == 32, "victim key must be 32 bytes");

    MeshNodeKeyStore ks;
    ks.init();
    if (how == "setKey") {
        CHECK(ks.setKey(victim, vkey.data()), "setKey failed");
        CHECK(ks.isVerified(victim), "a key stored by the application should be verified");
    } else if (how == "learnKey") {
        CHECK(ks.learnKey(victim, vkey.data()) == MESH_KEY_PIN_STORED, "learnKey failed");
        CHECK(!ks.isVerified(victim), "a learned key should start unverified");
    } else if (how == "learnKey+markVerified") {
        CHECK(ks.learnKey(victim, vkey.data()) == MESH_KEY_PIN_STORED, "learnKey failed");
        CHECK(ks.markVerified(victim) && ks.isVerified(victim), "markVerified failed");
    } else {
        CHECK(false, "unknown victim_added_by: " + how);
    }

    int learned = 0;
    for (int i = 0; i < floods; ++i) {
        uint8_t k[32];
        valFloodKey(static_cast<uint32_t>(i), k);
        if (ks.learnKey(base + static_cast<uint32_t>(i), k) == MESH_KEY_PIN_STORED) ++learned;
    }
    CHECK(learned == exp_learned, "number of flood keys accepted mismatch: " + std::to_string(learned));
    CHECK(ks.count == exp_count, "store count mismatch: " + std::to_string(ks.count));
    const uint8_t* got = ks.getKey(victim);
    CHECK((got != nullptr) == exp_present,
          "victim key presence after the flood mismatch (VAL-5: a verified key must survive)");
    if (got != nullptr) {
        CHECK(std::memcmp(got, vkey.data(), 32) == 0, "victim key bytes changed");
    }
    // Whatever happened, a different key for the victim is never accepted over a present one.
    if (got != nullptr) {
        uint8_t forged[32];
        std::memset(forged, 0xEE, sizeof(forged));
        CHECK(ks.learnKey(victim, forged) == MESH_KEY_PIN_CONFLICT, "a forged key replaced a pinned one");
    }

    ok(tag); ++stats.passed;
}

static const char* valPinResultName(MeshKeyPinResult r) {
    switch (r) {
        case MESH_KEY_PIN_STORED:    return "MESH_KEY_PIN_STORED";
        case MESH_KEY_PIN_UNCHANGED: return "MESH_KEY_PIN_UNCHANGED";
        case MESH_KEY_PIN_CONFLICT:  return "MESH_KEY_PIN_CONFLICT";
        case MESH_KEY_PIN_INVALID:   return "MESH_KEY_PIN_INVALID";
        case MESH_KEY_PIN_FULL:      return "MESH_KEY_PIN_FULL";
    }
    return "?";
}

static void valKeyStoreFull(const json& v, const std::string& tag, Stats& stats) {
    size_t   capacity = v.at("capacity").get<size_t>();
    uint32_t base     = v.at("node_base").get<uint32_t>();
    std::string exp_learn = v.at("expected_learn_result").get<std::string>();
    bool   exp_set     = v.at("expected_set_key_succeeds").get<bool>();
    size_t exp_count   = v.at("expected_count_after").get<size_t>();
    bool   exp_replace = v.at("expected_replace_existing_succeeds").get<bool>();
    CHECK(capacity == MESH_MAX_NODE_KEYS, "vector written for a different MESH_MAX_NODE_KEYS");

    MeshNodeKeyStore ks;
    ks.init();
    uint8_t k[32];
    for (size_t i = 0; i < capacity; ++i) {
        valFloodKey(static_cast<uint32_t>(i), k);
        CHECK(ks.setKey(base + static_cast<uint32_t>(i), k), "could not fill the store");
    }
    valFloodKey(0xFFFFu, k);
    MeshKeyPinResult lr = ks.learnKey(base + 0x100000u, k);
    CHECK(exp_learn == valPinResultName(lr), std::string("learnKey on a full verified store returned ") + valPinResultName(lr));
    CHECK(ks.setKey(base + 0x100001u, k) == exp_set, "setKey on a full verified store result mismatch (VAL-5)");
    CHECK(ks.pinKey(base + 0x100002u, k) == MESH_KEY_PIN_FULL, "pinKey on a full verified store should report FULL");
    CHECK(ks.replaceKey(base, k) == exp_replace, "replaceKey of an existing node result mismatch");
    CHECK(!ks.replaceKey(base + 0x100003u, k), "replaceKey of a new node on a full verified store should fail");
    CHECK(ks.count == exp_count, "store count changed: " + std::to_string(ks.count));
    // Removing one entry makes room again.
    CHECK(ks.removeKey(base + 1), "removeKey failed");
    CHECK(ks.learnKey(base + 0x100000u, k) == MESH_KEY_PIN_STORED, "no room after removeKey");

    ok(tag); ++stats.passed;
}

// [VAL-5] Only a packet that passes authentication proves a learned key.
static void valPkiMarksKeyVerified(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node   = v.at("our_node").get<uint32_t>();
    uint32_t their_node = v.at("their_node").get<uint32_t>();
    auto our_priv  = hexDecode(v.at("our_private_hex").get<std::string>());
    auto our_pub   = hexDecode(v.at("our_public_hex").get<std::string>());
    auto their_pub = hexDecode(v.at("their_public_hex").get<std::string>());
    auto rxf       = hexDecode(v.at("rx_frame_hex").get<std::string>());
    bool exp_before = v.at("expected_verified_before").get<bool>();
    bool exp_after  = v.at("expected_verified_after").get<bool>();
    CHECK(our_priv.size() == 32 && our_pub.size() == 32 && their_pub.size() == 32, "keys must be 32 bytes");

    MeshSession s{};
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, our_node);
    CHECK(s.channels.addDefaultChannel() >= 0, "addDefaultChannel failed");
    s.pki.load(our_pub.data(), our_priv.data());
    CHECK(s.node_keys.learnKey(their_node, their_pub.data()) == MESH_KEY_PIN_STORED, "learnKey failed");
    CHECK(s.node_keys.isVerified(their_node) == exp_before, "verified state before the packet mismatch");

    MeshRxResult r{};
    CHECK(s.processRx(rxf.data(), rxf.size(), -60.0f, 8.0f, &r), "processRx returned false");
    CHECK(s.node_keys.isVerified(their_node) == exp_after,
          "verified state after the packet mismatch (VAL-5: set by an authenticated packet, and only by one)");
    CHECK(r.decrypted == exp_after, "decrypted flag disagrees with the expected authentication result");

    ok(tag); ++stats.passed;
}

// [VAL-5] What a NODEINFO does to the key store: a peer's key is pinned but
// unverified; a NODEINFO carrying our own address pins nothing.
static void valNodeinfoKeyState(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node = v.at("our_node").get<uint32_t>();
    uint32_t sender   = v.at("sender_node").get<uint32_t>();
    auto rxf          = hexDecode(v.at("rx_frame_hex").get<std::string>());
    bool exp_stored   = v.at("expected_key_stored").get<bool>();
    bool exp_verified = v.at("expected_verified").get<bool>();

    MeshSession s{};
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, our_node);
    CHECK(s.channels.addDefaultChannel() >= 0, "addDefaultChannel failed");
    MeshRxResult r{};
    CHECK(s.processRx(rxf.data(), rxf.size(), -60.0f, 8.0f, &r), "processRx returned false");
    CHECK(r.decrypted && r.data.portnum == PORT_NODEINFO, "vector frame is not a decodable NODEINFO");
    CHECK(r.packet.from == sender, "vector frame is not from sender_node");
    CHECK(s.node_keys.hasKey(sender) == exp_stored,
          "key presence after the NODEINFO mismatch (VAL-5: never pin under our own node number)");
    CHECK(s.node_keys.isVerified(sender) == exp_verified,
          "verified state after the NODEINFO mismatch (VAL-5: a NODEINFO alone never verifies a key)");
    CHECK(!r.key_mismatch, "key_mismatch should not be raised here");

    ok(tag); ++stats.passed;
}

// [VAL-6] A PSK that cannot be stored is an error, not "no PSK".
static void valChannelPskBounds(const json& v, const std::string& tag, Stats& stats) {
    int  psk_len   = v.at("psk_len").get<int>();
    bool null_psk  = v.at("null_psk").get<bool>();
    int  exp_index = v.at("expected_index").get<int>();
    int  exp_count = v.at("expected_count").get<int>();
    int  exp_klen  = v.at("expected_key_len").get<int>();
    CHECK(psk_len >= 0 && psk_len <= 255, "psk_len out of range");

    std::vector<uint8_t> psk(static_cast<size_t>(psk_len) + 1, 0x07);
    MeshChannelTable t;
    t.init(MODEM_LONG_FAST);
    int idx = t.addChannel("x", null_psk ? nullptr : psk.data(), static_cast<uint8_t>(psk_len), /*primary=*/true);
    CHECK(idx == exp_index, "addChannel return value mismatch (VAL-6): got " + std::to_string(idx));
    CHECK(static_cast<int>(t.count) == exp_count, "channel count mismatch (VAL-6)");
    // For an accepted channel this is its key length. For a refused one it
    // is what was left in the slot it would have taken: nothing.
    const MeshChannel& slot = t.channels[idx >= 0 ? idx : 0];
    CHECK(static_cast<int>(slot.key.length) == exp_klen, "key length mismatch (VAL-6)");
    if (idx < 0) {
        CHECK(slot.psk_raw_len == 0 && slot.name[0] == '\0' && !slot.enabled,
              "a refused channel left something behind in the table (VAL-6)");
    }

    ok(tag); ++stats.passed;
}

// [VAL-7] A frame longer than a LoRa frame is refused at every level.
static void valOversizeFrame(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node = v.at("our_node").get<uint32_t>();
    size_t   flen     = v.at("frame_len").get<size_t>();
    auto     f        = hexDecode(v.at("frame_hex").get<std::string>());
    bool   exp_parse  = v.at("expected_parse_succeeds").get<bool>();
    bool   exp_rx     = v.at("expected_process_rx_returns").get<bool>();
    size_t exp_relay  = v.at("expected_relay_len").get<size_t>();
    CHECK(f.size() == flen, "frame_hex length does not match frame_len");

    MeshRxPacket p{};
    CHECK(meshParsePacket(f.data(), f.size(), &p) == exp_parse, "meshParsePacket result mismatch (VAL-7)");

    MeshSession s{};
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, our_node);
    CHECK(s.channels.addDefaultChannel() >= 0, "addDefaultChannel failed");
    MeshRxResult r{};
    CHECK(s.processRx(f.data(), f.size(), -60.0f, 8.0f, &r) == exp_rx, "processRx result mismatch (VAL-7)");

    static uint8_t out[1024];
    std::memset(out, 0xEE, sizeof(out));
    size_t n = s.buildRelay(out, f.data(), f.size());
    CHECK(n == exp_relay, "relay length mismatch (VAL-7): got " + std::to_string(n));
    for (size_t i = n; i < sizeof(out); ++i) {
        CHECK(out[i] == 0xEE, "byte " + std::to_string(i) + " written past the returned length");
    }

    ok(tag); ++stats.passed;
}

#if MESH_CRYPTO_USE_MBEDTLS
static int valFailingEntropy(void*, unsigned char*, size_t) { return -1; }
#endif

// [VAL-8] A failed DRBG seed is reported, leaves nothing behind, and a later attempt works.
static void valRngSeedFailure(const json& v, const std::string& tag, Stats& stats) {
    int  attempts  = v.at("failing_attempts").get<int>();
    bool exp_while = v.at("expected_initialized_while_failing").get<bool>();
    bool exp_after = v.at("expected_initialized_after_recovery").get<bool>();
    CHECK(attempts >= 1 && attempts <= 100000, "failing_attempts out of range");
#if MESH_CRYPTO_USE_MBEDTLS
    meshy_detail::PkiRngState st;
    for (int i = 0; i < attempts; ++i) {
        CHECK(!meshy_detail::pkiRngSeed(st, valFailingEntropy, nullptr), "seeding from a failing entropy source succeeded");
        CHECK(st.initialized == exp_while, "state marked initialized after a failed seed (VAL-8)");
    }
    mbedtls_entropy_context entropy;
    mbedtls_entropy_init(&entropy);
    bool seeded = meshy_detail::pkiRngSeed(st, mbedtls_entropy_func, &entropy);
    bool usable = false;
    if (seeded) {
        unsigned char b[8];
        usable = mbedtls_ctr_drbg_random(&st.drbg, b, sizeof(b)) == 0;
        mbedtls_ctr_drbg_free(&st.drbg);
    }
    mbedtls_entropy_free(&entropy);
    CHECK(seeded == exp_after, "seeding after the failures result mismatch (VAL-8: must be retryable)");
    CHECK(usable == exp_after, "DRBG not usable after recovery");
#else
    (void)exp_while; (void)exp_after;
#endif
    ok(tag); ++stats.passed;
}

static void runValidationFindings(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag  = "validation_findings:" + v.at("name").get<std::string>();
        std::string kind = v.at("kind").get<std::string>();

        if      (kind == "packet_id_seeding")        valPacketIdSeeding(v, tag, stats);
        else if (kind == "packet_id_sequence")       valPacketIdSequence(v, tag, stats);
        else if (kind == "backoff_seeding")          valBackoffSeeding(v, tag, stats);
        else if (kind == "own_echo")                 valOwnEcho(v, tag, stats);
        else if (kind == "own_echo_dm")              valOwnEchoDm(v, tag, stats);
        else if (kind == "key_store_flood")          valKeyStoreFlood(v, tag, stats);
        else if (kind == "key_store_full")           valKeyStoreFull(v, tag, stats);
        else if (kind == "pki_marks_key_verified")   valPkiMarksKeyVerified(v, tag, stats);
        else if (kind == "nodeinfo_key_state")       valNodeinfoKeyState(v, tag, stats);
        else if (kind == "channel_psk_bounds")       valChannelPskBounds(v, tag, stats);
        else if (kind == "oversize_frame")           valOversizeFrame(v, tag, stats);
        else if (kind == "rng_seed_failure")         valRngSeedFailure(v, tag, stats);
        else { fail(tag, "unknown vector kind: " + kind); ++stats.failed; }
    }
}

// ---------- security_findings -----------------------------------------------
//
// Locks the fixes for the findings of the security review, SEC-01 to SEC-16
// (STATUS.md). Dispatched on `kind`, every field required.

static bool secAllZero(const uint8_t* p, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i) acc |= p[i];
    return acc == 0;
}

// [SEC-01] A public key of small order is refused everywhere it could be used.
static void secX25519LowOrder(const json& v, const std::string& tag, Stats& stats) {
    auto priv       = hexDecode(v.at("our_private_hex").get<std::string>());
    auto pub        = hexDecode(v.at("peer_public_hex").get<std::string>());
    bool exp_ok     = v.at("expected_dh_succeeds").get<bool>();
    auto exp_shared = hexDecode(v.at("expected_shared_hex").get<std::string>());
    std::string exp_learn = v.at("expected_learn_result").get<std::string>();
    bool exp_replace = v.at("expected_replace_succeeds").get<bool>();
    CHECK(priv.size() == 32 && pub.size() == 32 && exp_shared.size() == 32, "keys and shared secret must be 32 bytes");

    uint8_t shared[32];
    std::memset(shared, 0xEE, sizeof(shared));
    bool dh_ok = meshX25519DH(priv.data(), pub.data(), shared);
    CHECK(dh_ok == exp_ok, "meshX25519DH result mismatch (SEC-01)");
    CHECK(std::memcmp(shared, exp_shared.data(), 32) == 0,
          "shared secret mismatch (SEC-01: on failure the output must be all zeros)");

    uint8_t derived[32];
    std::memset(derived, 0xEE, sizeof(derived));
    bool dok = meshDeriveSharedKey(priv.data(), pub.data(), derived);
    CHECK(dok == exp_ok, "meshDeriveSharedKey result mismatch (SEC-01)");
    if (exp_ok) {
        uint8_t want[32];
        CHECK(meshSHA256(exp_shared.data(), 32, want), "meshSHA256 failed");
        CHECK(std::memcmp(derived, want, 32) == 0, "derived key is not SHA-256 of the shared secret");
    } else {
        CHECK(secAllZero(derived, 32), "a failed derivation left bytes in the key buffer (SEC-01)");
    }
    CHECK(meshy_detail::x25519IsLowOrder(pub.data()) == !exp_ok, "x25519IsLowOrder disagrees with the vector");

    MeshNodeKeyStore learn, pin, repl;
    learn.init(); pin.init(); repl.init();
    CHECK(exp_learn == valPinResultName(learn.learnKey(0x77u, pub.data())), "learnKey result mismatch (SEC-01)");
    CHECK(exp_learn == valPinResultName(pin.pinKey(0x77u, pub.data())), "pinKey result mismatch (SEC-01)");
    CHECK(repl.replaceKey(0x77u, pub.data()) == exp_replace, "replaceKey result mismatch (SEC-01)");
    CHECK(repl.setKey(0x78u, pub.data()) == exp_replace, "setKey result mismatch (SEC-01)");
    CHECK(learn.hasKey(0x77u) == exp_replace && repl.hasKey(0x77u) == exp_replace, "key presence mismatch (SEC-01)");

    ok(tag); ++stats.passed;
}

// [SEC-01] The same, as frames arriving at a session.
static void secPkiLowOrderSession(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node = v.at("our_node").get<uint32_t>();
    uint32_t sender   = v.at("sender_node").get<uint32_t>();
    auto our_priv = hexDecode(v.at("our_private_hex").get<std::string>());
    auto our_pub  = hexDecode(v.at("our_public_hex").get<std::string>());
    auto ni       = hexDecode(v.at("nodeinfo_frame_hex").get<std::string>());
    auto dm       = hexDecode(v.at("forged_dm_frame_hex").get<std::string>());
    bool exp_ni     = v.at("expected_nodeinfo_decrypted").get<bool>();
    bool exp_stored = v.at("expected_key_stored").get<bool>();
    bool exp_dm     = v.at("expected_dm_decrypted").get<bool>();
    bool exp_forced = v.at("expected_dm_decrypted_with_key_forced_in").get<bool>();
    CHECK(our_priv.size() == 32 && our_pub.size() == 32, "keys must be 32 bytes");

    MeshSession s{};
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, our_node);
    CHECK(s.channels.addDefaultChannel() >= 0, "addDefaultChannel failed");
    CHECK(s.pki.load(our_pub.data(), our_priv.data()), "pki.load failed");

    MeshRxResult r{};
    CHECK(s.processRx(ni.data(), ni.size(), -60.0f, 8.0f, &r), "processRx returned false on the NODEINFO");
    CHECK(r.decrypted == exp_ni, "NODEINFO decrypted flag mismatch");
    CHECK(r.packet.from == sender, "vector NODEINFO is not from sender_node");
    MeshUser u{};
    CHECK(meshDecodeUser(r.data.payload, r.data.payload_len, &u) && u.public_key_len == 32,
          "vector NODEINFO does not carry a 32-byte key");
    CHECK(s.node_keys.hasKey(sender) == exp_stored, "key presence after the NODEINFO mismatch (SEC-01)");

    CHECK(s.processRx(dm.data(), dm.size(), -60.0f, 8.0f, &r), "processRx returned false on the DM");
    CHECK(r.decrypted == exp_dm, "forged DM decrypted flag mismatch (SEC-01)");
    CHECK(r.is_pki == exp_dm, "forged DM is_pki mismatch (SEC-01)");

    // A table that already holds the key, written directly: the store's own
    // methods refuse it, but state saved by an older build might not have.
    // The refusal inside meshX25519DH is what is left.
    s.node_keys.init();
    s.node_keys.entries[0].node_num = sender;
    std::memcpy(s.node_keys.entries[0].public_key, u.public_key, 32);
    s.node_keys.entries[0].has_key = true;
    s.node_keys.count = 1;
    s.rx_history.init();
    s.packet_history.init();
    CHECK(s.processRx(dm.data(), dm.size(), -60.0f, 8.0f, &r), "processRx returned false on the DM (key forced in)");
    CHECK(r.decrypted == exp_forced, "forged DM opened once the small-order key was in the table (SEC-01)");
    CHECK(s.node_keys.isVerified(sender) == exp_forced, "the small-order key was marked verified (SEC-01)");

    ok(tag); ++stats.passed;
}

// [SEC-02] A list of operations on the key store, each with the result an
// independent model of the eviction policy gives, and the table that must
// be left at the end, in order.
static void secKeyStoreOps(const json& v, const std::string& tag, Stats& stats) {
    size_t capacity = v.at("capacity").get<size_t>();
    auto exp_nodes  = v.at("expected_nodes").get<std::vector<uint32_t>>();
    size_t exp_pinned   = v.at("expected_pinned_count").get<size_t>();
    size_t exp_verified = v.at("expected_verified_count").get<size_t>();
    CHECK(capacity == MESH_MAX_NODE_KEYS, "vector written for a different MESH_MAX_NODE_KEYS");

    MeshNodeKeyStore ks;
    ks.init();
    size_t op_index = 0;
    for (const auto& o : v.at("ops")) {
        std::string op   = o.at("op").get<std::string>();
        uint32_t node    = o.at("node").get<uint32_t>();
        uint32_t count   = o.at("count").get<uint32_t>();
        uint32_t seed    = o.at("key_seed").get<uint32_t>();
        std::string want = o.at("expected").get<std::string>();
        CHECK(count >= 1 && count <= 4096, "op count out of range");
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t n = node + i;
            uint8_t k[32];
            valFloodKey(seed + i, k);
            std::string got;
            if      (op == "learn")   got = valPinResultName(ks.learnKey(n, k));
            else if (op == "pin")     got = valPinResultName(ks.pinKey(n, k));
            else if (op == "prove")   got = ks.markVerified(n)  ? "true" : "false";
            else if (op == "replace") got = ks.replaceKey(n, k) ? "true" : "false";
            else if (op == "remove")  got = ks.removeKey(n)     ? "true" : "false";
            else CHECK(false, "unknown key store op: " + op);
            CHECK(got == want, "op " + std::to_string(op_index) + " (" + op + ") on node " + std::to_string(n)
                               + ": got " + got + ", expected " + want + " (SEC-02)");
        }
        ++op_index;
    }

    CHECK(ks.count == exp_nodes.size(), "store holds " + std::to_string(ks.count) + " keys, expected "
                                        + std::to_string(exp_nodes.size()) + " (SEC-02)");
    size_t pinned = 0, verified = 0;
    for (size_t i = 0; i < ks.count; ++i) {
        CHECK(ks.entries[i].node_num == exp_nodes[i],
              "slot " + std::to_string(i) + " holds node " + std::to_string(ks.entries[i].node_num)
              + ", expected " + std::to_string(exp_nodes[i]) + " (SEC-02: eviction order)");
        CHECK(ks.isPinned(exp_nodes[i]) == ks.entries[i].pinned, "isPinned disagrees with the table");
        if (ks.entries[i].pinned)   ++pinned;
        if (ks.entries[i].verified) ++verified;
        CHECK(!ks.entries[i].pinned || ks.entries[i].verified, "a pinned key must also read as verified");
    }
    CHECK(pinned == exp_pinned, "pinned key count mismatch: " + std::to_string(pinned) + " (SEC-02)");
    CHECK(verified == exp_verified, "verified key count mismatch: " + std::to_string(verified) + " (SEC-02)");

    ok(tag); ++stats.passed;
}

// [SEC-02] The attack as frames: invented nodes, one key pair, a NODEINFO
// and a valid PKI message from each.
static void secKeyStoreSybilSession(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node = v.at("our_node").get<uint32_t>();
    auto our_priv = hexDecode(v.at("our_private_hex").get<std::string>());
    auto our_pub  = hexDecode(v.at("our_public_hex").get<std::string>());
    auto att_priv = hexDecode(v.at("attacker_private_hex").get<std::string>());
    auto att_pub  = hexDecode(v.at("attacker_public_hex").get<std::string>());
    uint32_t invented = v.at("invented_nodes").get<uint32_t>();
    uint32_t base     = v.at("invented_node_base").get<uint32_t>();
    uint32_t pinned_node = v.at("pinned_peer_node").get<uint32_t>();
    auto pinned_pub      = hexDecode(v.at("pinned_peer_public_hex").get<std::string>());
    uint32_t new_node    = v.at("new_peer_node").get<uint32_t>();
    auto new_pub         = hexDecode(v.at("new_peer_public_hex").get<std::string>());
    uint32_t exp_authed  = v.at("expected_dms_authenticated").get<uint32_t>();
    std::string exp_pin   = v.at("expected_pin_after").get<std::string>();
    std::string exp_learn = v.at("expected_learn_after").get<std::string>();
    bool   exp_present    = v.at("expected_pinned_peer_present").get<bool>();
    size_t exp_count      = v.at("expected_count_after").get<size_t>();
    CHECK(our_priv.size() == 32 && our_pub.size() == 32 && att_priv.size() == 32 && att_pub.size() == 32
          && pinned_pub.size() == 32 && new_pub.size() == 32, "keys must be 32 bytes");
    CHECK(invented >= 1 && invented <= 1024, "invented_nodes out of range");

    MeshSession s{};
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, our_node);
    CHECK(s.channels.addDefaultChannel() >= 0, "addDefaultChannel failed");
    CHECK(s.pki.load(our_pub.data(), our_priv.data()), "pki.load failed");
    CHECK(s.node_keys.pinKey(pinned_node, pinned_pub.data()) == MESH_KEY_PIN_STORED, "could not pin the peer's key");

    uint32_t authed = 0;
    uint8_t f[MESH_MAX_PAYLOAD];
    MeshRxResult r{};
    for (uint32_t i = 0; i < invented; ++i) {
        MeshSession a{};
        a.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, base + i);
        CHECK(a.channels.addDefaultChannel() >= 0, "addDefaultChannel failed (attacker)");
        CHECK(a.pki.load(att_pub.data(), att_priv.data()), "pki.load failed (attacker)");
        CHECK(a.node_keys.setKey(our_node, our_pub.data()), "attacker could not store our key");
        size_t n = a.buildNodeInfoTx(0, MESH_ADDR_BROADCAST, "!a", "A", "A", 0, false, false, f, att_pub.data(), 32);
        CHECK(n > 0 && s.processRx(f, n, -60.0f, 8.0f, &r) && r.decrypted, "attacker NODEINFO was not received");
        g_audit_rand_value = 0x10000000u + i;
        n = a.buildTextDm(our_node, "hello", /*want_ack=*/false, f, auditRandFn);
        CHECK(n > 0 && s.processRx(f, n, -60.0f, 8.0f, &r), "attacker DM was not received");
        if (r.decrypted && r.is_pki) ++authed;
    }
    CHECK(authed == exp_authed, "number of attacker DMs that authenticated: " + std::to_string(authed));

    MeshKeyPinResult pr = s.node_keys.pinKey(new_node, new_pub.data());
    CHECK(exp_pin == valPinResultName(pr),
          std::string("pinKey after the flood returned ") + valPinResultName(pr) + " (SEC-02: the store must not lock)");
    MeshKeyPinResult lr = s.node_keys.learnKey(new_node + 1, new_pub.data());
    CHECK(exp_learn == valPinResultName(lr),
          std::string("learnKey after the flood returned ") + valPinResultName(lr) + " (SEC-02)");
    CHECK(s.node_keys.hasKey(pinned_node) == exp_present, "the pinned peer's key presence mismatch (SEC-02)");
    if (exp_present) {
        CHECK(std::memcmp(s.node_keys.getKey(pinned_node), pinned_pub.data(), 32) == 0, "the pinned peer's key changed");
    }
    CHECK(s.node_keys.count == exp_count, "store count mismatch: " + std::to_string(s.node_keys.count));

    ok(tag); ++stats.passed;
}

// [SEC-03] The id permutation, pinned against an independent implementation.
static void secPacketIdPermutation(const json& v, const std::string& tag, Stats& stats) {
    auto key       = hexDecode(v.at("perm_key_hex").get<std::string>());
    uint32_t start = v.at("start").get<uint32_t>();
    auto expected  = v.at("expected_ids").get<std::vector<uint32_t>>();
    CHECK(key.size() == 16, "perm_key_hex must be 16 bytes");

    MeshPacketIdGen g;
    g.init();
    g.restore(key.data(), start);
    CHECK(g.ready && g.permuted, "restore() did not leave the generator ready and permuted");
    CHECK(g.position() == start, "position() after restore mismatch");
    for (size_t i = 0; i < expected.size(); ++i) {
        uint32_t id = g.next();
        CHECK(id == expected[i], "packet id " + std::to_string(i) + " mismatch: got " + std::to_string(id)
                                 + " expected " + std::to_string(expected[i]) + " (SEC-03)");
    }
    // A second generator restored from the first one's saved state carries on where it is.
    MeshPacketIdGen h;
    h.restore(g.perm_key, g.position());
    CHECK(h.next() == g.next(), "a generator restored from saved state does not continue the sequence (SEC-03)");

    ok(tag); ++stats.passed;
}

// [SEC-03] What can be said about ids from init() without knowing the key.
static void secPacketIdUnpredictable(const json& v, const std::string& tag, Stats& stats) {
    int  n            = v.at("ids").get<int>();
    bool exp_ready    = v.at("expected_ready").get<bool>();
    bool exp_permuted = v.at("expected_permuted").get<bool>();
    bool exp_distinct = v.at("expected_distinct").get<bool>();
    bool exp_zero     = v.at("expected_any_zero").get<bool>();
    int  exp_pairs    = v.at("expected_consecutive_pairs").get<int>();
    bool exp_differ   = v.at("expected_generators_differ").get<bool>();
    CHECK(n >= 16 && n <= 65536, "ids out of range");

    MeshPacketIdGen a, b;
    bool ra = a.init();
    bool rb = b.init();
    CHECK(ra == exp_ready && rb == exp_ready && a.ready == exp_ready, "init() result mismatch (SEC-05)");
    CHECK(a.permuted == exp_permuted, "permuted flag after init() mismatch (SEC-03)");

    std::vector<uint32_t> ia, ib;
    bool any_zero = false;
    int  pairs = 0;
    for (int i = 0; i < n; ++i) {
        uint32_t x = a.next(), y = b.next();
        if (x == 0 || y == 0) any_zero = true;
        if (i > 0 && x == ia.back() + 1u) ++pairs;
        ia.push_back(x);
        ib.push_back(y);
    }
    CHECK(pairs == exp_pairs, std::to_string(pairs) + " ids were the previous id plus one (SEC-03: ids must not count up)");
    CHECK(any_zero == exp_zero, "a generator returned packet id 0");
    CHECK((ia != ib) == exp_differ, "two generators produced the same sequence (SEC-03)");
    std::vector<uint32_t> sorted = ia;
    std::sort(sorted.begin(), sorted.end());
    bool distinct = std::adjacent_find(sorted.begin(), sorted.end()) == sorted.end();
    CHECK(distinct == exp_distinct, "a generator repeated a packet id (SEC-03)");

    ok(tag); ++stats.passed;
}

// A session, and a list of things that happen to it. Used for the findings
// that are about what the session does with a sequence of frames: SEC-03,
// SEC-05, SEC-06, SEC-07, SEC-08, SEC-15, SEC-16.
static void secSessionScript(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node = v.at("our_node").get<uint32_t>();
    MeshRole role = ROLE_CLIENT;
    CHECK(roleFromString(v.at("role").get<std::string>(), &role), "unknown role string");
    auto id_priv = hexDecode(v.at("identity_private_hex").get<std::string>());
    auto id_pub  = hexDecode(v.at("identity_public_hex").get<std::string>());
    uint32_t first_id = v.at("first_packet_id").get<uint32_t>();
    CHECK((id_priv.empty() && id_pub.empty()) || (id_priv.size() == 32 && id_pub.size() == 32),
          "identity must be absent or two 32-byte keys");

    static MeshSession s;
    s.init(REGION_US, MODEM_LONG_FAST, role, our_node);
    for (const auto& c : v.at("channels")) {
        std::string name = c.at("name").get<std::string>();
        auto psk         = hexDecode(c.at("psk_hex").get<std::string>());
        bool primary     = c.at("primary").get<bool>();
        CHECK(s.channels.addChannel(name.c_str(), psk.empty() ? nullptr : psk.data(),
                                    static_cast<uint8_t>(psk.size()), primary) >= 0, "addChannel failed in setup");
    }
    if (!id_priv.empty()) CHECK(s.pki.load(id_pub.data(), id_priv.data()), "pki.load failed");
    for (const auto& k : v.at("peer_keys")) {
        uint32_t node   = k.at("node").get<uint32_t>();
        auto pub        = hexDecode(k.at("public_hex").get<std::string>());
        std::string how = k.at("how").get<std::string>();
        CHECK(pub.size() == 32, "peer key must be 32 bytes");
        if      (how == "pin")         CHECK(s.node_keys.pinKey(node, pub.data()) == MESH_KEY_PIN_STORED, "pinKey failed in setup");
        else if (how == "learn")       CHECK(s.node_keys.learnKey(node, pub.data()) == MESH_KEY_PIN_STORED, "learnKey failed in setup");
        else if (how == "learn+prove") CHECK(s.node_keys.learnKey(node, pub.data()) == MESH_KEY_PIN_STORED
                                             && s.node_keys.markVerified(node), "learnKey + markVerified failed in setup");
        else CHECK(false, "unknown peer key 'how': " + how);
    }
    s.id_gen.reseed(first_id);

    size_t step_index = 0;
    for (const auto& st : v.at("steps")) {
        std::string op = st.at("op").get<std::string>();
        std::string at = "step " + std::to_string(step_index) + " (" + op + "): ";
        ++step_index;

        if (op == "rx") {
            auto f         = hexDecode(st.at("frame_hex").get<std::string>());
            bool exp_ret   = st.at("expected_returns").get<bool>();
            bool exp_dec   = st.at("expected_decrypted").get<bool>();
            bool exp_pki   = st.at("expected_is_pki").get<bool>();
            bool exp_dup   = st.at("expected_is_duplicate").get<bool>();
            bool exp_echo  = st.at("expected_is_own_echo").get<bool>();
            bool exp_relay = st.at("expected_should_rebroadcast").get<bool>();
            bool exp_down  = st.at("expected_pki_downgraded").get<bool>();
            auto exp_ack   = hexDecode(st.at("expected_ack_hex").get<std::string>());

            MeshRxResult r{};
            CHECK(s.processRx(f.data(), f.size(), -60.0f, 8.0f, &r) == exp_ret, at + "processRx return value mismatch");
            CHECK(r.decrypted == exp_dec, at + "decrypted mismatch");
            CHECK(r.is_pki == exp_pki, at + "is_pki mismatch");
            CHECK(r.is_duplicate == exp_dup, at + "is_duplicate mismatch");
            CHECK(r.is_own_echo == exp_echo, at + "is_own_echo mismatch");
            CHECK(r.should_rebroadcast == exp_relay, at + "should_rebroadcast mismatch");
            CHECK(r.pki_downgraded == exp_down, at + "pki_downgraded mismatch");
            CHECK(s.pendingAckLen() == exp_ack.size(),
                  at + "pending ACK is " + std::to_string(s.pendingAckLen()) + " bytes, expected " + std::to_string(exp_ack.size()));
            if (!exp_ack.empty()) {
                CHECK(std::memcmp(s.pendingAckBytes(), exp_ack.data(), exp_ack.size()) == 0, at + "ACK bytes mismatch");
            }
        } else if (op == "rx_junk") {
            uint32_t count     = st.at("count").get<uint32_t>();
            uint32_t from_base = st.at("from_base").get<uint32_t>();
            uint32_t id_base   = st.at("id_base").get<uint32_t>();
            uint8_t  ch        = st.at("channel_hash").get<uint8_t>();
            size_t   plen      = st.at("payload_len").get<size_t>();
            CHECK(count >= 1 && count <= 4096 && plen <= 32, at + "junk parameters out of range");
            uint8_t junk[32];
            std::memset(junk, 0x5A, sizeof(junk));
            for (uint32_t i = 0; i < count; ++i) {
                uint8_t f[MESH_MAX_PAYLOAD];
                size_t n = meshBuildPacket(f, MESH_ADDR_BROADCAST, from_base + i, id_base + i, 3, 3, false, false, ch, 0, 0, junk, plen);
                MeshRxResult r{};
                CHECK(n > 0 && s.processRx(f, n, -60.0f, 8.0f, &r), at + "junk frame was not parsed");
                CHECK(!r.decrypted, at + "a junk frame decrypted; pick another channel_hash for the vector");
            }
        } else if (op == "tx_text") {
            uint8_t  ch       = st.at("channel").get<uint8_t>();
            uint32_t to       = st.at("to").get<uint32_t>();
            std::string text  = st.at("text").get<std::string>();
            bool     want_ack = st.at("want_ack").get<bool>();
            uint8_t  hop      = st.at("hop_limit").get<uint8_t>();
            auto     exp      = hexDecode(st.at("expected_frame_hex").get<std::string>());
            static uint8_t out[512];
            std::memset(out, 0xEE, sizeof(out));
            size_t n = s.buildTextTx(ch, to, text.c_str(), want_ack, /*ok_to_mqtt=*/false, out, hop);
            CHECK(n == exp.size(), at + "built " + std::to_string(n) + " bytes, expected " + std::to_string(exp.size()));
            CHECK(exp.empty() || std::memcmp(out, exp.data(), n) == 0, at + "transmitted frame bytes mismatch");
            for (size_t i = n; i < sizeof(out); ++i) {
                CHECK(out[i] == 0xEE, at + "byte " + std::to_string(i) + " written past the returned length");
            }
        } else if (op == "add_channel") {
            std::string name = st.at("name").get<std::string>();
            auto psk         = hexDecode(st.at("psk_hex").get<std::string>());
            bool primary     = st.at("primary").get<bool>();
            int  exp_index   = st.at("expected_index").get<int>();
            int  idx = s.channels.addChannel(name.c_str(), psk.empty() ? nullptr : psk.data(),
                                             static_cast<uint8_t>(psk.size()), primary);
            CHECK(idx == exp_index, at + "addChannel returned " + std::to_string(idx));
        } else if (op == "set_ids_not_ready") {
            s.id_gen.ready = false;
            CHECK(!s.txReady(), at + "txReady() still true");
        } else {
            CHECK(false, at + "unknown op");
        }
    }

    ok(tag); ++stats.passed;
}

// [SEC-11] The DM builder that draws its own extra nonce.
static void secDmInternalNonce(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node  = v.at("our_node").get<uint32_t>();
    uint32_t peer_node = v.at("peer_node").get<uint32_t>();
    auto our_priv  = hexDecode(v.at("our_private_hex").get<std::string>());
    auto our_pub   = hexDecode(v.at("our_public_hex").get<std::string>());
    auto peer_priv = hexDecode(v.at("peer_private_hex").get<std::string>());
    auto peer_pub  = hexDecode(v.at("peer_public_hex").get<std::string>());
    uint32_t first_id = v.at("first_packet_id").get<uint32_t>();
    std::string text  = v.at("text").get<std::string>();
    auto   exp_header = hexDecode(v.at("expected_header_hex").get<std::string>());
    size_t exp_len    = v.at("expected_frame_len").get<size_t>();
    bool   exp_differ = v.at("expected_nonces_differ").get<bool>();
    bool   exp_opens  = v.at("expected_peer_decrypts").get<bool>();
    CHECK(our_priv.size() == 32 && our_pub.size() == 32 && peer_priv.size() == 32 && peer_pub.size() == 32, "keys must be 32 bytes");
    CHECK(exp_header.size() == MESH_HEADER_LEN, "expected_header_hex must be 16 bytes");

    MeshSession a{}, b{};
    a.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, our_node);
    b.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, peer_node);
    CHECK(a.pki.load(our_pub.data(), our_priv.data()) && b.pki.load(peer_pub.data(), peer_priv.data()), "pki.load failed");
    CHECK(a.node_keys.setKey(peer_node, peer_pub.data()) && b.node_keys.setKey(our_node, our_pub.data()), "setKey failed");
    a.id_gen.reseed(first_id);

    uint32_t nonces[3] = { 0, 0, 0 };
    for (int i = 0; i < 3; ++i) {
        uint8_t f[MESH_MAX_PAYLOAD];
        size_t n = a.buildTextDm(peer_node, text.c_str(), /*want_ack=*/true, f);
        CHECK(n == exp_len, "DM frame length mismatch: " + std::to_string(n) + " (SEC-11)");
        if (i == 0) CHECK(std::memcmp(f, exp_header.data(), MESH_HEADER_LEN) == 0, "DM header bytes mismatch (SEC-11)");
        nonces[i] = meshReadU32LE(f + n - 4);
        MeshRxResult r{};
        CHECK(b.processRx(f, n, -60.0f, 8.0f, &r), "peer could not parse the DM");
        bool opens = r.decrypted && r.is_pki && r.data.portnum == PORT_TEXT_MESSAGE
                  && r.data.payload_len == text.size()
                  && std::memcmp(r.data.payload, text.data(), text.size()) == 0;
        CHECK(opens == exp_opens, "peer decrypt result mismatch (SEC-11)");
    }
    bool differ = !(nonces[0] == nonces[1] && nonces[1] == nonces[2]);
    CHECK(differ == exp_differ, "extra nonces of three DMs are all the same (SEC-11: must come from the DRBG)");

    // The free function of the same shape.
    uint8_t enc[64], dec[64];
    const uint8_t msg[5] = { 'h', 'e', 'l', 'l', 'o' };
    size_t en = meshPkiEncrypt(our_priv.data(), peer_pub.data(), our_node, 0x77u, msg, sizeof(msg), enc);
    CHECK(en == sizeof(msg) + MESH_PKI_OVERHEAD, "meshPkiEncrypt without rand_fn failed (SEC-11)");
    CHECK(meshPkiDecrypt(peer_priv.data(), our_pub.data(), our_node, 0x77u, enc, en, dec) == sizeof(msg)
          && std::memcmp(dec, msg, sizeof(msg)) == 0, "meshPkiEncrypt without rand_fn does not round trip (SEC-11)");

    ok(tag); ++stats.passed;
}

// [SEC-12] What the protobuf readers accept.
static void secPbStrict(const json& v, const std::string& tag, Stats& stats) {
    std::string message = v.at("message").get<std::string>();
    auto in             = hexDecode(v.at("input_hex").get<std::string>());
    bool exp_ok         = v.at("expected_decodes").get<bool>();
    std::string exp_val = v.at("expected_value").get<std::string>();

    bool ok_ = false;
    unsigned long long value = 0;
    if (message == "data") {
        MeshData d{};
        ok_ = meshDecodeData(in.data(), in.size(), &d);
        value = ok_ ? static_cast<unsigned long long>(d.portnum) : 0;
    } else if (message == "routing") {
        MeshRouting r{};
        ok_ = meshDecodeRouting(in.data(), in.size(), &r);
        value = (ok_ && r.has_error) ? static_cast<unsigned long long>(r.error) : 0;
    } else if (message == "user_role" || message == "user_hw_model") {
        MeshUser u{};
        ok_ = meshDecodeUser(in.data(), in.size(), &u);
        value = !ok_ ? 0 : (message == "user_role" ? u.role : u.hw_model);
    } else if (message == "varint") {
        PbCursor c = pbCursor(in.data(), in.size());
        uint64_t x = 0;
        ok_ = c.readVarint(&x);
        value = ok_ ? x : 0;
        if (ok_) CHECK(c.pos == in.size(), "readVarint did not consume the whole input");
    } else {
        CHECK(false, "unknown message: " + message);
    }
    CHECK(ok_ == exp_ok, std::string("decode ") + (ok_ ? "succeeded" : "failed") + " (SEC-12)");
    CHECK(std::to_string(value) == exp_val, "decoded value " + std::to_string(value) + ", expected " + exp_val + " (SEC-12)");

    ok(tag); ++stats.passed;
}

// [SEC-13] Each named call, handed a null pointer where it needs a buffer,
// must report failure. Before the fix most of these dereferenced it.
static void secNullArguments(const json& v, const std::string& tag, Stats& stats) {
    std::string call = v.at("call").get<std::string>();
    bool exp_fails   = v.at("expected_fails").get<bool>();

    uint8_t pub[32], priv[32], out[64], buf[32];
    CHECK(meshGenerateKeyPair(pub, priv), "could not generate a key pair for the test");
    std::memset(out, 0xEE, sizeof(out));
    for (size_t i = 0; i < sizeof(buf); ++i) buf[i] = static_cast<uint8_t>(i + 1);
    uint8_t nonce[16] = { 0 };

    bool failed = false;
    if (call == "decode_data")                { MeshData m;          failed = !meshDecodeData(nullptr, 4, &m); }
    else if (call == "decode_user")           { MeshUser m;          failed = !meshDecodeUser(nullptr, 4, &m); }
    else if (call == "decode_position")       { MeshPosition m;      failed = !meshDecodePosition(nullptr, 4, &m); }
    else if (call == "decode_telemetry")      { MeshTelemetry m;     failed = !meshDecodeTelemetry(nullptr, 4, &m); }
    else if (call == "decode_device_metrics") { MeshDeviceMetrics m; failed = !meshDecodeDeviceMetrics(nullptr, 4, &m); }
    else if (call == "decode_routing")        { MeshRouting m;       failed = !meshDecodeRouting(nullptr, 4, &m); }
    else if (call == "cursor_read_into_null") {
        PbCursor c = pbCursor(buf, sizeof(buf));
        failed = !c.readByte(nullptr) && !c.readVarint(nullptr) && !c.readFixed32(nullptr) && !c.readFixed64(nullptr)
              && !c.readFloat(nullptr) && !c.readTag(nullptr, nullptr) && !c.readString(nullptr, 8, nullptr)
              && !c.readLengthDelimited(nullptr) && c.pos == 0;
        PbCursor n = pbCursor(nullptr, 8);
        uint8_t b = 0;
        failed = failed && n.exhausted() && !n.readByte(&b);
    }
    else if (call == "writer_on_null_buffer") {
        PbWriter w = pbWriter(nullptr, 16);
        failed = !w.writeByte(1) && !w.writeVarint(5) && !w.writeFixed32(1) && w.written() == 0
              && meshEncodeData(nullptr, 16, PORT_TEXT_MESSAGE, buf, 1) == 0;
    }
    else if (call == "try_decrypt_null_payload") {
        MeshChannelTable t;
        t.init(MODEM_LONG_FAST);
        CHECK(t.addDefaultChannel() == 0, "addDefaultChannel failed");
        failed = t.tryDecrypt(nullptr, 8, t.channels[0].hash, 1, 2, out, nullptr) == -1;
    }
    else if (call == "x25519_null_public")       { failed = !meshX25519DH(priv, nullptr, out) && secAllZero(out, 32); }
    else if (call == "x25519_null_private")      { failed = !meshX25519DH(nullptr, pub, out) && secAllZero(out, 32); }
    else if (call == "derive_null_output")       { failed = !meshDeriveSharedKey(priv, pub, nullptr); }
    else if (call == "public_from_private_null") {
        failed = !meshy_detail::x25519PublicFromPrivate(nullptr, out) && !meshy_detail::x25519PublicFromPrivate(priv, nullptr);
    }
    else if (call == "generate_key_pair_null")   { failed = !meshGenerateKeyPair(nullptr, out) && !meshGenerateKeyPair(out, nullptr); }
    else if (call == "ccm_encrypt_null_key")     { failed = !meshCcmEncrypt(nullptr, nonce, buf, 4, out, out + 8, MESH_PKI_TAG_SIZE); }
    else if (call == "ccm_decrypt_null_tag")     { failed = !meshCcmDecrypt(priv, nonce, buf, 4, nullptr, MESH_PKI_TAG_SIZE, out); }
    else if (call == "pki_encrypt_null_key") {
        failed = meshPkiEncrypt(nullptr, pub, 1, 2, buf, 4, out, auditRandFn) == 0
              && meshPkiEncrypt(priv, nullptr, 1, 2, buf, 4, out, auditRandFn) == 0
              && meshPkiEncrypt(nullptr, pub, 1, 2, buf, 4, out) == 0;
    }
    else if (call == "pki_decrypt_null_key") {
        failed = meshPkiDecrypt(nullptr, pub, 1, 2, buf, 20, out) == 0 && meshPkiDecrypt(priv, nullptr, 1, 2, buf, 20, out) == 0;
    }
    else if (call == "identity_load_null") {
        MeshPkiIdentity id;
        id.init();
        failed = !id.load(nullptr, priv) && !id.initialized && !id.load(pub, nullptr) && !id.initialized
              && secAllZero(id.private_key, 32);
    }
    else if (call == "sha256_null_data") { failed = !meshSHA256(nullptr, 5, out) && secAllZero(out, 32) && !meshSHA256(buf, 5, nullptr); }
    else if (call == "permute_null_key") { uint32_t o = 0; failed = !meshy_detail::permuteId(nullptr, 1, &o) && !meshy_detail::permuteId(priv, 1, nullptr); }
    else CHECK(false, "unknown call: " + call);

    CHECK(failed == exp_fails, call + " did not report failure for a null argument (SEC-13)");
    ok(tag); ++stats.passed;
}

// [SEC-14] Inputs that are not numbers, or not sensible ones.
static void secFloatInputs(const json& v, const std::string& tag, Stats& stats) {
    std::string fn  = v.at("function").get<std::string>();
    std::string in  = v.at("input").get<std::string>();
    uint32_t    exp = v.at("expected_value").get<uint32_t>();

    float x;
    if      (in == "nan")  x = std::numeric_limits<float>::quiet_NaN();
    else if (in == "inf")  x = std::numeric_limits<float>::infinity();
    else if (in == "-inf") x = -std::numeric_limits<float>::infinity();
    else                   x = std::strtof(in.c_str(), nullptr);

    uint32_t got = 0;
    if (fn == "rebroadcast_cw") {
        got = meshRebroadcastCw(x);
    } else if (fn == "tx_delay_window_slots") {
        // The window is 2^cw slots. With 512 draws the largest is in the
        // upper half of the window, short of a 2^-512 chance, so the largest
        // draw pins the window size to one power of two.
        uint32_t slot = meshSlotTimeMs(MODEM_LONG_FAST);
        uint32_t max_slots = 0;
        for (int i = 0; i < 512; ++i) {
            uint32_t d = meshTxDelayMs(MODEM_LONG_FAST, x);
            CHECK(d % slot == 0, "a TX delay is not a whole number of slots");
            if (d / slot > max_slots) max_slots = d / slot;
        }
        got = 1;
        while (got <= max_slots) got *= 2;
    } else if (fn == "freq_channels_backwards_band") {
        RegionDef bad{ REGION_US, 928.0f, 902.0f, 100, 30, "backwards" };
        MeshFreqConfig fc = meshCalcFrequency(&bad, MODEM_LONG_FAST, "LongFast");
        CHECK(fc.frequency_mhz == 0.0f, "a band with no channels produced a frequency");
        got = fc.num_channels;
    } else if (fn == "freq_channels_nan_band") {
        float nan = std::numeric_limits<float>::quiet_NaN();
        RegionDef bad{ REGION_US, nan, nan, 100, 30, "nan" };
        MeshFreqConfig fc = meshCalcFrequency(&bad, MODEM_LONG_FAST, "LongFast");
        CHECK(fc.frequency_mhz == 0.0f, "a band with no channels produced a frequency");
        got = fc.num_channels;
    } else if (fn == "airtime_long_fast") {
        got = meshPacketAirtimeMs(MODEM_LONG_FAST, static_cast<size_t>(std::strtoull(in.c_str(), nullptr, 10)));
    } else {
        CHECK(false, "unknown function: " + fn);
    }
    CHECK(got == exp, fn + "(" + in + ") gave " + std::to_string(got) + ", expected " + std::to_string(exp) + " (SEC-14)");

    ok(tag); ++stats.passed;
}

// [SEC-14] Relaying a frame in its own buffer.
static void secRelayInPlace(const json& v, const std::string& tag, Stats& stats) {
    uint32_t our_node = v.at("our_node").get<uint32_t>();
    auto f   = hexDecode(v.at("frame_hex").get<std::string>());
    auto exp = hexDecode(v.at("expected_frame_hex").get<std::string>());
    CHECK(f.size() == exp.size() && !f.empty(), "frame and expected frame must be the same length");

    size_t n = meshBuildRelay(f.data(), f.data(), f.size(), our_node);
    CHECK(n == exp.size(), "in-place relay returned " + std::to_string(n));
    CHECK(std::memcmp(f.data(), exp.data(), n) == 0, "in-place relay bytes mismatch (SEC-14)");

    ok(tag); ++stats.passed;
}

// [SEC-10] A channel probe that finds nothing leaves nothing in the output.
static void secChannelDecryptMiss(const json& v, const std::string& tag, Stats& stats) {
    std::string name  = v.at("channel_name").get<std::string>();
    auto psk          = hexDecode(v.at("psk_hex").get<std::string>());
    uint8_t  wire     = v.at("wire_hash").get<uint8_t>();
    uint32_t from     = v.at("from_node").get<uint32_t>();
    uint32_t id       = v.at("packet_id").get<uint32_t>();
    auto payload      = hexDecode(v.at("payload_hex").get<std::string>());
    int  exp_index    = v.at("expected_index").get<int>();
    auto exp_out      = hexDecode(v.at("expected_output_hex").get<std::string>());
    CHECK(exp_out.size() == payload.size() && payload.size() <= 200, "expected output must be as long as the payload");

    MeshChannelTable t;
    t.init(MODEM_LONG_FAST);
    CHECK(t.addChannel(name.c_str(), psk.data(), static_cast<uint8_t>(psk.size()), true) == 0, "addChannel failed");
    CHECK(t.channels[0].hash == wire, "vector's wire_hash is not this channel's hash, so nothing would be tried");

    uint8_t out[240];
    std::memset(out, 0xEE, sizeof(out));
    int idx = t.tryDecrypt(payload.data(), payload.size(), wire, from, id, out, nullptr, meshValidateData);
    CHECK(idx == exp_index, "tryDecrypt returned " + std::to_string(idx));
    CHECK(std::memcmp(out, exp_out.data(), exp_out.size()) == 0,
          "output buffer after the probe mismatch (SEC-10: a miss must leave zeros)");
    for (size_t i = payload.size(); i < sizeof(out); ++i) {
        CHECK(out[i] == 0xEE, "tryDecrypt wrote past the payload length");
    }

    ok(tag); ++stats.passed;
}

// [SEC-10] PKI decrypt: what is in the output buffer afterwards.
static void secPkiDecryptFailure(const json& v, const std::string& tag, Stats& stats) {
    auto priv     = hexDecode(v.at("our_private_hex").get<std::string>());
    auto pub      = hexDecode(v.at("their_public_hex").get<std::string>());
    uint32_t from = v.at("from_node").get<uint32_t>();
    uint32_t id   = v.at("packet_id").get<uint32_t>();
    auto enc      = hexDecode(v.at("encrypted_hex").get<std::string>());
    size_t exp_len = v.at("expected_len").get<size_t>();
    auto exp_out   = hexDecode(v.at("expected_output_hex").get<std::string>());
    CHECK(priv.size() == 32 && pub.size() == 32, "keys must be 32 bytes");
    CHECK(enc.size() > MESH_PKI_OVERHEAD && exp_out.size() == enc.size() - MESH_PKI_OVERHEAD,
          "expected output must be as long as the plaintext would be");

    uint8_t out[240];
    std::memset(out, 0xEE, sizeof(out));
    size_t n = meshPkiDecrypt(priv.data(), pub.data(), from, id, enc.data(), enc.size(), out);
    CHECK(n == exp_len, "meshPkiDecrypt returned " + std::to_string(n));
    CHECK(std::memcmp(out, exp_out.data(), exp_out.size()) == 0, "output buffer after meshPkiDecrypt mismatch (SEC-10)");

    ok(tag); ++stats.passed;
}

// [SEC-16] Parsing into a struct that was used before.
static void secParseReuse(const json& v, const std::string& tag, Stats& stats) {
    auto first  = hexDecode(v.at("first_frame_hex").get<std::string>());
    auto second = hexDecode(v.at("second_frame_hex").get<std::string>());
    size_t exp_len  = v.at("expected_payload_len").get<size_t>();
    size_t exp_left = v.at("expected_bytes_left_from_first_frame").get<size_t>();
    CHECK(first.size() > second.size() && second.size() >= MESH_HEADER_LEN, "the first frame must be the longer one");

    MeshRxPacket p{};
    CHECK(meshParsePacket(first.data(), first.size(), &p), "first frame did not parse");
    size_t first_len = p.payload_len;
    CHECK(meshParsePacket(second.data(), second.size(), &p), "second frame did not parse");
    CHECK(p.payload_len == exp_len, "payload_len mismatch");
    size_t left = 0;
    for (size_t i = p.payload_len; i < first_len; ++i) {
        if (p.payload[i] == first[MESH_HEADER_LEN + i]) ++left;
    }
    CHECK(left == exp_left, std::to_string(left) + " bytes of the first frame's payload are still in the struct (SEC-16)");

    ok(tag); ++stats.passed;
}

static void runSecurityFindings(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag  = "security_findings:" + v.at("name").get<std::string>();
        std::string kind = v.at("kind").get<std::string>();

        if      (kind == "x25519_low_order")        secX25519LowOrder(v, tag, stats);
        else if (kind == "pki_low_order_session")   secPkiLowOrderSession(v, tag, stats);
        else if (kind == "key_store_ops")           secKeyStoreOps(v, tag, stats);
        else if (kind == "key_store_sybil_session") secKeyStoreSybilSession(v, tag, stats);
        else if (kind == "packet_id_permutation")   secPacketIdPermutation(v, tag, stats);
        else if (kind == "packet_id_unpredictable") secPacketIdUnpredictable(v, tag, stats);
        else if (kind == "session_script")          secSessionScript(v, tag, stats);
        else if (kind == "dm_internal_nonce")       secDmInternalNonce(v, tag, stats);
        else if (kind == "pb_strict")               secPbStrict(v, tag, stats);
        else if (kind == "null_arguments")          secNullArguments(v, tag, stats);
        else if (kind == "float_inputs")            secFloatInputs(v, tag, stats);
        else if (kind == "relay_in_place")          secRelayInPlace(v, tag, stats);
        else if (kind == "channel_decrypt_miss")    secChannelDecryptMiss(v, tag, stats);
        else if (kind == "pki_decrypt_failure")     secPkiDecryptFailure(v, tag, stats);
        else if (kind == "parse_reuse")             secParseReuse(v, tag, stats);
        else { fail(tag, "unknown vector kind: " + kind); ++stats.failed; }
    }
}

// ---------- protocol_identification -----------------------------------------
//
// meshy::identify() and meshy::dispatch() (include/meshy/identify.h): which
// protocol a frame is identified as, on what basis, which framings the
// bytes satisfy, which handler runs, and what the protocol's own parser
// then makes of the frame. Every field required.

static void runProtocolIdentification(const json& j, Stats& stats) {
    for (const auto& v : j.at("vectors")) {
        std::string tag = "protocol_identification:" + v.at("name").get<std::string>();
        auto run_one = [&]() {
            auto frame   = hexDecode(v.at("frame_hex").get<std::string>());
            bool use_sw  = v.at("use_sync_word").get<bool>();
            uint8_t sw   = v.at("sync_word").get<uint8_t>();
            std::string exp_proto    = v.at("expected_protocol").get<std::string>();
            std::string exp_basis    = v.at("expected_basis").get<std::string>();
            bool exp_fits_mt         = v.at("expected_fits_meshtastic").get<bool>();
            bool exp_fits_mc         = v.at("expected_fits_meshcore").get<bool>();
            bool exp_ambiguous       = v.at("expected_ambiguous").get<bool>();
            bool exp_well_formed     = v.at("expected_well_formed").get<bool>();
            std::string exp_dispatch = v.at("expected_dispatch").get<std::string>();
            long long exp_from       = v.at("expected_meshtastic_from").get<long long>();
            long long exp_id         = v.at("expected_meshtastic_id").get<long long>();
            int exp_mc_type          = v.at("expected_meshcore_payload_type").get<int>();
            long long exp_mt_plen    = v.at("expected_meshtastic_payload_len").get<long long>();
            long long exp_mc_plen    = v.at("expected_meshcore_payload_len").get<long long>();

            const uint8_t* data = frame.empty() ? nullptr : frame.data();
            meshy::Identified id = use_sw ? meshy::identify(data, frame.size(), sw)
                                          : meshy::identify(data, frame.size());

            CHECK(exp_proto == meshy::to_string(id.protocol()),
                  std::string("identified as ") + meshy::to_string(id.protocol()) + ", expected " + exp_proto);
            CHECK(exp_basis == meshy::to_string(id.basis()),
                  std::string("basis ") + meshy::to_string(id.basis()) + ", expected " + exp_basis);
            CHECK(id.fits_meshtastic() == exp_fits_mt, "fits_meshtastic mismatch");
            CHECK(id.fits_meshcore() == exp_fits_mc, "fits_meshcore mismatch");
            if (v.contains("expected_fits_kestrel")) {
                CHECK(id.fits_kestrel() == v.at("expected_fits_kestrel").get<bool>(), "fits_kestrel mismatch");
            }
            CHECK(id.ambiguous() == exp_ambiguous, "ambiguous mismatch");
            CHECK(id.well_formed() == exp_well_formed, "well_formed mismatch");
            CHECK(id.size() == frame.size() && id.data() == data, "Identified does not view the bytes it was given");

            // The tagged views exist for the identified protocol and for no other.
            CHECK((id.meshtastic() != nullptr) == (id.protocol() == meshy::Protocol::Meshtastic),
                  "meshtastic() view does not follow protocol()");
            CHECK((id.meshcore() != nullptr) == (id.protocol() == meshy::Protocol::MeshCore),
                  "meshcore() view does not follow protocol()");
            CHECK((id.kestrel() != nullptr) == (id.protocol() == meshy::Protocol::Kestrel),
                  "kestrel() view does not follow protocol()");
            if (id.meshtastic() != nullptr) {
                CHECK(id.meshtastic()->data() == data && id.meshtastic()->size() == frame.size(), "tagged view is not the frame");
            }
            if (id.meshcore() != nullptr) {
                CHECK(id.meshcore()->data() == data && id.meshcore()->size() == frame.size(), "tagged view is not the frame");
            }
            if (id.kestrel() != nullptr) {
                CHECK(id.kestrel()->data() == data && id.kestrel()->size() == frame.size(), "tagged view is not the frame");
            }

            // dispatch() runs exactly one handler, and each handler gets the
            // frame under its own protocol's tag.
            int ran_mt = 0, ran_mc = 0, ran_ks = 0, ran_unknown = 0;
            long long got_from = -1, got_id = -1, got_mt_plen = -1, got_mc_plen = -1;
            int got_mc_type = -1;
            meshy::dispatch(id,
                [&](meshy::MeshtasticBytes b) {
                    ++ran_mt;
                    MeshRxPacket p{};
                    if (meshParsePacket(b, &p)) {
                        got_from = p.from; got_id = p.id; got_mt_plen = static_cast<long long>(p.payload_len);
                    }
                },
                [&](meshy::MeshCoreBytes b) {
                    ++ran_mc;
                    meshy::meshcore::Frame f;
                    if (meshy::meshcore::decode_frame(b, f) == meshy::meshcore::Status::Ok) {
                        got_mc_type = f.payload_type; got_mc_plen = static_cast<long long>(f.payload.size);
                    }
                },
                [&](meshy::KestrelBytes b) {
                    ++ran_ks;
                    meshy::kestrel::Frame f;
                    (void)meshy::kestrel::decode_frame(b, f);
                },
                [&](const meshy::Identified& u) {
                    ++ran_unknown;
                    if (u.protocol() != meshy::Protocol::Unknown) ran_unknown += 100;   // must only see unidentified frames
                });
            CHECK(ran_mt + ran_mc + ran_ks + ran_unknown == 1, "dispatch did not run exactly one handler");
            std::string ran = ran_mt ? "meshtastic" : ran_mc ? "meshcore" : ran_ks ? "kestrel" : "unknown";
            CHECK(ran == exp_dispatch, "dispatch ran the " + ran + " handler, expected " + exp_dispatch);
            if (id.protocol() != meshy::Protocol::Kestrel) {
                int r3_mt = 0, r3_mc = 0, r3_u = 0;
                meshy::dispatch(id,
                    [&](meshy::MeshtasticBytes) { ++r3_mt; },
                    [&](meshy::MeshCoreBytes)   { ++r3_mc; },
                    [&](const meshy::Identified&) { ++r3_u; });
                std::string ran3 = r3_mt ? "meshtastic" : r3_mc ? "meshcore" : "unknown";
                CHECK(r3_mt + r3_mc + r3_u == 1 && ran3 == exp_dispatch,
                      "3-handler dispatch mismatch: got " + ran3 + ", expected " + exp_dispatch);
            }
            CHECK(got_from == exp_from, "Meshtastic parser's sender mismatch: " + std::to_string(got_from));
            CHECK(got_id == exp_id, "Meshtastic parser's packet id mismatch: " + std::to_string(got_id));
            CHECK(got_mc_type == exp_mc_type, "MeshCore decoder's payload type mismatch: " + std::to_string(got_mc_type));
            CHECK(got_mt_plen == exp_mt_plen, "Meshtastic parser's payload length mismatch: " + std::to_string(got_mt_plen));
            CHECK(got_mc_plen == exp_mc_plen, "MeshCore decoder's payload length mismatch: " + std::to_string(got_mc_plen));

            // The sync word helpers agree with what identify() did with it.
            if (use_sw) {
                CHECK(meshy::protocol_for_sync_word(sw) == id.protocol(), "protocol_for_sync_word disagrees with identify");
                uint8_t back = 0;
                if (meshy::sync_word_for(id.protocol(), &back)) {
                    CHECK(back == sw, "sync_word_for does not give the sync word back");
                } else {
                    CHECK(id.protocol() == meshy::Protocol::Unknown, "sync_word_for failed for a known protocol");
                }
            }

            ok(tag); ++stats.passed;
        };
        run_one();
    }
}

// ---------- dispatcher -------------------------------------------------------

// Run the handler for one vector file, given its file name and parsed JSON.
// This is the only place that maps file names to handlers.
static void dispatchVectors(const std::string& name, const json& j, Stats& stats) {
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
    else if (name == "audit_findings.json")       runAuditFindings(j, stats);
    else if (name == "validation_findings.json")  runValidationFindings(j, stats);
    else if (name == "security_findings.json")    runSecurityFindings(j, stats);
    else if (name == "protocol_identification.json") runProtocolIdentification(j, stats);
    else {
        // No handler means the vectors in this file were never checked.
        // That is a failure, not something to skip past.
        std::printf("FAIL %s  reason=no handler wired for this vector file\n", name.c_str());
        ++stats.failed;
    }
}

#ifndef RUN_VECTORS_NO_MAIN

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
    dispatchVectors(path.filename().string(), j, stats);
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
    if (stats.passed == 0) {
        std::fprintf(stderr, "no vectors were run from %s\n", dir.string().c_str());
        return 2;
    }
    return (stats.failed == 0 && stats.skipped == 0) ? 0 : 1;
}

#endif // RUN_VECTORS_NO_MAIN
