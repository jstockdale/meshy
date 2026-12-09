// SPDX-License-Identifier: BSD-3-Clause
//
// cross_backend.cpp – do the two crypto libraries behind the
// Meshtastic-compatible side give the same answers?
//
// The conformance vectors pin bytes, and both backends pass all of them.
// This goes wider than the vectors: one build of this file makes several
// hundred cases from a seeded generator and prints each with the answer its
// library gave; the other build reads them and must get the same answer for
// every one, refusals included. `make cross-backend` runs it in both
// directions.
//
//   cross_backend emit <seed> <count>     print cases and this build's answers
//   cross_backend check                   read cases on stdin and compare
//
// Each line is a kind and hex fields. The cases lean on the edges where two
// libraries are most likely to part: X25519 public keys with the top bit set,
// values at and above the field prime, points of small order; CCM and CTR at
// every length from nothing to a full frame; tags that are wrong.
//
// Build with the default (mbedtls) or with -DMESH_CRYPTO_USE_OPENSSL=1.

#include <meshy/meshy.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

#if MESH_CRYPTO_USE_OPENSSL
const char* const kBackend = "openssl";
#else
const char* const kBackend = "mbedtls";
#endif

using Bytes = std::vector<uint8_t>;

std::string hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    if (n == 0) return "-";
    std::string s;
    for (size_t i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}
std::string hex(const Bytes& b) { return hex(b.data(), b.size()); }

bool unhex(const std::string& s, Bytes& out) {
    out.clear();
    if (s == "-") return true;
    if (s.size() % 2 != 0) return false;
    for (size_t i = 0; i < s.size(); i += 2) {
        unsigned v = 0;
        for (int k = 0; k < 2; ++k) {
            char c = s[i + static_cast<size_t>(k)];
            unsigned nib = (c >= '0' && c <= '9') ? static_cast<unsigned>(c - '0')
                         : (c >= 'a' && c <= 'f') ? static_cast<unsigned>(c - 'a' + 10) : 16u;
            if (nib > 15) return false;
            v = (v << 4) | nib;
        }
        out.push_back(static_cast<uint8_t>(v));
    }
    return true;
}

// xorshift64*: inputs only, never keys anyone uses.
struct Gen {
    uint64_t s;
    explicit Gen(uint64_t seed) : s(seed * 0x9E3779B97F4A7C15ull + 0x1234567ull) { if (s == 0) s = 1; }
    uint64_t next() { s ^= s >> 12; s ^= s << 25; s ^= s >> 27; return s * 0x2545F4914F6CDD1Dull; }
    uint8_t  byte() { return static_cast<uint8_t>(next() >> 56); }
    size_t   upTo(size_t n) { return static_cast<size_t>(next() % (n + 1)); }
    Bytes    bytes(size_t n) { Bytes b(n); for (auto& x : b) x = byte(); return b; }
};

// ---- one answer per kind ---------------------------------------------------
//
// Each returns the fields this build computes, as hex, joined by spaces.
// "fail" stands for a refusal.

std::string doDh(const Bytes& priv, const Bytes& pub) {
    uint8_t shared[32];
    std::memset(shared, 0xA5, sizeof(shared));
    if (!meshX25519DH(priv.data(), pub.data(), shared)) {
        // A refusal must leave nothing behind.
        for (uint8_t b : shared) if (b != 0) return "fail-but-output-not-zeroed";
        return "fail";
    }
    return hex(shared, 32);
}

std::string doPub(const Bytes& priv) {
    uint8_t pub[32];
    if (!meshy_detail::x25519PublicFromPrivate(priv.data(), pub)) return "fail";
    return hex(pub, 32);
}

std::string doCcmEnc(const Bytes& key, const Bytes& nonce, const Bytes& pt) {
    Bytes ct(pt.size() + 1);
    uint8_t tag[MESH_PKI_TAG_SIZE];
    uint8_t n16[16];
    std::memcpy(n16, nonce.data(), 16);
    if (!meshCcmEncrypt(key.data(), n16, pt.empty() ? nullptr : pt.data(), pt.size(),
                        pt.empty() ? nullptr : ct.data(), tag, MESH_PKI_TAG_SIZE)) return "fail";
    return hex(ct.data(), pt.size()) + " " + hex(tag, MESH_PKI_TAG_SIZE);
}

std::string doCcmDec(const Bytes& key, const Bytes& nonce, const Bytes& ct, const Bytes& tag) {
    Bytes pt(ct.size() + 1, 0xA5);
    uint8_t n16[16];
    std::memcpy(n16, nonce.data(), 16);
    if (!meshCcmDecrypt(key.data(), n16, ct.empty() ? nullptr : ct.data(), ct.size(),
                        tag.data(), MESH_PKI_TAG_SIZE, ct.empty() ? nullptr : pt.data())) {
        // Nothing that failed authentication may be left in the output.
        for (size_t i = 0; i < ct.size(); ++i) if (pt[i] != 0 && pt[i] != 0xA5) return "fail-but-plaintext-left";
        return "fail";
    }
    return hex(pt.data(), ct.size());
}

std::string doCtr(const Bytes& key, uint32_t from, uint32_t id, const Bytes& data) {
    MeshCryptoKey k{};
    std::memcpy(k.bytes, key.data(), key.size());
    k.length = static_cast<int8_t>(key.size());
    Bytes out = data;
    if (!meshEncrypt(&k, from, id, out.empty() ? nullptr : out.data(), out.size())) return "fail";
    return hex(out);
}

std::string doSha(const Bytes& data) {
    uint8_t d[32];
    if (!meshSHA256(data.empty() ? nullptr : data.data(), data.size(), d)) return "fail";
    return hex(d, 32);
}

// A case line is "<kind> <inputs...>"; the answer is appended after " = ".
std::string answer(const std::string& kind, const std::vector<Bytes>& f, bool* known) {
    *known = true;
    if (kind == "dh"     && f.size() == 2 && f[0].size() == 32 && f[1].size() == 32) return doDh(f[0], f[1]);
    if (kind == "pub"    && f.size() == 1 && f[0].size() == 32) return doPub(f[0]);
    if (kind == "ccmenc" && f.size() == 3 && f[0].size() == 32 && f[1].size() == 16) return doCcmEnc(f[0], f[1], f[2]);
    if (kind == "ccmdec" && f.size() == 4 && f[0].size() == 32 && f[1].size() == 16 && f[3].size() == MESH_PKI_TAG_SIZE)
        return doCcmDec(f[0], f[1], f[2], f[3]);
    if (kind == "ctr"    && f.size() == 3 && (f[0].size() == 16 || f[0].size() == 32) && f[1].size() == 8) {
        return doCtr(f[0], meshReadU32LE(f[1].data()), meshReadU32LE(f[1].data() + 4), f[2]);
    }
    if (kind == "sha"    && f.size() == 1) return doSha(f[0]);
    *known = false;
    return "";
}

void emitCase(const std::string& kind, const std::vector<Bytes>& fields) {
    bool known = false;
    std::string a = answer(kind, fields, &known);
    std::string line = kind;
    for (const auto& b : fields) line += " " + hex(b);
    std::printf("%s = %s\n", line.c_str(), a.c_str());
}

// 2^255 - 19, little-endian, and the encodings near it.
Bytes fieldPrimePlus(int k) {
    Bytes p(32, 0xFF);
    p[0] = 0xED; p[31] = 0x7F;
    int carry = k;
    for (size_t i = 0; i < 32 && carry != 0; ++i) {
        int v = p[i] + carry;
        p[i] = static_cast<uint8_t>(v & 0xFF);
        carry = (v < 0) ? -1 : (v >> 8);
    }
    return p;
}

int emit(uint64_t seed, int count) {
    Gen g(seed);
    std::printf("# cross_backend cases from %s, seed %llu\n", kBackend, static_cast<unsigned long long>(seed));

    // X25519: the points worth a case of their own, each against a few keys.
    std::vector<Bytes> specials;
    specials.push_back(Bytes(32, 0x00));                       // 0: small order
    { Bytes b(32, 0x00); b[0] = 1; specials.push_back(b); }    // 1: small order
    { Bytes b(32, 0x00); b[0] = 9; specials.push_back(b); }    // the base point
    { Bytes b(32, 0x00); b[0] = 2; specials.push_back(b); }
    for (int k = -3; k <= 3; ++k) specials.push_back(fieldPrimePlus(k));   // p-3 .. p+3: p-1, p, p+1 are small order
    specials.push_back(Bytes(32, 0xFF));                       // 2^256 - 1
    { Bytes b(32, 0xFF); b[31] = 0x7F; specials.push_back(b); }
    {   // the two order-8 points of RFC 7748 section 6.1's discussion, and their top-bit twins
        static const uint8_t a[32] = { 0xe0,0xeb,0x7a,0x7c,0x3b,0x41,0xb8,0xae,0x16,0x56,0xe3,0xfa,0xf1,0x9f,0xc4,0x6a,
                                       0xda,0x09,0x8d,0xeb,0x9c,0x32,0xb1,0xfd,0x86,0x62,0x05,0x16,0x5f,0x49,0xb8,0x00 };
        static const uint8_t b[32] = { 0x5f,0x9c,0x95,0xbc,0xa3,0x50,0x8c,0x24,0xb1,0xd0,0xb1,0x55,0x9c,0x83,0xef,0x5b,
                                       0x04,0x44,0x5c,0xc4,0x58,0x1c,0x8e,0x86,0xd8,0x22,0x4e,0xdd,0xd0,0x9f,0x11,0x57 };
        Bytes pa(a, a + 32), pb(b, b + 32);
        specials.push_back(pa); specials.push_back(pb);
        pa[31] |= 0x80; pb[31] |= 0x80;
        specials.push_back(pa); specials.push_back(pb);
    }
    for (const Bytes& pub : specials) {
        for (int i = 0; i < 3; ++i) emitCase("dh", { g.bytes(32), pub });
    }
    // Private keys at the edges of the clamp.
    for (uint8_t fill : { uint8_t{0x00}, uint8_t{0xFF}, uint8_t{0x80}, uint8_t{0x07} }) {
        Bytes priv(32, fill);
        emitCase("pub", { priv });
        emitCase("dh", { priv, g.bytes(32) });
    }

    for (int i = 0; i < count; ++i) {
        // Agreement both ways round is the property a key exchange needs.
        Bytes a = g.bytes(32), b = g.bytes(32);
        emitCase("pub", { a });
        Bytes pub = g.bytes(32);
        if (i % 3 == 0) pub[31] |= 0x80;        // top bit set: RFC 7748 says to ignore it
        if (i % 3 == 1) pub[31] &= 0x7F;
        emitCase("dh", { a, pub });
        emitCase("dh", { b, pub });

        // CCM at every length a frame can carry, and a few past it.
        Bytes key = g.bytes(32), nonce = g.bytes(16);
        size_t len = (i < 260) ? static_cast<size_t>(i) : g.upTo(300);
        Bytes pt = g.bytes(len);
        emitCase("ccmenc", { key, nonce, pt });
        // A decrypt of bytes that were never encrypted: the tag is wrong
        // with all but negligible probability, and both must refuse.
        emitCase("ccmdec", { key, nonce, g.bytes(len), g.bytes(MESH_PKI_TAG_SIZE) });

        // CTR under both key sizes.
        Bytes ctr_key = g.bytes((i % 2 == 0) ? 16 : 32);
        emitCase("ctr", { ctr_key, g.bytes(8), g.bytes(len) });

        emitCase("sha", { g.bytes(len) });
    }
    return 0;
}

// Round trips need both halves made by one side and opened by the other:
// for every ccmenc line the checker also decrypts what the emitter produced.
int check() {
    std::string line;
    int cases = 0, bad = 0, round_trips = 0;
    while (std::getline(std::cin, line)) {
        if (line.empty() || line[0] == '#') continue;
        size_t eq = line.find(" = ");
        if (eq == std::string::npos) { std::fprintf(stderr, "malformed line: %s\n", line.c_str()); return 2; }
        std::istringstream in(line.substr(0, eq));
        std::string kind, tok, theirs = line.substr(eq + 3);
        in >> kind;
        std::vector<Bytes> fields;
        while (in >> tok) {
            Bytes b;
            if (!unhex(tok, b)) { std::fprintf(stderr, "bad hex in: %s\n", line.c_str()); return 2; }
            fields.push_back(b);
        }
        bool known = false;
        std::string ours = answer(kind, fields, &known);
        if (!known) { std::fprintf(stderr, "unknown case: %s\n", line.c_str()); return 2; }
        ++cases;
        if (ours != theirs) {
            ++bad;
            if (bad <= 10) {
                std::fprintf(stderr, "DISAGREE (%s here) on: %s\n  here:  %s\n  there: %s\n", kBackend,
                             line.substr(0, eq).c_str(), ours.c_str(), theirs.c_str());
            }
            continue;
        }
        if (kind == "ccmenc" && theirs != "fail") {
            // Open the other library's ciphertext with this one.
            std::istringstream ans(theirs);
            std::string ct_hex, tag_hex;
            ans >> ct_hex >> tag_hex;
            Bytes ct, tag;
            if (!unhex(ct_hex, ct) || !unhex(tag_hex, tag)) return 2;
            std::string pt = doCcmDec(fields[0], fields[1], ct, tag);
            ++round_trips;
            if (pt != hex(fields[2])) {
                ++bad;
                std::fprintf(stderr, "ROUND TRIP failed (%s opening the other's CCM), plaintext %zu bytes\n",
                             kBackend, fields[2].size());
            }
        }
    }
    std::printf("cross_backend: %s checked %d cases and %d round trips, %d disagreement(s)\n",
                kBackend, cases, round_trips, bad);
    if (cases == 0) return 2;
    return bad == 0 ? 0 : 1;
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 4 && std::string(argv[1]) == "emit") {
        return emit(std::stoull(argv[2]), std::stoi(argv[3]));
    }
    if (argc == 2 && std::string(argv[1]) == "check") return check();
    std::fprintf(stderr, "usage: cross_backend emit <seed> <count> | cross_backend check\n");
    return 2;
}
