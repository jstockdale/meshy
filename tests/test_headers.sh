#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
#
# Header hygiene checks for a header-only library. None of these are covered
# by building the conformance runner, which includes the umbrella header once
# from a single source file.
#
#   1. Every public header compiles on its own, with warnings as errors. A
#      header that only works when another one was included first is a bug
#      the umbrella include hides.
#   2. Every header can be included twice.
#   3. Two source files that both include <meshy/meshy.h> link into one
#      program. A non-inline definition in a header breaks this.
#   4. The deprecated API warns, the warning names its replacement, and
#      MESHY_NO_DEPRECATION_WARNINGS silences it.
#   5. MESH_RANDOM_U32_OVERRIDE replaces the library's random source for
#      packet ids and backoff delays.
#   6. The program has one DRBG, however many source files include meshy,
#      and the MESHY_RNG_LOCK / MESHY_RNG_UNLOCK hooks are called in
#      balanced, non-nested pairs around every use of it. [SEC-09]
#   7. If SHA-256 fails, key derivation fails; it does not hand back a key.
#      [SEC-04]
#   8. A build with no mbedtls crypto and no random override does not
#      compile; with an override, or with MESHY_ALLOW_WEAK_RANDOM, it does.
#      [SEC-05]
#   9. A frame tagged for one protocol cannot be handed to the other's
#      decoder, or made from a raw pointer by accident: each of those is a
#      compile error, and the right calls beside them compile and run.
#  10. With MESH_CRYPTO_USE_OPENSSL=1 every header compiles and a program
#      links against OpenSSL alone, with no mbedtls on the link line, and
#      two sessions exchange a PKI message. Asking for both libraries is a
#      compile error that says so. Skipped, with a line saying so, where
#      OpenSSL's development files are not installed.
#
# Usage: tests/test_headers.sh [include-dir]     (CXX and CXXSTD are honored)

set -u

INC="${1:-include}"
CXX="${CXX:-g++}"
STD="${CXXSTD:-c++17}"
WARN="-Wall -Wextra -Wpedantic -Werror"
LIBS="-lmbedtls -lmbedcrypto -lmbedx509"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

pass=0; fail=0
ok()  { pass=$((pass+1)); printf 'PASS %s\n' "$1"; }
bad() { fail=$((fail+1)); printf 'FAIL %s\n' "$1"; [[ -n "${2:-}" ]] && printf '%s\n' "$2" | head -15; }

# 1 and 2: each header alone, then twice.
for h in "$INC"/meshy/*.h; do
    name=$(basename "$h")
    printf '#include <meshy/%s>\nint main() { return 0; }\n' "$name" > "$work/alone.cpp"
    if out=$($CXX -std=$STD $WARN -fsyntax-only -I "$INC" "$work/alone.cpp" 2>&1); then
        ok "standalone include: $name"
    else
        bad "standalone include: $name" "$out"
    fi
    printf '#include <meshy/%s>\n#include <meshy/%s>\nint main() { return 0; }\n' "$name" "$name" > "$work/twice.cpp"
    if out=$($CXX -std=$STD $WARN -fsyntax-only -I "$INC" "$work/twice.cpp" 2>&1); then
        ok "double include: $name"
    else
        bad "double include: $name" "$out"
    fi
done

# 3: two translation units, one program.
cat > "$work/tu_a.cpp" <<'CPP'
#include <meshy/meshy.h>
size_t buildFromA(uint8_t* out) {
    MeshSession s;
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, 0x0000000Au);
    s.channels.addDefaultChannel();
    return s.buildTextTx(0, MESH_ADDR_BROADCAST, "from a", false, false, out);
}
CPP
cat > "$work/tu_b.cpp" <<'CPP'
#include <meshy/meshy.h>
size_t buildFromA(uint8_t* out);
int main() {
    uint8_t frame[MESH_MAX_PAYLOAD];
    size_t n = buildFromA(frame);
    MeshSession s;
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, 0x0000000Bu);
    s.channels.addDefaultChannel();
    MeshRxResult r{};
    return (n > 0 && s.processRx(frame, n, -60.0f, 9.0f, &r) && r.decrypted) ? 0 : 1;
}
CPP
if out=$($CXX -std=$STD $WARN -I "$INC" "$work/tu_a.cpp" "$work/tu_b.cpp" -o "$work/two_tu" $LIBS 2>&1); then
    if "$work/two_tu"; then ok "two translation units link and run"
    else bad "two translation units link and run" "program exited non-zero"; fi
else
    bad "two translation units link and run" "$out"
fi

# 4: deprecation behavior.
cat > "$work/dep.cpp" <<'CPP'
#include <meshy/meshy.h>
int main() {
    const uint8_t rx[MESH_HEADER_LEN] = { 0xff, 0xff, 0xff, 0xff, 1, 0, 0, 0, 2, 0, 0, 0, 0x63, 0, 0, 0 };
    uint8_t out[MESH_MAX_PAYLOAD];
    return meshBuildRelay(out, rx, sizeof(rx)) == sizeof(rx) ? 0 : 1;
}
CPP
out=$($CXX -std=$STD $WARN -Wno-error=deprecated-declarations -I "$INC" "$work/dep.cpp" -o "$work/dep" $LIBS 2>&1)
rc=$?
if [[ $rc -eq 0 ]] && grep -q 'deprecated' <<<"$out"; then
    ok "deprecated meshBuildRelay still compiles, with a warning"
else
    bad "deprecated meshBuildRelay still compiles, with a warning" "$out"
fi
if grep -q 'MeshSession::buildRelay' <<<"$out"; then
    ok "deprecation warning names the replacement"
else
    bad "deprecation warning names the replacement" "$out"
fi
if [[ -x "$work/dep" ]] && "$work/dep"; then
    ok "deprecated meshBuildRelay keeps its old behavior"
else
    bad "deprecated meshBuildRelay keeps its old behavior"
fi
if out=$($CXX -std=$STD $WARN -I "$INC" "$work/dep.cpp" -o "$work/dep_werror" $LIBS 2>&1); then
    bad "deprecated call is an error under -Werror" "compiled cleanly; the deprecation attribute is missing"
else
    ok "deprecated call is an error under -Werror"
fi
if out=$($CXX -std=$STD $WARN -DMESHY_NO_DEPRECATION_WARNINGS -I "$INC" "$work/dep.cpp" -o "$work/dep_quiet" $LIBS 2>&1); then
    ok "MESHY_NO_DEPRECATION_WARNINGS silences it"
else
    bad "MESHY_NO_DEPRECATION_WARNINGS silences it" "$out"
fi

# 5: the random-source override.
cat > "$work/rand.cpp" <<'CPP'
#include <cstdint>
static uint32_t fixedRandom() { return 0x00C0FFEEu; }
#define MESH_RANDOM_U32_OVERRIDE fixedRandom
#include <meshy/meshy.h>
int main() {
    MeshPacketIdGen g;
    if (!g.init()) return 4;
    // Five draws of 0x00C0FFEE: the permutation key is that word four times
    // over and the counter starts there. The two ids were worked out with an
    // independent AES (see the security vectors' generator).
    if (g.next() != 0xF84FE0A4u) return 1;
    if (g.next() != 0xD030FBFFu) return 5;
    // 0xC0FFEE % 256 = 238 slots into the 256-slot window at SNR 10, after the 16-slot CLIENT offset.
    uint32_t slot = meshSlotTimeMs(MODEM_LONG_FAST);
    if (meshRebroadcastDelayMs(MODEM_LONG_FAST, ROLE_CLIENT, 10.0f) != (16u + 238u) * slot) return 2;
    // Utilisation 100% gives the widest TX window, 2^8 slots.
    if (meshTxDelayMs(MODEM_LONG_FAST, 100.0f) != 238u * slot) return 3;
    return 0;
}
CPP
if out=$($CXX -std=$STD $WARN -I "$INC" "$work/rand.cpp" -o "$work/rand" $LIBS 2>&1); then
    "$work/rand"; rc=$?
    if [[ $rc -eq 0 ]]; then ok "MESH_RANDOM_U32_OVERRIDE drives packet ids and backoff"
    else bad "MESH_RANDOM_U32_OVERRIDE drives packet ids and backoff" "check $rc failed"; fi
else
    bad "MESH_RANDOM_U32_OVERRIDE drives packet ids and backoff" "$out"
fi

# 6: one DRBG for the program, and the lock hooks around it.
cat > "$work/rng_a.cpp" <<'CPP'
#include <cstdint>
extern int g_depth, g_max_depth, g_locks, g_unlocks;
static void rngLock()   { ++g_locks; if (++g_depth > g_max_depth) g_max_depth = g_depth; }
static void rngUnlock() { ++g_unlocks; --g_depth; }
#define MESHY_RNG_LOCK()   rngLock()
#define MESHY_RNG_UNLOCK() rngUnlock()
#include <meshy/meshy.h>
const void* rngFromA() { return &meshy_detail::pkiRngState(); }
bool useRngFromA() {
    uint8_t pub[32], priv[32], peer_pub[32], peer_priv[32], frame[MESH_MAX_PAYLOAD];
    if (!meshGenerateKeyPair(pub, priv) || !meshGenerateKeyPair(peer_pub, peer_priv)) return false;
    MeshSession s;
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, 0x0000000Au);
    if (!s.pki.load(pub, priv) || !s.node_keys.setKey(0x0000000Bu, peer_pub)) return false;
    if (s.buildTextDm(0x0000000Bu, "locked", false, frame) == 0) return false;
    return meshRebroadcastDelayMs(MODEM_LONG_FAST, ROLE_CLIENT, 0.0f) != UINT32_MAX;
}
CPP
cat > "$work/rng_b.cpp" <<'CPP'
#include <meshy/meshy.h>
int g_depth = 0, g_max_depth = 0, g_locks = 0, g_unlocks = 0;
const void* rngFromA();
bool useRngFromA();
int main() {
    if (&meshy_detail::pkiRngState() != rngFromA()) return 1;   // two DRBGs
    if (!useRngFromA()) return 2;
    if (g_locks == 0) return 3;                                 // hooks never called
    if (g_locks != g_unlocks || g_depth != 0) return 4;         // unbalanced
    if (g_max_depth != 1) return 5;                             // nested: needs a recursive mutex
    return 0;
}
CPP
if out=$($CXX -std=$STD $WARN -I "$INC" "$work/rng_a.cpp" "$work/rng_b.cpp" -o "$work/rng" $LIBS 2>&1); then
    "$work/rng"; rc=$?
    case $rc in
        0) ok "one DRBG across translation units"; ok "RNG lock hooks are balanced and never nested" ;;
        1) bad "one DRBG across translation units" "each translation unit has its own" ;;
        *) ok "one DRBG across translation units"; bad "RNG lock hooks are balanced and never nested" "check $rc failed" ;;
    esac
else
    bad "one DRBG across translation units" "$out"
fi

# 7: SHA-256 failing must fail the key derivation.
cat > "$work/sha.cpp" <<'CPP'
#include <mbedtls/version.h>
#include <mbedtls/sha256.h>
static int g_fail = 0;
static int shaOrFail(const unsigned char* in, size_t n, unsigned char* out, int is224) {
    if (g_fail) return -1;      // as a hardware SHA engine that cannot get a buffer would
#if MBEDTLS_VERSION_MAJOR < 3
    return mbedtls_sha256_ret(in, n, out, is224);
#else
    return mbedtls_sha256(in, n, out, is224);
#endif
}
#define mbedtls_sha256     shaOrFail
#define mbedtls_sha256_ret shaOrFail
#include <meshy/meshy.h>
#include <cstring>
static uint32_t fixedRand() { return 7; }
int main() {
    uint8_t a_pub[32], a_priv[32], b_pub[32], b_priv[32], good[32], key[32], zero[32] = { 0 };
    if (!meshGenerateKeyPair(a_pub, a_priv) || !meshGenerateKeyPair(b_pub, b_priv)) return 1;
    if (!meshDeriveSharedKey(a_priv, b_pub, good)) return 2;
    uint8_t enc[64], dec[64];
    const uint8_t msg[4] = { 1, 2, 3, 4 };
    size_t en = meshPkiEncrypt(a_priv, b_pub, 1, 2, msg, sizeof(msg), enc, fixedRand);
    if (en == 0) return 3;
    g_fail = 1;
    for (int i = 0; i < 3; ++i) {
        std::memset(key, 0xEE, sizeof(key));
        if (meshDeriveSharedKey(a_priv, b_pub, key)) return 4;          // reported success
        if (std::memcmp(key, zero, 32) != 0) return 5;                  // left something behind
    }
    if (meshSHA256(msg, sizeof(msg), key)) return 6;
    if (meshPkiEncrypt(a_priv, b_pub, 1, 3, msg, sizeof(msg), dec, fixedRand) != 0) return 7;   // encrypted under no key
    if (meshPkiDecrypt(b_priv, a_pub, 1, 2, enc, en, dec) != 0) return 8;
    g_fail = 0;
    if (meshPkiDecrypt(b_priv, a_pub, 1, 2, enc, en, dec) != sizeof(msg)) return 9;             // and it recovers
    return 0;
}
CPP
if out=$($CXX -std=$STD $WARN -I "$INC" "$work/sha.cpp" -o "$work/sha" $LIBS 2>&1); then
    "$work/sha"; rc=$?
    if [[ $rc -eq 0 ]]; then ok "a failing SHA-256 fails key derivation, PKI encrypt and PKI decrypt"
    else bad "a failing SHA-256 fails key derivation, PKI encrypt and PKI decrypt" "check $rc failed"; fi
else
    bad "a failing SHA-256 fails key derivation, PKI encrypt and PKI decrypt" "$out"
fi

# 8: builds without mbedtls crypto.
cat > "$work/nombed.cpp" <<'CPP'
#include <cstdint>
#ifdef TEST_WITH_OVERRIDE
static uint32_t myRandom() { static uint32_t x = 0x1234567u; x = x * 1664525u + 1013904223u; return x; }
#define MESH_RANDOM_U32_OVERRIDE myRandom
#endif
#include <meshy/meshy.h>
// The AES hook a build without mbedtls has to supply. Not AES; the test only
// needs the library to link and the id generator to run.
extern "C" void mesh_aes_block_encrypt(const uint8_t* key, int, const uint8_t in[16], uint8_t out[16]) {
    for (int i = 0; i < 16; ++i) out[i] = static_cast<uint8_t>(in[i] ^ key[i] ^ (i * 29));
}
int main() {
    MeshSession s;
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, 1);
    if (!s.txReady()) return 1;
    uint32_t a = s.id_gen.next(), b = s.id_gen.next();
    return (a != 0 && b != 0 && a != b) ? 0 : 2;
}
CPP
out=$($CXX -std=$STD $WARN -DMESH_CRYPTO_USE_MBEDTLS=0 -I "$INC" "$work/nombed.cpp" -o "$work/nombed_bare" $LIBS 2>&1)
rc=$?
if [[ $rc -ne 0 ]] && grep -q 'no random source for packet ids' <<<"$out"; then
    ok "no mbedtls and no random override does not compile, and says why"
else
    bad "no mbedtls and no random override does not compile, and says why" "exit $rc: $out"
fi
for flag in TEST_WITH_OVERRIDE MESHY_ALLOW_WEAK_RANDOM; do
    if out=$($CXX -std=$STD $WARN -DMESH_CRYPTO_USE_MBEDTLS=0 -D$flag -I "$INC" "$work/nombed.cpp" -o "$work/nombed_$flag" $LIBS 2>&1); then
        "$work/nombed_$flag"; rc=$?
        if [[ $rc -eq 0 ]]; then ok "no mbedtls with $flag builds and issues packet ids"
        else bad "no mbedtls with $flag builds and issues packet ids" "check $rc failed"; fi
    else
        bad "no mbedtls with $flag builds and issues packet ids" "$out"
    fi
done

# 9: the protocol tag is enforced by the compiler.
cat > "$work/tag_common.h" <<'CPP'
#include <meshy/protocols.h>
static const uint8_t kBytes[20] = { 0xff, 0xff, 0xff, 0xff, 1, 0, 0, 0, 2, 0, 0, 0, 0x63, 0x08, 0, 0, 1, 2, 3, 4 };
CPP
tag_case() {   # <label> <must: compile|fail> <body of main>
    local label=$1 must=$2 body=$3
    printf '#include "tag_common.h"\nint main() {\n    MeshSession session;\n    session.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, 1);\n    MeshRxResult rx{};\n    MeshRxPacket pkt{};\n    meshy::meshcore::Frame frame;\n    meshy::kestrel::Frame kframe;\n    meshy::MeshtasticBytes mt = meshy::MeshtasticBytes::assume(kBytes, sizeof(kBytes));\n    meshy::MeshCoreBytes mc = meshy::MeshCoreBytes::assume(kBytes, sizeof(kBytes));\n    meshy::KestrelBytes ks = meshy::KestrelBytes::assume(kBytes, sizeof(kBytes));\n    (void)session; (void)rx; (void)pkt; (void)frame; (void)kframe; (void)mt; (void)mc; (void)ks;\n    %s\n    return 0;\n}\n' "$body" > "$work/tag.cpp"
    if out=$($CXX -std=$STD $WARN -I "$INC" -I "$work" "$work/tag.cpp" -o "$work/tag" $LIBS 2>&1); then
        if [[ $must == compile ]]; then
            if "$work/tag"; then ok "$label"; else bad "$label" "compiled but exited non-zero"; fi
        else
            bad "$label" "this must not compile, and it did"
        fi
    else
        if [[ $must != fail ]]; then
            bad "$label" "$out"
        elif grep -qE 'no matching|no viable|cannot convert|could not convert|conversion|private' <<<"$out"; then
            ok "$label"      # refused for its type, which is the point
        else
            bad "$label" "did not compile, but not because of the tag: $out"
        fi
    fi
}
tag_case "Meshtastic frame reaches the Meshtastic session and parser" compile \
    'bool a = session.processRx(mt, -60.0f, 5.0f, &rx); bool b = meshParsePacket(mt, &pkt); bool c = meshy::meshtastic::parse(mt, &pkt); if (!(a && b && c)) { return 1; }'
tag_case "MeshCore frame reaches the MeshCore decoder" compile \
    'meshy::meshcore::decode_frame(mc, frame);'
# The untagged decoder has always been callable with a braced pointer and
# length. The tagged overload beside it must not make that call ambiguous.
tag_case "a braced {pointer, length} still means the untagged MeshCore decoder" compile \
    'if (meshy::meshcore::decode_frame({kBytes, sizeof(kBytes)}, frame) != meshy::meshcore::decode_frame(meshy::meshcore::const_byte_span{kBytes, sizeof(kBytes)}, frame)) { return 1; }'
tag_case "a braced {pointer, length} is not a tagged frame" fail \
    'meshy::MeshCoreBytes braced = {kBytes, sizeof(kBytes)}; (void)braced;'
tag_case "MeshCore frame into MeshSession::processRx does not compile" fail \
    'session.processRx(mc, -60.0f, 5.0f, &rx);'
tag_case "MeshCore frame into meshParsePacket does not compile" fail \
    'meshParsePacket(mc, &pkt);'
tag_case "MeshCore frame into meshy::meshtastic::process_rx does not compile" fail \
    'meshy::meshtastic::process_rx(session, mc, -60.0f, 5.0f, &rx);'
tag_case "MeshCore frame into MeshSession::buildRelay does not compile" fail \
    'uint8_t out[255]; session.buildRelay(out, mc);'
tag_case "Meshtastic frame into meshcore::decode_frame does not compile" fail \
    'meshy::meshcore::decode_frame(mt, frame);'
tag_case "one tag does not convert to the other" fail \
    'meshy::MeshCoreBytes other = mt; (void)other;'
tag_case "a tag is not made from a raw pointer implicitly" fail \
    'meshy::MeshtasticBytes implicit = kBytes; (void)implicit;'
tag_case "a tag is not made from a pointer and a length without saying assume" fail \
    'meshy::MeshCoreBytes direct(kBytes, sizeof(kBytes)); (void)direct;'
tag_case "a tag does not decay to a raw pointer" fail \
    'const uint8_t* raw = mc; (void)raw;'
tag_case "Kestrel frame reaches the Kestrel decoder" compile \
    'meshy::kestrel::decode_frame(ks, kframe);'
tag_case "Kestrel frame into MeshSession::processRx does not compile" fail \
    'session.processRx(ks, -60.0f, 5.0f, &rx);'
tag_case "Kestrel frame into meshcore::decode_frame does not compile" fail \
    'meshy::meshcore::decode_frame(ks, frame);'
tag_case "Meshtastic frame into kestrel::decode_frame does not compile" fail \
    'meshy::kestrel::decode_frame(mt, kframe);'
tag_case "MeshCore frame into kestrel::decode_frame does not compile" fail \
    'meshy::kestrel::decode_frame(mc, kframe);'

# 10: OpenSSL as the crypto library.
if printf '#include <openssl/evp.h>\nint main(){return 0;}\n' | $CXX -x c++ -fsyntax-only - 2>/dev/null; then
    OSSL="-DMESH_CRYPTO_USE_OPENSSL=1"
    for h in "$INC"/meshy/meshy*.h; do
        name=$(basename "$h")
        # The mbedtls shim is not part of an OpenSSL build and needs mbedtls's
        # own headers, which such a machine may not have.
        [[ $name == meshy_internal_mbedtls_compat.h ]] && continue
        printf '#include <meshy/%s>\nint main() { return 0; }\n' "$name" > "$work/ossl_alone.cpp"
        if out=$($CXX -std=$STD $WARN $OSSL -I "$INC" "$work/ossl_alone.cpp" -o "$work/ossl_alone" -lcrypto 2>&1); then
            ok "with OpenSSL, $name compiles on its own"
        else
            bad "with OpenSSL, $name compiles on its own" "$out"
        fi
    done
    cat > "$work/ossl_pki.cpp" <<'CPP'
#include <meshy/meshy.h>
#include <cstring>
int main() {
    MeshSession a, b;
    a.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, 0x0000A11C);
    b.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, 0x00000B0B);
    a.channels.addDefaultChannel();
    b.channels.addDefaultChannel();
    if (!a.txReady() || !b.txReady()) return 1;
    if (!a.pki.generate() || !b.pki.generate()) return 2;
    if (std::memcmp(a.pki.public_key, b.pki.public_key, 32) == 0) return 3;   // two draws, two keys
    if (a.node_keys.pinKey(0x00000B0B, b.pki.public_key) == MESH_KEY_PIN_CONFLICT) return 4;
    if (b.node_keys.pinKey(0x0000A11C, a.pki.public_key) == MESH_KEY_PIN_CONFLICT) return 4;
    uint8_t frame[MESH_MAX_PAYLOAD];
    size_t n = a.buildTextDm(0x00000B0B, "over openssl", /*want_ack=*/false, frame);
    if (n == 0) return 5;
    MeshRxResult rx{};
    if (!b.processRx(frame, n, -60.0f, 5.0f, &rx)) return 6;
    if (!rx.decrypted || !rx.is_pki) return 7;
    if (rx.data.payload_len != 12 || std::memcmp(rx.data.payload, "over openssl", 12) != 0) return 8;
    // One flipped bit of the authentication tag and it is refused.
    frame[n - 9] ^= 0x01;
    MeshSession c;
    c.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, 0x00000B0B);
    c.channels.addDefaultChannel();
    if (!c.pki.load(b.pki.public_key, b.pki.private_key)) return 9;
    c.node_keys.pinKey(0x0000A11C, a.pki.public_key);
    MeshRxResult rx2{};
    c.processRx(frame, n, -60.0f, 5.0f, &rx2);
    return rx2.decrypted ? 10 : 0;
}
CPP
    if out=$($CXX -std=$STD $WARN $OSSL -I "$INC" "$work/ossl_pki.cpp" -o "$work/ossl_pki" -lcrypto 2>&1); then
        "$work/ossl_pki"; rc=$?
        if [[ $rc -eq 0 ]]; then ok "with OpenSSL alone on the link line, two sessions exchange a PKI message"
        else bad "with OpenSSL alone on the link line, two sessions exchange a PKI message" "check $rc failed"; fi
        if ldd "$work/ossl_pki" 2>/dev/null | grep -q mbed; then
            bad "the OpenSSL build does not link mbedtls" "$(ldd "$work/ossl_pki" | grep mbed)"
        else
            ok "the OpenSSL build does not link mbedtls"
        fi
    else
        bad "with OpenSSL alone on the link line, two sessions exchange a PKI message" "$out"
    fi
    out=$($CXX -std=$STD $WARN -DMESH_CRYPTO_USE_OPENSSL=1 -DMESH_CRYPTO_USE_MBEDTLS=1 -I "$INC" "$work/ossl_pki.cpp" -o "$work/ossl_both" -lcrypto $LIBS 2>&1)
    rc=$?
    if [[ $rc -ne 0 ]] && grep -q 'Choose one crypto library' <<<"$out"; then
        ok "asking for mbedtls and OpenSSL together does not compile, and says why"
    else
        bad "asking for mbedtls and OpenSSL together does not compile, and says why" "exit $rc: $out"
    fi
else
    echo "SKIP the OpenSSL checks: OpenSSL development files not found"
fi

echo
echo "$pass passed, $fail failed"
exit $(( fail > 0 ))
