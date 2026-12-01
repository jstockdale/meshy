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
    g.init();
    if (g.next() != 0x00C0FFEEu) return 1;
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

echo
echo "$pass passed, $fail failed"
exit $(( fail > 0 ))
