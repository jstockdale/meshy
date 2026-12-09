#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
#
# Build and run meshy::kestrel across every supported crypto backend and
# sanitizer configuration: Monocypher (default, zero external deps), OpenSSL 3,
# ASan+UBSan (Monocypher & OpenSSL), NULL (fail-closed), and Clang when CLANGXX
# is set.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${1:-$ROOT/build-kestrel}"
mkdir -p "$OUT"

run_cfg() {
    local name="$1"
    shift
    local bdir="$OUT/$name"
    echo "== kestrel [$name]"
    cmake -S "$ROOT" -B "$bdir" \
        -DMESHY_BUILD_MESHCORE=OFF \
        -DMESHY_BUILD_TESTS=OFF \
        -DMESHY_BUILD_KESTREL=ON \
        -DMESHY_KESTREL_BUILD_TESTS=ON \
        -DMESHY_KESTREL_BUILD_EXAMPLES=ON \
        "$@" > "$OUT/$name.cfg" 2>&1 || { cat "$OUT/$name.cfg"; exit 1; }
    cmake --build "$bdir" > "$OUT/$name.log" 2>&1 || { cat "$OUT/$name.log"; exit 1; }
    ctest --test-dir "$bdir" --output-on-failure | tee "$OUT/$name.ctest"
}

WARN="-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wnon-virtual-dtor -Wold-style-cast -Wcast-align -Wunused -Woverloaded-virtual -Wdouble-promotion -Wformat=2 -Werror"
SAN="-fsanitize=address,undefined -fno-omit-frame-pointer"

run_cfg monocypher \
    -DMESHY_KESTREL_CRYPTO_BACKEND=MONOCYPHER \
    -DCMAKE_CXX_FLAGS="$WARN"

run_cfg null \
    -DMESHY_KESTREL_CRYPTO_BACKEND=NULL \
    -DCMAKE_CXX_FLAGS="$WARN"

UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
run_cfg asan-monocypher \
    -DMESHY_KESTREL_CRYPTO_BACKEND=MONOCYPHER \
    -DCMAKE_CXX_FLAGS="$WARN $SAN" \
    -DCMAKE_EXE_LINKER_FLAGS="$SAN"

if printf '#include <openssl/evp.h>\nint main(){return 0;}\n' | "${CXX:-g++}" -x c++ -fsyntax-only - 2>/dev/null; then
    run_cfg openssl \
        -DMESHY_KESTREL_CRYPTO_BACKEND=OPENSSL \
        -DCMAKE_CXX_FLAGS="$WARN"

    UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
    run_cfg asan-openssl \
        -DMESHY_KESTREL_CRYPTO_BACKEND=OPENSSL \
        -DCMAKE_CXX_FLAGS="$WARN $SAN" \
        -DCMAKE_EXE_LINKER_FLAGS="$SAN"
fi

if [[ -n "${CLANGXX:-}" ]] && command -v "$CLANGXX" >/dev/null 2>&1; then
    run_cfg clang-monocypher \
        -DCMAKE_CXX_COMPILER="$CLANGXX" \
        -DMESHY_KESTREL_CRYPTO_BACKEND=MONOCYPHER \
        -DCMAKE_CXX_FLAGS="$WARN"
    if printf '#include <openssl/evp.h>\nint main(){return 0;}\n' | "$CLANGXX" -x c++ -fsyntax-only - 2>/dev/null; then
        run_cfg clang-openssl \
            -DCMAKE_CXX_COMPILER="$CLANGXX" \
            -DMESHY_KESTREL_CRYPTO_BACKEND=OPENSSL \
            -DCMAKE_CXX_FLAGS="$WARN"
    fi
fi

echo "kestrel build-matrix: ALL PASSED"
