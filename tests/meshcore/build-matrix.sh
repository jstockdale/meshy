#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Configure, build and test the MeshCore side in every supported
# configuration and print one line per build and per test run.  This is the
# gate every change to it must pass (docs/meshcore/CONTRIBUTING.md, "Test
# discipline"); `make meshcore-check` runs it.
#
#   tests/meshcore/build-matrix.sh <build root> [extra cmake args...]
#
# Configurations:
#   ossl   OpenSSL backend                      (always)
#   asan   OpenSSL + AddressSanitizer + UBSan   (always)
#   null   no-crypto backend                    (always; extra args are NOT passed)
#   clang  OpenSSL, built with $CLANGXX         (when CLANGXX is set, e.g. clang++)
#   mbed   mbedTLS backend                      (when MBEDTLS_DIR is set to an mbedTLS 3.x
#                                                install prefix, /usr for the system one;
#                                                its lib/ is added to LD_LIBRARY_PATH for
#                                                the test run)
#
# The Meshtastic-side conformance runner is left out of these builds
# (-DMESHY_BUILD_TESTS=OFF); `make test` runs it. So is the Kestrel side
# (-DMESHY_BUILD_KESTREL=OFF), which has a matrix of its own in
# tests/kestrel: the counts here are this side's alone.
#
# Extra cmake args worth knowing:
#   -DMESHY_MESHCORE_BUILD_TOOLS=ON   mc-inspect + the tools_selftest ctest
#                                     (needs MESHY_MESHCORE_SDR_RFCENSUS in the environment)
#   -DMESHY_MESHCORE_BUILD_FUZZ=ON    fuzz_frames + the fuzz_smoke ctest
#
# Expected ("0 tests failed out of N") is in docs/meshcore/STATUS.md, and
# "warnings=0 errors=0" on every build line.  A py_* test reported as
# "Disabled" means the Python packages cryptography / pynacl are missing.
set -u
SRC=$(cd "$(dirname "$0")/../.." && pwd)
B=${1:?usage: build-matrix.sh <build root> [extra cmake args...]}
shift 1
mkdir -p "$B"
GEN=()
command -v ninja >/dev/null 2>&1 && GEN=(-G Ninja)
configs=(ossl asan null)
[ -n "${CLANGXX:-}" ] && configs+=(clang)
[ -n "${MBEDTLS_DIR:-}" ] && configs+=(mbed)

cfg() {   # <name> <cmake args...>
    local name=$1; shift
    if ! cmake -S "$SRC" -B "$B/$name" "${GEN[@]}" -DMESHY_BUILD_TESTS=OFF -DMESHY_BUILD_MESHCORE=ON -DMESHY_BUILD_KESTREL=OFF "$@" > "$B/$name.cfg" 2>&1; then
        echo "configure $name FAILED (see $B/$name.cfg)"; tail -15 "$B/$name.cfg"
    fi
}
for c in "${configs[@]}"; do
    case $c in
        ossl)  cfg ossl  -DMESHY_MESHCORE_CRYPTO_BACKEND=OPENSSL "$@" ;;
        asan)  cfg asan  -DMESHY_MESHCORE_CRYPTO_BACKEND=OPENSSL \
                         "-DCMAKE_CXX_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -g" "$@" ;;
        null)  cfg null  -DMESHY_MESHCORE_CRYPTO_BACKEND=NULL ;;
        clang) # The fuzz target links the compiler's own sanitizer runtime, which a
               # clang install often lacks (package libclang-rt-*-dev).  The asan
               # configuration already covers the fuzzer, so leave it out here.
               clang_args=()
               for a in "$@"; do [ "$a" = "-DMESHY_MESHCORE_BUILD_FUZZ=ON" ] || clang_args+=("$a"); done
               cfg clang -DMESHY_MESHCORE_CRYPTO_BACKEND=OPENSSL "-DCMAKE_CXX_COMPILER=$CLANGXX" \
                         -DMESHY_MESHCORE_BUILD_FUZZ=OFF "${clang_args[@]}" ;;
        mbed)  cfg mbed  -DMESHY_MESHCORE_CRYPTO_BACKEND=MBEDTLS "-DMBEDTLS_DIR=$MBEDTLS_DIR" "$@" ;;
    esac
done
status=0
for c in "${configs[@]}"; do
    cmake --build "$B/$c" > "$B/$c.log" 2>&1; rc=$?
    w=$(grep -c 'warning:' "$B/$c.log"); e=$(grep -c 'error' "$B/$c.log")
    echo "build $c rc=$rc warnings=$w errors=$e"
    if [ $rc -ne 0 ] || [ "$w" -ne 0 ]; then status=1; grep -m5 -B2 -A6 'error\|warning:' "$B/$c.log"; fi
done
for c in "${configs[@]}"; do
    LD_LIBRARY_PATH="${MBEDTLS_DIR:+$MBEDTLS_DIR/lib:}${LD_LIBRARY_PATH:-}" \
        ctest --test-dir "$B/$c" --output-on-failure > "$B/$c.ctest" 2>&1 || status=1
    echo "ctest $c: $(grep -E 'tests passed|tests failed' "$B/$c.ctest")" \
         "| skipped: $(grep -c '\*\*\*Skipped' "$B/$c.ctest")" \
         "| disabled or not run: $(grep -c 'Not Run\|Disabled' "$B/$c.ctest")"
done
echo "logs: $B/<config>.cfg .log .ctest"
exit $status
