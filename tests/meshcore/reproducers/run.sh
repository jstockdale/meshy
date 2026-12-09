#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Build every reproducer against the module with ASan + UBSan and run every
# case.  A reproducer "passes" when the defect it was written to show no
# longer shows: no abort, no sanitizer report, and (where it prints one) the
# fixed behaviour in its output.
#
#   tests/meshcore/reproducers/run.sh [build dir]
#
# Needs g++ (C++17) and OpenSSL 3 development files.  r07 is also built
# without sanitizers at -O0 and -O2, because it inspects the stack.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
MOD=$(cd "$HERE/../../.." && pwd)
OUT=${1:-/tmp/meshy-meshcore-repro}
mkdir -p "$OUT"
FLAGS="-std=c++17 -g -I$MOD/include -DMESHY_MESHCORE_CRYPTO_USE_OPENSSL"
SAN="-fsanitize=address,undefined -fno-sanitize-recover=undefined -O1"
bad=0
run_case() {                     # <binary> [case]
    local log="$OUT/$(basename "$1")${2:+.$2}.out"
    "$@" > "$log" 2>&1; local rc=$?
    if [ $rc -ge 128 ] || grep -q 'ERROR: AddressSanitizer\|runtime error' "$log"; then
        echo "FAIL  $(basename "$1") ${2:-} (exit $rc; see $log)"; bad=1
    else
        echo "ok    $(basename "$1") ${2:-} (exit $rc)"
    fi
}
for src in "$HERE"/r0*.cpp; do
    b=$(basename "$src" .cpp)
    # r07 reads its own dead stack on purpose, which ASan rightly reports;
    # it is built without sanitizers below.
    [ "$b" = r07_secret_on_stack ] && continue
    if ! g++ $FLAGS $SAN "$src" -lcrypto -o "$OUT/$b" 2> "$OUT/$b.build.log"; then
        echo "FAIL  $b does not build (see $OUT/$b.build.log)"; bad=1; continue
    fi
    cases=$(grep -o 'c == "[a-z_0-9]*"' "$src" | sed 's/c == "\(.*\)"/\1/')
    if [ -z "$cases" ]; then run_case "$OUT/$b"; else for c in $cases; do run_case "$OUT/$b" "$c"; done; fi
done
for o in O0 O2; do
    g++ $FLAGS -$o "$HERE/r07_secret_on_stack.cpp" -lcrypto -o "$OUT/r07_$o" && run_case "$OUT/r07_$o"
done
echo
echo "outputs are in $OUT; compare with $HERE/EXPECTED.txt"
exit $bad
