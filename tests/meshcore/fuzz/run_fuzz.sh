#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
#
# tests/meshcore/fuzz/run_fuzz.sh -- configure, build and run the mutation fuzzer
# (ASan + UBSan, OpenSSL backend) in one command:
#
#   tests/meshcore/fuzz/run_fuzz.sh [iterations] [rng_seed] [ecdh_every]
#
# Defaults: 5000000 iterations, RNG seed 1, ECDH on every 16th ANON_REQ.
# The build goes to $MESHY_MESHCORE_FUZZ_BUILD_DIR, default build/fuzz under the
# repository root.  Exit status is the fuzzer's: non-zero on a sanitizer
# error or any invariant violation.  A run is reproduced exactly by the
# same iteration count and seed.
set -eu

iterations=${1:-5000000}
rng_seed=${2:-1}
ecdh_every=${3:-16}

repo=$(cd "$(dirname "$0")/../../.." && pwd)
build=${MESHY_MESHCORE_FUZZ_BUILD_DIR:-"$repo/build/fuzz"}

if [ -f "$build/CMakeCache.txt" ] || ! command -v ninja >/dev/null 2>&1; then
    cmake -S "$repo" -B "$build" -DMESHY_BUILD_TESTS=OFF \
        -DMESHY_MESHCORE_CRYPTO_BACKEND=OPENSSL -DMESHY_MESHCORE_BUILD_FUZZ=ON
else
    cmake -S "$repo" -B "$build" -G Ninja -DMESHY_BUILD_TESTS=OFF \
        -DMESHY_MESHCORE_CRYPTO_BACKEND=OPENSSL -DMESHY_MESHCORE_BUILD_FUZZ=ON
fi
cmake --build "$build" --target fuzz_frames
exec "$build/tests/meshcore/fuzz/fuzz_frames" "$iterations" "$rng_seed" "$ecdh_every"
