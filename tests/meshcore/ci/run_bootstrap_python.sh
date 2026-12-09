#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
#
# tests/meshcore/ci/run_bootstrap_python.sh
#
# Standalone invocation of the bootstrap-vector verifier.  Mirrors the
# CTest entry `py_bootstrap_vectors`; run this directly when iterating
# on the verifier or when CTest isn't available.
#
# Exits 0 on 0 failures, non-zero otherwise.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec python3 \
    "${ROOT}/vectors/verify_bootstrap_vectors.py" \
    "${ROOT}/vectors/meshcore_lite_bootstrap_vectors.json"
