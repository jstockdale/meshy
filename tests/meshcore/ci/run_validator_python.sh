#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
#
# tests/meshcore/ci/run_validator_python.sh
#
# Standalone invocation of the synthetic-vector validator.  Mirrors the
# CTest entry `py_synthetic_vectors`.  PYTHONPATH is set so the
# validator can `import meshcore_synth` from tests/meshcore/vectors/.
#
# Exits 0 on 0 failures, non-zero otherwise.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PYTHONPATH="${ROOT}/vectors${PYTHONPATH:+:${PYTHONPATH}}"
exec python3 \
    "${ROOT}/vectors/validate_synthetic_vectors.py" \
    "${ROOT}/vectors/meshcore_lite_synthetic_vectors.json"
