#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Run every reproducer (run.sh) and turn the result into an exit status:
# 0 when every case is "ok", 1 when any case fails or does not build.
# `make meshcore-check` and CI use this; run.sh itself prints the detail.
#
#   tests/meshcore/reproducers/check.sh [build dir]
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
out=$("$HERE/run.sh" "$@")
status=$?
passed=$(printf '%s\n' "$out" | grep -c '^ok')
failed=$(printf '%s\n' "$out" | grep -c '^FAIL')
printf '%s\n' "$out" | grep '^FAIL'
echo "reproducers: $passed case(s) ok, $failed failed"
if [ "$status" -ne 0 ] || [ "$failed" -ne 0 ] || [ "$passed" -eq 0 ]; then
    exit 1
fi
exit 0
