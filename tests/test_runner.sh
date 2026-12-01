#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
#
# Checks on the conformance runner itself: the ways it must refuse to report
# success. Each of these was once a silent pass.
#
# Usage: tests/test_runner.sh [runner] [vectors-dir]

set -u

RUNNER="${1:-tests/run_vectors}"
VECTORS="${2:-tests/test_vectors}"

if [[ ! -x "$RUNNER" ]]; then
    echo "runner not found: $RUNNER (run 'make' first)" >&2
    exit 2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

pass=0; fail=0
# expect <want: pass|fail> <label> <dir> [grep-pattern expected in output]
expect() {
    local want=$1 label=$2 dir=$3 pattern=${4:-}
    local out rc
    out=$("$RUNNER" "$dir" 2>&1); rc=$?
    local good=1
    if [[ $want == pass && $rc -ne 0 ]]; then good=0; fi
    if [[ $want == fail && $rc -eq 0 ]]; then good=0; fi
    if [[ -n $pattern ]] && ! grep -q -- "$pattern" <<<"$out"; then good=0; fi
    if [[ $good -eq 1 ]]; then
        pass=$((pass+1)); printf 'PASS %s\n' "$label"
    else
        fail=$((fail+1)); printf 'FAIL %s (exit %d)\n' "$label" "$rc"
        printf '%s\n' "$out" | grep -v '^OK ' | head -8
    fi
}

# The untouched suite passes, with nothing skipped.
expect pass "full suite passes" "$VECTORS" ", 0 failed, 0 skipped"

# A changed expected value fails, and the failure names the vector.
mkdir "$work/tamper"
sed 's/"altitude": 42/"altitude": 21/' "$VECTORS/protobuf_position.json" > "$work/tamper/protobuf_position.json"
if cmp -s "$VECTORS/protobuf_position.json" "$work/tamper/protobuf_position.json"; then
    fail=$((fail+1)); echo 'FAIL tamper setup: the sed pattern no longer matches protobuf_position.json'
else
    expect fail "a tampered expected value fails" "$work/tamper" "FAIL protobuf_position:san_francisco_pos"
fi

# A vector file nobody wired a handler for fails instead of being skipped.
mkdir "$work/unhandled"
cp "$VECTORS/djb2.json" "$work/unhandled/not_a_known_file.json"
expect fail "a vector file with no handler fails" "$work/unhandled" "no handler wired"

# A directory with no vectors is not a pass.
mkdir "$work/empty"
expect fail "an empty vector directory fails" "$work/empty"

# A missing directory is not a pass.
expect fail "a missing vector directory fails" "$work/does-not-exist"

# Malformed JSON fails.
mkdir "$work/badjson"
printf '{ "vectors": [ ' > "$work/badjson/djb2.json"
expect fail "malformed JSON fails" "$work/badjson" "json parse"

# A required field that is missing fails (v.at, not v.contains).
mkdir "$work/missing"
sed 's/"expected_djb2"/"expected_djb2_renamed"/' "$VECTORS/djb2.json" > "$work/missing/djb2.json"
expect fail "a missing required field fails" "$work/missing"

# An unknown vector kind fails.
mkdir "$work/kind"
sed '0,/"kind": "multihop_ack"/s//"kind": "no_such_kind"/' "$VECTORS/audit_findings.json" > "$work/kind/audit_findings.json"
expect fail "an unknown vector kind fails" "$work/kind" "unknown vector kind"

# An enum string the runner does not know fails instead of defaulting.
mkdir "$work/enum"
sed '0,/"ROLE_CLIENT"/s//"ROLE_CLIENTT"/' "$VECTORS/rebroadcast.json" > "$work/enum/rebroadcast.json"
expect fail "an unknown role string fails" "$work/enum" "unknown role string"
mkdir "$work/enum2"
sed '0,/"MODEM_LONG_FAST"/s//"MODEM_LONG_FASTT"/' "$VECTORS/airtime.json" > "$work/enum2/airtime.json"
expect fail "an unknown preset string fails" "$work/enum2" "unknown preset string"

echo
echo "$pass passed, $fail failed"
exit $(( fail > 0 ))
