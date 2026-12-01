#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
#
# Keeps the numbers and lists in the docs honest:
#
#   * the vector count README.md and CLAUDE.md state is the count the runner
#     actually reports;
#   * VERSION and idf_component.yml agree;
#   * every example source is built by the Makefile and by CMake, and is
#     listed in examples/README.md;
#   * every deprecated symbol in the headers is covered in docs/MIGRATION.md.
#
# Usage: tests/check_docs.sh [runner] [vectors-dir]

set -u

RUNNER="${1:-tests/run_vectors}"
VECTORS="${2:-tests/test_vectors}"

fail=0
ok()  { printf 'PASS %s\n' "$1"; }
bad() { fail=$((fail+1)); printf 'FAIL %s\n' "$1"; }

if [[ ! -x "$RUNNER" ]]; then
    echo "runner not found: $RUNNER (run 'make' first)" >&2
    exit 2
fi

summary=$("$RUNNER" "$VECTORS" | tail -1)
count=$(sed -n 's/^\([0-9][0-9]*\) passed, 0 failed, 0 skipped$/\1/p' <<<"$summary")
if [[ -z "$count" ]]; then
    bad "runner summary is not a clean pass: '$summary'"
    echo; echo "1 problem"; exit 1
fi

grep -q "\*\*$count / $count conformance vectors pass\.\*\*" README.md \
    && ok "README.md status line says $count / $count" \
    || bad "README.md status line does not say '$count / $count conformance vectors pass.'"
grep -q "locked by $count test" README.md \
    && ok "README.md wire-compatibility paragraph says $count" \
    || bad "README.md does not say 'locked by $count test vectors'"
grep -q "# $count conformance vectors; expect \"$count passed, 0 failed, 0 skipped\"" CLAUDE.md \
    && ok "CLAUDE.md build section says $count" \
    || bad "CLAUDE.md does not say '# $count conformance vectors; expect \"$count passed, 0 failed, 0 skipped\"'"

v=$(tr -d '[:space:]' < VERSION)
grep -q "^version: \"$v\"" idf_component.yml \
    && ok "idf_component.yml version matches VERSION ($v)" \
    || bad "idf_component.yml version != VERSION ($v)"

for src in examples/*.cpp; do
    name=$(basename "$src" .cpp)
    grep -q "examples/build/$name" Makefile  || bad "Makefile does not build $name"
    grep -q "$name" CMakeLists.txt           || bad "CMakeLists.txt does not build $name"
    grep -q "$name.cpp" examples/README.md   || bad "examples/README.md does not list $name.cpp"
done
ok "examples are listed in Makefile, CMakeLists.txt and examples/README.md (failures above, if any)"

# Each MESHY_DEPRECATED(...) use is followed by the declaration it marks.
deprecated=$(grep -h -A4 '^MESHY_DEPRECATED(' include/meshy/*.h \
             | sed -n 's/^static inline [A-Za-z0-9_:<>]* \([A-Za-z0-9_]*\)(.*/\1/p' | sort -u)
if [[ -z "$deprecated" ]]; then
    ok "no deprecated symbols to document"
else
    for sym in $deprecated; do
        grep -q "$sym" docs/MIGRATION.md \
            && ok "docs/MIGRATION.md covers deprecated $sym" \
            || bad "docs/MIGRATION.md does not mention deprecated $sym"
    done
fi

echo
if [[ $fail -eq 0 ]]; then echo "docs are in sync"; else echo "$fail problem(s)"; fi
exit $(( fail > 0 ))
