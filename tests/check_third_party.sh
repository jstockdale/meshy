#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
#
# Third-party files in the tree are kept exactly as their project released
# them. This compares each one with the SHA-256 recorded for it in the
# README beside it, and fails on any difference, on a file that is listed
# and missing, and on a file that is present and not listed.
#
# Today that is two things: the Monocypher library, in src/monocypher/, and
# the Kestrel specification's vector packs, in tests/kestrel/vectors/.
#
# Usage: tests/check_third_party.sh [repository root]

set -u
ROOT="${1:-.}"
fail=0
ok()  { printf 'PASS %s\n' "$1"; }
bad() { fail=$((fail+1)); printf 'FAIL %s\n' "$1"; }

check_dir() {   # <directory> : README.md there has rows "| `file` | ... | `sha256` |"
    local dir="$ROOT/$1" readme="$ROOT/$1/README.md" listed=0
    if [[ ! -f "$readme" ]]; then bad "$1: no README.md with the recorded hashes"; return; fi
    while IFS='|' read -r _ file _ hash _; do
        file=$(tr -d ' `' <<<"$file"); hash=$(tr -d ' `' <<<"$hash")
        [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || continue
        listed=$((listed+1))
        if [[ ! -f "$dir/$file" ]]; then bad "$1/$file is listed and missing"; continue; fi
        actual=$(sha256sum "$dir/$file" | cut -d' ' -f1)
        if [[ "$actual" == "$hash" ]]; then ok "$1/$file is as released"
        else bad "$1/$file differs from the release (recorded $hash, found $actual)"; fi
    done < "$readme"
    if [[ $listed -eq 0 ]]; then bad "$1/README.md lists no file hashes"; fi
    for f in "$dir"/*; do
        name=$(basename "$f")
        [[ "$name" == README.md ]] && continue
        grep -qF "\`$name\`" "$readme" || bad "$1/$name is not listed in the README"
    done
}

check_dir src/monocypher
check_dir tests/kestrel/vectors

# The licence text must travel with the code and be named in the notices.
grep -q 'Redistribution and use in source and binary forms' "$ROOT/src/monocypher/LICENCE.md" \
    && ok "src/monocypher/LICENCE.md carries the BSD licence text" \
    || bad "src/monocypher/LICENCE.md does not carry the BSD licence text"
if [[ -f "$ROOT/THIRD_PARTY_NOTICES.md" ]] && grep -q 'Monocypher' "$ROOT/THIRD_PARTY_NOTICES.md" \
   && grep -q 'Redistribution and use in source and binary forms' "$ROOT/THIRD_PARTY_NOTICES.md"; then
    ok "THIRD_PARTY_NOTICES.md names Monocypher and reproduces its licence"
else
    bad "THIRD_PARTY_NOTICES.md does not name Monocypher with its licence text"
fi

# The vector packs are data, not code that ends up in a binary, so there is
# no licence text to ship with one; the notices must still say whose they
# are and under what terms.
if grep -q 'tests/kestrel/vectors' "$ROOT/THIRD_PARTY_NOTICES.md" \
   && grep -q 'Apache-2.0' "$ROOT/THIRD_PARTY_NOTICES.md"; then
    ok "THIRD_PARTY_NOTICES.md names the Kestrel vector packs and their licence"
else
    bad "THIRD_PARTY_NOTICES.md does not name the Kestrel vector packs with their licence"
fi

echo
if [[ $fail -eq 0 ]]; then echo "third-party code is as released"; else echo "$fail problem(s)"; fi
exit $(( fail > 0 ))
