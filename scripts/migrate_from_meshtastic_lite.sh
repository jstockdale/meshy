#!/usr/bin/env bash
# MESHY-MIGRATE-IGNORE
#
# migrate_from_meshtastic_lite.sh
#
# Rewrite a source tree that depends on the pre-release meshtastic-lite
# library so it builds against meshy (1.0.0 and later).
#
# Usage:
#   scripts/migrate_from_meshtastic_lite.sh [--dry-run] <path-to-your-project>
#
# Run with --dry-run first. It prints every file it would rewrite or
# rename, and every place it found an old name but left it alone.
#
# Source and docs (.h .hpp .hh .c .cpp .cc .cxx .ino .md .txt .json
# .cmake, Makefile, CMakeLists.txt) get the full rename, most specific
# rule first:
#
#   MESHTASTIC_LITE_          -> MESHY_          CMake options, include guards
#   meshtastic_lite_detail    -> meshy_detail    internal namespace
#   meshtastic::lite          -> meshy::meshy    CMake target
#   meshtastic-lite           -> meshy           package / directory name
#   meshtastic_lite           -> meshy           old CMake target name
#   meshtastic                -> meshy           include paths, everything else
#
# Build and config files (.sh .bash .zsh .ini .toml .yml .yaml .cfg .mk
# .conf, Dockerfile, Kconfig*) get only the first five rules. Those files
# often mention upstream Meshtastic on purpose (pip install meshtastic,
# a PlatformIO dependency, a CI step), so a bare "meshtastic" there is
# reported for you to review instead of rewritten.
#
# Never touched:
#   - "Meshtastic" capitalized: the protocol's name, used nominatively.
#   - Public API symbols (MeshSession, meshBuildPacket, MESH_SYNC_WORD):
#     unchanged in meshy.
#   - Other files types (.py, .js, ...): reported if they mention an old
#     name, never rewritten.
#   - .git/, build/, build-*/, cmake-build-*/, node_modules/, .venv/,
#     venv/, dist/, target/, out/, files over 4 MiB, binary files.
#   - Nested git repositories (submodules, vendored clones). If you
#     vendor meshtastic-lite itself, replace that copy with meshy rather
#     than rewriting it.
#   - Files containing the marker MESHY-MIGRATE-IGNORE anywhere.
#   - The directory you point the script at (only things inside it).
#
# Idempotent: a second run reports nothing to do.
#
# Works with bash 3.2 (macOS default) and GNU or BSD sed.
#
# Exit codes: 0 success, 1 usage error, 2 target doesn't exist.

set -euo pipefail

DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
    DRY_RUN=1
    shift
fi
if [[ $# -ne 1 ]]; then
    echo "usage: $0 [--dry-run] <path-to-your-project>" >&2
    exit 1
fi
TARGET="$1"
if [[ "$TARGET" != "/" ]]; then TARGET="${TARGET%/}"; fi
if [[ ! -d "$TARGET" ]]; then
    echo "error: $TARGET is not a directory" >&2
    exit 2
fi

SRC_RE='\.(h|hpp|hh|c|cpp|cc|cxx|ino|md|txt|json|cmake)$|(^|/)(Makefile|CMakeLists\.txt)$'
CFG_RE='\.(sh|bash|zsh|ini|toml|yml|yaml|cfg|mk|conf)$|(^|/)(Dockerfile|Kconfig[^/]*)$'
PRUNE_RE='(^|/)(\.git|build|build-[^/]*|cmake-build-[^/]*|node_modules|\.venv|venv|dist|target|out)(/|$)'
IGNORE_MARKER='MESHY-MIGRATE-IGNORE'

OLD_SPECIFIC='MESHTASTIC_LITE_|meshtastic(-lite|::lite|_lite)'
OLD_ANY='MESHTASTIC_LITE_|meshtastic'

# This script's own name contains "meshtastic_lite". References to it are
# correct as-is, so it's swapped for a placeholder before the rules run
# and restored after.
SCRIPT_NAME='migrate_from_meshtastic_lite'
HOLD='MESHY_MIGRATE_SCRIPT_NAME_HOLD'
PROTECT=( -e "s/$SCRIPT_NAME/$HOLD/g" )
RESTORE=( -e "s/$HOLD/$SCRIPT_NAME/g" )

SED_SPECIFIC=(
    "${PROTECT[@]}"
    -e 's/MESHTASTIC_LITE_/MESHY_/g'
    -e 's/meshtastic_lite_detail/meshy_detail/g'
    -e 's/meshtastic::lite/meshy::meshy/g'
    -e 's/meshtastic-lite/meshy/g'
    -e 's/meshtastic_lite/meshy/g'
    "${RESTORE[@]}"
)
SED_FULL=(
    "${PROTECT[@]}"
    -e 's/MESHTASTIC_LITE_/MESHY_/g'
    -e 's/meshtastic_lite_detail/meshy_detail/g'
    -e 's/meshtastic::lite/meshy::meshy/g'
    -e 's/meshtastic-lite/meshy/g'
    -e 's/meshtastic_lite/meshy/g'
    -e 's/meshtastic/meshy/g'
    "${RESTORE[@]}"
)

# --- nested git repositories (submodules, vendored clones) -----------------

NESTED=()
while IFS= read -r -d '' g; do
    d=$(dirname "$g")
    [[ "$d" == "$TARGET" ]] && continue
    NESTED+=("$d")
done < <(find "$TARGET" -name .git -prune -print0 2>/dev/null)

in_nested() {
    local f="$1" n
    for n in ${NESTED[@]+"${NESTED[@]}"}; do
        case "$f" in "$n"|"$n"/*) return 0 ;; esac
    done
    return 1
}

rel() { printf '%s' "${1#$TARGET/}"; }

pruned() {
    [[ "$(rel "$1")" =~ $PRUNE_RE ]]
}

# --- pass 1: file contents --------------------------------------------------

REWRITTEN=()     # "path (kind, N lines)"
REVIEW=()        # "path:line: text"
UNTOUCHED=()     # "path" (file type we don't rewrite)
MARKED=()        # "path"
n_lines=0

while IFS= read -r -d '' f; do
    pruned "$f" && continue
    in_nested "$f" && continue
    grep -Iq . "$f" 2>/dev/null || continue          # skip binary / empty

    if [[ "$f" =~ $SRC_RE ]]; then
        kind=source; rules=( "${SED_FULL[@]}" )
    elif [[ "$f" =~ $CFG_RE ]]; then
        kind=config; rules=( "${SED_SPECIFIC[@]}" )
    else
        # grep without -q: an early exit would SIGPIPE sed and, under
        # pipefail, turn a match into a failure.
        if sed "${PROTECT[@]}" "$f" | grep -E "$OLD_SPECIFIC" >/dev/null; then
            UNTOUCHED+=("$(rel "$f")")
        fi
        continue
    fi

    if grep -qF "$IGNORE_MARKER" "$f" 2>/dev/null; then
        if grep -qE "$OLD_ANY" "$f" 2>/dev/null; then MARKED+=("$(rel "$f")"); fi
        continue
    fi

    # Count lines the rules actually change (diff marks them with '>').
    hits=$(sed "${rules[@]}" "$f" | diff "$f" - | grep -c '^>' || true)
    if (( hits > 0 )); then
        n_lines=$(( n_lines + hits ))
        REWRITTEN+=("$(rel "$f") ($kind, $hits lines)")
        if (( ! DRY_RUN )); then
            # `-i.suffix` is the in-place form GNU and BSD sed both accept.
            sed -i.meshy-bak "${rules[@]}" "$f" && rm -f -- "$f.meshy-bak"
        fi
    fi

    # Old names our rules leave behind (simulated in dry-run) go to review.
    # References to this script are correct and not reported.
    while IFS= read -r hit; do
        REVIEW+=("$(rel "$f"):$hit")
    done < <(sed "${rules[@]}" "$f" | sed "${PROTECT[@]}" \
                 | grep -nE "$OLD_ANY" | sed "${RESTORE[@]}" | cut -c1-110 || true)
done < <(find "$TARGET" -type f -size -4M -print0)

# --- pass 2: file and directory names ---------------------------------------

RENAMES=()
while IFS= read -r -d '' p; do
    [[ "$p" == "$TARGET" ]] && continue
    pruned "$p" && continue
    in_nested "$p" && continue
    if [[ -f "$p" ]] && grep -qF "$IGNORE_MARKER" "$p" 2>/dev/null; then continue; fi
    base=$(basename "$p"); dir=$(dirname "$p")
    new="${base//meshtastic-lite/meshy}"
    new="${new//meshtastic_lite/meshy}"
    # Bare "meshtastic" in a name is renamed only where it can only mean the
    # library: source-type files, and the include/meshtastic directory.
    # Anything else (tools/pull_meshtastic_cli.py, ...) may be about upstream.
    if [[ -f "$p" && "$p" =~ $SRC_RE ]] || \
       [[ -d "$p" && "$base" == "meshtastic" && "$(basename "$dir")" == "include" ]]; then
        new="${new//meshtastic/meshy}"
    elif [[ "$new" == "$base" ]]; then
        REVIEW+=("$(rel "$p"): name kept (may refer to upstream)")
        continue
    fi
    [[ "$new" == "$base" ]] && continue
    if [[ -e "$dir/$new" ]]; then
        REVIEW+=("$(rel "$p"): not renamed, $(rel "$dir/$new") already exists")
        continue
    fi
    RENAMES+=("$(rel "$p") -> $new")
    if (( ! DRY_RUN )); then mv -- "$p" "$dir/$new"; fi
done < <(find "$TARGET" -depth -name '*meshtastic*' -print0)

# --- report -----------------------------------------------------------------

verb_c="rewrote";  verb_r="renamed"
if (( DRY_RUN )); then verb_c="would rewrite"; verb_r="would rename"; fi

list() {   # list <max> items...
    local max=$1; shift
    local i=0 x
    for x in "$@"; do
        if (( i < max )); then echo "    $x"; fi
        i=$(( i + 1 ))
    done
    if (( i > max )); then echo "    ... and $(( i - max )) more"; fi
}

echo "meshy migration: $TARGET$( (( DRY_RUN )) && echo '  (dry run, nothing changed)')"
echo
echo "$verb_c ${#REWRITTEN[@]} files, $n_lines lines"
(( ${#REWRITTEN[@]} )) && list 25 "${REWRITTEN[@]}"
echo
echo "$verb_r ${#RENAMES[@]} files/directories"
(( ${#RENAMES[@]} )) && list 25 "${RENAMES[@]}"

if (( ${#REVIEW[@]} )); then
    echo
    echo "left alone, review by hand (${#REVIEW[@]}):"
    echo "  lowercase 'meshtastic' in config files is kept in case it refers to"
    echo "  upstream (pip install meshtastic, a PlatformIO dep, ...). Change it"
    echo "  yourself if it meant meshtastic-lite."
    list 25 "${REVIEW[@]}"
fi
if (( ${#UNTOUCHED[@]} )); then
    echo
    echo "file types this script doesn't rewrite, but which mention meshtastic-lite:"
    list 25 "${UNTOUCHED[@]}"
fi
if (( ${#NESTED[@]} )); then
    echo
    echo "skipped nested git repositories (update vendored copies separately):"
    NESTED_REL=()
    for n in "${NESTED[@]}"; do NESTED_REL+=("$(rel "$n")"); done
    list 25 "${NESTED_REL[@]}"
fi
if (( ${#MARKED[@]} )); then
    echo
    echo "skipped files marked $IGNORE_MARKER:"
    list 25 "${MARKED[@]}"
fi

echo
if (( DRY_RUN )); then
    echo "Rerun without --dry-run to apply."
elif (( ${#REWRITTEN[@]} + ${#RENAMES[@]} )); then
    echo "Done. Review with: git -C \"$TARGET\" diff --stat"
else
    echo "Nothing to do."
fi
