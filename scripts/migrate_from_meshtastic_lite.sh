#!/usr/bin/env bash
# MESHY-MIGRATE-IGNORE
#
# migrate_from_meshtastic_lite.sh
#
# Rewrite a source tree that depends on the pre-release meshtastic-lite
# library to the renamed meshy library (1.0.0 and later).
#
# Usage:
#   scripts/migrate_from_meshtastic_lite.sh [--dry-run] <path-to-source-tree>
#
# What it does (in order):
#
#   1.  s/meshtastic_lite_detail/meshy_detail/g      (namespace fixup)
#   2.  s/meshtastic::lite/meshy::meshy/g            (CMake target alias)
#   3.  s/meshtastic-lite/meshy/g                    (package / dir name)
#   4.  s/meshtastic/meshy/g                         (everything else)
#
# What it does NOT touch:
#
#   * The string "Meshtastic" (capitalized) — it's the trademark name of
#     the upstream protocol, and references to it are nominative use.
#     If your comments say "Meshtastic protocol" they stay that way.
#
#   * Public API symbols (MeshSession, meshBuildPacket, MESH_SYNC_WORD,
#     MeshRxResult, etc.) — the "Mesh" prefix stays. "Mesh" alone is a
#     generic networking term, not the trademark.
#
# File types rewritten: .h .hpp .c .cpp .cc .cxx .md .txt .json .cmake
# plus Makefile, CMakeLists.txt. Add more by editing EXTENSIONS below.
#
# Skips: .git/, build/, build-*/, cmake-build-*/, node_modules/, .venv/,
# dist/, target/, out/, any file larger than 4 MiB (probably generated).
#
# Idempotent: safe to run twice. Running on an already-migrated tree is
# a no-op.
#
# Exit codes: 0 on success, 1 on bad usage, 2 if the target path doesn't
# exist.

set -euo pipefail

DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
    DRY_RUN=1
    shift
fi

if [[ $# -ne 1 ]]; then
    echo "usage: $0 [--dry-run] <path-to-source-tree>" >&2
    exit 1
fi

TARGET="$1"
if [[ ! -e "$TARGET" ]]; then
    echo "error: $TARGET does not exist" >&2
    exit 2
fi

echo "meshy migration tool — rewriting $TARGET"
if (( DRY_RUN )); then
    echo "(dry run: no files will be modified)"
fi
echo

# File extensions we touch (no leading dot, newline-separated for grep -E)
# Add more extensions here if your tree has files the script skipped.
TOUCH_RE='\.(h|hpp|hh|c|cpp|cc|cxx|md|txt|json|cmake)$|/Makefile$|/CMakeLists\.txt$'

# Directories we skip
PRUNE_RE='(^|/)(\.git|build|build-[^/]*|cmake-build-[^/]*|node_modules|\.venv|venv|dist|target|out)(/|$)'

# Opt-out marker: any file containing this string anywhere in its content
# is skipped — useful for CHANGELOGs, migration docs, and the script itself
# where references to "meshtastic-lite" are intentional history.
IGNORE_MARKER='MESHY-MIGRATE-IGNORE'

# Collect candidate files (NUL-delimited for safety against funny filenames)
list_candidates() {
    find "$TARGET" -type f -size -4M -print0 \
        | while IFS= read -r -d '' f; do
            # Strip the leading TARGET so prune matches work relative to the tree
            rel="${f#$TARGET/}"
            if [[ "$rel" =~ $PRUNE_RE ]]; then continue; fi
            if [[ ! "$f" =~ $TOUCH_RE ]]; then continue; fi
            if grep -qF "$IGNORE_MARKER" "$f" 2>/dev/null; then continue; fi
            printf '%s\0' "$f"
          done
}

# ---------------------------------------------------------------------------
# Pass 1 — content rewrite
# ---------------------------------------------------------------------------

MATCH_COUNT=0
FILE_COUNT=0
FILES_WITH_CHANGES=()

while IFS= read -r -d '' file; do
    if grep -qE '(meshtastic_lite_detail|meshtastic::lite|meshtastic-lite|meshtastic)' "$file" 2>/dev/null; then
        hits=$(grep -cE '(meshtastic_lite_detail|meshtastic::lite|meshtastic-lite|meshtastic)' "$file")
        FILES_WITH_CHANGES+=("$file")
        MATCH_COUNT=$(( MATCH_COUNT + hits ))
        FILE_COUNT=$(( FILE_COUNT + 1 ))

        if (( ! DRY_RUN )); then
            # Order matters: most-specific first so the generic s///
            # doesn't clobber the specific cases.
            sed -i \
                -e 's/meshtastic_lite_detail/meshy_detail/g' \
                -e 's/meshtastic::lite/meshy::meshy/g' \
                -e 's/meshtastic-lite/meshy/g' \
                -e 's/meshtastic/meshy/g' \
                "$file"
        fi
    fi
done < <(list_candidates)

echo "content rewrite: $MATCH_COUNT occurrences across $FILE_COUNT files"
if (( FILE_COUNT > 0 && FILE_COUNT <= 20 )); then
    for f in "${FILES_WITH_CHANGES[@]}"; do
        echo "    $f"
    done
elif (( FILE_COUNT > 20 )); then
    for f in "${FILES_WITH_CHANGES[@]:0:10}"; do
        echo "    $f"
    done
    echo "    ... and $(( FILE_COUNT - 10 )) more"
fi
echo

# ---------------------------------------------------------------------------
# Pass 2 — path rewrite (files and directories)
# ---------------------------------------------------------------------------
#
# Depth-first so we rename leaves before their parents and don't move the
# ground out from under ourselves.

PATH_RENAMES=0
while IFS= read -r -d '' path; do
    base=$(basename "$path")
    dir=$(dirname "$path")

    # Skip anything with the ignore marker inside it (files only; dirs can't carry one)
    if [[ -f "$path" ]] && grep -qF "$IGNORE_MARKER" "$path" 2>/dev/null; then
        continue
    fi

    case "$base" in
        *meshtastic-lite*|*meshtastic*)
            new_base="${base//meshtastic-lite/meshy}"
            new_base="${new_base//meshtastic/meshy}"
            if [[ "$new_base" != "$base" ]]; then
                PATH_RENAMES=$(( PATH_RENAMES + 1 ))
                echo "    rename: $path"
                echo "         →  $dir/$new_base"
                if (( ! DRY_RUN )); then
                    mv -- "$path" "$dir/$new_base"
                fi
            fi
            ;;
    esac
done < <(find "$TARGET" -depth \( -name '*meshtastic*' -o -name '*meshtastic-lite*' \) -print0)

echo "path rewrite: $PATH_RENAMES file/directory renames"
echo

# ---------------------------------------------------------------------------
# Residue check
# ---------------------------------------------------------------------------

if (( ! DRY_RUN )); then
    # xargs returns 123 when some grep calls find no matches; expected, swallow.
    residue=$( ( find "$TARGET" -type f -print0 \
        | while IFS= read -r -d '' f; do
              rel="${f#$TARGET/}"
              [[ "$rel" =~ $PRUNE_RE ]] && continue
              printf '%s\0' "$f"
          done \
        | xargs -0 grep -lE 'meshtastic(_lite)?' 2>/dev/null || true ) \
        | wc -l )
    residue=${residue:-0}
    if (( residue > 0 )); then
        echo "warning: $residue files still contain the token 'meshtastic'."
        echo "         These may be:"
        echo "           - capitalized 'Meshtastic' (protocol-name mentions, left intentionally)"
        echo "           - file types this script doesn't touch (add them to EXTENSIONS)"
        echo "         Run with --dry-run and grep yourself to check."
        echo
        echo "         grep -rnE 'meshtastic(_lite)?' $TARGET"
    else
        echo "clean: no lowercase 'meshtastic' tokens remain."
    fi
    echo
    echo "Done. Review the diff before committing:"
    echo "    cd $TARGET && git diff --stat"
fi

if (( DRY_RUN )); then
    echo "(dry run complete — rerun without --dry-run to apply changes)"
fi
