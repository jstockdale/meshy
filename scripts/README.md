<!-- MESHY-MIGRATE-IGNORE -->
# scripts/

## `migrate_from_meshtastic_lite.sh`

Codemod for downstream projects that depended on the pre-release name
`meshtastic-lite`. Renames every token in your source tree to the
released name `meshy`.

```sh
# Preview what would change (recommended first step):
scripts/migrate_from_meshtastic_lite.sh --dry-run path/to/your/project

# Apply the changes:
scripts/migrate_from_meshtastic_lite.sh path/to/your/project
```

### What it rewrites

File contents, in this order (most-specific first so later substitutions
don't clobber earlier ones):

| Before                         | After              | Why                                    |
|---                             |---                 |---                                     |
| `meshtastic_lite_detail`       | `meshy_detail`     | Internal namespace — "lite" doesn't fit anymore |
| `meshtastic::lite`             | `meshy::meshy`     | CMake target alias                     |
| `meshtastic-lite`              | `meshy`            | Package name (CMake `find_package`, docs) |
| `meshtastic`                   | `meshy`            | Everything else — include paths, dir names |

File and directory names are renamed by the same rules.

### What it does **not** touch

- **`Meshtastic`** (capitalized) in prose — that's the trademark name of
  the upstream protocol. Our docs refer to it as nominative use ("the
  Meshtastic protocol"), which is explicitly allowed; your project
  probably does too and should continue to.
- **Public API symbols** — `MeshSession`, `meshBuildPacket`,
  `MESH_SYNC_WORD`, `MeshRxResult`, etc. all retain the `Mesh`/`mesh`
  prefix. "Mesh" alone is a generic networking term; only the full
  "Meshtastic" was the trademark concern.
- **Files carrying the `MESHY-MIGRATE-IGNORE` marker.** Drop that string
  anywhere in a file's contents (as a comment is fine) and the script
  will skip it entirely — content and rename both. Useful for your own
  CHANGELOGs or migration docs that intentionally mention the old name.

### File types

By default: `.h .hpp .hh .c .cpp .cc .cxx .md .txt .json .cmake` plus
`Makefile` and `CMakeLists.txt`. Files over 4 MiB are skipped (probably
generated). Edit `TOUCH_RE` at the top of the script to add more.

### Directories skipped

`.git`, `build`, `build-*`, `cmake-build-*`, `node_modules`, `.venv`,
`venv`, `dist`, `target`, `out`. Edit `PRUNE_RE` to add more.

### Idempotent

Running the script twice is safe — the second run reports 0 changes.

### Exit codes

- `0`: success (dry-run or real)
- `1`: usage error
- `2`: target path doesn't exist

### After migration

```sh
cd path/to/your/project
git diff --stat       # review what changed
make                  # or your usual build
```

If anything still references `meshtastic` after the script runs, the
tail of the script's output tells you (the "warning: N files still
contain..." line). Those are either intentional prose mentions of
"Meshtastic" the protocol, files in extensions not covered by
`TOUCH_RE`, or files you explicitly marked `MESHY-MIGRATE-IGNORE`.
