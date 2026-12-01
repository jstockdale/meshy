<!-- MESHY-MIGRATE-IGNORE -->
# scripts/

## `migrate_from_meshtastic_lite.sh`

Moves a project that used the pre-release `meshtastic-lite` name onto
`meshy`. Point it at your project, not at meshy:

```sh
scripts/migrate_from_meshtastic_lite.sh --dry-run path/to/your/project
scripts/migrate_from_meshtastic_lite.sh path/to/your/project
git -C path/to/your/project diff
```

The dry run lists every file it would rewrite or rename, and every
leftover it decided not to touch, so start there.

### What gets rewritten

Source and docs (`.h .hpp .hh .c .cpp .cc .cxx .ino .md .txt .json
.cmake`, `Makefile`, `CMakeLists.txt`) get the full rename, most
specific rule first:

| Old                      | New             |
|---                       |---              |
| `MESHTASTIC_LITE_`       | `MESHY_`        |
| `meshtastic_lite_detail` | `meshy_detail`  |
| `meshtastic::lite`       | `meshy::meshy`  |
| `meshtastic-lite`        | `meshy`         |
| `meshtastic_lite`        | `meshy`         |
| `meshtastic`             | `meshy`         |

Build and config files (`.sh .bash .zsh .ini .toml .yml .yaml .cfg .mk
.conf`, `Dockerfile`, `Kconfig*`) get every rule except the last. A bare
`meshtastic` in a `platformio.ini` or CI file is as likely to mean the
upstream project (`pip install meshtastic`, a PlatformIO dependency) as
this library, so those are listed under "review by hand" instead.

File and directory names follow the same split: `include/meshtastic/`
and source files are renamed, anything else only if its name contains
`meshtastic-lite` or `meshtastic_lite`.

### What's left alone

- `Meshtastic` capitalized. It's the protocol's name.
- Public API symbols. `MeshSession`, `meshBuildPacket`,
  `MESH_SYNC_WORD` and the rest are unchanged in meshy.
- Other file types (`.py`, `.js`, ...). Reported if they mention
  `meshtastic-lite`, never rewritten.
- Nested git repositories, including submodules. If you vendor
  meshtastic-lite itself, replace that copy with meshy instead of
  rewriting it.
- `.git`, `build*`, `cmake-build-*`, `node_modules`, `.venv`, `venv`,
  `dist`, `target`, `out`, binary files, and files over 4 MiB.
- Any file containing the text `MESHY-MIGRATE-IGNORE`. Put it in a
  comment in files that should keep mentioning the old name, like a
  changelog.
- The directory you pass in. Only things inside it are renamed.
- References to this script by name.

### Other details

Running it twice is safe; the second run has nothing to do. It works
with macOS's bash 3.2 and with both GNU and BSD sed. Exit status is 0 on
success, 1 for a usage error, 2 if the target isn't a directory.

`tests/test_codemod.sh` exercises all of the above against a fixture
project and runs in CI.
