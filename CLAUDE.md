<!-- MESHY-MIGRATE-IGNORE -->
# meshy: project guide for Claude Code

Read on every session start. This is the briefing for a new
contributor: what the project is, the rules, how to work on it.

## What meshy is

Header-only C++17 library, wire-compatible with a subset of the
Meshtastic protocol. Targets ESP-IDF v5.4.1 on ESP32-P4; also builds on
desktop Linux/macOS with mbedtls for testing. BSD-3-Clause. GitHub:
`jstockdale/meshy`.

`CHANGELOG.md` has what shipped, `ROADMAP.md` what's deferred,
`STATUS.md` the design decisions, `docs/API.md` the public API.

## The cleanroom rule

meshy is written from a wire-format specification, never from upstream
Meshtastic source. That boundary is the project's provenance story.

Off-limits: the `meshtastic/firmware` and `meshtastic/protobufs`
repositories and any fork or vendored copy; generated protobuf code,
including the `meshtastic` Python package and `@meshtastic` npm
packages; meshtastic.org internals documentation; and issues or PRs
that quote upstream source.

Allowed: this repo, mbedtls docs, SX126x/SX127x datasheets, ESP-IDF
docs, RFCs, NIST publications, the C++ standard, and anything the user
provides in the session.

`.claude/hooks/cleanroom-guard.sh` blocks the obvious ways of reaching
upstream material (fetches, clones, installs, searches). It's a
backstop, not the rule. If you need protocol information you don't
have, stop and ask the user. Don't route around the hook.

## Build and test

```sh
make test       # 136 conformance vectors; expect "136 passed, 0 failed, 0 skipped"
make examples   # three demo programs in examples/build/
```

Desktop deps: `libmbedtls-dev` (2.28+ or 3.x) and `nlohmann-json3-dev`.
CMake works too: `cmake -S . -B build && cmake --build build && ctest
--test-dir build`. Options are `MESHY_BUILD_TESTS` (on) and
`MESHY_BUILD_EXAMPLES` (off).

CI (`.github/workflows/ci.yml`) runs gcc and clang with `-Werror`, an
mbedtls 3.x build in an Ubuntu 26.04 container,
ASan + UBSan, a CMake install plus `find_package(meshy)` consumer, a
tamper test proving the runner fails on a wrong vector, an
upstream-identifier grep, a `VERSION` / `idf_component.yml` sync
check, and a codemod no-op check. Keep all of it green; a regression
in any of those is a bug to fix, not a check to relax.

## Layout

```
include/meshy/      public headers; dependency order is
                    config → packet → pb → crypto → channel → pki → radio
                    meshy.h is the umbrella include
tests/              run_vectors.cpp + test_vectors/*.json
examples/           three minimal programs
scripts/            migrate_from_meshtastic_lite.sh (rename codemod)
docs/API.md         public API reference
CMakeLists.txt      desktop build, install/export, and ESP-IDF component mode
idf_component.yml   ESP Component Registry manifest
.claude/            shared Claude Code settings, hook, slash commands
```

## Naming

- Project, package, include path, CMake target: `meshy`, `<meshy/meshy.h>`,
  `meshy::meshy`. Macros and include guards: `MESHY_`.
- Public API symbols keep the `Mesh` / `mesh` / `MESH_` prefix
  (`MeshSession`, `meshBuildPacket`, `MESH_SYNC_WORD`). "Mesh" alone is
  generic and was deliberately kept through the rename.
- Internal helpers live in namespace `meshy_detail`.
- "Meshtastic" in prose names the protocol (nominative use). README
  carries the trademark disclaimer.
- Files containing the string `MESHY-MIGRATE-IGNORE` are skipped by the
  rename codemod. Keep the marker in files that intentionally mention
  the old name or upstream repo paths (CHANGELOG, CONTRIBUTING, this
  file, the hook).

## Adding or changing behavior

Use `/new-vector <behavior>` for anything that affects wire bytes or
the public API. The short version: vector first, see it fail,
implement, see it pass, tamper-test, changelog. In the runner, read
required fields with `v.at()`; `v.contains()` is only for choosing
between vector shapes. An optional-check pattern is how two of the
1.0.0 fixes nearly shipped unverified.

Next up on the roadmap: implicit-ACK detection (needs an outbound
queue, which full ReliableRouter will reuse) and RouteDiscovery decode
for `route_request` / `route_reply`.

Known test gaps worth closing when you're nearby:

1. No byte-locked vector for the PKI branch of the auto-ACK builder in
   `meshy_radio.h`.
2. No end-to-end session vector pinning bytes through
   `buildTx → meshParsePacket → processRx`.
3. No AES-CTR vector large enough to carry the counter past byte 15.

## Style

- C++17, no exceptions thrown from library code, no heap allocation in
  hot paths, `static_assert` on wire-normative struct sizes.
- mbedtls is the only required dependency. New deps need a strong
  reason and a fallback.
- Use the public mbedtls API only, and keep it working on both 2.28 and
  3.x. 3.x makes most struct fields private (`mbedtls_ecp_point::X`,
  `mbedtls_mpi` internals); reading one broke 1.0.0 on ESP-IDF. CI's
  `mbedtls3` job catches this; desktop Ubuntu 24.04 ships 2.28 and won't.
- `SPDX-License-Identifier: BSD-3-Clause` at the top of every source file.
- 4-space indent, K&R braces, match the surrounding code.

## Working with the user

- Anything that changes bytes on the air or the public API: say so and
  get a yes before doing it.
- Reversible judgment calls: make them and note them in `STATUS.md`.
  Hard-to-reverse ones (new public API shape, protocol-visible
  behavior): ask.
- Writing: plain prose over bullet lists, en dashes not em dashes, no
  marketing adjectives. Describe what the code does.
- Publishing is the user's step. `/release` prepares everything and
  stops. Pushes, tags, and GitHub releases always need explicit
  confirmation (settings.json enforces the prompt).
