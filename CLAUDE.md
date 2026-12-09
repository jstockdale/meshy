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
make test       # 425 conformance vectors; expect "425 passed, 0 failed, 0 skipped"
make examples   # five demo programs in examples/build/
make check      # vectors + header hygiene + tamper sweep + mutation check + fuzz corpus replay
make fuzz       # libFuzzer run of tests/fuzz_rx.cpp (needs clang), FUZZ_SECONDS=60 by default
```

`make check` is what to run before opening a pull request. Its parts:
`make headers` (each header compiles alone, two source files link and
share one DRBG, the deprecated API warns, a failing SHA-256 fails key
derivation, builds without mbedtls crypto behave), `make tamper` (changing any `expected...` value in
any vector must fail the runner), `make mutation` (putting a known bug
back into the headers must fail a vector) and `make fuzz-replay` (the
checked-in fuzz corpus under ASan and UBSan).

Desktop deps: `libmbedtls-dev` (2.28+ or 3.x) and `nlohmann-json3-dev`.
CMake works too: `cmake -S . -B build && cmake --build build && ctest
--test-dir build`. Options are `MESHY_BUILD_TESTS` (on) and
`MESHY_BUILD_EXAMPLES` (off).

CI (`.github/workflows/ci.yml`) runs gcc and clang with `-Werror`, an
mbedtls 3.x build in an Ubuntu 26.04 container, an ESP-IDF v5.4.1 build
of `tests/idf_smoke` for esp32p4 and esp32s3, ASan + UBSan, a libFuzzer
run, a CMake install plus `find_package(meshy)` consumer, everything in
`make check`, runner strictness tests (`tests/test_runner.sh`), a docs
sync check (`tests/check_docs.sh`: vector counts, versions, example
lists, deprecated symbols covered in the migration guide), an
upstream-identifier grep, and a codemod no-op check.
`.github/workflows/release.yml` runs the same suite on a version tag and
checks that the tag, `VERSION`, `idf_component.yml` and `CHANGELOG.md`
agree. Keep all of it green; a regression in any of those is a bug to
fix, not a check to relax.

When the vector count changes, update it in `README.md` (two places) and
in this file; `tests/check_docs.sh` fails until they match the runner.

## Layout

```
include/meshy/      public headers; dependency order is
                    config → packet → pb → crypto → channel → pki → radio
                    meshy.h is the umbrella include
tests/              run_vectors.cpp + test_vectors/*.json, the check scripts,
                    fuzz_rx.cpp + fuzz_corpus/, idf_smoke/ (ESP-IDF build test),
                    device/ (tests that run on real hardware; see its README)
examples/           five minimal programs; examples/meshcore/ for that side alone
scripts/            migrate_from_meshtastic_lite.sh (rename codemod)
docs/API.md         public API reference
docs/MIGRATION.md   upgrade guide for users and for agents integrating meshy
docs/VALIDATION.md  what has been run on a device and on the air, and the results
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
- Versions: `VERSION` and the tags say what exists. In docs and comments,
  describe unreleased work as "after 1.0.1" (the last release) or "on
  `main`", never by the number you expect it to get. `/release` puts the
  number in.
- Files containing the string `MESHY-MIGRATE-IGNORE` are skipped by the
  rename codemod. Keep the marker in files that intentionally mention
  the old name or upstream repo paths (CHANGELOG, CONTRIBUTING, this
  file, the hook).

## Adding or changing behavior

Use `/new-vector <behavior>` for anything that affects wire bytes or
the public API. The short version: vector first, see it fail,
implement, see it pass, tamper-test, changelog. For a bug fix, also add
an entry to `tests/mutation_check.py` that puts the bug back, and
confirm your vector catches it.

When a public symbol is replaced, keep the old one compiling, tag it
`MESHY_DEPRECATED("... use X")`, and add a before/after section to part 3
of `docs/MIGRATION.md` and a step to group C of its checklist. That file
is written for coding agents as much as for people; keep its checklist
mechanical. In the runner, read
required fields with `v.at()`; `v.contains()` is only for choosing
between vector shapes. An optional-check pattern is how two of the
1.0.0 fixes nearly shipped unverified.

Next up on the roadmap: implicit-ACK detection (needs an outbound
queue, which full ReliableRouter will reuse) and RouteDiscovery decode
for `route_request` / `route_reply`.

Hardware tests are in `tests/device/` and are run by hand; CI only builds
them. After a change to the RX or TX path, rerun them if a board is
available and add a dated section to `docs/VALIDATION.md`. Never commit a
capture of live traffic: it contains other people's names, messages and
positions. `tests/device/tools/analyze.py` prints aggregates that are safe
to record.

Known test gaps worth closing when you're nearby:

1. The PKI branch of the auto-ACK builder in `meshy_radio.h` is locked
   by header fields and decrypted body (`aud01_pki_ack_carries_hop_budget`)
   but not byte for byte, because the ACK's extra nonce is random and the
   session has no way to inject one.
2. No end-to-end session vector pinning bytes through
   `buildTx → meshParsePacket → processRx`.
3. No AES-CTR vector large enough to carry the counter past byte 15.
4. The checks inside `meshX25519DH` for a small-order key and an all-zero
   result cannot be shown to matter on mbedtls 3.x, which refuses those
   points first. The `sec01_*` vectors pass either way there.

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
