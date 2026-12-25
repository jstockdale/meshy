<!-- MESHY-MIGRATE-IGNORE -->
# meshy: project guide for Claude Code

Read on every session start. This is the briefing for a new
contributor: what the project is, the rules, how to work on it.

## What meshy is

A C++17 library for LoRa mesh protocols, with one side per protocol and a
front door that says which side a received frame belongs to. Targets
ESP-IDF v5.4.1 on ESP32-P4; also builds on desktop Linux/macOS for
testing. BSD-3-Clause. GitHub: `jstockdale/meshy`.

- **The Meshtastic-compatible side** is the original library: header-only,
  wire-compatible with a subset of the Meshtastic protocol, API in the
  global namespace (`MeshSession`, `meshParsePacket`), crypto from mbedtls.
  Released; forks depend on it. Nothing a program written against it uses
  may move or be renamed.
- **The MeshCore side** (`meshy::meshcore`, `include/meshy/meshcore/`) is
  wire-compatible with a subset of the MeshCore protocol. It has one
  compiled source file (`src/meshcore_impl.cpp`) and reaches its crypto
  through a backend table: OpenSSL 3, mbedTLS 3.x, or none. It is a
  pre-release (its support level is in `MESHY_MESHCORE_VERSION_*`): every
  vector from the specification's author passes, it runs on an ESP32-S3,
  and it reads a live network's frames as the reference parser does,
  verifies the signatures on its ADVERTs and decrypts group messages on
  its public channel. One ADVERT of ours has been sent there; nothing has
  yet been exchanged with a real device. On mbedTLS its Ed25519 is
  Monocypher's, vendored in `src/monocypher/`.
- **The Kestrel side** (`meshy::kestrel`, `include/meshy/kestrel/`)
  implements Kestrel v1 from its RFCs 0001 to 0006: the 26-byte frame
  header, deterministic CBOR payloads, signed identity beacons, Noise_IK
  direct messages with a ratchet, two kinds of group channel, BLE piconet
  framing and the gateway envelope. It has one compiled source file
  (`src/kestrel_impl.cpp`) and a backend table of its own: Monocypher by
  default, OpenSSL 3, or none. It is a pre-release (its support level is
  in `MESHY_KESTREL_VERSION_*`): six of the specification's nine vector
  packs pass on every backend. The other three are for parts it does not
  implement: routing and medium access, key envelopes and firmware
  updates, and the companion link. It runs on an ESP32-S3 and has
  received and verified identity beacons from the air; it has sent
  nothing, and no exchange with another Kestrel implementation is
  recorded.
- **The front door** (`<meshy/protocols.h>`): `meshy::identify` answers
  from the radio's sync word or from the bytes, and hands back the frame
  tagged with its protocol (`meshy::MeshtasticBytes`,
  `meshy::MeshCoreBytes`, `meshy::KestrelBytes`). Each side's entry points
  take its own tag, so the wrong decoder does not compile.

`CHANGELOG.md` has what shipped, `ROADMAP.md` what's deferred,
`STATUS.md` the design decisions, `docs/API.md` the public API. The
MeshCore side keeps its own set under `docs/meshcore/`. The Kestrel side
has none of its own yet: `README.md`, `docs/API.md` and
`tests/kestrel/vectors/README.md` are what there is.

## The cleanroom rule

Each side of meshy is written from a wire-format specification, never
from the source of the project whose protocol it speaks. That boundary is
the project's provenance story, and there is one wall per protocol.

**Meshtastic.** Off-limits: the `meshtastic/firmware` and
`meshtastic/protobufs` repositories and any fork or vendored copy;
generated protobuf code, including the `meshtastic` Python package and
`@meshtastic` npm packages; meshtastic.org internals documentation; and
issues or PRs that quote upstream source.

**MeshCore.** Off-limits: the MeshCore source tree in any form (the
repository, mirrors, vendored copies, packages, search results, gists);
any other implementation that is compatible with MeshCore, including
PyPI, npm, Arduino and PlatformIO packages that implement or wrap it;
and forum, chat or issue-tracker discussion of how MeshCore works
inside. Do not search the web for how MeshCore does something. Do not
work from memory of any of it. If such material is offered or turns up
in something you are shown, stop reading and tell the user.

What the MeshCore side is written from: the protocol specification and
its author's answers, vectors and Python reference, which the user
supplies (the author is on the other side of the wall and has read the
source; you have not, and must not). Every ruling that changed the code
is recorded in `docs/meshcore/CORRECTIONS.md`. MeshCore's public user
documentation may be used for operating parameters only (a frequency, a
preset), and each such use is recorded in that file's outside-sources
table. Frames observed on the air are evidence: an observation becomes a
test vector and a question for the specification's author, and becomes a
code change only through the specification.

The files in `tests/meshcore/vectors/` that came from the specification's
author (two vector packs, the KEEP_ALIVE pack, three Python programs) are
kept as received. Never edit them. `meshcore_lite_crosscheck_vectors.json`
is ours and is regenerated only by its script.

**Allowed for both:** this repo, mbedtls and OpenSSL docs, SX126x/SX127x
datasheets, ESP-IDF docs, RFCs, NIST publications, the C++ standard, and
anything the user provides in the session. General-purpose crypto
libraries are not protocol implementations and may be read; copying from
one is a licensing question (see Style).

**Kestrel is not behind a wall.** Its RFCs and vector packs are public at
`https://github.com/kitchensinklabs/kestrel` under Apache-2.0 or MIT, and
the Kestrel side is written to them. They may be read. Two things still
hold. The six packs in `tests/kestrel/vectors/` are that project's files,
kept as received: never edit them (`tests/check_third_party.sh` holds
them to their hashes), and bring a new pack in whole. And code from that
repository does not come into meshy by being retyped: copying any is
vendoring, which is the user's decision and follows the rules under
Style.

**A new protocol gets its rule first.** Before work starts on another
side, the user says what may be read for it, and that goes here: whether
there is a wall, and what the licence of each source is. Do not assume
the rule of an existing side carries over.

`.claude/hooks/cleanroom-guard.sh` blocks the obvious ways of reaching
either project's material (fetches, clones, installs, searches). It's a
backstop, not the rule. If you need protocol information you don't
have, stop and ask the user. Don't route around the hook.

Do not explore the user's home directory looking for things: other
checkouts there may hold exactly the material above. Work in the
directories the user gives you.

## Build and test

```sh
make test       # 429 conformance vectors; expect "429 passed, 0 failed, 0 skipped"
make examples   # six demo programs in examples/build/
make check      # vectors + header hygiene + tamper sweep + mutation check + fuzz corpus replay
make fuzz       # libFuzzer run of tests/fuzz_rx.cpp (needs clang), FUZZ_SECONDS=60 by default
```

`make check` is what to run before opening a pull request. Its parts:
`make headers` (each header compiles alone, two source files link and
share one DRBG, the deprecated API warns, a failing SHA-256 fails key
derivation, builds without mbedtls crypto behave, and a frame tagged for
one protocol does not compile into the other's decoder), `make tamper`
(changing any `expected...` value in any vector must fail the runner),
`make mutation` (putting a known bug back into the headers must fail a
vector), `make fuzz-replay` (the checked-in fuzz corpus under ASan and
UBSan), `make third-party` (vendored files are as released), `make
cmake-deps` (the plain CMake build still configures, builds and passes on
a machine with no Python, which only the MeshCore tests need; skipped
with a message where cmake is not installed), `make openssl-check` (the
same vectors with OpenSSL in place of mbedtls, the two libraries compared
with each other, and the mutations of the OpenSSL branches; skipped with
a message where OpenSSL's headers are not installed), `make
meshcore-check`, `make kestrel-check` and `make device-node` (three pieces
of code the device firmware shares with the desktop: what its receive
loops make of a reception, what the T3-S3 firmware shows on its display,
and the small MeshCore node the conversation firmware runs, against the
specification author's pack; the node is skipped with a message without
OpenSSL).

The MeshCore side has its own tests under `tests/meshcore/`, built with
CMake:

```sh
make meshcore-check      # every configuration: OpenSSL, OpenSSL + ASan/UBSan, no crypto;
                         # add CLANGXX=clang++ and MBEDTLS_DIR=/usr for clang and mbedTLS 3.x
make meshcore-mutation   # slow: removes each rule and each crypto-result check in turn;
                         # with MBEDTLS_DIR set, also the Ed25519 glue of the mbedTLS backend
tests/meshcore/reproducers/run.sh    # the defects fixed before 0.9.0, under ASan + UBSan
```

`meshcore-check` prints one line per build and per test run; expect
`warnings=0 errors=0` and `0 tests failed` on every one (the counts are in
`docs/meshcore/STATUS.md`). On a machine without cmake or OpenSSL it says
it was skipped; CI always runs it.

The Kestrel side's tests are `tests/kestrel/`, also built with CMake:

```sh
make kestrel-check       # every configuration: Monocypher, no crypto, Monocypher + ASan/UBSan,
                         # OpenSSL and OpenSSL + ASan/UBSan where its headers are, and with
                         # CLANGXX=clang++ the same two libraries under clang; then the
                         # Kestrel mutations (tests/mutation_check.py --backend kestrel)
```

Each configuration must end `100% tests passed`, and the script
`kestrel build-matrix: ALL PASSED`. The test reads its expected values
from the packs in `tests/kestrel/vectors/` and is told by CMake whether
crypto is expected (`MESHY_KESTREL_TEST_EXPECT_CRYPTO`), so a backend that
silently has none fails it instead of skipping.

Desktop deps: `libmbedtls-dev` (2.28+ or 3.x) and `nlohmann-json3-dev`
for the Meshtastic-compatible side; `cmake`, `libssl-dev` (OpenSSL 3) and
Python 3 for the MeshCore side, with `python3-cryptography` and
`python3-nacl` for its two cross-checks against the author's reference.
CMake builds everything: `cmake -S . -B build && cmake --build build &&
ctest --test-dir build`. Options are `MESHY_BUILD_TESTS` (on),
`MESHY_BUILD_EXAMPLES` (off), `MESHY_BUILD_MESHCORE` (`AUTO`: built when
a crypto library for it is found), `MESHY_MESHCORE_CRYPTO_BACKEND`
(`AUTO`, `OPENSSL`, `MBEDTLS`, `NULL`), `MESHY_BUILD_KESTREL` (`AUTO`:
always built, because its default crypto is in the tree) and
`MESHY_KESTREL_CRYPTO_BACKEND` (`AUTO`, `MONOCYPHER`, `OPENSSL`, `NULL`).
A default build therefore compiles Monocypher; with all three backend
options set to `OPENSSL` nothing but OpenSSL is linked. Under `AUTO` a machine without
Python gets the MeshCore library and a warning that its tests were left
out; under `ON` that is an error. Nothing but those tests may need Python
in the default build: a fork that builds the Meshtastic-compatible side
with CMake must not have to install anything it did not need before.

CI (`.github/workflows/ci.yml`) runs gcc and clang with `-Werror`, an
mbedtls 3.x build in an Ubuntu 26.04 container, an ESP-IDF v5.4.1 build
of `tests/idf_smoke` for esp32p4 and esp32s3, ASan + UBSan, a libFuzzer
run, a CMake install plus `find_package(meshy)` consumer, the default
CMake build without Python (`tests/test_cmake_deps.sh`), everything in
`make check` (the MeshCore matrix and its mutation check are the jobs
`meshcore` and `meshcore-mutation`, the Kestrel matrix and its mutations
the job `kestrel`), runner strictness tests
(`tests/test_runner.sh`), a docs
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
include/meshy/      public headers
  meshy.h             umbrella for the Meshtastic-compatible side; its headers are
                      meshy_*.h, in dependency order
                      config → packet → pb → crypto → channel → pki → radio
  protocol.h          Protocol, the sync words, TaggedBytes (no dependencies)
  identify.h          identify() and dispatch()
  protocols.h         umbrella for a program that handles several protocols
  meshtastic/         meshtastic.h: the global API again, as meshy::meshtastic aliases
  meshcore/           meshcore.h and detail/*.h: the MeshCore side
  kestrel/            kestrel.h and detail/*.h: the Kestrel side
src/                meshcore_impl.cpp, the MeshCore side's compiled part, and two files
                    that compile Monocypher for the mbedTLS backend's Ed25519;
                    kestrel_impl.cpp, the Kestrel side's, and two files that compile
                    Monocypher again, in another namespace, for its default backend
src/monocypher/     Monocypher 4.0.3, third-party, 2-clause BSD, kept exactly as
                    released: do not edit (its README has the hashes)
tests/              run_vectors.cpp + test_vectors/*.json, the check scripts,
                    fuzz_rx.cpp + fuzz_corpus/, idf_smoke/ (ESP-IDF build test),
                    device/ (tests that run on real hardware; see its README)
tests/meshcore/     that side's tests, vector packs, generators, fuzzer, reproducers,
                    build-matrix.sh and mutation_check.py
tests/kestrel/      that side's test, build-matrix.sh, and vectors/: the specification's
                    packs, third-party, kept as received
examples/           six minimal programs; examples/meshcore/ and examples/kestrel/ for
                    those sides alone
tools/meshcore/     mc-inspect (frame decoder used for cross-checks) and
                    meshy-meshcore-sdr (receive-only SDR test instrument)
scripts/            migrate_from_meshtastic_lite.sh (rename codemod)
docs/API.md         public API reference
docs/MIGRATION.md   upgrade guide for users and for agents integrating meshy
docs/VALIDATION.md  what has been run on a device and on the air, and the results
docs/meshcore/      README, API, STATUS, ROADMAP, CHANGELOG, SECURITY, CONTRIBUTING and
                    CORRECTIONS (every ruling from the specification's author) for that side
THIRD_PARTY_NOTICES.md  the licences of what is in the tree and not meshy's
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
- The MeshCore side is `meshy::meshcore`, internals in
  `meshy::meshcore::detail`, macros `MESHY_MESHCORE_`, snake_case
  functions and `Status` return codes. It keeps that style; do not
  restyle either side to match the other.
- The Kestrel side is `meshy::kestrel`, internals in
  `meshy::kestrel::detail`, macros `MESHY_KESTREL_`, with the same
  snake_case functions and `Status` codes as the MeshCore side and
  CamelCase classes for things that hold state (`DmSession`,
  `GroupChannel`, `KeyStore`).
- `meshy::meshtastic` is a namespace of aliases for the global API, for
  code that handles several protocols. New Meshtastic-side API still goes
  in the global namespace first, with an alias added.
- "Meshtastic" in prose names the protocol (nominative use). README
  carries the trademark disclaimer.
- Versions: `VERSION` and the tags say what exists. In docs and comments,
  describe unreleased work as "after 1.0.1" (the last release) or "on
  `main`", never by the number you expect it to get. `/release` puts the
  number in.
- Files containing the string `MESHY-MIGRATE-IGNORE` are skipped by the
  rename codemod. Keep the marker in files that intentionally mention
  the old name or upstream repo paths (CHANGELOG, CONTRIBUTING, this
  file, the hook), and in files that use lowercase `meshtastic` on
  purpose (`meshy::meshtastic`, `fits_meshtastic`): the codemod would
  otherwise rewrite them, and CI checks it is a no-op on this tree.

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

On the MeshCore side the same discipline has different tools: write the
test first in `tests/meshcore/` (expected values come from the vector
packs through the generators in `tests/meshcore/scripts/`, never typed
into a test), add an entry to `tests/meshcore/mutation_check.py` for every
rule or check you add, and run `make meshcore-check`. A crypto primitive
can fail: every call into the backend table checks the result and returns
`Status::BackendNotAvailable` with no output (`test_backend_failure`
holds each call site to that). A change to what the MeshCore side sends
or accepts needs the specification behind it, and a line in
`docs/meshcore/CORRECTIONS.md` saying which part.

On the Kestrel side: the expected values live in the specification's
packs and `tests/kestrel/test_kestrel.cpp` reads them from there, so a
new behaviour that the packs cover needs no hex typed into the test. For
a rule or a check you add, add an entry to `KESTREL_MUTATIONS` in
`tests/mutation_check.py` that takes it out again, and run `make
kestrel-check`. Session state is committed only after the frame it
belongs to has been built or authenticated: a send that can still fail
must not have moved a ratchet or a counter (the review of the first
version found that, and the mutations hold it now). A change to what the
Kestrel side sends or accepts needs the RFC behind it.

Next up on the roadmap: implicit-ACK detection (needs an outbound
queue, which full ReliableRouter will reuse) and RouteDiscovery decode
for `route_request` / `route_reply`.

Hardware tests are in `tests/device/` and are run by hand; CI only builds
them. After a change to the RX or TX path, rerun them if a board is
available and add a dated section to `docs/VALIDATION.md`. Never commit a
capture of live traffic: it contains other people's names, messages and
positions. `tests/device/tools/analyze.py` prints aggregates that are safe
to record. The same goes for SDR recordings and the JSONL files
`meshy-meshcore-sdr` writes: keep them outside the repository, and report
counts, not contents. Keys files (channel keys, identity seeds) never go
into a commit, a log or a report.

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
- mbedtls is the only required dependency of the Meshtastic-compatible
  side, and its default. It can be built on OpenSSL 3 instead
  (`MESH_CRYPTO_USE_OPENSSL=1`): every `#if MESH_CRYPTO_USE_MBEDTLS` block
  in `meshy_crypto.h` and `meshy_pki.h` that does crypto has an OpenSSL
  branch beside it. Crypto code added to that side goes in both branches, gets a
  case in `tests/cross_backend.cpp` and, for the OpenSSL branch, an entry
  in `OPENSSL_MUTATIONS` in `tests/mutation_check.py`. `make openssl-check`
  runs the vectors on OpenSSL, the comparison of the two libraries and
  those mutations.
- The MeshCore side needs one of OpenSSL 3 or mbedTLS 3.x, reached
  only through its backend table (`meshcore/detail/crypto_backend.h`), so
  none of its public headers includes a crypto library's headers. New deps
  need a strong reason and a fallback.
- The Kestrel side reaches its crypto the same way, through
  `kestrel/detail/crypto_backend.h`: Monocypher (the default, and the only
  one under ESP-IDF), OpenSSL 3, or none. BLAKE2s, HMAC and HKDF are its
  own, in `kestrel/detail/blake2s.h`. Every call into the table has its
  result checked, and a refused public key or an all-zero shared secret
  is an error, not a value.
- Dependencies and any vendored code must be BSD, MIT or Apache-2.0. No
  GPL or LGPL code, ever. Anything else, public-domain, CC0, ISC and zlib
  included, needs the user's explicit yes first.
- Vendored code stays byte for byte what its project released. It goes in
  its own directory with its licence file and a README giving the version,
  where it came from, and the SHA-256 of each file;
  `tests/check_third_party.sh` fails on any difference. Adapt around it,
  in files of ours, never inside it. Which library to vendor is the
  user's decision, with each candidate's licence read at its source.
- Library code does not abort. A failure the caller can do something
  about is a return value.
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
- Transmitting needs a yes for each test, never a standing one. Firmware
  that can transmit is built only when asked for. Boards and radios are
  shared with other work: ask before flashing or opening a serial port.
  On a frequency a network uses, only real frames, and only through
  `tests/device/tools/net_advert.py`, which checks the frame on the
  desktop before it is sent; leave the board on its receive-only build
  afterwards.
- An SX1262 left in continuous receive goes deaf when another node
  transmits a few metres away, megahertz off its channel, and stays deaf
  (`tests/device/README.md`, "The receiver watchdog"). Other jobs' nodes
  may be transmitting on the bench. Before reading anything into a quiet
  capture, look at the `# STAT` line's floor and restart counts.
- Nothing goes to the MeshCore specification's author except through the
  user.
