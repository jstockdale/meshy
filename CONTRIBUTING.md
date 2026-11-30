<!-- MESHY-MIGRATE-IGNORE -->
# Contributing to meshy

Thanks for your interest. A few rules before you submit a patch.

## Cleanroom rules

This library is a **cleanroom implementation** of a wire-compatible subset
of the Meshtastic protocol. It was written from a written specification;
no upstream Meshtastic source code was read or referenced during
implementation. Maintaining that boundary protects the library's
licensing and provenance story.

If you contribute code, you agree that:

1. You have **not** consulted upstream Meshtastic source while writing
   your patch (the `meshtastic/firmware` and `meshtastic/protobufs`
   GitHub repositories, or any downstream fork or vendored copy thereof).
2. Your patch is your own original work, or is built only from public
   documentation, RFCs, NIST publications, the existing code in this
   repository, or third-party libraries clearly marked as such.
3. You are willing to license your contribution under
   [BSD-3-Clause](LICENSE).

If you genuinely need to look at upstream code to debug an interop
issue, that's fine — but **do not write new code in the same session**.
Note the issue, file a bug, and let someone else who has not read the
upstream source implement the fix. This sounds bureaucratic; the
discipline is what makes the cleanroom story credible.

## What we accept

- Bug fixes for normative-compatibility regressions, with a new test
  vector in `tests/test_vectors/` that locks the corrected behavior.
- Roadmap implementations from `ROADMAP.md` (Tier 1 features are first
  priority).
- Test-runner improvements that make the suite *more* strict (fewer
  silent-pass paths, more required-not-optional checks).
- Documentation, examples, build tooling.

## What we don't accept

- New behaviors that aren't in the spec or roadmap. File an issue first.
- Patches that drop or weaken a normative behavior to fix a bug
  elsewhere. The wire format is the contract; bugs go in the
  implementation, not the contract.
- Code that lifts upstream's identifier names (`MeshService`,
  `FloodingRouter`, `Channels.cpp`, etc.) — they're a tell that the
  cleanroom boundary slipped, even if the underlying logic is original.

## Test discipline

Every PR runs `make test` cleanly. If you change a `[FIX-N]`-locked
behavior, you also update the corresponding tamper-test note in
`STATUS.md`.

If you add a new code path that's not exercised by an existing vector,
add a vector. Untested code is roadmap, not deliverable.

## Style

- C++17, header-only.
- No exceptions in library code (callers may use them; the library
  must not throw).
- No heap allocation in hot paths.
- mbedtls is the only mandatory third-party dependency. New deps
  need a strong justification and a software-fallback path.
- SPDX-License-Identifier at the top of every source file.
- Match existing formatting (4-space indent, K&R braces).
