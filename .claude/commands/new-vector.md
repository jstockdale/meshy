---
description: Add or change a normative behavior, locked by a new conformance vector
argument-hint: <what behavior to add, e.g. "Position encoder">
---

Add this normative behavior to meshy, spec-plus-tests style: $ARGUMENTS

Work in this order and don't skip steps:

1. Restate the behavior in a few sentences, including the exact wire
   bytes or state transitions it implies. If any byte-level detail is
   unknown, stop and ask me. Do not look it up in upstream Meshtastic
   source or docs (the cleanroom hook will block it anyway).
2. Write the vector first: a new JSON file in `tests/test_vectors/`, or
   new entries in the existing file that covers this area. Hex for
   bytes, explicit field names, no derived values the runner has to
   guess.
3. Add or extend the handler in `tests/run_vectors.cpp`. Read required
   fields with `v.at()`. Use `v.contains()` only to select between
   vector shapes, never to make an assertion optional.
4. Run `make test` and confirm the new vector FAILS before the
   implementation exists.
5. Implement in the right header, respecting the dependency order
   `config → packet → pb → crypto → channel → pki → radio`.
6. `make test` must show all vectors passing with zero warnings.
7. Tamper-test: change one expected value in the new vector, confirm
   the runner fails with a clear message, then restore it.
8. Add an entry under `## Unreleased` in `CHANGELOG.md`. If this
   changes the public API, update `docs/API.md` too.

Finish with a short summary: the vector names you added, the files
you changed, and the tamper-test result.
