# Contributing to the meshy MeshCore module

## Cleanroom rules

This module is a cleanroom implementation. Two parties work on opposite
sides of a wall:

- **The specification's author** reads whatever is needed to write the
  protocol down, and publishes a specification, written answers to
  questions, a Python reference and vector packs.
- **Implementers** (anyone changing code in this directory) work only
  from those published documents.

If you contribute code here:

- **Do not read, search, or paste from** MeshCore's firmware source, its
  companion apps' source, or any third-party implementation of the
  protocol. Do not work from memory of having read them.
- **Do not copy code** from any GPL- or LGPL-licensed project. Dependencies
  must be BSD, MIT or Apache-2.0 licensed.
- **Every protocol fact needs a source** you can cite: a specification
  section, a ruling (`R<round>.<question>`), or a vector. If the
  documents do not answer your question, write the question down for the
  specification's author; do not go and find out another way.
- **Public user documentation** (how to configure a device, which radio
  preset a region uses) may be consulted for operating parameters only,
  and each use is recorded in [CORRECTIONS.md](CORRECTIONS.md).
- If you have already read MeshCore source, you are welcome to
  contribute tests, documentation, build and tooling work, but not
  protocol logic.

[CORRECTIONS.md](CORRECTIONS.md) is the audit trail. A change in protocol
behaviour comes with a line there saying which ruling or section it
implements.

## What we accept

- Fixes for a disagreement between the code and the specification, with
  the section cited and a test that fails before the fix.
- New vectors and tests.
- Hardening that a correct peer can never trip (bounds checks, rejecting
  degenerate keys), documented as going beyond the specification.
- Build, portability and documentation improvements.

## What we don't accept

- Behaviour changes justified by "the firmware does it this way" with no
  specification or ruling to cite. Ask for a ruling first.
- Dynamic allocation, exceptions or RTTI in the library.
- New dependencies in the library beyond the selected crypto backend.

## Test discipline

- Expected values come from the vector packs through the generators in
  `tests/meshcore/scripts/`; do not type vector hex into a test. A hand-built
  micro-vector carries a comment deriving each byte from the
  specification.
- A generator must fail on input it does not understand, and a test must
  assert how many vectors it consumed.
- An encoder never emits what its decoder rejects, and a decoder fully
  reinitialises its output; new payload code gets tests for both.
- A new rule gets a test that fails when the rule is removed. Say in the
  pull request how you checked that.
- All four configurations must be warning-free and green: OpenSSL,
  mbedTLS, NULL, and OpenSSL with ASan and UBSan. Changes to parsing or
  forwarding also run the fuzzer: `tests/meshcore/fuzz/run_fuzz.sh`.

## Style

- C++17, no extensions, `noexcept` everywhere, results through `Status`.
- Inputs are `const_byte_span`, outputs are caller-owned `byte_span`
  buffers with an optional written-length pointer.
- Sizes are checked before any sum that could wrap, and before any byte
  is written; on error, outputs are untouched or zeroed as documented.
- Comments say what the code does and which specification section or
  ruling requires it.
