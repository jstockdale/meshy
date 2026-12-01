<!-- MESHY-MIGRATE-IGNORE -->

**What this changes**

**Checklist**

- [ ] `make test` passes with zero warnings
- [ ] New or changed wire behavior is locked by a vector in `tests/test_vectors/`
- [ ] New vectors were tamper-tested (mutated, saw the runner fail, restored)
- [ ] `CHANGELOG.md` has an entry under `## Unreleased`
- [ ] `docs/API.md` updated if the public API changed

**Cleanroom**

- [ ] I did not consult upstream Meshtastic source (`meshtastic/firmware`,
      `meshtastic/protobufs`, generated protobuf code, or forks) while
      writing this, per `CONTRIBUTING.md`.
