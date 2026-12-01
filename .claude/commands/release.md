---
description: Prepare a release (bump, changelog, checks, artifacts) and stop before publishing
argument-hint: <version, e.g. 1.1.0>
---

Prepare meshy release $ARGUMENTS. Do everything up to publishing, then
stop and hand back to me. Don't push, tag, or create a GitHub release.

1. Check the version is a valid semver bump from the current `VERSION`
   given what's under `## Unreleased` in `CHANGELOG.md`. Any public
   API or wire-visible change needs at least a minor bump; flag it if
   I asked for less.
2. Update `VERSION` and the `version:` line in `idf_component.yml`
   (CI fails if they disagree).
3. In `CHANGELOG.md`, turn `## Unreleased` into `## [$ARGUMENTS] — <today>`,
   add a fresh empty `## Unreleased` above it, and add the link anchor
   at the bottom.
4. Run the same checks CI runs:
   - `make clean && make test CXXFLAGS="-std=c++17 -Wall -Wextra -Wpedantic -Werror -O1 -g"`
   - the same with `CXX=clang++` if clang is installed
   - `make examples` and run each binary in `examples/build/`
   - CMake configure, build, and `ctest` in a scratch build directory
   - `scripts/migrate_from_meshtastic_lite.sh --dry-run .` reports 0 changes
5. Build reproducible archives outside the repo:
   `meshy-$ARGUMENTS.tar.gz` (tar with `--sort=name --owner=0 --group=0`
   and a fixed `--mtime`), a matching `.zip`, and `SHA256SUMS`.
6. Stage the release commit but don't create it until I've seen the diff.

Then give me: the diff summary, check results, artifact paths and
hashes, and the exact `git commit`, `git tag -a`, and `git push`
commands to run.
