#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Tamper sweep: prove that every expected value in every vector is checked.

For each leaf value in each tests/test_vectors/*.json file this script writes
a copy of the file with that one value changed, runs the conformance runner
on it, and looks at whether the runner failed.

Values fall into two classes by field name:

  * Expectations: fields named `expected...` or `expect_...`. Changing one
    MUST make the runner fail. An expectation that can be changed without
    the runner noticing is a silent-pass path: the vector claims something
    the suite does not verify. Any such field fails the sweep, unless it is
    listed in tests/tamper_allowlist.txt with a reason.

  * Everything else: inputs, labels and notes. Changing an input often
    leaves the expected outcome the same (a different sender address is
    still "not us"), so a survivor here is not an error. They are counted,
    and `--all` lists them, which is a useful read when writing a handler:
    an input that should matter and does not is worth a look.

The allowlist is checked in both directions: an entry that no longer matches
an unchecked expectation is stale and also fails the sweep.

Usage:
    tests/tamper_sweep.py [--runner tests/run_vectors] [--vectors tests/test_vectors]
                          [--allowlist tests/tamper_allowlist.txt] [--file NAME.json]
                          [--jobs N] [--all] [--verbose]

Exit status: 0 if every expectation is load-bearing, 1 otherwise, 2 on a
usage or setup error.
"""

import argparse
import concurrent.futures
import copy
import fnmatch
import json
import os
import shutil
import subprocess
import sys
import tempfile

HEX_DIGITS = set("0123456789abcdefABCDEF")
RUN_TIMEOUT_S = 120


def is_expectation(path):
    """True if the leaf's own field name marks it as an expected value."""
    for step in reversed(path):
        if isinstance(step, str):
            return step.startswith("expected") or step.startswith("expect_")
    return False


def is_hex(s):
    return len(s) > 0 and len(s) % 2 == 0 and all(ch in HEX_DIGITS for ch in s)


def mutate(value):
    """Return a value of the same type that differs from `value`."""
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        # Step by 7, not 1: a few checks carry a deliberate +/-1 tolerance
        # (airtime in ms) and a nudge inside it would not be a real change.
        # Stay inside uint32 so the runner's typed reads still work and the
        # failure comes from the comparison, not from a JSON range error.
        return value - 7 if value >= 0x7FFFFFFF else value + 7
    if isinstance(value, float):
        return value + 1.0 if value < 1e6 else value - 1.0
    if isinstance(value, str):
        if value == "":
            return "00"
        if is_hex(value):
            last = value[-1]
            flipped = format(int(last, 16) ^ 0x1, "x")
            return value[:-1] + flipped
        return value + "_tampered"
    raise TypeError(f"unsupported leaf type: {type(value).__name__}")


def leaves(node, path=()):
    """Yield (path, value) for every scalar in a JSON document."""
    if isinstance(node, dict):
        for key, child in node.items():
            yield from leaves(child, path + (key,))
    elif isinstance(node, list):
        for i, child in enumerate(node):
            yield from leaves(child, path + (i,))
    elif node is None:
        return
    else:
        yield path, node


def set_path(doc, path, value):
    node = doc
    for step in path[:-1]:
        node = node[step]
    node[path[-1]] = value


def describe(doc, path):
    """A stable, readable address: file-relative, using vector names not indexes."""
    parts = []
    node = doc
    for step in path:
        if isinstance(step, int):
            child = node[step]
            label = None
            if isinstance(child, dict):
                label = child.get("name")
            parts.append(f"[{label}]" if isinstance(label, str) else f"[{step}]")
        else:
            parts.append(("." if parts else "") + step)
        node = node[step]
    return "".join(parts)


def load_allowlist(path):
    """Lines of `<file glob>:<address glob>  # reason`. Returns [(pattern, reason, lineno)]."""
    entries = []
    if not os.path.exists(path):
        return entries
    with open(path, encoding="utf-8") as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            pattern, sep, reason = line.partition("#")
            pattern, reason = pattern.strip(), reason.strip()
            if not sep or not reason:
                sys.exit(f"{path}:{lineno}: every allowlist entry needs a '# reason'")
            if ":" not in pattern:
                sys.exit(f"{path}:{lineno}: expected '<file>:<field address>'")
            entries.append((pattern, reason, lineno))
    return entries


def run_one(runner, workdir, filename, doc, path):
    """True if the runner FAILED (i.e. noticed the tampering)."""
    case_dir = tempfile.mkdtemp(dir=workdir)
    try:
        tampered = copy.deepcopy(doc)
        set_path(tampered, path, mutate(_get(doc, path)))
        with open(os.path.join(case_dir, filename), "w", encoding="utf-8") as f:
            json.dump(tampered, f)
        try:
            proc = subprocess.run([runner, case_dir], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, timeout=RUN_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            return True
        return proc.returncode != 0
    finally:
        shutil.rmtree(case_dir, ignore_errors=True)


def _get(doc, path):
    node = doc
    for step in path:
        node = node[step]
    return node


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--runner", default="tests/run_vectors")
    ap.add_argument("--vectors", default="tests/test_vectors")
    ap.add_argument("--allowlist", default="tests/tamper_allowlist.txt")
    ap.add_argument("--file", help="only sweep this vector file")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 2)
    ap.add_argument("--all", action="store_true",
                    help="also list unchecked inputs and labels (informational)")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    runner = os.path.abspath(args.runner)
    if not os.access(runner, os.X_OK):
        print(f"runner not found or not executable: {runner} (run `make` first)", file=sys.stderr)
        return 2
    files = sorted(f for f in os.listdir(args.vectors) if f.endswith(".json"))
    if args.file:
        files = [f for f in files if f == args.file]
    if not files:
        print("no vector files to sweep", file=sys.stderr)
        return 2

    allow = load_allowlist(args.allowlist)
    allow_hits = {i: 0 for i in range(len(allow))}

    workdir = tempfile.mkdtemp(prefix="meshy-tamper-")
    survivors = []          # unchecked expectations, not allowlisted
    other_survivors = []    # unchecked inputs / labels (informational)
    total = checked = allowed = expectations = 0
    try:
        # The untouched files must pass on their own, or a "failure" below
        # would prove nothing.
        for filename in files:
            base_dir = tempfile.mkdtemp(dir=workdir)
            shutil.copy(os.path.join(args.vectors, filename), base_dir)
            rc = subprocess.run([runner, base_dir], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=RUN_TIMEOUT_S).returncode
            if rc != 0:
                print(f"{filename}: fails before any tampering (exit {rc}); fix that first", file=sys.stderr)
                return 2

        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            for filename in files:
                with open(os.path.join(args.vectors, filename), encoding="utf-8") as f:
                    doc = json.load(f)
                cases = list(leaves(doc))
                futures = {pool.submit(run_one, runner, workdir, filename, doc, path): path
                           for path, _ in cases}
                file_survivors = 0
                for fut in concurrent.futures.as_completed(futures):
                    path = futures[fut]
                    total += 1
                    expectation = is_expectation(path)
                    expectations += 1 if expectation else 0
                    if fut.result():
                        checked += 1
                        continue
                    address = describe(doc, path)
                    key = f"{filename}:{address}"
                    if not expectation:
                        other_survivors.append(key)
                        continue
                    matched = False
                    for i, (pattern, _, _) in enumerate(allow):
                        if fnmatch.fnmatchcase(key, pattern):
                            allow_hits[i] += 1
                            matched = True
                    if matched:
                        allowed += 1
                    else:
                        survivors.append(key)
                        file_survivors += 1
                if args.verbose or file_survivors:
                    print(f"{filename}: {len(cases)} values, {file_survivors} unchecked expectations")
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    stale = [(allow[i][0], allow[i][2]) for i, hits in allow_hits.items() if hits == 0]
    # A stale entry only means something when the whole suite was swept.
    if args.file:
        stale = []

    print(f"\n{total} values tampered ({expectations} expectations): {checked} caught by the runner, "
          f"{allowed} allowlisted, {len(survivors)} unchecked expectations, "
          f"{len(other_survivors)} inputs/labels with no effect on the outcome")
    if survivors:
        print("\nExpected values the runner does not check (tampering went unnoticed):")
        for key in sorted(survivors):
            print(f"  {key}")
        print("\nEither make the runner check them, or add them to the allowlist with a reason.")
    if args.all and other_survivors:
        print("\nInputs and labels whose change did not affect the outcome (informational):")
        for key in sorted(other_survivors):
            print(f"  {key}")
    if stale:
        print("\nStale allowlist entries (they no longer match any unchecked value):")
        for pattern, lineno in stale:
            print(f"  {args.allowlist}:{lineno}: {pattern}")
    return 1 if (survivors or stale) else 0


if __name__ == "__main__":
    sys.exit(main())
