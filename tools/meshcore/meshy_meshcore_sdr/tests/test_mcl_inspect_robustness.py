# SPDX-License-Identifier: BSD-3-Clause
"""mc-inspect must never crash, hang, or emit malformed JSON, whatever the
input; must answer every non-blank, non-comment line with exactly one JSON
object; and must never echo a secret.  Runs against the ASan/UBSan build
named by MC_INSPECT_ASAN when present (and always against the normal one).
"""
import json
import os
import random
import subprocess
from pathlib import Path

import pytest

SEED_HEX = "11" * 16 + "22" * 16          # test-only secrets, chosen to be greppable
PSK_HEX = "33" * 8 + "44" * 8
SCOPE_HEX = "55" * 16


def _binaries(mc_inspect_bin):
    out = [("normal", mc_inspect_bin)]
    asan = os.environ.get("MC_INSPECT_ASAN")
    if asan:
        out.append(("asan", Path(asan)))
    return out


def _hostile_lines(rng):
    lines = [
        f"identity me {SEED_HEX}", f"channel c {PSK_HEX}", f"scope s {SCOPE_HEX}",
        f"identity bad {SEED_HEX[:-1]}", f"channel c2 {PSK_HEX}zz", f"channel c3 {PSK_HEX}00",
        f"identity x {SEED_HEX} {SEED_HEX}",           # pubkey mismatch
        "frame", "frame a", "frame a b c d e", "frame a zz", "frame a 0", "frame a 00",
        "frame " + "x" * 65 + " 1100", "frame bad/id 1100", "frame a " + "11" * 600,
        "x" * 10000, "\x00\x01\x02", "frame a 11\x0000", "\xff\xfe", "version extra",
        "reset", "unknown " + SEED_HEX, "contact c " + "00" * 31, "scopename n " + "aa" * 70,
        "channel_public", "channel_public p", "channel_public a b", "channel_public bad/name",
        "channel_public " + "n" * 65, "channel_public " + PSK_HEX + " " + PSK_HEX,
        "   ", "# comment " + SEED_HEX, "\t\tframe\tt\t1100\r",
    ]
    # Every header byte with random tails, and structured near-misses.
    for h in range(256):
        n = rng.choice([0, 1, 2, 5, 9, 40, 100, 184, 254, 255, 256, 300])
        lines.append(f"frame h{h} {bytes([h]).hex()}{rng.randbytes(n).hex()}")
    for _ in range(300):
        pt = rng.randrange(16)
        rt = rng.randrange(4)
        plb = rng.randrange(256)
        tc = rng.randbytes(4) if rt in (0, 3) else b""
        body = rng.randbytes(rng.randrange(0, 200))
        raw = bytes([(pt << 2) | rt]) + tc + bytes([plb]) + body
        lines.append(f"frame r{_} {raw.hex()}")
    for _ in range(200):
        lines.append(rng.randbytes(rng.randrange(1, 300)).decode("latin-1").replace("\n", " "))
    return lines


@pytest.mark.parametrize("which", ["normal", "asan"])
def test_hostile_input(which, mc_inspect_bin):
    bins = dict(_binaries(mc_inspect_bin))
    if which not in bins:
        pytest.skip("MC_INSPECT_ASAN not set")
    rng = random.Random(1234)
    lines = _hostile_lines(rng)
    data = ("\n".join(lines) + "\n").encode("latin-1")
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1:abort_on_error=1",
               UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
    p = subprocess.run([str(bins[which])], input=data, capture_output=True, timeout=300, env=env)
    assert p.returncode == 0, p.stderr.decode("latin-1")[-3000:]
    assert p.stderr == b"", p.stderr[:2000]
    out_lines = p.stdout.decode("utf-8").splitlines()     # must be valid UTF-8
    expected = 0
    for l in lines:
        s = l.replace("\r", "").strip(" \t")
        if s and not s.startswith("#"):
            expected += 1
    # "x"*10000 is one line; lines containing \x00 count normally.
    assert len(out_lines) == expected
    kinds = {}
    for l in out_lines:
        o = json.loads(l)                                   # must parse
        assert isinstance(o, dict) and "type" in o
        kinds[o["type"]] = kinds.get(o["type"], 0) + 1
    assert kinds.get("frame", 0) >= 550 and kinds.get("error", 0) >= 20, kinds
    text = p.stdout.decode()
    for secret in (SEED_HEX, PSK_HEX, SCOPE_HEX):
        assert secret not in text.lower()
        assert secret[:32] not in text.lower()


def test_one_line_per_command_interactive(mc_inspect_bin):
    """Parent-process protocol: each command answered before the next is sent."""
    from meshy_meshcore_sdr.inspect_client import McInspect
    with McInspect(mc_inspect_bin) as ins:
        for i in range(50):
            r = ins.frame(f"i{i}", bytes([0x11, 0x00]) + bytes(range(i)))
            assert r["type"] == "frame" and r["id"] == f"i{i}"
