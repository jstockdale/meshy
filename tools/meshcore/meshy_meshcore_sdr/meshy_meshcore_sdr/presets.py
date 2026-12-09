# SPDX-License-Identifier: BSD-3-Clause
"""Radio presets for MeshCore networks seen in the wild.

Provenance: compiled by the project lead on 2026-11-29 from two public
community sources, the official FAQ at docs.meshcore.io and the network list
at meshcore.ninja (no source code was consulted), and passed to this tool's
author.  These are observations of what networks use, not protocol
requirements: the spec (§5) makes frequency, bandwidth, SF and coding rate
per-deployment settings.  The "spec-default" preset is the spec's §5 default,
which the lead notes is a legacy setting few networks still use.

The coding rate is informational only on receive: the LoRa explicit header
carries the coding rate of every frame, and the decoder reads it from there.
No preset is applied silently; `listen` requires --preset or explicit
--frequency/--bandwidth/--sf.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional, Tuple

PROVENANCE = ("docs.meshcore.io FAQ and meshcore.ninja network list, consulted "
              "2026-11-29 by the project lead (community listings; not normative)")


@dataclass(frozen=True)
class Preset:
    name: str
    frequency_hz: int
    bandwidth_hz: int
    sfs: Tuple[int, ...]
    cr_listed: Optional[str]       # e.g. "4/5"; None when the listing gave none
    region: str
    note: str = ""
    deprecated: bool = False


_P = [
    Preset("us-ca", 910_525_000, 62_500, (7,), "4/5", "USA/Canada",
           "recommended setting; some US networks list CR 4/8 (CR is read from each frame)"),
    Preset("eu-uk-narrow", 869_618_000, 62_500, (8,), "4/8", "EU/UK",
           "a few networks on this frequency list SF7 (add --sf 7,8 to hear both)"),
    Preset("au-narrow", 916_575_000, 62_500, (7,), "4/8", "Australia"),
    Preset("au-mid", 915_075_000, 125_000, (9,), "4/5", "Australia"),
    Preset("au-wide", 915_800_000, 250_000, (10, 11), "4/5", "Australia",
           "listed as SF10 or SF11; both are decoded"),
    Preset("nz", 917_375_000, 62_500, (7,), "4/5", "New Zealand"),
    Preset("f923.125-sf8", 923_125_000, 62_500, (8,), None, "other (seen in listings)"),
    Preset("f927.875-sf7", 927_875_000, 62_500, (7,), None, "other (seen in listings)"),
    Preset("f907.875-sf7", 907_875_000, 62_500, (7,), None, "other (seen in listings)"),
    Preset("f869.525-sf7", 869_525_000, 62_500, (7,), None, "other (seen in listings)"),
    Preset("f869.432-sf7", 869_432_000, 62_500, (7,), None, "other (seen in listings)"),
    Preset("f433.65-sf11", 433_650_000, 250_000, (11,), None, "other (seen in listings)"),
    Preset("f433.375-sf9", 433_375_000, 62_500, (9,), None, "other (seen in listings)"),
    Preset("f920.25-sf8", 920_250_000, 62_500, (8,), None, "other (seen in listings)"),
    Preset("legacy-869.525-sf11", 869_525_000, 250_000, (11,), None, "EU (deprecated)",
           "deprecated but possibly still on air", True),
    Preset("legacy-917.375-sf11", 917_375_000, 250_000, (11,), None, "NZ (deprecated)",
           "deprecated but possibly still on air", True),
    Preset("legacy-920.25-sf11", 920_250_000, 250_000, (11,), None, "(deprecated)",
           "deprecated but possibly still on air", True),
    Preset("spec-default", 915_000_000, 250_000, (10,), "4/5", "spec §5 default",
           "legacy default from the protocol spec"),
]

PRESETS: Dict[str, Preset] = {p.name: p for p in _P}


def format_table() -> str:
    lines = [f"MeshCore radio presets (source: {PROVENANCE})", "",
             f"  {'name':<22} {'MHz':>9}  {'BW kHz':>6}  {'SF':<6} {'CR':<4}  region / note"]
    for p in _P:
        sf = ",".join(str(s) for s in p.sfs)
        note = p.region + (f" - {p.note}" if p.note else "")
        lines.append(f"  {p.name:<22} {p.frequency_hz / 1e6:>9.3f}  {p.bandwidth_hz / 1e3:>6g}  "
                     f"{sf:<6} {p.cr_listed or '-':<4}  {note}")
    lines += ["", "CR is informational on receive: each frame's LoRa header carries its coding rate.",
              "Use: meshy-meshcore-sdr listen --preset NAME [...]"]
    return "\n".join(lines)
