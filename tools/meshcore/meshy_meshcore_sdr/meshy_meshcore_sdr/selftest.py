# SPDX-License-Identifier: BSD-3-Clause
"""Offline acceptance test.

For each radio configuration: every on-air frame of the synthetic vector
pack and the keepalive pack is modulated into a .cu8 file (with manifest)
at a realistic sample rate, SNR, carrier offset and an off-centre tuning;
the file is then received through exactly the `listen` file path
(channelizer, rfcensus decoders, mc-inspect, reference cross-check).

A frame passes when it is received exactly once, with a good LoRa CRC and
the MeshCore sync word, byte-identical to the pack's raw_frame_hex, decoded
by meshy-meshcore with the pack's packet_hash_hex, agreed with by the
reference parser, and (for encrypted types) decrypted with the fixture
keys.  Any other received frame is a failure (spurious decode).
"""
from __future__ import annotations

import io
import json
import tempfile
import time
from contextlib import redirect_stdout
from pathlib import Path
from typing import Dict, List

from . import lora_phy as L
from . import processing as P
from .keys import KeySet

TREE = Path(__file__).resolve().parents[4]      # root of the meshy tree
PACK_SYNTH = TREE / "tests" / "meshcore" / "vectors" / "meshcore_lite_synthetic_vectors.json"
PACK_KEEPALIVE = TREE / "tests" / "meshcore" / "vectors" / "meshcore_lite_keepalive_vectors.json"

SAMPLE_RATE = 1_000_000
# (name, bandwidth, sf, cr index 1..4).  62.5 kHz SF7/SF8 at CR 4/5 and 4/8
# are first-class cases (what most MeshCore networks use).
CONFIGS = [
    ("62.5k-SF7-CR4/5", 62_500, 7, 1),
    ("62.5k-SF7-CR4/8", 62_500, 7, 4),
    ("62.5k-SF8-CR4/5", 62_500, 8, 1),
    ("62.5k-SF8-CR4/8", 62_500, 8, 4),
    ("125k-SF9-CR4/5", 125_000, 9, 1),
    ("250k-SF10-CR4/5", 250_000, 10, 1),
]
QUICK = ["62.5k-SF8-CR4/8", "250k-SF10-CR4/5"]
ENCRYPTED = {0, 1, 2, 5, 6, 7, 8}


def pack_frames() -> List[Dict]:
    from .cli import load_pack_frames
    out = [{"label": lab, "raw": raw, "hash": h} for lab, raw, h in load_pack_frames(PACK_SYNTH)]
    out += [{"label": lab, "raw": raw, "hash": h} for lab, raw, h in load_pack_frames(PACK_KEEPALIVE)]
    return out


def fixture_keys() -> KeySet:
    d = json.loads(PACK_SYNTH.read_text())["fixtures"]
    ks = KeySet()
    for name, c in d["channels"].items():
        ks.channels.append((name, bytes.fromhex(c["psk_hex"])))
    for name, i in d["identities"].items():
        ks.identities.append((name, bytes.fromhex(i["seed_hex"]), bytes.fromhex(i["pubkey_hex"])))
    return ks


def check_dependencies(args) -> List[str]:
    problems = []
    try:
        import numpy  # noqa: F401
    except ImportError:
        problems.append("numpy missing (pip install numpy)")
    from . import rfc
    try:
        rfc.load(getattr(args, "rfcensus", None))
    except rfc.RfcensusError as e:
        problems.append(str(e).splitlines()[0])
    for mod, pip in (("cryptography", "cryptography"), ("nacl", "pynacl")):
        try:
            __import__(mod)
        except ImportError:
            problems.append(f"Python module '{mod}' missing (pip install {pip}); the reference "
                            f"cross-check cannot run")
    for p in (PACK_SYNTH, PACK_KEEPALIVE):
        if not p.is_file():
            problems.append(f"vector pack {p} missing")
    return problems


def run_config(name, bw, sf, cr, frames, keys, args, rfc, ins, ref, workdir: Path) -> Dict:
    from .receiver import RxSettings
    from .session import Session, CHUNK_BYTES
    freq = 915_000_000
    offset = 200_000 if bw < 250_000 else 0     # exercise off-centre tuning
    prm = L.RadioParams(sf=sf, bandwidth_hz=bw, cr=cr)
    sfr = [L.SynthFrame(f["raw"], prm, f["label"]) for f in frames]
    cu8 = workdir / f"selftest-{name.replace('/', '_')}.cu8"
    n = 0
    t0 = time.time()
    with cu8.open("wb") as fp:
        for x, _pl in L.iter_synthesis(sfr, SAMPLE_RATE, freq_offset_hz=offset, cfo_hz=args.cfo,
                                       snr_db=args.snr, gap_s=0.03, seed=sf * 10 + cr):
            b, _ = L.to_cu8(x)
            fp.write(b)
            n += len(x)
    synth_s = time.time() - t0
    P.manifest_path_for(cu8).write_text(json.dumps(
        {"source": "meshy-meshcore-sdr selftest", "sample_rate": SAMPLE_RATE,
         "center_freq_hz": freq - offset, "labels": []}))
    ins.reset()
    settings = RxSettings(frequency_hz=freq, bandwidth_hz=bw, sfs=[sf],
                          sample_rate_hz=SAMPLE_RATE, center_hz=freq - offset)
    proc = P.FrameProcessor(ins, ref)
    sess = Session(rfc=rfc, settings=settings, processor=proc,
                   scrub=P.Scrubber(keys.secret_strings()), quiet=True, out=lambda s: None,
                   disagreements=workdir / f"disagreements-{name.replace('/', '_')}.jsonl")
    t0 = time.time()
    with cu8.open("rb") as fp:
        while True:
            b = fp.read(CHUNK_BYTES)
            if not b:
                break
            sess.feed_cu8(b)
    sess.finish()
    rx_s = time.time() - t0
    sess.close()
    if not args.keep:
        cu8.unlink()
        P.manifest_path_for(cu8).unlink()

    failures = []
    recs = list(sess.records)
    used = set()
    for f in frames:
        hits = [i for i, r in enumerate(recs) if r["raw_frame_hex"] == f["raw"].hex()]
        why = None
        if len(hits) != 1:
            why = f"received {len(hits)} times (want exactly 1)"
        else:
            r = recs[hits[0]]
            used.add(hits[0])
            ins_r = r["mc_inspect"] or {}
            if r["phy"]["crc_status"] != "ok":
                why = f"LoRa CRC {r['phy']['crc_status']}"
            elif r["phy"]["sync_word"] != "0x12":
                why = f"sync word {r['phy']['sync_word']}"
            elif not ins_r.get("decoded"):
                why = f"library: {ins_r.get('decode_status')}"
            elif f["hash"] and ins_r.get("packet_hash_hex") != f["hash"]:
                why = f"packet hash {ins_r.get('packet_hash_hex')} != pack {f['hash']}"
            elif r["crosscheck"]["verdict"] != "agree":
                why = f"cross-check {r['crosscheck']['verdict']}: {r['crosscheck']['differences']}"
            elif ins_r["envelope"]["payload_type"] in ENCRYPTED and \
                    not (ins_r.get("payload") or {}).get("decrypted"):
                why = "not decrypted with the fixture keys"
        if why:
            failures.append(f"{f['label']}: {why}")
    for i, r in enumerate(recs):
        if i not in used:
            failures.append(f"spurious frame {r['raw_frame_hex'][:24]}... "
                            f"(crc {r['phy']['crc_status']})")
    return {"name": name, "frames": len(frames), "received": len(recs), "failures": failures,
            "iq_seconds": n / SAMPLE_RATE, "rx_seconds": rx_s, "synth_seconds": synth_s,
            "disagreements": sess.disagree.n}


def run_selftest(args) -> int:
    problems = check_dependencies(args)
    if args.check_only:
        if problems:
            print("; ".join(problems))
            return 3
        print("selftest dependencies present")
        return 0
    if problems:
        for p in problems:
            print(f"selftest: {p}")
        return 3
    from . import rfc as rfcmod
    from .inspect_client import McInspect, find_binary, InspectError
    from .reference import Reference
    rfc = rfcmod.load(args.rfcensus)
    keys = fixture_keys()
    try:
        ins = McInspect(find_binary(args.mc_inspect), keys)
    except InspectError as e:
        print(f"selftest: {e}")
        return 3
    ref = Reference(args.reference)
    frames = pack_frames()
    configs = [c for c in CONFIGS if not args.quick or c[0] in QUICK]
    print(f"meshy-meshcore-sdr selftest: {len(frames)} pack frames x {len(configs)} configuration(s), "
          f"{SAMPLE_RATE} S/s, SNR {args.snr:g} dB (in the LoRa bandwidth), carrier offset "
          f"{args.cfo:+g} Hz")
    print(f"  mc-inspect {ins.binary} ({ins.version.get('crypto_backend')}); rfcensus "
          f"{rfc.source}")
    results = []
    workdir_ctx = tempfile.TemporaryDirectory() if not args.keep else None
    workdir = Path(workdir_ctx.name) if workdir_ctx else args.keep
    workdir.mkdir(parents=True, exist_ok=True)
    try:
        for name, bw, sf, cr in configs:
            r = run_config(name, bw, sf, cr, frames, keys, args, rfc, ins, ref, workdir)
            results.append(r)
            status = "PASS" if not r["failures"] else "FAIL"
            print(f"  {status}  {name:<18} {r['frames'] - len([f for f in r['failures'] if not f.startswith('spurious')])}"
                  f"/{r['frames']} frames ok, {r['received']} received; "
                  f"{r['iq_seconds']:.1f} s of IQ processed in {r['rx_seconds']:.1f} s")
            for f in r["failures"]:
                print(f"        - {f}")
    finally:
        ins.close()
        if workdir_ctx:
            workdir_ctx.cleanup()
    bad = [r for r in results if r["failures"]]
    print(f"selftest {'FAILED' if bad else 'PASSED'}: {len(results) - len(bad)}/{len(results)} "
          f"configurations clean")
    return 1 if bad else 0
