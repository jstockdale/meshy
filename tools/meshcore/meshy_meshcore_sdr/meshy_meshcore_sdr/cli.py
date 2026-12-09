# SPDX-License-Identifier: BSD-3-Clause
"""meshy-meshcore-sdr command line.

Exit status: 0 = clean; 1 = at least one DISAGREEMENT or mc-inspect failure
(file input and decode-hex only; live sessions report but exit 0 unless
--strict) or selftest failure; 2 = usage / settings error; 3 = environment
problem (rfcensus, mc-inspect, rtl_sdr ...).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from . import __version__
from . import presets as presets_mod

EXIT_OK, EXIT_PROBLEMS, EXIT_USAGE, EXIT_ENV = 0, 1, 2, 3


LIVE_DEFAULT_OFFSET_HZ = 200_000


def _err(msg: str) -> None:
    print(f"meshy-meshcore-sdr: {msg}", file=sys.stderr)


def _sf_list(text: str) -> List[int]:
    try:
        sfs = sorted({int(t) for t in text.split(",") if t.strip()})
    except ValueError:
        raise argparse.ArgumentTypeError("--sf takes a number or a list like 7,8")
    if not sfs:
        raise argparse.ArgumentTypeError("--sf is empty")
    return sfs


def _bandwidth(text: str) -> int:
    t = text.strip().lower()
    try:
        if t.endswith("k") or t.endswith("khz"):
            v = float(t.rstrip("khz")) * 1000
        else:
            v = float(t)
    except ValueError:
        raise argparse.ArgumentTypeError(f"cannot read bandwidth {text!r}")
    return int(round(v))


def _add_key_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("keys (secrets never reach any output)")
    g.add_argument("--psk", action="append", default=[], metavar="NAME:HEX",
                   help="channel PSK, 16 or 32 bytes (repeatable)")
    g.add_argument("--identity", action="append", default=[], metavar="NAME:SEEDHEX",
                   help="own identity seed, 32 bytes (repeatable)")
    g.add_argument("--contact", action="append", default=[], metavar="NAME:PUBHEX",
                   help="known contact public key (repeatable)")
    g.add_argument("--scope", action="append", default=[], metavar="NAME:#scope",
                   help="public transport scope name (repeatable)")
    g.add_argument("--keys", type=Path, metavar="FILE",
                   help="JSON keys file (see tools/meshcore/README.md); keeps secrets out of shell history")


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--rfcensus", metavar="PATH", help="rfcensus checkout (else $MESHY_MESHCORE_SDR_RFCENSUS "
                   "or the installed package)")
    p.add_argument("--mc-inspect", metavar="PATH", help="mc-inspect binary "
                   "(else $MESHY_MESHCORE_SDR_MC_INSPECT, PATH, or the build tree)")
    p.add_argument("--reference", type=Path, metavar="PATH",
                   help="reference parser (default: tests/meshcore/vectors/meshcore_synth.py)")


def _add_outputs(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("outputs")
    g.add_argument("--jsonl", type=Path, help="one JSON record per frame")
    g.add_argument("--vectors", type=Path, help="distinct frames as a vector pack")
    g.add_argument("--disagreements", type=Path,
                   help="where DISAGREEMENT records go (default: "
                        "./meshy-meshcore-sdr-disagreements-<UTC>.jsonl, created only if needed)")
    g.add_argument("--no-plaintext", action="store_true",
                   help="do not store or print decrypted contents")
    g.add_argument("--quiet", action="store_true", help="no per-frame lines")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="meshy-meshcore-sdr",
                                 description="Receive-only SDR test instrument for meshy-meshcore.")
    ap.add_argument("--version", action="version", version=f"meshy-meshcore-sdr {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("listen", help="receive from a .cu8 file, rtl_sdr or rtl_tcp")
    src = p.add_mutually_exclusive_group()
    src.add_argument("capture", nargs="?", type=Path, help="cu8 IQ file")
    src.add_argument("--rtl-sdr", action="store_true", help="live: spawn rtl_sdr")
    src.add_argument("--rtl-tcp", metavar="HOST:PORT", help="live: connect to rtl_tcp")
    r = p.add_argument_group("radio (no silent default: give --preset or all three of "
                             "--frequency, --bandwidth, --sf)")
    r.add_argument("--preset", help="see `meshy-meshcore-sdr list-presets`")
    r.add_argument("--frequency", type=int, help="LoRa channel frequency, Hz")
    r.add_argument("--bandwidth", type=_bandwidth, help="Hz, or e.g. 62.5k")
    r.add_argument("--sf", type=_sf_list, help="spreading factor or list, e.g. 7,8")
    r.add_argument("--offset-hz", type=int, default=None,
                   help="signal frequency minus capture centre (live: the dongle is tuned to "
                        "frequency - offset, default 200000 for bandwidths below 250 kHz at "
                        ">= 900 kS/s, else 0; file: overrides the manifest)")
    r.add_argument("--sample-rate", type=int, help="IQ rate (default 1000000)")
    r.add_argument("--center-freq", type=int, help="file without manifest: capture centre, Hz")
    r.add_argument("--no-channel-filter", action="store_true",
                   help="let rfcensus mix/resample itself (diagnostic; less sensitive)")
    d = p.add_argument_group("dongle (live)")
    d.add_argument("--device", type=int, default=0, help="rtl_sdr device index")
    d.add_argument("--gain", type=float, default=-1, help="tuner gain dB (-1 = AGC)")
    d.add_argument("--ppm", type=int, default=0, help="frequency correction, ppm")
    d.add_argument("--max-runtime", type=float, help="stop after this many seconds")
    d.add_argument("--reader-buffer-secs", type=float, default=2.0)
    p.add_argument("--record", type=Path, metavar="FILE.cu8", help="save raw IQ + manifest")
    p.add_argument("--pcap", type=Path, help="LoRaTap PCAP of CRC-good frames")
    p.add_argument("--decode-bad-crc", action="store_true",
                   help="also decode frames whose LoRa CRC failed")
    p.add_argument("--strict", action="store_true",
                   help="live: exit 1 on any DISAGREEMENT (file input always does)")
    _add_outputs(p)
    _add_key_args(p)
    _add_common(p)

    p = sub.add_parser("decode-hex", help="decode frames given as hex (no radio)")
    p.add_argument("hex", nargs="*", help="frame hex")
    p.add_argument("--file", type=Path, help="file of frames: hex per line, or JSONL with "
                   "raw_frame_hex (e.g. meshcore_capture.py sniff output)")
    _add_outputs(p)
    _add_key_args(p)
    _add_common(p)

    p = sub.add_parser("synth", help="frames -> .cu8 IQ file + manifest")
    p.add_argument("output", type=Path)
    p.add_argument("--hex", action="append", default=[], help="frame hex (repeatable)")
    p.add_argument("--pack", type=Path, action="append", default=[],
                   help="vector pack JSON (raw_frame_hex / full_frame_on_wire entries)")
    p.add_argument("--frames-file", type=Path, help="hex frame per line")
    p.add_argument("--preset")
    p.add_argument("--frequency", type=int)
    p.add_argument("--bandwidth", type=_bandwidth)
    p.add_argument("--sf", type=int)
    p.add_argument("--cr", type=int, default=5, choices=[5, 6, 7, 8], help="4/N")
    p.add_argument("--sample-rate", type=int, default=1_000_000)
    p.add_argument("--offset-hz", type=int, default=0, help="signal minus capture centre")
    p.add_argument("--cfo", type=float, default=0.0, help="carrier offset, Hz")
    p.add_argument("--clock-ppm", type=float, default=0.0)
    p.add_argument("--snr", default="20", help="dB in the LoRa bandwidth, or 'none'")
    p.add_argument("--gap", type=float, default=0.05, help="seconds between frames")
    p.add_argument("--amplitude", type=float, default=0.3)
    p.add_argument("--sync-word", type=lambda s: int(s, 0), default=0x12)
    p.add_argument("--sync-model", default="measured", choices=["measured", "nominal"])
    p.add_argument("--seed", type=int, default=1)

    p = sub.add_parser("selftest", help="offline acceptance test (modulate, demodulate, decode)")
    p.add_argument("--check-only", action="store_true", help="only check dependencies")
    p.add_argument("--quick", action="store_true", help="fewer configurations")
    p.add_argument("--snr", type=float, default=10.0)
    p.add_argument("--cfo", type=float, default=1500.0)
    p.add_argument("--keep", type=Path, help="keep the generated .cu8 files here")
    _add_common(p)

    p = sub.add_parser("doctor", help="check the environment")
    _add_common(p)

    sub.add_parser("list-presets", help="known MeshCore radio settings")
    return ap


# ---------------------------------------------------------------------------

def _keys(args):
    from .keys import KeySet, KeyError_
    ks = KeySet()
    warns = []
    try:
        if getattr(args, "keys", None):
            warns += ks.load_file(args.keys)
        for a in args.psk:
            ks.add_psk_arg(a)
        for a in args.identity:
            ks.add_identity_arg(a)
        for a in args.contact:
            ks.add_contact_arg(a)
        for a in args.scope:
            ks.add_scope_arg(a)
    except KeyError_ as e:
        raise SystemExit(_usage(str(e)))
    for w in warns:
        _err(f"warning: {w}")
    return ks


def _usage(msg: str) -> int:
    _err(msg)
    return EXIT_USAGE


def _env_setup(args, keys, need_rfc: bool):
    from . import rfc as rfcmod
    from .inspect_client import McInspect, find_binary, InspectError
    from .reference import Reference
    rfc = None
    if need_rfc:
        try:
            rfc = rfcmod.load(args.rfcensus)
        except rfcmod.RfcensusError as e:
            _err(str(e))
            raise SystemExit(EXIT_ENV)
    try:
        ins = McInspect(find_binary(args.mc_inspect), keys)
    except InspectError as e:
        _err(str(e))
        raise SystemExit(EXIT_ENV)
    ref = Reference(args.reference)
    if not ref.available:
        _err(f"warning: {ref.error}; frames will not be cross-checked")
    return rfc, ins, ref


def _radio_from_args(args):
    """(frequency, bandwidth, sfs, preset_name) - no silent default."""
    if args.preset:
        pr = presets_mod.PRESETS.get(args.preset)
        if pr is None:
            raise SystemExit(_usage(f"unknown preset {args.preset!r}; see `meshy-meshcore-sdr list-presets`"))
        f = args.frequency or pr.frequency_hz
        bw = args.bandwidth or pr.bandwidth_hz
        sfs = args.sf or list(pr.sfs)
        return f, bw, sfs, pr.name
    missing = [n for n, v in (("--frequency", args.frequency), ("--bandwidth", args.bandwidth),
                              ("--sf", args.sf)) if not v]
    if missing:
        raise SystemExit(_usage(
            "no radio settings: give --preset NAME (see `meshy-meshcore-sdr list-presets`) or all of "
            "--frequency, --bandwidth and --sf (missing: " + ", ".join(missing) + ")"))
    return args.frequency, args.bandwidth, args.sf, None


def cmd_listen(args) -> int:
    from . import processing as P
    from .receiver import RxSettings, validate_settings
    from .session import (Session, make_rtl_sdr_source, make_rtl_tcp_source, read_manifest,
                          valid_rtl_rate, StdinLabels, CHUNK_BYTES)
    live = bool(args.rtl_sdr or args.rtl_tcp)
    if not live and args.capture is None:
        return _usage("give a capture file, --rtl-sdr or --rtl-tcp HOST:PORT")
    freq, bw, sfs, preset = _radio_from_args(args)
    fs = args.sample_rate
    manifest = None
    start_time = None
    file_labels = []
    if live:
        fs = fs or 1_000_000
        if not valid_rtl_rate(fs):
            return _usage(f"sample rate {fs} is not one an RTL-SDR supports "
                          f"(225001-300000 or 900001-3200000 S/s)")
        if args.offset_hz is not None:
            offset = args.offset_hz
        else:
            # Keep narrow channels off the dongle's DC spike / LO leakage at
            # the centre of the capture (printed in the settings header).
            offset = LIVE_DEFAULT_OFFSET_HZ if (bw < 250_000 and fs >= 900_001) else 0
        center = freq - offset
    else:
        if not args.capture.is_file():
            return _usage(f"{args.capture} not found")
        manifest = read_manifest(args.capture)
        if manifest:
            fs = fs or int(manifest["sample_rate"])
            center = int(manifest["center_freq_hz"])
            if args.center_freq and args.center_freq != center:
                return _usage(f"--center-freq {args.center_freq} contradicts the manifest ({center})")
            if args.offset_hz is not None and args.offset_hz != freq - center:
                _err(f"note: --offset-hz {args.offset_hz} overrides the manifest's "
                     f"{freq - center} (capture centre treated as {freq - args.offset_hz})")
                center = freq - args.offset_hz
            file_labels = manifest.get("labels", [])
            if manifest.get("started_utc"):
                start_time = datetime.fromisoformat(manifest["started_utc"])
        else:
            fs = fs or 1_000_000
            if args.center_freq:
                center = args.center_freq
            else:
                center = freq - (args.offset_hz or 0)
            _err(f"note: no manifest for {args.capture}; assuming {fs} S/s, capture centre "
                 f"{center} Hz (override with --sample-rate / --center-freq)")
    settings = RxSettings(frequency_hz=freq, bandwidth_hz=bw, sfs=sfs, sample_rate_hz=fs,
                          center_hz=center, channel_filter=not args.no_channel_filter)
    keys = _keys(args)
    rfc, ins, ref = _env_setup(args, keys, need_rfc=True)
    errs = validate_settings(settings, rfc.lora_native.LORA_BW)
    if errs:
        for e in errs:
            _err(e)
        ins.close()
        return EXIT_USAGE
    scrub = P.Scrubber(keys.secret_strings())
    print(f"# meshy-meshcore-sdr {'live via ' + ('rtl_sdr' if args.rtl_sdr else 'rtl_tcp ' + args.rtl_tcp) if live else 'file ' + str(args.capture)}")
    print(f"# settings: {freq / 1e6:.6f} MHz, BW {bw / 1e3:g} kHz, SF {','.join(map(str, sfs))}"
          f"{' (preset ' + preset + ')' if preset else ''}; sync word 0x12; coding rate from "
          f"each frame's header")
    print(f"# capture: centre {center / 1e6:.6f} MHz, {fs} S/s, signal offset {freq - center:+d} Hz")
    print(f"# rfcensus: {rfc.source} (native API {rfc.api_version}, {rfc.load_mode}); "
          f"mc-inspect: {ins.binary} ({ins.version.get('crypto_backend')}, library "
          f"{ins.version.get('library_version')}, Ed25519 {'yes' if ins.version.get('ed25519_available') else 'NO'})")
    print(f"# keys: {keys.summary()}; reference cross-check: "
          f"{'on' if ref.available else 'OFF (' + str(ref.error) + ')'}")
    for name, h in ins.channel_hashes().items():
        print(f"#   channel {name}: hash 0x{h}")
    record_info = None
    if args.record:
        record_info = {"source": "meshy-meshcore-sdr listen --record", "sample_rate": fs,
                       "center_freq_hz": center, "started_utc": P.utc_now(),
                       "radio": {"frequency_hz": freq, "bandwidth_hz": bw, "sfs": sfs,
                                 "preset": preset},
                       "dongle": {"device": args.device, "gain_db": args.gain, "ppm": args.ppm}
                       if live else None}
    raw = None
    if live:
        try:
            if args.rtl_sdr:
                raw = make_rtl_sdr_source(rfc.iq_source, args.device, center, fs, args.gain,
                                          args.ppm)
            else:
                raw = make_rtl_tcp_source(rfc.iq_source, args.rtl_tcp, center, fs, args.gain,
                                          args.ppm)
        except RuntimeError as e:
            _err(str(e))
            ins.close()
            return EXIT_ENV
    proc = P.FrameProcessor(ins, ref, no_plaintext=args.no_plaintext,
                            decode_bad_crc=args.decode_bad_crc)
    sess = Session(rfc=rfc, settings=settings, processor=proc, scrub=scrub, jsonl=args.jsonl,
                   pcap=args.pcap, vectors=args.vectors, disagreements=args.disagreements,
                   record=args.record, record_info=record_info, quiet=args.quiet, live=live,
                   ppm=args.ppm, start_time=start_time, file_labels=file_labels,
                   session_info={"preset": preset, "source": "live" if live else str(args.capture)})
    source = None
    labels = None
    rc = EXIT_OK
    t0 = time.time()
    try:
        if live:
            source = rfc.iq_reader.IqReader(raw, sample_rate_hz=fs,
                                            ring_capacity_secs=args.reader_buffer_secs,
                                            chunk_size=CHUNK_BYTES)
            source.start()
            labels = StdinLabels()
            print("# listening; type a line + Enter to insert a label, Ctrl-C to stop")
            got_any = False
            for chunk in source:
                got_any = True
                for ts, text in labels.drain():
                    sess.add_label(ts, text)
                sess.feed_cu8(chunk)
                if args.max_runtime and time.time() - t0 >= args.max_runtime:
                    print("# max-runtime reached")
                    break
            fail = getattr(raw, "failure", lambda: None)()
            if fail:
                _err(fail)
                rc = EXIT_ENV
            elif not got_any:
                _err("the IQ source delivered no samples")
                rc = EXIT_ENV
        else:
            with args.capture.open("rb") as fp:
                while True:
                    b = fp.read(CHUNK_BYTES)
                    if not b:
                        break
                    sess.feed_cu8(b)
    except KeyboardInterrupt:
        print("\n# interrupted")
    finally:
        if labels:
            labels.stop()
        if source is not None:
            st = source.stats()
            source.close()
            if st.ring.samples_dropped:
                _err(f"WARNING: {st.ring.samples_dropped} samples "
                     f"({st.ring.samples_dropped / fs:.1f} s) were dropped in "
                     f"{st.ring.overflow_events} overflow(s) because processing fell behind "
                     f"the dongle; frames in those gaps were lost (raise "
                     f"--reader-buffer-secs, lower --sample-rate, or decode fewer SFs)")
        sess.finish()
        sess.close()
        ins.close()
    if rc == EXIT_OK and sess.problem_count and (not live or args.strict):
        rc = EXIT_PROBLEMS
    return rc


def _hex_frames(args) -> List[tuple]:
    out = []
    for h in args.hex:
        out.append((None, h))
    if args.file:
        for i, line in enumerate(args.file.read_text().splitlines()):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("{"):
                try:
                    o = json.loads(s)
                except json.JSONDecodeError:
                    raise SystemExit(_usage(f"{args.file}:{i + 1}: invalid JSON"))
                if "raw_frame_hex" in o:
                    out.append((o.get("label"), o["raw_frame_hex"]))
                continue
            out.append((None, s))
    frames = []
    for label, h in out:
        try:
            frames.append((label, bytes.fromhex(h.replace(" ", "").replace(":", ""))))
        except ValueError:
            raise SystemExit(_usage(f"not hex: {h[:40]!r}"))
    return frames


def cmd_decode_hex(args) -> int:
    from . import processing as P
    frames = _hex_frames(args)
    if not frames:
        return _usage("no frames given")
    keys = _keys(args)
    _, ins, ref = _env_setup(args, keys, need_rfc=False)
    scrub = P.Scrubber(keys.secret_strings())
    proc = P.FrameProcessor(ins, ref, no_plaintext=args.no_plaintext)
    jsonl = P.JsonlWriter(args.jsonl, scrub) if args.jsonl else None
    vec = P.VectorsWriter(args.vectors, scrub, {"source": "decode-hex"}) if args.vectors else None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dis = P.LazyJsonl(args.disagreements or Path(f"meshy-meshcore-sdr-disagreements-{stamp}.jsonl"), scrub)
    try:
        for label, raw in frames:
            rec = proc.process(raw, phy=None, label=label)
            if jsonl:
                jsonl.write(rec)
            if vec:
                vec.add(rec)
            if rec["crosscheck"]["verdict"] in ("DISAGREEMENT", "INSPECT_FAILURE"):
                dis.write(rec)
            if not args.quiet:
                print(scrub(P.format_line(rec)))
    finally:
        ins.close()
        for w in (jsonl, vec, dis):
            if w:
                w.close()
    c = proc.counts
    print(f"# {c['frames']} frame(s): {c['decoded']} decoded, {c['decrypted']} decrypted; "
          f"cross-check {c['agree']} agree, {c['both_reject']} both reject, "
          f"{c['disagree']} DISAGREEMENT, {c['inspect_failure']} mc-inspect failure(s)")
    if dis.n:
        print(f"# DISAGREEMENTS written to {dis.path}")
    return EXIT_PROBLEMS if (c["disagree"] or c["inspect_failure"]) else EXIT_OK


def load_pack_frames(path: Path) -> List[tuple]:
    """(label, raw bytes, expected packet hash or None) from a vector pack."""
    d = json.loads(Path(path).read_text())
    out = []
    for v in d.get("vectors", []):
        if "raw_frame_hex" in v:
            out.append((v["label"], bytes.fromhex(v["raw_frame_hex"]), v.get("packet_hash_hex")))
        elif "full_frame_on_wire" in v:
            w = v["full_frame_on_wire"]
            out.append((v["label"], bytes.fromhex(w["raw_frame_hex"]), w.get("packet_hash_hex")))
    return out


def cmd_synth(args) -> int:
    from . import lora_phy as L
    from .processing import manifest_path_for
    frames = [(None, bytes.fromhex(h)) for h in args.hex]
    for pk in args.pack:
        frames += [(lab, raw) for lab, raw, _ in load_pack_frames(pk)]
    if args.frames_file:
        frames += [(None, bytes.fromhex(l.strip())) for l in args.frames_file.read_text().splitlines()
                   if l.strip() and not l.startswith("#")]
    if not frames:
        return _usage("no frames: use --hex, --pack or --frames-file")
    if args.preset:
        pr = presets_mod.PRESETS.get(args.preset)
        if not pr:
            return _usage(f"unknown preset {args.preset!r}")
        freq, bw, sf = args.frequency or pr.frequency_hz, args.bandwidth or pr.bandwidth_hz, args.sf or pr.sfs[0]
    else:
        if not (args.bandwidth and args.sf):
            return _usage("give --preset or --bandwidth and --sf")
        freq, bw, sf = args.frequency or 915_000_000, args.bandwidth, args.sf
    snr = None if str(args.snr).lower() == "none" else float(args.snr)
    prm = L.RadioParams(sf=sf, bandwidth_hz=bw, cr=args.cr - 4, sync_word=args.sync_word,
                        sync_model=args.sync_model)
    cap = L.max_decodable_payload(sf, prm.cr, prm.ldro_effective())
    for lab, raw in frames:
        if len(raw) > cap:
            _err(f"warning: frame {lab or raw[:4].hex()} ({len(raw)} B) needs more than "
                 f"{L.DEMOD_SYMBOL_CAP} data symbols at SF{sf} CR4/{args.cr}; rfcensus cannot "
                 f"decode it (max {cap} B)")
    sfr = [L.SynthFrame(raw, prm, lab or f"frame{i}") for i, (lab, raw) in enumerate(frames)]
    placements = []
    clipped = 0.0
    n = 0
    with args.output.open("wb") as fp:
        for x, pl in L.iter_synthesis(sfr, args.sample_rate, freq_offset_hz=args.offset_hz,
                                      cfo_hz=args.cfo, clock_ppm=args.clock_ppm, snr_db=snr,
                                      gap_s=args.gap, amplitude=args.amplitude, seed=args.seed):
            b, c = L.to_cu8(x)
            clipped = max(clipped, c)
            fp.write(b)
            n += len(x)
            if pl:
                placements.append(pl)
    man = {"source": "meshy-meshcore-sdr synth", "sample_rate": args.sample_rate,
           "center_freq_hz": freq - args.offset_hz, "started_utc": None,
           "format": "cu8 (interleaved unsigned 8-bit IQ pairs)", "n_samples": n,
           "duration_seconds": round(n / args.sample_rate, 3),
           "radio": {"frequency_hz": freq, "bandwidth_hz": bw, "sfs": [sf],
                     "cr": f"4/{args.cr}", "sync_word": f"0x{args.sync_word:02x}",
                     "sync_model": args.sync_model, "ldro": prm.ldro_effective()},
           "impairments": {"snr_db_in_bandwidth": snr, "cfo_hz": args.cfo,
                           "clock_ppm": args.clock_ppm, "amplitude": args.amplitude,
                           "max_fraction_clipped": clipped},
           "labels": [{"sample_offset": p.start_sample, "ts": None, "text": p.label}
                      for p in placements],
           "frames": [p.__dict__ for p in placements]}
    manifest_path_for(args.output).write_text(json.dumps(man, indent=1) + "\n")
    print(f"wrote {args.output} ({n} samples, {n / args.sample_rate:.2f} s, {len(placements)} "
          f"frame(s)) and {manifest_path_for(args.output)}")
    return EXIT_OK


def cmd_list_presets(args) -> int:
    print(presets_mod.format_table())
    return EXIT_OK


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "listen":
            return cmd_listen(args)
        if args.cmd == "decode-hex":
            return cmd_decode_hex(args)
        if args.cmd == "synth":
            return cmd_synth(args)
        if args.cmd == "selftest":
            from .selftest import run_selftest
            return run_selftest(args)
        if args.cmd == "doctor":
            from .doctor import run_doctor
            return run_doctor(args)
        if args.cmd == "list-presets":
            return cmd_list_presets(args)
    except SystemExit as e:
        return int(e.code) if isinstance(e.code, int) else EXIT_USAGE
    return EXIT_USAGE
