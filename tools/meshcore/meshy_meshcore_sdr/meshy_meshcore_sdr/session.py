# SPDX-License-Identifier: BSD-3-Clause
"""A receive session: IQ source -> Receiver -> FrameProcessor -> outputs."""
from __future__ import annotations

import json
import select
import shutil
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional

import numpy as np

from . import processing as P
from .channelizer import cu8_bytes_to_complex
from .receiver import Receiver, RxSettings, cfo_advice

CHUNK_BYTES = 1 << 16          # 64 KiB of cu8 = 32768 samples


# ---------------------------------------------------------------------------
# Live sources
# ---------------------------------------------------------------------------

def valid_rtl_rate(fs: int) -> bool:
    """librtlsdr accepts 225001..300000 and 900001..3200000 S/s."""
    return 225_001 <= fs <= 300_000 or 900_001 <= fs <= 3_200_000


def make_rtl_sdr_source(iq_source_mod, device: int, freq: int, fs: int, gain: float, ppm: int):
    """rtl_sdr subprocess whose stderr is kept, so that a failure (no dongle,
    device busy, kernel driver attached) is reported with rtl_sdr's own words."""
    base = iq_source_mod.IQSource

    class RtlSdrSource(base):
        def __init__(self):
            super().__init__(CHUNK_BYTES)
            if shutil.which("rtl_sdr") is None:
                raise RuntimeError(
                    "rtl_sdr not found on PATH.  Install the rtl-sdr tools "
                    "(Debian/Ubuntu: sudo apt install rtl-sdr; macOS: brew install librtlsdr).")
            args = ["rtl_sdr", "-d", str(device), "-f", str(freq), "-s", str(fs)]
            if gain >= 0:
                args += ["-g", f"{gain:g}"]
            if ppm:
                args += ["-p", str(ppm)]
            args += ["-"]
            self.args = args
            self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE,
                                         bufsize=0)
            self.err = deque(maxlen=40)
            self._t = threading.Thread(target=self._drain, daemon=True)
            self._t.start()

        def _drain(self):
            for line in iter(self.proc.stderr.readline, b""):
                self.err.append(line.decode("utf-8", "replace").rstrip())

        def read(self, n):
            return self.proc.stdout.read(n)

        def failure(self) -> Optional[str]:
            rc = self.proc.poll()
            if rc is None or rc == 0:
                return None
            self._t.join(timeout=1)
            text = "\n    ".join(self.err) or "(no output)"
            hint = ""
            joined = " ".join(self.err).lower()
            if "no supported devices" in joined:
                hint = "No RTL-SDR dongle is visible: check the USB connection (meshy-meshcore-sdr doctor)."
            elif "usb_claim_interface" in joined or "busy" in joined:
                hint = ("The dongle is in use: another program has it, or the kernel's DVB "
                        "driver is attached (sudo modprobe -r dvb_usb_rtl28xxu, and blacklist it).")
            return f"rtl_sdr exited with status {rc}:\n    {text}" + (f"\n  {hint}" if hint else "")

        def close(self):
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
            super().close()

    return RtlSdrSource()


def make_rtl_tcp_source(iq_source_mod, hostport: str, freq: int, fs: int, gain: float, ppm: int):
    host, _, port = hostport.rpartition(":")
    if not host:
        host, port = hostport, "1234"
    cfg = iq_source_mod.RtlSdrConfig(freq_hz=freq, sample_rate_hz=fs,
                                     gain_tenths_db=int(round(gain * 10)) if gain >= 0 else -1,
                                     ppm=ppm)
    try:
        return iq_source_mod.RtlTcpSource(host, int(port), cfg, chunk_size=CHUNK_BYTES)
    except (ConnectionRefusedError, OSError) as e:
        raise RuntimeError(
            f"cannot connect to rtl_tcp at {host}:{port} ({e}).  Start it first, e.g.\n"
            f"    rtl_tcp -a 127.0.0.1 -p {port}\n"
            f"(note: meshy-meshcore-sdr sets frequency, rate, gain and ppm over the connection)")


class StdinLabels:
    """Lines typed while listening become label markers (as in the spec
    author's `sniff`: a leading '#' is stripped)."""

    def __init__(self):
        self.q: deque = deque()
        self._stop = False
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()

    def _run(self):
        while not self._stop:
            try:
                r, _, _ = select.select([sys.stdin], [], [], 0.2)
            except (ValueError, OSError):
                return
            if r:
                line = sys.stdin.readline()
                if not line:
                    return
                line = line.strip()
                if line:
                    self.q.append((P.utc_now(), line.lstrip("# ").strip() if line.startswith("#") else line))

    def drain(self):
        while self.q:
            yield self.q.popleft()

    def stop(self):
        self._stop = True


# ---------------------------------------------------------------------------
# Session
# ---------------------------------------------------------------------------

class Session:
    def __init__(self, *, rfc, settings: RxSettings, processor: P.FrameProcessor,
                 scrub: P.Scrubber, jsonl: Optional[Path] = None, pcap: Optional[Path] = None,
                 vectors: Optional[Path] = None, disagreements: Optional[Path] = None,
                 record: Optional[Path] = None, record_info: Optional[Dict] = None,
                 quiet: bool = False, live: bool = False, ppm: float = 0.0,
                 out: Callable[[str], None] = print, start_time: Optional[datetime] = None,
                 file_labels: Optional[List[Dict]] = None, session_info: Optional[Dict] = None):
        self.rfc, self.s, self.proc, self.scrub = rfc, settings, processor, scrub
        self.receiver = Receiver(rfc.lora_native, settings)
        self.quiet, self.live, self.ppm, self.out = quiet, live, ppm, out
        self.start_time = start_time
        self.records: List[Dict] = []
        self.cfos: List[float] = []
        self.label: Optional[str] = None
        self.file_labels = sorted(file_labels or [], key=lambda l: l["sample_offset"])
        self._file_label_i = 0
        n_max = 1 << max(settings.sfs)
        self._label_lag = (700 * n_max * settings.sample_rate_hz) // settings.bandwidth_hz
        self.jsonl = P.JsonlWriter(jsonl, scrub) if jsonl else None
        self.pcap = P.PcapWriter(rfc.pcap_loratap, pcap) if pcap else None
        radio = {"frequency_hz": settings.frequency_hz, "bandwidth_hz": settings.bandwidth_hz,
                 "sfs": settings.sfs, "sync_word": "0x12"}
        self.vectors = P.VectorsWriter(vectors, scrub, radio) if vectors else None
        if disagreements is None:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            disagreements = Path(f"meshy-meshcore-sdr-disagreements-{stamp}.jsonl")
        self.disagree = P.LazyJsonl(disagreements, scrub)
        self.recorder = P.IqRecorder(record, record_info or {}) if record else None
        self._hf_reported = 0
        self.session_info = session_info or {}
        for n in self.receiver.notes:
            self._say(f"# note: {n}")
        if self.jsonl:
            self.jsonl.write({"kind": "session_start", "ts": P.utc_now(), "tool": "meshy-meshcore-sdr",
                              "radio": radio, "receiver_mode": self.receiver.mode,
                              **self.session_info})

    def _say(self, text: str) -> None:
        self.out(self.scrub(text))

    def _ts_for(self, sample_offset: int) -> str:
        if self.start_time is None:
            return P.utc_now()
        t = self.start_time + timedelta(seconds=sample_offset / self.s.sample_rate_hz)
        return t.isoformat(timespec="milliseconds")

    def add_label(self, ts: str, text: str) -> None:
        self.label = text
        rec = {"kind": "label", "ts": ts, "text": text, "sample_offset": self.receiver.n_in}
        if self.jsonl:
            self.jsonl.write(rec)
        if self.recorder:
            self.recorder.label(self.receiver.n_in, ts, text)
        self._say(f"# label: {text}")

    def _file_label_at(self, offset: int) -> Optional[str]:
        cur = None
        for l in self.file_labels:
            if l["sample_offset"] <= offset:
                cur = l["text"]
        return cur

    def feed_cu8(self, b: bytes) -> None:
        if self.recorder:
            self.recorder.write(b)
        self.feed(cu8_bytes_to_complex(b))

    def _replay_file_labels(self, upto: int) -> None:
        """Labels from a capture's manifest become label records again (in
        stream order), so a replayed session's JSONL matches the live one."""
        while self._file_label_i < len(self.file_labels) and \
                self.file_labels[self._file_label_i]["sample_offset"] < upto:
            l = self.file_labels[self._file_label_i]
            self._file_label_i += 1
            rec = {"kind": "label", "ts": l.get("ts") or self._ts_for(l["sample_offset"]),
                   "text": l["text"], "sample_offset": l["sample_offset"], "from_manifest": True}
            if self.jsonl:
                self.jsonl.write(rec)
            self._say(f"# label (from the capture's manifest): {l['text']}")

    def feed(self, x: np.ndarray) -> None:
        for pp in self.receiver.feed(x):
            self._handle(pp)
        # A label with no frame after it yet: emit it once no frame that
        # started before it can still be pending (longest frame + holdback).
        self._replay_file_labels(self.receiver.n_in - self._label_lag)
        self._report_header_failures()

    def finish(self) -> None:
        for pp in self.receiver.flush():
            self._handle(pp)
        self._replay_file_labels(1 << 62)
        self._report_header_failures()

    def _handle(self, pp) -> None:
        phy = P.phy_dict(pp, self.s, self.s.sample_rate_hz, self.s.center_hz)
        # The reported position is up to one symbol before the frame's first
        # sample, and a label is placed at (or just before) the frame it names.
        pos = pp.sample_offset + self.receiver._sym_in
        self._replay_file_labels(pos + 1)
        label = self.label if self.file_labels == [] else self._file_label_at(pos)
        rec = self.proc.process(pp.payload, phy=phy, label=label, ts=self._ts_for(pp.sample_offset))
        if pp.crc_status == "ok" and pp.observed_sync_word == 0x12:
            self.cfos.append(pp.cfo_hz)
        self.emit(rec)

    def emit(self, rec: Dict) -> None:
        self.records.append(rec)
        if self.jsonl:
            self.jsonl.write(rec)
        if rec["crosscheck"]["verdict"] in ("DISAGREEMENT", "INSPECT_FAILURE"):
            self.disagree.write(rec)
        if self.vectors and rec.get("decode_attempted"):
            self.vectors.add(rec)
        if self.pcap and rec.get("phy") and rec["phy"]["crc_status"] == "ok":
            ts = datetime.fromisoformat(rec["ts"]).timestamp()
            self.pcap.write(bytes.fromhex(rec["raw_frame_hex"]), rec["phy"], ts)
        if not self.quiet:
            self._say(P.format_line(rec))

    def _report_header_failures(self) -> None:
        hf = self.receiver.header_failures
        while self._hf_reported < len(hf):
            h = hf[self._hf_reported]
            self._hf_reported += 1
            est = h.cfo_estimate
            what = ("the LoRa header failed to decode" if h.kind == "header"
                    else "the payload CRC failed")
            msg = f"# SF{h.sf}: preamble detected but {what} (x{h.count})"
            if est:
                msg += (f"; independent estimate of its carrier offset: {est['cfo_hz']:+.0f} Hz "
                        f"({est['cfo_hz'] / self.s.frequency_hz * 1e6:+.1f} ppm)")
            if not self.quiet and self._hf_reported <= 20:
                self._say(msg)
            if self.jsonl:
                self.jsonl.write({"kind": "frame_failure", "failure": h.kind,
                                  "ts": P.utc_now(), "sf": h.sf,
                                  "count": h.count, "sample_offset": h.sample_offset,
                                  "cfo_estimate": est})

    def summary(self) -> List[str]:
        c = self.proc.counts
        lines = ["", "# ---- session summary ----",
                 f"# frames: {c['frames']} received, {c['skipped_crc']} with bad/unverified LoRa "
                 f"CRC (not decoded), {c['foreign_sync']} with a non-MeshCore sync word",
                 f"# library: {c['decoded']} decoded, {c['decrypted']} decrypted",
                 f"# cross-check: {c['agree']} agree, {c['both_reject']} both reject, "
                 f"{c['disagree']} DISAGREEMENT, {c['inspect_failure']} mc-inspect failure(s)"]
        for k, v in self.receiver.stats().items():
            lines.append(f"# {k}: preambles={v['preambles']} sync={v['syncwords']} "
                         f"hdr_ok={v['headers_ok']} hdr_fail={v['headers_failed']} "
                         f"crc_ok={v['crc_ok']} crc_fail={v['crc_failed']}")
        if self.receiver.mode == "channelizer" and self.s.phases == 2:
            lines.append("# (phase1 is the backup decoder fed half a sample later; header "
                         "failures there are normal when phase0 was well aligned, and vice versa)")
        if self.cfos:
            arr = np.array(self.cfos)
            lines.append(f"# carrier offset of decoded frames: median {np.median(arr):+.0f} Hz "
                         f"({np.median(arr) / self.s.frequency_hz * 1e6:+.2f} ppm), "
                         f"range {arr.min():+.0f} .. {arr.max():+.0f} Hz, n={len(arr)}")
        est = [e["cfo_hz"] for e in self.receiver.cfo_estimates]
        if est:
            lines.append(f"# carrier offset estimated on {len(est)} failed frame(s): "
                         f"median {np.median(est):+.0f} Hz")
        adv = cfo_advice(self.cfos + est, self.s.frequency_hz, self.ppm, self.s.bandwidth_hz,
                         self.live, self.s.offset_hz)
        if adv:
            lines.append("# FREQUENCY ERROR: " + adv)
        total_pre = sum(v["preambles"] for k, v in self.receiver.stats().items() if k.endswith("phase0"))
        if total_pre and not self.cfos and not est:
            lines.append("# preambles were detected but nothing decoded: check --sf, and the "
                         "frequency calibration (tools/meshcore/README.md, 'Calibrating the dongle').")
        if self.disagree.n:
            lines.append(f"# DISAGREEMENTS written to {self.disagree.path} ({self.disagree.n})")
        if self.scrub.hits:
            lines.append(f"# BUG: {self.scrub.hits} secret occurrence(s) were redacted from output")
        return lines

    def close(self) -> List[str]:
        lines = self.summary()
        if self.jsonl:
            self.jsonl.write({"kind": "session_end", "ts": P.utc_now(),
                              "counts": self.proc.counts, "decoder_stats": self.receiver.stats()})
            self.jsonl.close()
            lines.append(f"# wrote JSONL: {self.jsonl.path}")
        if self.pcap:
            self.pcap.close()
            lines.append(f"# wrote PCAP: {self.pcap.w._path} ({self.pcap.count} frames)")
        if self.vectors:
            self.vectors.close()
            lines.append(f"# wrote vectors: {self.vectors.path} ({len(self.vectors.vectors)} distinct)")
        if self.recorder:
            self.recorder.close()
            lines.append(f"# recorded IQ: {self.recorder.path} + {self.recorder.manifest_path}")
        self.disagree.close()
        for l in lines:
            self._say(l)
        return lines

    @property
    def problem_count(self) -> int:
        c = self.proc.counts
        return c["disagree"] + c["inspect_failure"]


def read_manifest(cu8: Path) -> Optional[Dict]:
    mp = P.manifest_path_for(cu8)
    if mp.is_file():
        return json.loads(mp.read_text())
    return None
