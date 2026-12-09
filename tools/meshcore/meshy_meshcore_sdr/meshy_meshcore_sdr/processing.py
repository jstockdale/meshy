# SPDX-License-Identifier: BSD-3-Clause
"""Frame processing (mc-inspect + reference cross-check) and outputs.

Record format (JSONL).  Field names shared with the spec author's
``meshcore_capture.py sniff`` keep his meaning: ``kind`` ("rx_frame",
"label", "session_start", "session_end"), ``seq``, ``ts`` (UTC ISO-8601,
milliseconds), ``raw_frame_hex``, ``frame_len``, ``header_decoded``
{header_byte_hex, route_type, payload_type, payload_version} and, on label
records, ``text``.  His ``snr_db`` / ``rssi_dbm`` are radio-reported values;
an RTL-SDR cannot measure those, so they are omitted (as his script omits
them when the modem sends no RxMeta) and the SDR's own measurements are in
``phy`` under different names.  Everything else is an addition.
"""
from __future__ import annotations

import json
import math
import struct
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from . import reference as refmod

PLAINTEXT_KEYS = {"plaintext", "plaintext_padded_hex", "room_login", "repeater_login"}
WITHHELD = "[withheld: --no-plaintext]"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def strip_plaintext(obj):
    if isinstance(obj, dict):
        return {k: (WITHHELD if k in PLAINTEXT_KEYS else strip_plaintext(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [strip_plaintext(v) for v in obj]
    return obj


class Scrubber:
    """Last line of defence: no output line may contain a configured secret.
    Nothing is expected to match; a match is counted and reported as a bug."""

    def __init__(self, secrets: List[str]):
        self.secrets = [s for s in secrets if len(s) >= 16]
        self.hits = 0

    def __call__(self, text: str) -> str:
        for s in self.secrets:
            if s in text:
                self.hits += text.count(s)
                text = text.replace(s, "[REDACTED]")
        return text


class FrameProcessor:
    def __init__(self, inspect, reference: refmod.Reference, no_plaintext: bool = False,
                 decode_bad_crc: bool = False):
        self.inspect = inspect
        self.reference = reference
        self.no_plaintext = no_plaintext
        self.decode_bad_crc = decode_bad_crc
        self.seq = 0
        self.counts = {"frames": 0, "decoded": 0, "agree": 0, "disagree": 0, "both_reject": 0,
                       "inspect_failure": 0, "skipped_crc": 0, "foreign_sync": 0,
                       "decrypted": 0}

    def process(self, raw: bytes, phy: Optional[Dict] = None, label: Optional[str] = None,
                ts: Optional[str] = None) -> Dict:
        rec = {"kind": "rx_frame", "seq": self.seq, "ts": ts or utc_now(),
               "raw_frame_hex": raw.hex(), "frame_len": len(raw)}
        self.seq += 1
        self.counts["frames"] += 1
        if raw:
            h = raw[0]
            rec["header_decoded"] = {"header_byte_hex": f"{h:02x}", "route_type": h & 3,
                                     "payload_type": (h >> 2) & 0xF,
                                     "payload_version": (h >> 6) & 3}
        rec["label"] = label
        rec["phy"] = phy
        if phy is not None and phy.get("sync_word") not in (None, "0x12"):
            self.counts["foreign_sync"] += 1
        skip = None
        if phy is not None and phy.get("crc_status") != "ok" and not self.decode_bad_crc:
            skip = f"LoRa CRC {phy.get('crc_status')} (use --decode-bad-crc to decode anyway)"
            self.counts["skipped_crc"] += 1
        rec["decode_attempted"] = skip is None
        if skip:
            rec["skip_reason"] = skip
            rec["mc_inspect"] = rec["reference"] = None
            rec["crosscheck"] = {"verdict": "not_checked", "differences": [], "hint": None}
            return rec
        ins = self.inspect.frame(f"f{rec['seq']}", raw)
        ref = self.reference.view(raw) if self.reference.available else None
        verdict, diffs, hint = refmod.compare(ins, ref)
        if ins.get("decoded"):
            self.counts["decoded"] += 1
        if (ins.get("payload") or {}).get("decrypted"):
            self.counts["decrypted"] += 1
        key = {refmod.VERDICT_AGREE: "agree", refmod.VERDICT_DISAGREE: "disagree",
               refmod.VERDICT_BOTH_REJECT: "both_reject",
               refmod.VERDICT_INSPECT_FAILURE: "inspect_failure"}.get(verdict)
        if key:
            self.counts[key] += 1
        rec["mc_inspect"] = strip_plaintext(ins) if self.no_plaintext else ins
        rec["reference"] = ref if ref is not None else {"unavailable": self.reference.error}
        rec["crosscheck"] = {"verdict": verdict, "differences": diffs, "hint": hint}
        return rec


def phy_dict(pp, settings, sample_rate_hz: int, center_hz: int) -> Dict:
    """PHY metadata of one PhyPacket for the record."""
    cr = pp.cr
    sync = pp.observed_sync_word
    return {
        "sample_offset": pp.sample_offset,
        "sample_rate_hz": sample_rate_hz,
        "time_offset_s": round(pp.sample_offset / sample_rate_hz, 6),
        "frequency_hz": settings.frequency_hz,
        "capture_center_hz": center_hz,
        "bandwidth_hz": settings.bandwidth_hz,
        "sf": pp.sf,
        "coding_rate": f"4/{4 + cr}" if 1 <= cr <= 4 else None,
        "cr_index": cr,
        "ldro": settings.bandwidth_hz and ((1 << pp.sf) / settings.bandwidth_hz > 0.016),
        "crc_status": pp.crc_status,
        "sync_word": None if sync is None else f"0x{sync:02x}",
        "sync_word_is_meshcore": sync == 0x12,
        "rssi_dbfs": round(pp.rssi_dbfs, 2),
        # rfcensus's figure: peak/mean-bin power of one dechirped preamble
        # window that is not symbol-aligned.  Useful only for comparing
        # frames within a session; it is NOT a channel SNR (in loopback it
        # reads ~14 dB below the synthesised in-band SNR at SF8).
        "demod_snr_db": round(pp.demod_snr_db, 2),
        "cfo_hz": round(pp.cfo_hz, 1),
        "cfo_ppm": round(pp.cfo_hz / settings.frequency_hz * 1e6, 3),
        "decoder_phases": sorted(set(pp.phases)),
    }


# ---------------------------------------------------------------------------
# Writers
# ---------------------------------------------------------------------------

class JsonlWriter:
    def __init__(self, path: Path, scrub: Scrubber):
        self.path = Path(path)
        self.fp = self.path.open("w", encoding="utf-8")
        self.scrub = scrub

    def write(self, rec: Dict) -> None:
        self.fp.write(self.scrub(json.dumps(rec, ensure_ascii=True)) + "\n")
        self.fp.flush()

    def close(self) -> None:
        self.fp.close()


class LazyJsonl:
    """Created on first write (the disagreements file)."""

    def __init__(self, path: Path, scrub: Scrubber):
        self.path, self.scrub, self.w, self.n = Path(path), scrub, None, 0

    def write(self, rec: Dict) -> None:
        if self.w is None:
            self.w = JsonlWriter(self.path, self.scrub)
        self.w.write(rec)
        self.n += 1

    def close(self) -> None:
        if self.w:
            self.w.close()


class VectorsWriter:
    """Distinct MeshCore frames in the shape of tests/vectors packs."""

    def __init__(self, path: Path, scrub: Scrubber, radio: Dict):
        self.path, self.scrub, self.radio = Path(path), scrub, radio
        self.seen = set()
        self.vectors: List[Dict] = []

    def add(self, rec: Dict) -> None:
        ins = rec.get("mc_inspect") or {}
        phy = rec.get("phy") or {}
        if not ins.get("decoded") or rec["raw_frame_hex"] in self.seen:
            return
        if phy and not phy.get("sync_word_is_meshcore", True):
            return
        self.seen.add(rec["raw_frame_hex"])
        env = ins["envelope"]
        kind = (ins.get("payload") or {}).get("kind", "frame").lower()
        label = rec.get("label") or f"{kind}_{rec['seq']}"
        gt = {"route_type": env["route_type"], "payload_type": env["payload_type"],
              "payload_version": env["payload_version"],
              "transport_codes": None if not env["has_transport_codes"] else {
                  "transport_code_1": env["transport_code_1"],
                  "transport_code_2": env["transport_code_2"]},
              "path_length_byte": f"0x{env['path_length_byte']:02x}",
              "path_hex": env["path_hex"], "hop_count": env["hop_count"],
              "hash_size": env["hash_size"], "mc_inspect_payload": ins.get("payload")}
        v = {"label": label, "raw_frame_hex": rec["raw_frame_hex"],
             "frame_len": rec["frame_len"], "packet_hash_hex": ins.get("packet_hash_hex"),
             "ground_truth": gt, "crosscheck_verdict": rec["crosscheck"]["verdict"]}
        if phy:
            v["capture"] = {k: phy.get(k) for k in (
                "frequency_hz", "bandwidth_hz", "sf", "coding_rate", "crc_status", "sync_word",
                "rssi_dbfs", "demod_snr_db", "cfo_hz", "sample_offset")}
            v["capture"]["ts"] = rec["ts"]
        self.vectors.append(v)

    def close(self) -> None:
        doc = {"format_version": "meshy-meshcore-sdr-capture-vectors-v1",
               "generated_at": utc_now(),
               "ground_truth_notice": (
                   "ground_truth was produced by meshy-meshcore itself (mc-inspect), i.e. by "
                   "the implementation under test.  It must be reviewed before it is treated "
                   "as authoritative.  raw_frame_hex is what was received on air; "
                   "crosscheck_verdict records whether the independent reference parser "
                   "agreed with the envelope and packet hash."),
               "radio": self.radio, "vectors": self.vectors}
        self.path.write_text(self.scrub(json.dumps(doc, indent=1)) + "\n")


class PcapWriter:
    def __init__(self, pcap_mod, path: Path):
        self.w = pcap_mod.PcapLoraTapWriter(path)
        self.w.open()

    def write(self, raw: bytes, phy: Dict, ts: float) -> None:
        # The SDR measures neither the radio's RSSI (dBm) nor a channel SNR:
        # RSSI is written as "not available" (0.0 -> 255) and SNR as 0.
        self.w.write_packet(raw, frequency_hz=phy["frequency_hz"],
                            bandwidth_hz=phy["bandwidth_hz"], sf=phy["sf"], sync_word=0x12,
                            rssi_dbm=0.0, snr_db=0.0, timestamp=ts)

    @property
    def count(self) -> int:
        return self.w.packets_written

    def close(self) -> None:
        self.w.close()


class IqRecorder:
    """--record FILE.cu8: raw cu8 bytes exactly as received, plus a manifest
    (FILE.manifest.json) that lets `listen FILE.cu8` replay the session."""

    def __init__(self, path: Path, info: Dict):
        self.path = Path(path)
        self.manifest_path = manifest_path_for(self.path)
        self.fp = self.path.open("wb")
        self.info = dict(info)
        self.bytes = 0
        self.labels: List[Dict] = []
        self._write_manifest()

    def write(self, b: bytes) -> None:
        self.fp.write(b)
        self.bytes += len(b)

    def label(self, sample_offset: int, ts: str, text: str) -> None:
        self.labels.append({"sample_offset": sample_offset, "ts": ts, "text": text})

    def _write_manifest(self) -> None:
        m = dict(self.info)
        m.update({"format": "cu8 (interleaved unsigned 8-bit IQ pairs)",
                  "n_samples": self.bytes // 2,
                  "duration_seconds": round(self.bytes / 2 / self.info["sample_rate"], 3),
                  "labels": self.labels})
        self.manifest_path.write_text(json.dumps(m, indent=1) + "\n")

    def close(self) -> None:
        self.fp.close()
        self.info["ended_utc"] = utc_now()
        self._write_manifest()


def manifest_path_for(cu8: Path) -> Path:
    cu8 = Path(cu8)
    return cu8.with_name(cu8.stem + ".manifest.json") if cu8.suffix else Path(str(cu8) + ".manifest.json")


# ---------------------------------------------------------------------------
# Terminal log
# ---------------------------------------------------------------------------

def _short_payload(ins: Dict) -> str:
    p = ins.get("payload") or {}
    kind = p.get("kind", "?")
    bits = [kind]
    if kind == "ADVERT":
        ad = p.get("app_data") or {}
        if ad.get("name") is not None:
            bits.append(repr(ad["name"]))
        bits.append(f"type={ad.get('type_name', '?')}")
        sv = p.get("signature_valid")
        bits.append("sig=" + ("valid" if sv else "INVALID" if sv is False else "unchecked"))
        bits.append(p.get("monotonicity", ""))
    elif p.get("decrypted"):
        sender = p.get("peer") or ("anon:" + p.get("sender_pubkey_hex", "")[:8])
        who = p.get("channel") or f"{sender}->{p.get('identity')}"
        bits.append(f"decrypted[{who}]")
        pt = p.get("plaintext")
        if isinstance(pt, dict):
            if pt.get("body") is not None:
                bits.append(repr(pt["body"]))
            elif pt.get("body_hex"):
                bits.append(f"body_hex={pt['body_hex']}")
            if pt.get("expected_ack_crc_hex"):
                bits.append(f"ack={pt['expected_ack_crc_hex']}")
        elif pt == WITHHELD:
            bits.append("(plaintext withheld)")
    elif "channel_hash" in p:
        bits.append(f"chan=0x{p['channel_hash']:02x} {p.get('decrypt_note', '')}")
    elif "dest_hash" in p:
        bits.append(f"{p.get('src_hash', 0):02x}->{p['dest_hash']:02x} {p.get('decrypt_note', '')}")
    elif kind == "ACK":
        bits.append(f"crc={p.get('ack_crc_hex')}")
    elif kind == "TRACE":
        bits.append(f"cursor={p.get('cursor')} snr={p.get('snr_log_db')}")
    return " ".join(b for b in bits if b)


def format_line(rec: Dict) -> str:
    phy = rec.get("phy")
    t = rec["ts"][11:23]
    head = f"{t} #{rec['seq']:<4}"
    if phy:
        head += (f" SF{phy['sf']} {phy['coding_rate'] or '?'} {phy['rssi_dbfs']:+6.1f}dBFS "
                 f"dsnr {phy['demod_snr_db']:4.1f} CFO {phy['cfo_hz']:+7.0f}Hz "
                 f"({phy['cfo_ppm']:+.1f}ppm) sync={phy['sync_word']}")
        if not phy["sync_word_is_meshcore"]:
            head += " [NOT the MeshCore sync word]"
    head += f" len={rec['frame_len']}"
    if not rec["decode_attempted"]:
        return f"{head}  CRC {phy['crc_status'].upper() if phy else '?'} - not decoded"
    ins = rec["mc_inspect"] or {}
    cc = rec["crosscheck"]
    if ins.get("type") == "inspect_failure":
        body = "mc-inspect FAILED on this frame"
    elif not ins.get("decoded"):
        body = f"library rejects frame: {ins.get('decode_status')}"
    else:
        env = ins["envelope"]
        body = (f"{env['route_type_name'].lower()} hops={env['hop_count']} "
                f"{_short_payload(ins)} hash={ins.get('packet_hash_hex')}")
        dd = ins.get("dedup") or {}
        if dd.get("packet_hash_seen_before") or dd.get("ack_crc_seen_before"):
            body += " (repeat)"
    line = f"{head}  {body}  [{cc['verdict']}]"
    if cc["verdict"] in (refmod.VERDICT_DISAGREE, refmod.VERDICT_INSPECT_FAILURE):
        diff = "; ".join(f"{d['field']}: lib={d['inspect']!r} ref={d['reference']!r}"
                         for d in cc["differences"])
        line += f"\n{'!' * 72}\n!!! {cc['verdict']}: {diff}\n"
        if cc.get("hint"):
            line += f"!!! note: {cc['hint']}\n"
        line += "!" * 72
    return line
