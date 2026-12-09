# SPDX-License-Identifier: BSD-3-Clause
"""IQ -> LoRa frames: channelizer, one rfcensus decoder per (SF, phase),
duplicate merging, decoder statistics and carrier-offset diagnostics."""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import numpy as np

from . import lora_phy
from .channelizer import Channelizer, ChannelizerConfig

MESHY_MESHCORE_SYNC_WORD = 0x12


@dataclass
class RxSettings:
    frequency_hz: int            # LoRa channel frequency (the signal)
    bandwidth_hz: int
    sfs: List[int]
    sample_rate_hz: int
    center_hz: int               # capture / tuner centre frequency
    channel_filter: bool = True  # False: let rfcensus mix + resample itself
    phases: int = 2

    @property
    def offset_hz(self) -> int:
        """Signal frequency minus capture centre."""
        return self.frequency_hz - self.center_hz


def validate_settings(s: RxSettings, supported_bw) -> List[str]:
    """Problems that make the settings unusable (empty list = fine)."""
    errs = []
    if s.bandwidth_hz not in supported_bw:
        std = ", ".join(f"{b / 1000:g}" for b in sorted(supported_bw))
        errs.append(
            f"bandwidth {s.bandwidth_hz} Hz is not receivable: the demodulator supports "
            f"{std} kHz.  The other standard LoRa bandwidths (7.8, 10.4, 20.8, 41.7 kHz) "
            f"are not whole numbers of Hz and are not supported (see tools/meshcore/README.md).")
    for sf in s.sfs:
        if not 7 <= sf <= 12:
            errs.append(f"SF{sf} is not receivable: the demodulator supports SF7..SF12 "
                        f"(spec §5 allows SF5/SF6, which it does not implement).")
    if s.sample_rate_hz < s.bandwidth_hz:
        errs.append(f"sample rate {s.sample_rate_hz} is below the bandwidth {s.bandwidth_hz}")
    edge = abs(s.offset_hz) + s.bandwidth_hz / 2
    if edge > s.sample_rate_hz / 2:
        errs.append(f"the channel ({s.frequency_hz} Hz +- {s.bandwidth_hz // 2}) lies outside "
                    f"the captured band ({s.center_hz} Hz +- {s.sample_rate_hz // 2})")
    return errs


@dataclass
class PhyPacket:
    sf: int
    payload: bytes
    cr: int
    has_crc: bool
    crc_ok: bool
    rssi_dbfs: float
    demod_snr_db: float
    cfo_hz: float
    sample_offset: int           # input-rate sample index of the preamble start
    observed_sync_word: Optional[int]
    sync_symbol2_model: Optional[int]
    phases: List[int] = field(default_factory=list)
    phase_results: List[Dict] = field(default_factory=list)

    @property
    def crc_status(self) -> str:
        if not self.has_crc:
            return "absent"
        if not self.crc_ok:
            return "fail"
        # rfcensus checks the CRC only for payloads of 2+ bytes.
        return "ok" if len(self.payload) >= 2 else "unverified"


@dataclass
class HeaderFailure:
    """A detected preamble whose frame did not decode: the LoRa header failed
    (kind "header") or the payload CRC failed (kind "crc")."""
    sf: int
    count: int
    sample_offset: int
    cfo_estimate: Optional[Dict]
    kind: str = "header"


class CfoProbe:
    """Carrier-offset estimate from the raw preamble and SFD, independent of
    the demodulator, at 4x the bandwidth so offsets well beyond the
    demodulator's +-BW/4 range are measurable without ambiguity.

    Upchirp windows of the preamble dechirp to cfo + t and downchirp windows
    of the SFD to cfo - t (t = timing offset, same grid), so (u + d) / 2 is
    the carrier offset.  At 4x oversampling the tones do not alias; if the
    timing offset exceeds half a symbol both dominant tones move by one
    bandwidth in opposite directions and the sum is unchanged."""

    def __init__(self, bandwidth_hz: int, sample_rate_hz: int, os: int = 4):
        self.bw = bandwidth_hz
        self.rate = sample_rate_hz       # acquisition stream rate (= os * bw)
        self.os = os

    def _refs(self, sf: int):
        n = 1 << sf
        k = np.arange(n * self.os) / self.os
        up = np.exp(1j * np.pi * (k * k / n - k)).astype(np.complex64)
        return up, np.conj(up)

    def _tones(self, x: np.ndarray, ref: np.ndarray, starts: np.ndarray, L: int, zp: int):
        """(frequency Hz, level, peak-to-mean ratio) of the strongest
        dechirped tone per window."""
        f_out = np.empty(len(starts))
        m_out = np.empty(len(starts))
        r_out = np.empty(len(starts))
        nfft = L * zp
        for b in range(0, len(starts), 128):
            idx = starts[b:b + 128]
            segs = x[idx[:, None] + np.arange(L)[None, :]] * ref[None, :]
            F = np.abs(np.fft.fft(segs, nfft, axis=1))
            k = np.argmax(F, axis=1)
            f_out[b:b + 128] = np.where(k < nfft / 2, k, k - nfft) * (self.rate / nfft)
            pk = F[np.arange(len(idx)), k]
            m_out[b:b + 128] = pk / L
            r_out[b:b + 128] = pk / np.maximum(F.mean(axis=1), 1e-12)
        return f_out, m_out, r_out

    def estimate(self, x: np.ndarray, sf: int) -> Optional[Dict]:
        """Estimate from the LATEST preamble in ``x`` (a run of >= 6 windows,
        one symbol apart, with the same strong tone: only a preamble does
        that; data symbols change tone every symbol)."""
        n = 1 << sf
        L = n * self.os
        if len(x) < 26 * L:
            return None
        up, down = self._refs(sf)
        zp = 4                                   # 1/4-bin resolution
        tol = 1.5 * self.bw / n
        step = L // 4
        starts = np.arange(0, len(x) - L, step)
        f, m, ratio = self._tones(x, down, starts, L, zp)
        # A window holding a whole chirp concentrates into one tone; noise
        # alone gives a peak-to-mean magnitude ratio of about 3 here.  Judged
        # per window, so it works however much of the ring frames occupy.
        strong = ratio > 8.0
        best = None
        for i in range(len(starts) - 1, -1, -1):        # latest first
            idx = [i + 4 * k for k in range(6)]
            if idx[-1] >= len(starts) or not all(strong[j] for j in idx):
                continue
            if np.ptp(f[idx]) > tol:
                continue
            best = i
            break
        if best is None:
            return None
        f0 = float(np.median(f[[best + 4 * k for k in range(6)]]))
        # Walk to the first and last window of this run on the symbol grid.
        i0 = best
        while i0 - 4 >= 0 and strong[i0 - 4] and abs(f[i0 - 4] - f0) < tol:
            i0 -= 4
        i1 = best
        while i1 + 4 < len(starts) and strong[i1 + 4] and abs(f[i1 + 4] - f0) < tol:
            i1 += 4
        run = (i1 - i0) // 4 + 1
        # SFD: two sync symbols after the run, then the downchirps.
        d_start = int(starts[i1]) + 3 * L
        if d_start + L > len(x):
            return None
        fd, md, _ = self._tones(x, up, np.array([d_start]), L, zp)
        fu = float(np.median(f[i0:i1 + 1:4]))
        return {"cfo_hz": 0.5 * (fu + float(fd[0])), "upchirp_tone_hz": fu,
                "downchirp_tone_hz": float(fd[0]), "preamble_symbols_seen": int(run),
                "upchirp_level": float(m[i0:i1 + 1:4].mean()), "downchirp_level": float(md[0])}


class Receiver:
    """Feed complex IQ, get PhyPacket objects (merged across phases)."""

    def __init__(self, ln, settings: RxSettings):
        self.ln = ln
        self.s = settings
        fs, bw = settings.sample_rate_hz, settings.bandwidth_hz
        self.mode = "channelizer" if (settings.channel_filter and fs % bw == 0) else "internal"
        self.notes: List[str] = []
        if settings.channel_filter and fs % bw:
            self.notes.append(
                f"sample rate {fs} is not a multiple of the bandwidth {bw}: using rfcensus's "
                f"own mixer and linear-interpolation resampler (no channel filter, one timing "
                f"phase) - expect lower sensitivity.  Prefer a rate that is a multiple of {bw}.")
        self.decoders: Dict[Tuple[int, int], object] = {}
        self.chan: Optional[Channelizer] = None
        self.acq: Optional[Channelizer] = None
        self.probe: Optional[CfoProbe] = None
        if self.mode == "channelizer":
            self.chan = Channelizer(ChannelizerConfig(fs, bw, settings.offset_hz,
                                                      phases=settings.phases))
            for sf in settings.sfs:
                for p in range(self.chan.n_phases):
                    self.decoders[(sf, p)] = ln.LoraDecoder(ln.LoraConfig(
                        sample_rate_hz=bw, bandwidth=bw, sf=sf, sync_word=MESHY_MESHCORE_SYNC_WORD,
                        ldro=ln.ldro_required(sf, bw), mix_freq_hz=0))
            acq_rate = 4 * bw
            if fs % acq_rate == 0:
                self.acq = Channelizer(ChannelizerConfig(fs, acq_rate, settings.offset_hz,
                                                         pass_frac=0.4, stop_frac=0.5, phases=1)) \
                    if fs > acq_rate else None
                self.probe = CfoProbe(bw, acq_rate)
                self._acq_direct = fs == acq_rate
        else:
            for sf in settings.sfs:
                self.decoders[(sf, 0)] = ln.LoraDecoder(ln.LoraConfig(
                    sample_rate_hz=fs, bandwidth=bw, sf=sf, sync_word=MESHY_MESHCORE_SYNC_WORD,
                    ldro=ln.ldro_required(sf, bw), mix_freq_hz=-settings.offset_hz))
        self.n_in = 0
        self._pending: List[Tuple[int, PhyPacket]] = []
        n_max = 1 << max(settings.sfs)
        self._sym_in = n_max * fs // bw
        self._hold = 3 * self._sym_in
        # Acquisition ring for the CFO probe: a whole maximum-length frame
        # (a CRC failure is only known at the frame's end), at most 8 s.
        self._acq_len = (min(700 * n_max * 4, 8 * 4 * bw) if self.probe else 0)
        self._acq_buf = np.zeros(0, dtype=np.complex64)
        self._acq_end = 0                      # input index of the ring's end
        self._last_stats: Dict[int, Tuple[int, int]] = {}
        self.header_failures: List[HeaderFailure] = []
        self.cfo_estimates: List[Dict] = []

    # -- input -----------------------------------------------------------
    def feed(self, x: np.ndarray) -> List[PhyPacket]:
        x = np.asarray(x, dtype=np.complex64)
        if self.mode == "channelizer":
            outs = self.chan.process(x)
            for (sf, p), d in self.decoders.items():
                if len(outs[p]):
                    d.feed_baseband(outs[p])
            if self.probe is not None:
                a = x if self._acq_direct else self.acq.process(x)[0]
                self._acq_buf = np.concatenate([self._acq_buf, a])[-self._acq_len:]
        else:
            for d in self.decoders.values():
                d.feed_cf(x)
        self.n_in += len(x)
        self._collect()
        self._check_header_failures()
        return self._release(final=False)

    def flush(self) -> List[PhyPacket]:
        self._collect()
        return self._release(final=True)

    # -- internals ---------------------------------------------------------
    def _to_input_index(self, phase: int, bw_index: int) -> int:
        if self.mode == "channelizer":
            return self.chan.input_index(phase, bw_index)
        return int(round(bw_index * self.s.sample_rate_hz / self.s.bandwidth_hz))

    def _collect(self) -> None:
        for (sf, p), d in self.decoders.items():
            for pk in d.pop_packets():
                pp = PhyPacket(sf=sf, payload=bytes(pk.payload), cr=pk.cr, has_crc=pk.has_crc,
                               crc_ok=pk.crc_ok, rssi_dbfs=float(pk.rssi_db),
                               demod_snr_db=float(pk.snr_db), cfo_hz=float(pk.cfo_hz),
                               sample_offset=self._to_input_index(p, pk.sample_offset),
                               observed_sync_word=pk.observed_sync_word,
                               sync_symbol2_model=pk.sync_symbol2_model, phases=[p])
                pp.phase_results = [{"phase": p, "crc_ok": pk.crc_ok, "cfo_hz": float(pk.cfo_hz)}]
                self._merge(pp)

    def _merge(self, pp: PhyPacket) -> None:
        win = self._sym_in
        for _, q in self._pending:
            if q.sf == pp.sf and abs(q.sample_offset - pp.sample_offset) <= win:
                q.phases += pp.phases
                q.phase_results += pp.phase_results
                better = (pp.crc_ok and not q.crc_ok) or (
                    pp.crc_ok == q.crc_ok and pp.demod_snr_db > q.demod_snr_db)
                if better:
                    for f in ("payload", "cr", "has_crc", "crc_ok", "rssi_dbfs", "demod_snr_db",
                              "cfo_hz", "sample_offset", "observed_sync_word",
                              "sync_symbol2_model"):
                        setattr(q, f, getattr(pp, f))
                return
        self._pending.append((self.n_in, pp))

    def _release(self, final: bool) -> List[PhyPacket]:
        out, keep = [], []
        for seen_at, pp in self._pending:
            if final or self.n_in - seen_at >= self._hold:
                out.append(pp)
            else:
                keep.append((seen_at, pp))
        self._pending = keep
        out.sort(key=lambda p: p.sample_offset)
        return out

    def _check_header_failures(self) -> None:
        """Run the carrier-offset probe whenever the phase-0 decoder reports a
        failed header or a failed payload CRC: both are what a carrier offset
        outside the decoder's +-BW/4 range produces."""
        for sf in self.s.sfs:
            st = self.decoders[(sf, 0)].stats()
            prev = self._last_stats.get(sf, (0, 0))
            self._last_stats[sf] = (st.headers_failed, st.packets_crc_failed)
            for kind, now, before in (("header", st.headers_failed, prev[0]),
                                      ("crc", st.packets_crc_failed, prev[1])):
                if now <= before:
                    continue
                est = None
                if self.probe is not None:
                    est = self.probe.estimate(self._acq_buf, sf)
                    if est:
                        self.cfo_estimates.append(est)
                self.header_failures.append(HeaderFailure(
                    sf=sf, count=now - before, sample_offset=self.n_in, cfo_estimate=est,
                    kind=kind))

    # -- reporting ---------------------------------------------------------
    def stats(self) -> Dict[str, Dict]:
        out: Dict[str, Dict] = {}
        for (sf, p), d in self.decoders.items():
            s = d.stats()
            out[f"sf{sf}_phase{p}"] = {
                "preambles": s.preambles_found, "syncwords": s.syncwords_matched,
                "headers_ok": s.headers_decoded, "headers_failed": s.headers_failed,
                "crc_ok": s.packets_decoded, "crc_failed": s.packets_crc_failed}
        return out


def cfo_advice(cfos_hz: List[float], frequency_hz: int, current_ppm: float,
               bandwidth_hz: int, live: bool, offset_hz: int) -> Optional[str]:
    """Suggest a dongle correction from measured carrier offsets."""
    if not cfos_hz:
        return None
    cfo = float(np.median(cfos_hz))
    ppm_err = cfo / frequency_hz * 1e6
    limit = bandwidth_hz / 4
    if abs(cfo) < 0.05 * bandwidth_hz:
        return None
    # A positive offset means the signal arrives above its nominal
    # frequency, i.e. the tuner's oscillator is low: rtl_sdr -p takes the
    # oscillator's error, so the correction is current - ppm_err.
    new_ppm = current_ppm - ppm_err
    msg = (f"median carrier offset {cfo:+.0f} Hz ({ppm_err:+.1f} ppm at "
           f"{frequency_hz / 1e6:.3f} MHz); the decoder tolerates +-{limit / 1000:.1f} kHz "
           f"at this bandwidth.  ")
    if live:
        msg += (f"Try --ppm {round(new_ppm)} (currently {current_ppm:g}); afterwards the reported "
                f"offsets should shrink towards 0 - if they grow instead, use the opposite sign.  ")
    else:
        msg += (f"For this recording, try --offset-hz {round(offset_hz + cfo)} "
                f"(currently {offset_hz}).  ")
    msg += ("The offset includes the transmitters' own crystal error; average over "
            "several different nodes before calibrating.")
    return msg
