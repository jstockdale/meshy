# SPDX-License-Identifier: BSD-3-Clause
"""Streaming channelizer: mix the LoRa channel to DC, low-pass filter, and
decimate to exactly one sample per chip (the bandwidth rate), numpy only.

Why this exists.  The rfcensus decoder can do its own mixing and
resampling (``feed_cu8``), but its resampler is linear interpolation with no
anti-alias filter, so all noise across the capture bandwidth folds into the
LoRa channel: about 6 dB of lost sensitivity at 250 kHz from 1 MS/s and
about 12 dB at 62.5 kHz from 1 MS/s.  This channelizer filters first and
feeds the decoder with ``feed_baseband``.

Two decimation phases.  The rfcensus decoder corrects integer timing and
carrier offsets but not a fractional timing offset; a frame whose chip
boundaries fall close to half a sample off the decoder's grid is lost even
at high SNR.  The channelizer therefore emits two output streams offset by
half a chip (phase 0 and phase D//2 of the input samples), and the pipeline
runs one decoder per stream; whichever is better aligned decodes the frame,
and duplicates are merged downstream.

Filter.  Kaiser-windowed sinc, passband |f| <= pass_frac * BW, stopband
|f| >= stop_frac * BW, about 50 dB rejection.  Frequencies between BW/2 and
the passband edge alias back into the channel at the output rate; for a
chirp offset by a carrier error that wrap-around is exactly what the
decoder needs, so the passband margin is the carrier-offset tolerance of
this stage (default 0.2 * BW, i.e. 12.5 kHz at 62.5 kHz).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Tuple

import numpy as np

_CU8_LUT = ((np.arange(256, dtype=np.float32) - np.float32(127.5)) / np.float32(127.5))


def cu8_bytes_to_complex(buf: bytes) -> np.ndarray:
    """rtl_sdr cu8 bytes -> complex64 in [-1, 1] (same scaling as rfcensus)."""
    a = np.frombuffer(buf, dtype=np.uint8)
    if a.size % 2:
        a = a[:-1]
    out = np.empty(a.size // 2, dtype=np.complex64)
    out.real = _CU8_LUT[a[0::2]]
    out.imag = _CU8_LUT[a[1::2]]
    return out


def design_lowpass(decimation: int, pass_frac: float = 0.7, stop_frac: float = 1.0,
                   atten_db: float = 50.0) -> np.ndarray:
    """Kaiser-window low-pass for decimation by ``decimation`` to the
    bandwidth rate.  Frequencies are fractions of the output rate (= BW)."""
    if not 0.0 < pass_frac < stop_frac:
        raise ValueError("need 0 < pass_frac < stop_frac")
    fs_norm = float(decimation)                  # input rate in units of BW
    f_pass, f_stop = pass_frac / fs_norm, stop_frac / fs_norm   # cycles/sample
    dw = 2 * np.pi * (f_stop - f_pass)
    ntaps = int(np.ceil((atten_db - 8.0) / (2.285 * dw))) + 1
    ntaps |= 1                                   # odd: integer group delay
    if atten_db > 50:
        beta = 0.1102 * (atten_db - 8.7)
    elif atten_db >= 21:
        beta = 0.5842 * (atten_db - 21) ** 0.4 + 0.07886 * (atten_db - 21)
    else:
        beta = 0.0
    fc = (f_pass + f_stop) / 2.0
    n = np.arange(ntaps) - (ntaps - 1) / 2.0
    h = 2 * fc * np.sinc(2 * fc * n) * np.kaiser(ntaps, beta)
    h /= h.sum()                                 # unity gain at DC
    return h.astype(np.float32)


@dataclass
class ChannelizerConfig:
    sample_rate_hz: int
    bandwidth_hz: int
    signal_offset_hz: float = 0.0   # signal frequency minus capture centre
    pass_frac: float = 0.7
    stop_frac: float = 1.0
    phases: int = 2                 # 1 or 2 decimation phases


class Channelizer:
    """Streaming mix + filter + decimate.  ``process(x)`` returns one complex64
    array per phase.  Output sample m of phase p corresponds to input sample
    index ``m * D + offset[p]`` (the filter's delay is already compensated:
    see ``input_index``)."""

    def __init__(self, cfg: ChannelizerConfig) -> None:
        if cfg.sample_rate_hz % cfg.bandwidth_hz:
            raise ValueError(
                f"sample rate {cfg.sample_rate_hz} is not an integer multiple "
                f"of bandwidth {cfg.bandwidth_hz}")
        self.cfg = cfg
        self.D = cfg.sample_rate_hz // cfg.bandwidth_hz
        if cfg.phases not in (1, 2):
            raise ValueError("phases must be 1 or 2")
        self.offsets = [0] if (cfg.phases == 1 or self.D < 2) else [0, self.D // 2]
        if self.D == 1:
            self.h = np.ones(1, dtype=np.float32)
        else:
            self.h = design_lowpass(self.D, cfg.pass_frac, cfg.stop_frac)
        self.L = len(self.h)
        self.group_delay = (self.L - 1) // 2
        self._h_rev = self.h[::-1].astype(np.complex64)
        self._hist = np.zeros(self.L - 1, dtype=np.complex64)
        self._n_in = 0                       # input samples consumed so far
        self._next_out = [0 for _ in self.offsets]   # next output index per phase
        # Mixing: multiply by exp(-j 2 pi f n / fs).  Use integer arithmetic
        # for the phase index when the offset is an integer number of Hz.
        self._f_int = float(cfg.signal_offset_hz).is_integer()
        self._f = cfg.signal_offset_hz

    @property
    def n_phases(self) -> int:
        return len(self.offsets)

    def input_index(self, phase: int, out_index: int) -> int:
        """Input sample index at the centre of the filter window that
        produced output sample ``out_index`` (process() already waits for
        group_delay further input samples, so no delay is subtracted)."""
        return out_index * self.D + self.offsets[phase]

    def _mix(self, x: np.ndarray) -> np.ndarray:
        if self._f == 0:
            return x
        n = np.arange(self._n_in, self._n_in + len(x), dtype=np.int64)
        fs = self.cfg.sample_rate_hz
        if self._f_int:
            frac = ((int(self._f) * n) % fs).astype(np.float64) / fs
        else:
            frac = np.mod(self._f * n.astype(np.float64) / fs, 1.0)
        return x * np.exp(-2j * np.pi * frac).astype(np.complex64)

    def process(self, x: np.ndarray) -> List[np.ndarray]:
        x = np.asarray(x, dtype=np.complex64)
        if len(x) == 0:
            return [np.zeros(0, dtype=np.complex64) for _ in self.offsets]
        xm = self._mix(x)
        buf = np.concatenate([self._hist, xm])
        # buf[j] is absolute input index base + j.
        base = self._n_in - (self.L - 1)
        outs = []
        if self.L > 1:
            win = np.lib.stride_tricks.sliding_window_view(buf, self.L)
        else:
            win = buf.reshape(-1, 1)
        for p, off in enumerate(self.offsets):
            # Output m is computed from the window whose newest input index is
            # m * D + off + group_delay (so its centre is m * D + off).
            m0 = self._next_out[p]
            newest0 = m0 * self.D + off + self.group_delay
            last_avail = self._n_in + len(x) - 1
            if newest0 > last_avail:
                outs.append(np.zeros(0, dtype=np.complex64))
                continue
            count = (last_avail - newest0) // self.D + 1
            rows = newest0 - (self.L - 1) - base + self.D * np.arange(count)
            # Rows referring to input before the stream start use the zero
            # history, which is what an all-zero prefix would give.
            ok = rows >= 0
            y = np.zeros(count, dtype=np.complex64)
            if np.any(ok):
                y[ok] = win[rows[ok]] @ self._h_rev
            outs.append(y)
            self._next_out[p] = m0 + count
        self._n_in += len(x)
        if self.L > 1:
            self._hist = buf[-(self.L - 1):].copy()
        return outs
