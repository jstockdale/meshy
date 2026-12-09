# SPDX-License-Identifier: BSD-3-Clause
"""Channelizer: frequency translation, rejection, streaming equivalence,
and the sample-index bookkeeping the receiver relies on."""
import numpy as np
import pytest

from meshy_meshcore_sdr.channelizer import (Channelizer, ChannelizerConfig, cu8_bytes_to_complex,
                                      design_lowpass)


def _tone(fs, f, n, phase=0.0):
    k = np.arange(n)
    return np.exp(1j * (2 * np.pi * f * k / fs + phase)).astype(np.complex64)


def _level(y, fs, f):
    """Amplitude of the tone at f in y (projection)."""
    k = np.arange(len(y))
    return abs(np.vdot(np.exp(2j * np.pi * f * k / fs), y)) / len(y)


def test_cu8_scaling():
    b = bytes([0, 255, 127, 128, 255, 0])
    x = cu8_bytes_to_complex(b + b"\x01")          # odd trailing byte ignored
    assert len(x) == 3
    assert x[0] == complex(-1, 1) and x[2] == complex(1, -1)
    assert abs(x[1].real + x[1].imag) < 1e-6 and abs(x[1].real) < 0.004


def test_design_lowpass_rejects_bad_band():
    with pytest.raises(ValueError):
        design_lowpass(16, 0.8, 0.7)
    h = design_lowpass(16)
    assert len(h) % 2 == 1 and abs(h.sum() - 1) < 1e-5


@pytest.mark.parametrize("fs,bw,offset", [(1_000_000, 62_500, 200_000), (1_000_000, 62_500, -250_000),
                                          (250_000, 62_500, 0), (2_000_000, 250_000, 300_000)])
def test_translation_and_rejection(fs, bw, offset):
    ch = Channelizer(ChannelizerConfig(fs, bw, offset, phases=1))
    n = fs // 10
    inband = 0.2 * bw                                   # a tone inside the channel
    far = offset + 2.5 * bw if abs(offset + 2.5 * bw) < fs / 2 else offset - 2.5 * bw
    x = _tone(fs, offset + inband, n) + _tone(fs, far, n)
    y = ch.process(x)[0][ch.L:]                         # skip the start-up transient
    assert _level(y, bw, inband) == pytest.approx(1.0, abs=0.02)
    # the far tone aliases somewhere in the output; it must be >= 45 dB down
    resid = y - _level(y, bw, inband) * _tone(bw, inband, len(y),
                                               np.angle(np.vdot(_tone(bw, inband, len(y)), y)))
    assert 20 * np.log10(np.sqrt(np.mean(abs(resid) ** 2)) + 1e-12) < -45


def test_streaming_equals_one_shot():
    fs, bw = 1_000_000, 62_500
    rng = np.random.default_rng(1)
    x = (rng.standard_normal(100_003) + 1j * rng.standard_normal(100_003)).astype(np.complex64)
    a = Channelizer(ChannelizerConfig(fs, bw, 123_456.5))
    one = a.process(x)
    b = Channelizer(ChannelizerConfig(fs, bw, 123_456.5))
    parts = [[], []]
    i = 0
    for n in (1, 7, 16, 999, 4096, 33, 65536):
        for p, y in enumerate(b.process(x[i:i + n])):
            parts[p].append(y)
        i += n
    for p, y in enumerate(b.process(x[i:])):
        parts[p].append(y)
    for p in range(2):
        assert np.allclose(np.concatenate(parts[p]), one[p], atol=2e-5)


def test_phases_and_input_index():
    """Phase 1 is half a chip after phase 0, and input_index maps an output
    sample back to the input sample at the filter's centre."""
    fs, bw = 1_000_000, 62_500
    ch = Channelizer(ChannelizerConfig(fs, bw, 0.0))
    assert ch.n_phases == 2 and ch.offsets == [0, 8]
    x = np.zeros(20_000, dtype=np.complex64)
    x[10_000] = 1.0                                     # an impulse
    outs = ch.process(x)
    for p in range(2):
        m = int(np.argmax(abs(outs[p])))
        assert abs(ch.input_index(p, m) - 10_000) <= ch.D // 2
    assert ch.input_index(1, 5) - ch.input_index(0, 5) == ch.D // 2


def test_rejects_non_integer_ratio():
    with pytest.raises(ValueError):
        Channelizer(ChannelizerConfig(1_024_000, 62_500))
