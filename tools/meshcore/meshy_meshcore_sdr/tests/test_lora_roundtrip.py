# SPDX-License-Identifier: BSD-3-Clause
"""Modulator (ours, numpy) against demodulator (rfcensus, C) through the
same Receiver the tool uses (channelizer, two phases).

Run with -s to see the printed matrix.  Every combination asserted here was
observed to pass; the limits (SNR, carrier offset) are asserted as limits.
"""
import re

import numpy as np
import pytest

from meshy_meshcore_sdr import lora_phy as L
from meshy_meshcore_sdr.channelizer import cu8_bytes_to_complex
from meshy_meshcore_sdr.receiver import Receiver, RxSettings

F0 = 915_000_000


def roundtrip(rfc, payloads, bw, sf, cr, fs=None, snr=20.0, cfo=0.0, ldro=None,
              sync_word=0x12, sync_model=L.SYNC_MODEL_MEASURED, rx_ldro_override=None, seed=1):
    fs = fs or 4 * bw
    offset = fs // 4 if fs >= 4 * bw else 0
    prm = L.RadioParams(sf=sf, bandwidth_hz=bw, cr=cr, ldro=ldro, sync_word=sync_word,
                        sync_model=sync_model)
    frames = [L.SynthFrame(p, prm) for p in payloads]
    rx = Receiver(rfc.lora_native, RxSettings(F0, bw, [sf], fs, F0 - offset))
    if rx_ldro_override is not None:      # negative test: receiver with the wrong LDRO
        ln = rfc.lora_native
        for k in list(rx.decoders):
            rx.decoders[k] = ln.LoraDecoder(ln.LoraConfig(sample_rate_hz=bw, bandwidth=bw, sf=sf,
                                                          sync_word=0x12, ldro=rx_ldro_override))
    got = []
    for x, _ in L.iter_synthesis(frames, fs, freq_offset_hz=offset, cfo_hz=cfo, snr_db=snr,
                                 gap_s=0.02, seed=seed):
        b, _ = L.to_cu8(x)
        got += rx.feed(cu8_bytes_to_complex(b))
    got += rx.flush()
    return got, rx


def _payloads(rng, n, lo, hi):
    return [bytes(rng.integers(0, 256, int(rng.integers(lo, hi + 1)), dtype=np.uint8))
            for _ in range(n)]


def test_whitening_matches_rfcensus_table(rfc):
    src = (rfc.native_dir / "lora_codec.c").read_text()
    body = src.split("whitening_seq[255] = {")[1].split("};")[0]
    table = bytes(int(h, 16) for h in re.findall(r"0x([0-9A-Fa-f]{2})", body))
    assert len(table) == 255
    assert L.whitening_sequence(255) == table


def test_symbol_budget_matches_receiver():
    # 255 B at SF7/CR4/8 is the worst case: 600 data symbols (cap 640).
    assert L.data_symbol_count(255, 7, 4, False) == 600
    assert L.max_decodable_payload(7, 4, False) == 255
    assert L.max_decodable_payload(7, 4, False, cap=320) == 134   # pre-patch limit


MATRIX = [(bw, sf) for bw in (62_500, 125_000, 250_000) for sf in range(7, 13)]


@pytest.mark.parametrize("bw,sf", MATRIX)
def test_matrix_all_coding_rates(rfc, bw, sf):
    """Every BW x SF x CR at a comfortable SNR (10 dB) with a 1 kHz carrier
    offset; random lengths (shorter at SF11/12 to bound the runtime)."""
    rng = np.random.default_rng(bw + sf)
    hi = 255 if sf <= 9 else 64
    results = {}
    for cr in (1, 2, 3, 4):
        pls = _payloads(rng, 2, 2, hi)
        got, _ = roundtrip(rfc, pls, bw, sf, cr, snr=10.0, cfo=1000.0, seed=sf * 10 + cr)
        good = {p.payload for p in got if p.crc_ok}
        results[cr] = sum(p in good for p in pls)
        assert not ({p.payload for p in got if p.crc_ok} - set(pls)), "false decode"
    print(f"\nBW {bw / 1e3:g} kHz SF{sf} LDRO={'on' if L.ldro_required(sf, bw) else 'off'}: "
          + "  ".join(f"CR4/{4 + c}: {n}/2" for c, n in results.items()))
    assert all(n == 2 for n in results.values()), results


@pytest.mark.parametrize("bw,sf,cr", [(62_500, 7, 4), (62_500, 8, 1), (62_500, 7, 1),
                                      (62_500, 8, 4)])
def test_lengths_1_to_255(rfc, bw, sf, cr):
    rng = np.random.default_rng(sf * 7 + cr)
    lengths = [1, 2, 17, 64, 134, 135, 154, 155, 184, 254, 255]
    pls = [bytes(rng.integers(0, 256, n, dtype=np.uint8)) for n in lengths]
    got, _ = roundtrip(rfc, pls, bw, sf, cr, snr=15.0)
    by = {p.payload: p for p in got}
    missing = [len(p) for p in pls if p not in by or not by[p].crc_ok]
    assert not missing, f"not decoded: lengths {missing}"
    assert by[pls[0]].crc_status == "unverified"        # 1-byte frame: CRC not checkable
    assert all(by[p].crc_status == "ok" for p in pls[1:])


@pytest.mark.parametrize("bw,sf", [(62_500, 10), (62_500, 11), (125_000, 11), (250_000, 12),
                                   (62_500, 9)])
def test_ldro(rfc, bw, sf):
    pls = _payloads(np.random.default_rng(sf), 2, 10, 40)
    got, _ = roundtrip(rfc, pls, bw, sf, 1)
    assert {p.payload for p in got if p.crc_ok} == set(pls)


def test_ldro_mismatch_fails(rfc):
    """Negative case: a receiver with the wrong LDRO setting decodes nothing."""
    pls = _payloads(np.random.default_rng(3), 2, 20, 40)
    got, _ = roundtrip(rfc, pls, 62_500, 10, 1, rx_ldro_override=False)
    assert not any(p.crc_ok and p.payload in pls for p in got)


@pytest.mark.parametrize("sf,snr_ok,snr_none", [(7, 3.0, -14.0), (8, 0.0, -16.0)])
def test_snr_limits_62k5(rfc, sf, snr_ok, snr_none):
    pls = _payloads(np.random.default_rng(sf), 8, 20, 40)
    got, _ = roundtrip(rfc, pls, 62_500, sf, 1, fs=1_000_000, snr=snr_ok, cfo=500.0)
    assert {p.payload for p in got if p.crc_ok} == set(pls)
    got, _ = roundtrip(rfc, pls, 62_500, sf, 1, fs=1_000_000, snr=snr_none, cfo=500.0, seed=9)
    assert not any(p.crc_ok for p in got)


def test_marginal_snr_62k5_sf8(rfc):
    """Around the measured 50 % point: some frames decode, none is false."""
    pls = _payloads(np.random.default_rng(5), 12, 20, 40)
    got, _ = roundtrip(rfc, pls, 62_500, 8, 1, fs=1_000_000, snr=-7.0, cfo=500.0, seed=4)
    good = {p.payload for p in got if p.crc_ok}
    assert good <= set(pls)
    print(f"\n62.5 kHz SF8 at -7 dB: {len(good)}/12 decoded")
    assert 2 <= len(good) <= 12


@pytest.mark.parametrize("sf", [7, 8])
def test_carrier_offset_range_62k5(rfc, sf):
    """+-BW/4 (15.6 kHz) decodes and is measured; beyond it nothing decodes
    and the independent probe measures the offset."""
    pls = _payloads(np.random.default_rng(sf), 3, 20, 40)
    for cfo in (-15_000.0, -8_000.0, 8_000.0, 15_000.0):
        got, _ = roundtrip(rfc, pls, 62_500, sf, 4, fs=1_000_000, snr=10.0, cfo=cfo)
        good = [p for p in got if p.crc_ok and p.payload in pls]
        assert {p.payload for p in good} == set(pls), cfo
        assert all(abs(p.cfo_hz - cfo) < 300 for p in good), [p.cfo_hz for p in good]
    got, rx = roundtrip(rfc, pls, 62_500, sf, 4, fs=1_000_000, snr=10.0, cfo=25_000.0)
    assert not any(p.crc_ok and p.payload in pls for p in got)
    assert rx.cfo_estimates and all(abs(e["cfo_hz"] - 25_000) < 300 for e in rx.cfo_estimates)


@pytest.mark.parametrize("bw,sf", [(62_500, 8), (250_000, 10)])
def test_sync_models_and_foreign_sync_word(rfc, bw, sf):
    pls = _payloads(np.random.default_rng(1), 2, 20, 40)
    for model in (L.SYNC_MODEL_MEASURED, L.SYNC_MODEL_NOMINAL):
        got, _ = roundtrip(rfc, pls, bw, sf, 1, sync_model=model)
        assert {p.payload for p in got if p.crc_ok} == set(pls), model
        assert all(p.observed_sync_word == 0x12 for p in got)
    got, _ = roundtrip(rfc, pls, bw, sf, 1, sync_word=0x2B)     # Meshtastic's sync word
    assert got and all(p.observed_sync_word == 0x2B for p in got)


@pytest.mark.parametrize("bw,sf,fs,off", [(62_500, 7, 1_000_000, 200_000), (62_500, 8, 250_000, 0),
                                          (250_000, 10, 1_000_000, 0)])
def test_reported_position_within_one_symbol(rfc, bw, sf, fs, off):
    """sample_offset (input samples) lands within one symbol of the frame's
    true first sample (measured: 0.6-0.8 symbol early; rfcensus reports the
    preamble position it locked on, not the exact first chip)."""
    prm = L.RadioParams(sf=sf, bandwidth_hz=bw, cr=1)
    frames = [L.SynthFrame(bytes(range(i, i + 20)), prm) for i in range(3)]
    rx = Receiver(rfc.lora_native, RxSettings(F0, bw, [sf], fs, F0 - off))
    got, starts = [], []
    for x, pl in L.iter_synthesis(frames, fs, freq_offset_hz=off, snr_db=20.0, gap_s=0.02, seed=1):
        if pl:
            starts.append(pl.start_sample)
        b, _ = L.to_cu8(x)
        got += rx.feed(cu8_bytes_to_complex(b))
    got += rx.flush()
    sym = (1 << sf) * fs // bw
    assert len(got) == 3
    for g, s in zip(got, starts):
        assert abs(g.sample_offset - s) < sym, (g.sample_offset, s, sym)
