# SPDX-License-Identifier: BSD-3-Clause
"""LoRa physical-layer helpers and a transmit-side modulator (numpy only).

The modulator is written as the exact inverse of the receive chain in the
rfcensus native demodulator (``rfcensus/decoders/_native/lora/lora_codec.c``
and ``lora_demod.c``), which in turn follows the public descriptions in
Semtech AN1200.22, the SX127x datasheet packet-format section and Tapparel
et al., arXiv:2002.08208.  No code from GPL LoRa projects was used.

Transmit chain (each step undoes one receive step):

  payload bytes P[0..L)
    -> payload CRC-16 (receiver's formula: CRC over P[0..L-2) XOR the last
       two payload bytes), appended low byte first, NOT whitened
    -> whitening: P[i] ^= PN9[i] for i < L
    -> nibble stream, low nibble of each byte first
    -> explicit header (length, CR, has-CRC, 5-bit header checksum)
    -> Hamming(4, 4+CR) per nibble; header block always 4/8
    -> diagonal interleaver (header block: SF-2 rows; payload blocks:
       SF rows, or SF-2 with low-data-rate optimisation)
    -> Gray *decode* (the receiver applies Gray *encode*)
    -> symbol value: (v << 2) + 1 for the header block and LDRO blocks,
       v + 1 otherwise (the receiver subtracts 1 and divides by 4)
    -> chirps: 16 preamble upchirps, 2 sync symbols, 2.25 downchirps,
       data symbols; phase-continuous, any sample rate, optional
       carrier offset, sampling-clock offset, AWGN, cu8 quantisation.

Sync-word symbol model.  The two network-identifier symbols nominally carry
``8 * hi_nibble`` and ``8 * lo_nibble``.  Real transmitters measured in the
four rfcensus captures (SF7, SF9, SF11 at 125 and 250 kHz; ten packets)
send the SECOND symbol 128 bins lower: ``(8 * lo_nibble - 128) mod 2**SF``,
time-aligned with the first (no gap).  ``SYNC_MODEL_MEASURED`` reproduces
that and is the default; ``SYNC_MODEL_NOMINAL`` emits the textbook values.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple

import numpy as np

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

PREAMBLE_SYMBOLS = 16          # spec §5: fixed at 16
MESHY_MESHCORE_SYNC_WORD = 0x12      # spec §5
MAX_PAYLOAD = 255

SYNC_MODEL_MEASURED = "measured"
SYNC_MODEL_NOMINAL = "nominal"
SYNC_MODELS = (SYNC_MODEL_MEASURED, SYNC_MODEL_NOMINAL)

# The standard LoRa bandwidths (Hz).  Four of them are not whole numbers of
# Hz; they are listed with their exact rational values.
STANDARD_BANDWIDTHS_HZ: Tuple[float, ...] = (
    7812.5, 125000 / 12, 15625.0, 125000 / 6, 31250.0, 125000 / 3,
    62500.0, 125000.0, 250000.0, 500000.0,
)


def ldro_required(sf: int, bandwidth_hz: float) -> bool:
    """Low-data-rate optimisation rule (spec §5): on when the symbol time
    exceeds 16 ms.  At 62.5 kHz that is SF10 and up; at 125 kHz SF11 and
    up; at 250 kHz SF12."""
    return (1 << sf) / float(bandwidth_hz) > 0.016


# ---------------------------------------------------------------------------
# Byte-level coding (inverse of lora_codec.c)
# ---------------------------------------------------------------------------

def whitening_sequence(n: int = 255) -> bytes:
    """PN9 whitening bytes.  LFSR: next = (b << 1) | parity(b7,b5,b4,b3),
    seeded with 0xFF.  Produces the same 255 bytes as the receiver's table
    (checked by a test against the rfcensus source)."""
    out = bytearray()
    b = 0xFF
    for _ in range(n):
        out.append(b)
        nb = ((b >> 7) ^ (b >> 5) ^ (b >> 4) ^ (b >> 3)) & 1
        b = ((b << 1) & 0xFF) | nb
    return bytes(out)


_PN9 = whitening_sequence(255)


def crc16_xmodem(data: bytes) -> int:
    """Polynomial 0x1021, init 0x0000, no reflection (receiver's lora_crc16)."""
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) if crc & 0x8000 else (crc << 1)
            crc &= 0xFFFF
    return crc


def payload_crc(payload: bytes) -> int:
    """The LoRa payload CRC as the receiver verifies it: CRC over all but the
    last two bytes, XORed with those two bytes (big-endian).  For a one-byte
    payload the receiver performs no check; we use the same formula with the
    missing byte taken as zero."""
    n = len(payload)
    if n >= 2:
        c = crc16_xmodem(payload[: n - 2])
        return c ^ payload[n - 1] ^ (payload[n - 2] << 8)
    return payload[0] if n == 1 else 0


def _bit(v: int, i: int) -> int:
    return (v >> i) & 1


def header_nibbles(length: int, cr: int, has_crc: bool) -> List[int]:
    """Five explicit-header nibbles: len_hi, len_lo, (cr<<1)|crc, c4, c3..c0."""
    in0, in1 = (length >> 4) & 0xF, length & 0xF
    in2 = ((cr & 0x7) << 1) | (1 if has_crc else 0)
    c4 = _bit(in0, 3) ^ _bit(in0, 2) ^ _bit(in0, 1) ^ _bit(in0, 0)
    c3 = _bit(in0, 3) ^ _bit(in1, 3) ^ _bit(in1, 2) ^ _bit(in1, 1) ^ _bit(in2, 0)
    c2 = _bit(in0, 2) ^ _bit(in1, 3) ^ _bit(in1, 0) ^ _bit(in2, 3) ^ _bit(in2, 1)
    c1 = (_bit(in0, 1) ^ _bit(in1, 2) ^ _bit(in1, 0) ^ _bit(in2, 2) ^ _bit(in2, 1)
          ^ _bit(in2, 0))
    c0 = (_bit(in0, 0) ^ _bit(in1, 1) ^ _bit(in2, 3) ^ _bit(in2, 2) ^ _bit(in2, 1)
          ^ _bit(in2, 0))
    return [in0, in1, in2, c4, (c3 << 3) | (c2 << 2) | (c1 << 1) | c0]


def hamming_encode(nibble: int, cr: int) -> int:
    """Codeword layout of the receiver: bits 7..4 = data LSB..MSB, bits
    3..0 = p0..p3; lower coding rates drop parity bits from the bottom."""
    d0, d1, d2, d3 = _bit(nibble, 3), _bit(nibble, 2), _bit(nibble, 1), _bit(nibble, 0)
    p0 = d3 ^ d2 ^ d1
    p1 = d2 ^ d1 ^ d0
    p2 = d3 ^ d2 ^ d0
    p3 = d3 ^ d1 ^ d0
    cw = (d3 << 7) | (d2 << 6) | (d1 << 5) | (d0 << 4) | (p0 << 3) | (p1 << 2) | (p2 << 1) | p3
    return cw >> (4 - cr)


def interleave(codewords: Sequence[int], sf_app: int, cw_len: int) -> List[int]:
    """Inverse of the receiver's deinterleave_block: codeword c, bit
    (cw_len-1-r) lands in symbol r, bit (sf_app-1-j) with
    j = (r - c - 1) mod sf_app."""
    syms = []
    for r in range(cw_len):
        v = 0
        for j in range(sf_app):
            c = (r - j - 1) % sf_app
            v |= _bit(codewords[c], cw_len - 1 - r) << (sf_app - 1 - j)
        syms.append(v)
    return syms


def gray_decode(v: int) -> int:
    r = v
    s = 1
    while s < 16:
        r ^= r >> s
        s <<= 1
    return r


def data_symbol_count(length: int, sf: int, cr: int, ldro: bool,
                      has_crc: bool = True) -> int:
    nibbles = 2 * (length + (2 if has_crc else 0))
    hdr_data = sf - 7
    rest = max(0, nibbles - hdr_data)
    sf_app = sf - 2 if ldro else sf
    blocks = (rest + sf_app - 1) // sf_app
    return 8 + blocks * (4 + cr)


# The rfcensus receiver stops collecting at this many data symbols
# (LORA_MAX_DATA_SYMBOLS; 320 before the narrowband patch, which made every
# frame above 134 bytes at SF7/CR4/8 undecodable).  640 covers all 255-byte
# frames.
DEMOD_SYMBOL_CAP = 640


def max_decodable_payload(sf: int, cr: int, ldro: bool,
                          cap: int = DEMOD_SYMBOL_CAP) -> int:
    best = 0
    for n in range(1, MAX_PAYLOAD + 1):
        if data_symbol_count(n, sf, cr, ldro) <= cap:
            best = n
    return best


def encode_symbols(payload: bytes, sf: int, cr: int, ldro: bool,
                   has_crc: bool = True) -> List[int]:
    """Payload bytes -> data symbol values (0..2**SF-1)."""
    if not 7 <= sf <= 12:
        raise ValueError(f"SF {sf} unsupported (7..12)")
    if not 1 <= cr <= 4:
        raise ValueError(f"coding rate index {cr} unsupported (1..4 = 4/5..4/8)")
    if not 1 <= len(payload) <= MAX_PAYLOAD:
        raise ValueError(f"payload length {len(payload)} outside 1..255")
    n = 1 << sf
    body = bytes(b ^ _PN9[i] for i, b in enumerate(payload))
    if has_crc:
        crc = payload_crc(payload)
        body += bytes([crc & 0xFF, crc >> 8])
    nibbles: List[int] = []
    for b in body:
        nibbles += [b & 0xF, b >> 4]

    syms: List[int] = []
    # Header block: SF-2 codewords at 4/8, 8 symbols, reduced rate.
    sf_hdr = sf - 2
    hdr = header_nibbles(len(payload), cr, has_crc)
    first = hdr + nibbles[: sf_hdr - 5]
    first += [0] * (sf_hdr - len(first))
    rest = nibbles[sf_hdr - 5:]
    for g in interleave([hamming_encode(x, 4) for x in first], sf_hdr, 8):
        syms.append(((gray_decode(g) << 2) + 1) % n)
    sf_app = sf - 2 if ldro else sf
    cw_len = 4 + cr
    for i in range(0, len(rest), sf_app):
        blk = rest[i:i + sf_app]
        blk += [0] * (sf_app - len(blk))
        for g in interleave([hamming_encode(x, cr) for x in blk], sf_app, cw_len):
            v = gray_decode(g)
            syms.append((((v << 2) + 1) if ldro else (v + 1)) % n)
    return syms


def sync_symbols(sync_word: int, sf: int, model: str = SYNC_MODEL_MEASURED) -> Tuple[int, int]:
    n = 1 << sf
    hi, lo = (sync_word >> 4) & 0xF, sync_word & 0xF
    if model == SYNC_MODEL_MEASURED:
        return (8 * hi) % n, (8 * lo - 128) % n
    if model == SYNC_MODEL_NOMINAL:
        return (8 * hi) % n, (8 * lo) % n
    raise ValueError(f"unknown sync model {model!r}")


# ---------------------------------------------------------------------------
# Waveform synthesis
# ---------------------------------------------------------------------------

@dataclass
class RadioParams:
    sf: int
    bandwidth_hz: float
    cr: int = 1                       # 1..4 = 4/5..4/8
    ldro: Optional[bool] = None       # None = standard rule
    sync_word: int = MESHY_MESHCORE_SYNC_WORD
    preamble_symbols: int = PREAMBLE_SYMBOLS
    sync_model: str = SYNC_MODEL_MEASURED

    def ldro_effective(self) -> bool:
        return ldro_required(self.sf, self.bandwidth_hz) if self.ldro is None else self.ldro


def _symbol_plan(params: RadioParams, data: Sequence[int]) -> List[Tuple[str, int, float]]:
    """(kind, value, length_in_chips) for each symbol of the frame."""
    n = 1 << params.sf
    plan: List[Tuple[str, int, float]] = [("up", 0, n)] * params.preamble_symbols
    s1, s2 = sync_symbols(params.sync_word, params.sf, params.sync_model)
    plan += [("up", s1, n), ("up", s2, n), ("down", 0, n), ("down", 0, n),
             ("down", 0, n / 4)]
    plan += [("up", int(v), n) for v in data]
    return plan


def _phase_in_symbol(kind: str, value: int, n: int, tau: np.ndarray) -> np.ndarray:
    """Phase (radians) at chip position tau within one symbol, starting at 0.
    Instantaneous frequency for an upchirp of value s is
    BW * (((s + tau) mod N)/N - 1/2); a downchirp is the conjugate of the
    value-0 upchirp.  Same reference as lora_chirp.c: pi*(n^2/N - n)."""
    if kind == "down":
        return -np.pi * (tau * tau / n - tau)
    s = float(value)
    tw = n - s
    a = 2 * np.pi * ((s * tau + tau * tau / 2) / n - tau / 2)
    t2 = tau - tw
    phw = 2 * np.pi * ((s * tw + tw * tw / 2) / n - tw / 2)
    b = phw + 2 * np.pi * ((t2 * t2 / 2) / n - t2 / 2)
    return np.where(tau < tw, a, b)


def _phase_in_symbol_vec(s: np.ndarray, n: int, tau: np.ndarray) -> np.ndarray:
    """Upchirp phase as in _phase_in_symbol, with a per-sample value s."""
    tw = n - s
    a = 2 * np.pi * ((s * tau + tau * tau / 2) / n - tau / 2)
    phw = 2 * np.pi * ((s * tw + tw * tw / 2) / n - tw / 2)
    t2 = tau - tw
    b = phw + 2 * np.pi * ((t2 * t2 / 2) / n - t2 / 2)
    return np.where(tau < tw, a, b)


def modulate_frame(payload: bytes, params: RadioParams, sample_rate_hz: float,
                   freq_offset_hz: float = 0.0, clock_ppm: float = 0.0,
                   start_phase: float = 0.0) -> np.ndarray:
    """Complex baseband (unit amplitude) for one frame.

    ``freq_offset_hz``: where the signal sits relative to the capture centre
    (positive = above).  ``clock_ppm``: transmitter/receiver timebase error;
    stretches the symbol timing by (1 + ppm*1e-6).
    """
    ldro = params.ldro_effective()
    data = encode_symbols(payload, params.sf, params.cr, ldro)
    plan = _symbol_plan(params, data)
    n = 1 << params.sf
    lengths = np.array([p[2] for p in plan], dtype=np.float64)
    starts = np.concatenate([[0.0], np.cumsum(lengths)])
    total_chips = starts[-1]
    chip_rate = params.bandwidth_hz * (1.0 + clock_ppm * 1e-6)
    n_samples = int(np.ceil(total_chips / chip_rate * sample_rate_hz))
    t = np.arange(n_samples, dtype=np.float64) / sample_rate_hz
    chips = t * chip_rate
    idx = np.clip(np.searchsorted(starts, chips, side="right") - 1, 0, len(plan) - 1)
    is_down = np.array([p[0] == "down" for p in plan])
    values = np.array([p[1] for p in plan], dtype=np.float64)
    # Accumulated phase at each symbol start, for phase continuity.
    end_phase = np.array([
        _phase_in_symbol(kind, value, n, np.array([length]))[0]
        for kind, value, length in plan])
    acc = np.concatenate([[start_phase], start_phase + np.cumsum(end_phase)])[:-1]
    tau = chips - starts[idx]
    s = values[idx]
    up_phase = _phase_in_symbol_vec(s, n, tau)
    down_phase = -np.pi * (tau * tau / n - tau)
    phase = acc[idx] + np.where(is_down[idx], down_phase, up_phase)
    phase += 2 * np.pi * freq_offset_hz * t
    return np.exp(1j * phase)


@dataclass
class SynthFrame:
    payload: bytes
    params: RadioParams
    label: str = ""


@dataclass
class SynthPlacement:
    label: str
    payload_hex: str
    start_sample: int
    n_samples: int
    sf: int
    bandwidth_hz: float
    cr: int
    ldro: bool
    data_symbols: int


def iter_synthesis(frames: Sequence[SynthFrame], sample_rate_hz: float,
                   freq_offset_hz: float = 0.0, cfo_hz: float = 0.0,
                   clock_ppm: float = 0.0, snr_db: Optional[float] = 30.0,
                   gap_s: float = 0.05, lead_s: float = 0.05, tail_s: float = 0.1,
                   amplitude: float = 0.3, seed: int = 1,
                   noise_bandwidth_hz: Optional[float] = None,
                   ) -> Iterable[Tuple[np.ndarray, Optional[SynthPlacement]]]:
    """Generate a capture piece by piece: yields (complex128 samples,
    placement or None).  Pieces are the lead-in, each frame, the gaps and
    the tail, so memory stays bounded by one frame.

    SNR is defined in the LoRa channel bandwidth (signal power over noise
    power within +-BW/2), like a radio's reported SNR; ``snr_db=None``
    means no noise.  The noise level is set from ``noise_bandwidth_hz``
    (default: the narrowest bandwidth among ``frames``)."""
    rng = np.random.default_rng(seed)
    sigma = 0.0
    if snr_db is not None and frames:
        bw = noise_bandwidth_hz or min(f.params.bandwidth_hz for f in frames)
        noise_total = amplitude ** 2 / (10 ** (snr_db / 10.0)) * sample_rate_hz / bw
        sigma = float(np.sqrt(noise_total / 2.0))

    def noisy(x: np.ndarray) -> np.ndarray:
        if sigma > 0:
            x = x + sigma * (rng.standard_normal(len(x)) + 1j * rng.standard_normal(len(x)))
        return x

    pos = 0
    lead = int(round(lead_s * sample_rate_hz))
    gap = int(round(gap_s * sample_rate_hz))
    yield noisy(np.zeros(lead, dtype=np.complex128)), None
    pos += lead
    for i, fr in enumerate(frames):
        if i:
            yield noisy(np.zeros(gap, dtype=np.complex128)), None
            pos += gap
        sig = modulate_frame(fr.payload, fr.params, sample_rate_hz,
                             freq_offset_hz=freq_offset_hz + cfo_hz,
                             clock_ppm=clock_ppm,
                             start_phase=float(rng.uniform(0, 2 * np.pi)))
        ldro = fr.params.ldro_effective()
        pl = SynthPlacement(
            label=fr.label, payload_hex=fr.payload.hex(), start_sample=pos,
            n_samples=len(sig), sf=fr.params.sf, bandwidth_hz=fr.params.bandwidth_hz,
            cr=fr.params.cr, ldro=ldro,
            data_symbols=data_symbol_count(len(fr.payload), fr.params.sf, fr.params.cr, ldro))
        yield noisy(sig * amplitude), pl
        pos += len(sig)
    yield noisy(np.zeros(int(round(tail_s * sample_rate_hz)), dtype=np.complex128)), None


def synthesize(frames: Sequence[SynthFrame], sample_rate_hz: float,
               freq_offset_hz: float = 0.0, cfo_hz: float = 0.0,
               clock_ppm: float = 0.0, snr_db: Optional[float] = 30.0,
               gap_s: float = 0.05, lead_s: float = 0.05, tail_s: float = 0.1,
               amplitude: float = 0.3, seed: int = 1
               ) -> Tuple[np.ndarray, List[SynthPlacement], dict]:
    """Whole-capture convenience wrapper around iter_synthesis."""
    pieces, placements = [], []
    for x, pl in iter_synthesis(frames, sample_rate_hz, freq_offset_hz, cfo_hz,
                                clock_ppm, snr_db, gap_s, lead_s, tail_s,
                                amplitude, seed):
        pieces.append(x)
        if pl is not None:
            placements.append(pl)
    info = {"amplitude": amplitude, "snr_db_in_bandwidth": snr_db}
    return np.concatenate(pieces), placements, info


def to_cu8(x: np.ndarray, full_scale: float = 1.0) -> Tuple[bytes, float]:
    """Quantise to rtl_sdr's cu8 format.  Returns (bytes, fraction clipped)."""
    i = np.round(x.real / full_scale * 127.5 + 127.5)
    q = np.round(x.imag / full_scale * 127.5 + 127.5)
    clipped = float(np.mean((i < 0) | (i > 255) | (q < 0) | (q > 255))) if len(x) else 0.0
    out = np.empty(2 * len(x), dtype=np.uint8)
    out[0::2] = np.clip(i, 0, 255).astype(np.uint8)
    out[1::2] = np.clip(q, 0, 255).astype(np.uint8)
    return out.tobytes(), clipped


def cu8_to_complex(buf: bytes) -> np.ndarray:
    a = np.frombuffer(buf, dtype=np.uint8).astype(np.float32)
    return ((a[0::2] - 127.5) + 1j * (a[1::2] - 127.5)).astype(np.complex64) / np.float32(127.5)


def frame_airtime_s(length: int, sf: int, bandwidth_hz: float, cr: int,
                    ldro: Optional[bool] = None) -> float:
    if ldro is None:
        ldro = ldro_required(sf, bandwidth_hz)
    syms = PREAMBLE_SYMBOLS + 4.25 + data_symbol_count(length, sf, cr, ldro)
    return syms * (1 << sf) / bandwidth_hz
