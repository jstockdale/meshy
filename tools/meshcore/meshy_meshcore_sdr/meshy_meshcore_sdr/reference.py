# SPDX-License-Identifier: BSD-3-Clause
"""Independent cross-check of mc-inspect against the spec author's Python
reference parser (tests/meshcore/vectors/meshcore_synth.py: Frame.from_bytes and
compute_packet_hash).

The reference imports ``cryptography`` and ``nacl`` at module load; without
them the cross-check is unavailable and every record says so.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

DEFAULT_REFERENCE = Path(__file__).resolve().parents[4] / "tests" / "meshcore" / "vectors" / "meshcore_synth.py"

VERDICT_AGREE = "agree"
VERDICT_BOTH_REJECT = "agree_both_reject"
VERDICT_DISAGREE = "DISAGREEMENT"
VERDICT_UNAVAILABLE = "reference_unavailable"
VERDICT_INSPECT_FAILURE = "INSPECT_FAILURE"

_TRACE = 0x09

# Explanations attached to known classes of difference (the record still
# counts as a DISAGREEMENT; the hint only helps whoever triages it).
_HINTS = {
    "flood_trace": ("TRACE with a flood route type: the library slices the path field "
                    "with TRACE's raw-cursor rule for every route type, the reference only "
                    "for direct routes (R3.Q2: receivers drop flood TRACE; spec gap on "
                    "how to parse it)."),
}


class Reference:
    def __init__(self, path: Optional[Path] = None):
        self.path = Path(path) if path else DEFAULT_REFERENCE
        self.module = None
        self.error: Optional[str] = None
        if not self.path.is_file():
            self.error = f"reference module not found at {self.path}"
            return
        try:
            name = "_meshy_meshcore_sdr_reference_synth"
            spec = importlib.util.spec_from_file_location(name, self.path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules[name] = mod
            spec.loader.exec_module(mod)
            self.module = mod
        except ImportError as e:
            self.error = (f"reference parser unavailable: Python module "
                          f"'{getattr(e, 'name', e)}' is missing "
                          f"(pip install cryptography pynacl)")
        except Exception as e:  # noqa: BLE001
            self.error = f"reference parser failed to load: {type(e).__name__}: {e}"

    @property
    def available(self) -> bool:
        return self.module is not None

    def view(self, raw: bytes) -> Dict:
        """The reference's reading of the envelope, or why it rejects it."""
        m = self.module
        try:
            f = m.Frame.from_bytes(raw)
        except Exception as e:  # noqa: BLE001 - any rejection is data
            return {"accepted": False, "error": f"{type(e).__name__}: {e}"}
        is_trace_raw = f.trace_path_len_raw is not None
        path = f.trace_snr_log if is_trace_raw else f.path
        plb = raw[5 if m.has_transport_codes(f.route_type) else 1]
        try:
            h = m.compute_packet_hash(f.payload_type, f.payload,
                                      plb if f.payload_type == _TRACE else None).hex()
        except Exception as e:  # noqa: BLE001
            h = None
            err = f"{type(e).__name__}: {e}"
        else:
            err = None
        v = {
            "accepted": True,
            "route_type": f.route_type,
            "payload_type": f.payload_type,
            "payload_version": 0,
            "transport_code_1": f.transport_code_1 if m.has_transport_codes(f.route_type) else None,
            "transport_code_2": f.transport_code_2 if m.has_transport_codes(f.route_type) else None,
            "path_length_byte": plb,
            "hop_count": None if is_trace_raw else f.hop_count,
            "hash_size": None if is_trace_raw else f.hash_size,
            "path_hex": bytes(path).hex(),
            "payload_hex": f.payload.hex(),
            "packet_hash_hex": h,
        }
        if err:
            v["packet_hash_error"] = err
        return v


_FIELDS = ("route_type", "payload_type", "payload_version", "transport_code_1",
           "transport_code_2", "path_length_byte", "hop_count", "hash_size",
           "path_hex", "payload_hex")


def compare(inspect_rec: Dict, ref_view: Optional[Dict]) -> Tuple[str, List[Dict], Optional[str]]:
    """Returns (verdict, differences, hint)."""
    if inspect_rec.get("type") == "inspect_failure":
        return VERDICT_INSPECT_FAILURE, [{"field": "mc-inspect",
                                          "inspect": inspect_rec.get("message"),
                                          "reference": None}], None
    if ref_view is None:
        return VERDICT_UNAVAILABLE, [], None
    lib_ok = bool(inspect_rec.get("decoded"))
    ref_ok = bool(ref_view.get("accepted"))
    hint = None
    env = inspect_rec.get("envelope") or {}
    pt = env.get("payload_type", ref_view.get("payload_type"))
    rt = env.get("route_type", ref_view.get("route_type"))
    if pt == _TRACE and rt in (0, 1):
        hint = _HINTS["flood_trace"]
    if not lib_ok and not ref_ok:
        return VERDICT_BOTH_REJECT, [], None
    if lib_ok != ref_ok:
        return VERDICT_DISAGREE, [{
            "field": "accepts_frame",
            "inspect": inspect_rec.get("decode_status"),
            "reference": "accepted" if ref_ok else ref_view.get("error")}], hint
    diffs = []
    for k in _FIELDS:
        a, b = env.get(k), ref_view.get(k)
        if a != b:
            diffs.append({"field": k, "inspect": a, "reference": b})
    a, b = inspect_rec.get("packet_hash_hex"), ref_view.get("packet_hash_hex")
    if a != b:
        diffs.append({"field": "packet_hash_hex", "inspect": a, "reference": b})
    return (VERDICT_DISAGREE if diffs else VERDICT_AGREE), diffs, (hint if diffs else None)
