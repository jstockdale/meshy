# SPDX-License-Identifier: BSD-3-Clause
"""`meshy-meshcore-sdr doctor`: check everything the tool needs and say what to fix."""
from __future__ import annotations

import glob
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

RTL_USB_IDS = {("0bda", "2832"), ("0bda", "2838")}


def _usb_dongles() -> List[str]:
    """RTL2832U devices from Linux sysfs (no extra tools needed)."""
    found = []
    for d in glob.glob("/sys/bus/usb/devices/*"):
        try:
            vid = Path(d, "idVendor").read_text().strip()
            pid = Path(d, "idProduct").read_text().strip()
        except OSError:
            continue
        if (vid, pid) in RTL_USB_IDS:
            prod = ""
            try:
                prod = Path(d, "product").read_text().strip()
            except OSError:
                pass
            found.append(f"{vid}:{pid} {prod} ({os.path.basename(d)})")
    return found


def run_doctor(args) -> int:
    results: List[Tuple[str, str, str]] = []     # (status, item, detail)

    def add(ok, item, detail=""):
        results.append(("ok" if ok is True else "WARN" if ok is None else "FAIL", item, detail))

    v = sys.version_info
    add(v >= (3, 11), "Python >= 3.11", f"{v.major}.{v.minor}.{v.micro}")
    try:
        import numpy
        add(True, "numpy", numpy.__version__)
    except ImportError:
        add(False, "numpy", "pip install numpy")

    from . import rfc
    try:
        r = rfc.load(getattr(args, "rfcensus", None))
        add(True, "rfcensus importable", f"{r.source}; loaded as {r.load_mode}")
        add(True, "rfcensus narrowband patch + native library",
            f"liblora_demod API {r.api_version} in {r.native_dir}")
    except rfc.RfcensusError as e:
        add(False, "rfcensus (with narrowband patch, native library built)", str(e))

    for mod, pip in (("cryptography", "cryptography"), ("nacl", "pynacl")):
        try:
            __import__(mod)
            add(True, f"Python module {mod} (reference cross-check)")
        except ImportError:
            add(False, f"Python module {mod} (reference cross-check)", f"pip install {pip}")
    from .reference import Reference
    ref = Reference(getattr(args, "reference", None))
    add(ref.available, "reference parser", str(ref.path) if ref.available else ref.error)

    from .inspect_client import McInspect, find_binary, InspectError
    try:
        b = find_binary(getattr(args, "mc_inspect", None))
        m = McInspect(b)
        ver = m.version
        m.close()
        ed = ver.get("ed25519_available")
        add(True, "mc-inspect", f"{b} (library {ver.get('library_version')}, "
                                 f"{ver.get('crypto_backend')} backend)")
        add(True if ed else None, "Ed25519 in mc-inspect's backend",
            "yes" if ed else "no: ADVERT signatures will be reported as unchecked "
                             "(build mc-inspect with -DMESHY_MESHCORE_CRYPTO_BACKEND=OPENSSL)")
    except InspectError as e:
        add(False, "mc-inspect", str(e))

    for tool in ("rtl_sdr", "rtl_tcp", "rtl_test"):
        w = shutil.which(tool)
        add(True if w else (False if tool == "rtl_sdr" else None), f"{tool} on PATH",
            w or "install the rtl-sdr package (Debian/Ubuntu: sudo apt install rtl-sdr; "
                 "macOS: brew install librtlsdr)")

    dongles = _usb_dongles()
    rtl_test_out = ""
    if shutil.which("rtl_test"):
        try:
            p = subprocess.run(["rtl_test", "-t"], capture_output=True, text=True, timeout=8)
            rtl_test_out = (p.stdout + p.stderr).strip()
        except subprocess.TimeoutExpired:
            rtl_test_out = "rtl_test -t timed out"
    if dongles:
        add(True, "RTL-SDR dongle visible on USB", "; ".join(dongles))
    elif rtl_test_out and "Found" in rtl_test_out and "No supported" not in rtl_test_out:
        add(True, "RTL-SDR dongle visible", rtl_test_out.splitlines()[0])
    else:
        detail = "no RTL2832U device (USB 0bda:2832/2838) found"
        if rtl_test_out:
            detail += f"; rtl_test says: {rtl_test_out.splitlines()[-1]}"
        add(False, "RTL-SDR dongle visible", detail + ".  File input still works.")
    try:
        mods = Path("/proc/modules").read_text()
        if "dvb_usb_rtl28xxu" in mods:
            add(None, "kernel DVB driver", "dvb_usb_rtl28xxu is loaded and will claim the dongle: "
                "sudo modprobe -r dvb_usb_rtl28xxu, and add 'blacklist dvb_usb_rtl28xxu' to "
                "/etc/modprobe.d/blacklist-rtl.conf")
    except OSError:
        pass

    width = max(len(i) for _, i, _ in results)
    for st, item, detail in results:
        lines = (detail or "").splitlines() or [""]
        print(f"[{st:>4}] {item:<{width}}  {lines[0]}")
        for l in lines[1:]:
            print(f"       {'':<{width}}  {l}")
    fails = [r for r in results if r[0] == "FAIL"]
    print()
    if fails:
        print(f"doctor: {len(fails)} problem(s).  Fix the FAIL lines above "
              f"(file input and selftest need everything except rtl_sdr and the dongle).")
        return 1
    print("doctor: everything needed for live reception is present.")
    return 0
