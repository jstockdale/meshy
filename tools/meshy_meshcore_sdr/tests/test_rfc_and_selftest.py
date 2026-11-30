# SPDX-License-Identifier: BSD-3-Clause
"""rfcensus detection (unpatched / stale library / not a checkout / framework
dependencies missing) and that selftest really fails when it should."""
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

PY = sys.executable
PKG_ROOT = Path(__file__).resolve().parents[1]


def _run_py(code, env):
    p = subprocess.run([PY, "-c", code], env=env, capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout + p.stderr


def _env():
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PKG_ROOT)
    env.pop("MESHY_MESHCORE_SDR_RFCENSUS", None)
    return env


LOAD = ("from meshy_meshcore_sdr import rfc\n"
        "try:\n"
        "    r = rfc.load({path!r}); print('LOADED', r.api_version, r.load_mode)\n"
        "except rfc.RfcensusError as e:\n"
        "    print('ERROR'); print(e)\n")


def test_unpatched_rfcensus_is_detected():
    path = os.environ.get("MESHY_MESHCORE_SDR_TEST_UNPATCHED")
    if not path:
        pytest.skip("set MESHY_MESHCORE_SDR_TEST_UNPATCHED to an unpatched rfcensus checkout")
    rc, out = _run_py(LOAD.format(path=path), _env())
    assert "ERROR" in out and "LOADED" not in out
    assert "does not have the meshcore narrowband patch" in out
    assert "git am" in out and "0001-lora-narrow-bandwidths" in out and "make -B" in out


def test_stale_native_library_is_detected():
    """Patched Python, but liblora_demod.so built before the patch (API 1)."""
    path = os.environ.get("MESHY_MESHCORE_SDR_TEST_STALE")
    if not path:
        pytest.skip("set MESHY_MESHCORE_SDR_TEST_STALE to a patched checkout with an old library")
    rc, out = _run_py(LOAD.format(path=path), _env())
    assert "ERROR" in out and "make -B" in out and "API" in out


def test_not_a_checkout(tmp_path):
    rc, out = _run_py(LOAD.format(path=str(tmp_path)), _env())
    assert "ERROR" in out and "not an rfcensus checkout" in out


def test_fallback_loader_without_framework_deps(rfc):
    """With `rich` (an rfcensus framework dependency) unimportable, the LoRa
    module is loaded from its file and still works."""
    code = ("import sys; sys.modules['rich'] = None\n"
            "from meshy_meshcore_sdr import rfc\n"
            f"r = rfc.load({str(rfc.package_dir.parent)!r})\n"
            "print(r.load_mode); print(62500 in r.lora_native.LORA_BW)\n")
    rc, out = _run_py(code, _env())
    assert rc == 0, out
    assert "file" in out and "True" in out


def test_doctor_reports_environment(cli_env, tmp_path):
    p = subprocess.run([PY, "-m", "meshy_meshcore_sdr", "doctor"], env=cli_env, cwd=tmp_path,
                       capture_output=True, text=True, timeout=120)
    out = p.stdout
    assert "[  ok] rfcensus narrowband patch + native library" in out
    assert "[  ok] mc-inspect" in out
    assert "RTL-SDR dongle visible" in out
    assert p.returncode in (0, 1)


# ---------------------------------------------------------------------------
# selftest must be able to fail
# ---------------------------------------------------------------------------

def _st_args(**kw):
    a = dict(cfo=1500.0, snr=10.0, keep=None, rfcensus=None, mc_inspect=None, reference=None,
             quick=True, check_only=False)
    a.update(kw)
    return SimpleNamespace(**a)


def _run_cfg(rfc, mc_inspect_bin, frames, tmp_path, reference=None, **kw):
    from meshy_meshcore_sdr import selftest as st
    from meshy_meshcore_sdr.inspect_client import McInspect
    from meshy_meshcore_sdr.reference import Reference
    keys = st.fixture_keys()
    ins = McInspect(mc_inspect_bin, keys)
    try:
        return st.run_config("62.5k-SF8-CR4/8", 62_500, 8, 4, frames, keys, _st_args(**kw), rfc,
                             ins, Reference(reference), tmp_path)
    finally:
        ins.close()


def test_selftest_config_passes_and_detects_tampering(rfc, mc_inspect_bin, tmp_path):
    from meshy_meshcore_sdr import selftest as st
    frames = st.pack_frames()[:4]
    r = _run_cfg(rfc, mc_inspect_bin, frames, tmp_path)
    assert r["failures"] == [] and r["received"] == 4
    # wrong expected packet hash -> that frame fails
    bad = [dict(f) for f in frames]
    bad[1]["hash"] = "00" * 8
    r = _run_cfg(rfc, mc_inspect_bin, bad, tmp_path)
    assert len(r["failures"]) == 1 and "packet hash" in r["failures"][0]


def test_selftest_detects_reference_disagreement(rfc, mc_inspect_bin, tmp_path):
    from meshy_meshcore_sdr import selftest as st
    from conftest import VECTORS
    fake = tmp_path / "fake_ref.py"
    fake.write_text((VECTORS / "meshcore_synth.py").read_text() +
                    "\n_o = compute_packet_hash\n"
                    "def compute_packet_hash(*a, **k):\n"
                    "    h = _o(*a, **k); return bytes([h[0] ^ 1]) + h[1:]\n")
    frames = st.pack_frames()[:2]
    r = _run_cfg(rfc, mc_inspect_bin, frames, tmp_path, reference=fake)
    assert len(r["failures"]) == 2 and all("DISAGREEMENT" in f for f in r["failures"])
    assert r["disagreements"] == 2


def test_selftest_detects_undecodable_signal(rfc, mc_inspect_bin, tmp_path):
    """Far below sensitivity nothing is received: every frame fails."""
    from meshy_meshcore_sdr import selftest as st
    frames = st.pack_frames()[:2]
    r = _run_cfg(rfc, mc_inspect_bin, frames, tmp_path, snr=-30.0)
    assert len(r["failures"]) == 2 and all("received 0 times" in f for f in r["failures"])


def test_selftest_check_only(cli_env, tmp_path):
    p = subprocess.run([PY, "-m", "meshy_meshcore_sdr", "selftest", "--check-only"], env=cli_env,
                       cwd=tmp_path, capture_output=True, text=True, timeout=120)
    assert p.returncode == 0 and "dependencies present" in p.stdout
