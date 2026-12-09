# SPDX-License-Identifier: BSD-3-Clause
"""Shared fixtures.  Environment:

  MESHY_MESHCORE_SDR_RFCENSUS     rfcensus checkout with the narrowband patch, built
  MESHY_MESHCORE_SDR_MC_INSPECT  mc-inspect binary (else found like the CLI does)
  MC_INSPECT_ASAN          optional ASan/UBSan build of mc-inspect for the
                            robustness test
  MESHY_MESHCORE_SDR_TEST_UNPATCHED  optional unpatched rfcensus checkout (built)

Tests that need something missing are skipped with the reason.
"""
import json
import os
import sys
from pathlib import Path

import pytest

PKG_ROOT = Path(__file__).resolve().parents[1]
TREE = Path(__file__).resolve().parents[4]      # root of the meshy tree
sys.path.insert(0, str(PKG_ROOT))

VECTORS = TREE / "tests" / "meshcore" / "vectors"
SYNTH_PACK = VECTORS / "meshcore_lite_synthetic_vectors.json"
KEEPALIVE_PACK = VECTORS / "meshcore_lite_keepalive_vectors.json"


@pytest.fixture(scope="session")
def rfc():
    from meshy_meshcore_sdr import rfc as rfcmod
    try:
        return rfcmod.load()
    except rfcmod.RfcensusError as e:
        pytest.skip(f"rfcensus unavailable: {str(e).splitlines()[0]}")


@pytest.fixture(scope="session")
def mc_inspect_bin():
    from meshy_meshcore_sdr.inspect_client import find_binary, InspectError
    try:
        return find_binary()
    except InspectError as e:
        pytest.skip(f"mc-inspect unavailable: {str(e).splitlines()[0]}")


@pytest.fixture(scope="session")
def synth_pack():
    return json.loads(SYNTH_PACK.read_text())


@pytest.fixture(scope="session")
def keepalive_pack():
    return json.loads(KEEPALIVE_PACK.read_text())


@pytest.fixture(scope="session")
def cli_env(rfc, mc_inspect_bin):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PKG_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["MESHY_MESHCORE_SDR_RFCENSUS"] = str(rfc.package_dir.parent)
    env["MESHY_MESHCORE_SDR_MC_INSPECT"] = str(mc_inspect_bin)
    return env
