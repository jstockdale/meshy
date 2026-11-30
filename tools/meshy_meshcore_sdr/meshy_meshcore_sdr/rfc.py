# SPDX-License-Identifier: BSD-3-Clause
"""Locate and load rfcensus (the LoRa physical layer we reuse).

Search order: ``--rfcensus PATH`` (a checkout), the ``MESHY_MESHCORE_SDR_RFCENSUS``
environment variable (a checkout), then an installed ``rfcensus`` package.

``rfcensus.decoders`` imports the whole rfcensus application framework
(pydantic, rich, ...).  When those are not installed we load
``rfcensus/decoders/lora_native.py`` directly from the located package
directory; it needs only ctypes and numpy.  The light ``rfcensus.utils``
modules are imported normally.

meshy-meshcore-sdr needs rfcensus with the narrowband patch (native API version 2:
62.5 kHz and the other narrow bandwidths, the measured sync-symbol model and
observed sync word, ring-safe ingestion and the carrier-offset fixes).
``load()`` raises RfcensusError with exact instructions when anything is
missing.
"""
from __future__ import annotations

import importlib
import importlib.util
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import List, Optional

ENV_VAR = "MESHY_MESHCORE_SDR_RFCENSUS"
REQUIRED_API = 2
PATCH_NAME = "0001-lora-narrow-bandwidths-measured-sync-symbol-model-es.patch"


class RfcensusError(RuntimeError):
    """rfcensus is missing, unpatched or not built.  The message says what to do."""


@dataclass
class Rfcensus:
    package_dir: Path
    source: str                    # how it was found
    lora_native: ModuleType
    iq_source: ModuleType
    iq_reader: ModuleType
    pcap_loratap: ModuleType
    api_version: int
    load_mode: str                 # "package" or "file (framework deps missing: ...)"
    notes: List[str] = field(default_factory=list)

    @property
    def native_dir(self) -> Path:
        return self.package_dir / "decoders" / "_native" / "lora"


def _patch_hint() -> str:
    patch = Path(__file__).resolve().parents[2] / "rfcensus-patches" / PATCH_NAME
    return (f"apply the meshcore narrowband patch to your rfcensus checkout:\n"
            f"    cd <rfcensus checkout> && git am {patch}\n"
            f"  (see {patch.parents[1] / 'README.md'}, section 'Install')")


def _build_hint(native_dir: Path) -> str:
    return (f"build the native LoRa library:\n"
            f"    cd {native_dir} && make -B\n"
            f"  (-B matters: the repository contains prebuilt aarch64 objects that a plain\n"
            f"   `make` would try to link on any other architecture)")


def find_package_dir(path_opt: Optional[str] = None) -> tuple:
    """Returns (package_dir, source description, checkout_root or None)."""
    for src, raw in (("--rfcensus", path_opt), (ENV_VAR, os.environ.get(ENV_VAR))):
        if not raw:
            continue
        root = Path(raw).expanduser().resolve()
        pkg = root / "rfcensus"
        if (pkg / "__init__.py").is_file():
            return pkg, f"{src}={root}", root
        if (root / "__init__.py").is_file() and root.name == "rfcensus":
            return root, f"{src}={root}", root.parent
        raise RfcensusError(
            f"{src} points at {root}, which is not an rfcensus checkout "
            f"(no rfcensus/__init__.py inside).")
    spec = importlib.util.find_spec("rfcensus")
    if spec is not None and spec.submodule_search_locations:
        pkg = Path(list(spec.submodule_search_locations)[0]).resolve()
        return pkg, f"installed package ({pkg})", None
    raise RfcensusError(
        "rfcensus not found.  Either install it (pip install -e <rfcensus checkout>)\n"
        f"or point at a checkout with --rfcensus PATH or {ENV_VAR}=PATH.\n"
        "  git clone https://github.com/jstockdale/rfcensus")


def _load_lora_native(pkg_dir: Path) -> tuple:
    try:
        mod = importlib.import_module("rfcensus.decoders.lora_native")
        return mod, "package"
    except ImportError as e:
        missing = getattr(e, "name", None) or str(e)
        if missing and str(missing).startswith("rfcensus"):
            raise
        path = pkg_dir / "decoders" / "lora_native.py"
        if not path.is_file():
            raise RfcensusError(f"{path} not found; is this a complete rfcensus checkout?")
        name = "_meshy_meshcore_sdr_rfcensus_lora_native"
        spec = importlib.util.spec_from_file_location(name, path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod      # dataclasses need the module registered
        spec.loader.exec_module(mod)
        return mod, f"file (rfcensus framework dependency missing: {missing})"


def load(path_opt: Optional[str] = None, require_native: bool = True) -> Rfcensus:
    pkg, source, root = find_package_dir(path_opt)
    if root is not None and str(root) not in sys.path:
        sys.path.insert(0, str(root))
    # A checkout given explicitly must win over any installed copy.
    if root is not None and "rfcensus" in sys.modules:
        loaded = Path(getattr(sys.modules["rfcensus"], "__file__", "") or "").resolve().parent
        if loaded != pkg:
            raise RfcensusError(
                f"a different rfcensus ({loaded}) is already imported in this process; "
                f"cannot switch to {pkg}")
    try:
        ln, mode = _load_lora_native(pkg)
        iq_source = importlib.import_module("rfcensus.utils.iq_source")
        iq_reader = importlib.import_module("rfcensus.utils.iq_reader")
        pcap = importlib.import_module("rfcensus.utils.pcap_loratap")
    except RfcensusError:
        raise
    except Exception as e:  # noqa: BLE001 - report any import failure plainly
        raise RfcensusError(f"importing rfcensus from {pkg} failed: {type(e).__name__}: {e}")

    notes: List[str] = []
    if not hasattr(ln, "native_api_version") or 62_500 not in getattr(ln, "LORA_BW", {}):
        raise RfcensusError(
            f"rfcensus at {pkg} does not have the meshcore narrowband patch "
            f"(its lora_native.py has no native_api_version() and no 62.5 kHz bandwidth).\n"
            f"Missing: narrow bandwidths (62.5/31.25/15.625 kHz), the measured sync-symbol\n"
            f"model (sync word 0x12 at SF8), ring-safe ingestion and the CFO/timing fixes.\n"
            f"Fix: {_patch_hint()}\nthen {_build_hint(pkg / 'decoders' / '_native' / 'lora')}")
    api = 0
    if require_native:
        try:
            api = int(ln.native_api_version())
        except (FileNotFoundError, OSError) as e:
            raise RfcensusError(
                f"the native LoRa library could not be loaded ({e}).\n"
                f"Fix: {_build_hint(pkg / 'decoders' / '_native' / 'lora')}")
        if api < REQUIRED_API:
            raise RfcensusError(
                f"rfcensus's Python code is patched but liblora_demod.so is an old build "
                f"(native API {api}, need {REQUIRED_API}).\n"
                f"Fix: {_build_hint(pkg / 'decoders' / '_native' / 'lora')}")
    return Rfcensus(package_dir=pkg, source=source, lora_native=ln, iq_source=iq_source,
                    iq_reader=iq_reader, pcap_loratap=pcap, api_version=api,
                    load_mode=mode, notes=notes)
