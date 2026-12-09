# SPDX-License-Identifier: BSD-3-Clause
"""Drive the mc-inspect child process (meshy-meshcore, C++).

One command line in, one JSON line out.  Key-configuration lines carry
secrets: they are written to the child's stdin only and never logged.  If
the child dies or hangs, the frame being decoded is reported as an
mc-inspect failure (a library defect to investigate) and the child is
restarted and reconfigured.
"""
from __future__ import annotations

import glob
import json
import os
import select
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Optional

from .keys import KeySet

ENV_VAR = "MESHY_MESHCORE_SDR_MC_INSPECT"


class InspectError(RuntimeError):
    pass


class InspectCrash(InspectError):
    """The child exited or stopped answering."""


def find_binary(opt: Optional[str] = None) -> Path:
    tried = []
    for src, raw in (("--mc-inspect", opt), (ENV_VAR, os.environ.get(ENV_VAR))):
        if raw:
            p = Path(raw).expanduser()
            if p.is_file() and os.access(p, os.X_OK):
                return p.resolve()
            raise InspectError(f"{src} = {p} is not an executable file")
    w = shutil.which("mc-inspect")
    if w:
        return Path(w)
    tried.append("PATH")
    # Conventional build directories in and next to the meshy tree. This
    # file is tools/meshcore/meshy_meshcore_sdr/meshy_meshcore_sdr/ in it.
    tree = Path(__file__).resolve().parents[4]
    pats = [str(tree / "build*" / "tools" / "meshcore" / "mc-inspect"),
            str(tree / "build*" / "*" / "tools" / "meshcore" / "mc-inspect"),
            str(tree.parent / "build*" / "*" / "tools" / "meshcore" / "mc-inspect")]
    hits = sorted({h for pat in pats for h in glob.glob(pat)}, key=os.path.getmtime, reverse=True)
    for h in hits:
        if os.access(h, os.X_OK):
            return Path(h)
    tried += pats
    raise InspectError(
        "mc-inspect not found.  Build it from the root of the meshy tree:\n"
        "    cmake -S . -B build/tools -G Ninja -DMESHY_MESHCORE_CRYPTO_BACKEND=OPENSSL "
        "-DMESHY_MESHCORE_BUILD_TOOLS=ON\n"
        "    cmake --build build/tools --target mc-inspect\n"
        f"then pass --mc-inspect build/tools/tools/meshcore/mc-inspect or set {ENV_VAR}.")


class McInspect:
    def __init__(self, binary: Path, keys: Optional[KeySet] = None, timeout_s: float = 20.0):
        self.binary = Path(binary)
        self.keys = keys or KeySet()
        self.timeout_s = timeout_s
        self.proc: Optional[subprocess.Popen] = None
        self.config_results: List[Dict] = []
        self.version: Dict = {}
        self.restarts = 0
        self._start()

    # -- process management ----------------------------------------------
    def _start(self) -> None:
        self.proc = subprocess.Popen([str(self.binary)], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     bufsize=0)
        self.version = self._request("version")
        self.config_results = []
        for line in self.keys.inspect_commands():
            res = self._request(line)
            if res.get("type") != "config":
                # The child never echoes key material; neither do we.
                raise InspectError(f"mc-inspect rejected a key: {res.get('message')}")
            self.config_results.append(res)

    def _stderr_tail(self) -> str:
        try:
            data = self.proc.stderr.read() if self.proc and self.proc.stderr else b""
        except Exception:  # noqa: BLE001
            data = b""
        return data.decode("utf-8", "replace")[-2000:]

    def _readline(self) -> bytes:
        buf = b""
        fd = self.proc.stdout.fileno()
        while not buf.endswith(b"\n"):
            r, _, _ = select.select([fd], [], [], self.timeout_s)
            if not r:
                self.proc.kill()
                raise InspectCrash(f"mc-inspect did not answer within {self.timeout_s:.0f} s")
            chunk = os.read(fd, 65536)
            if not chunk:
                rc = self.proc.wait()
                raise InspectCrash(f"mc-inspect exited with status {rc}; stderr: "
                                   f"{self._stderr_tail()!r}")
            buf += chunk
        if buf.count(b"\n") != 1:
            raise InspectError("mc-inspect wrote more than one line for one command")
        return buf

    def _request(self, line: str) -> Dict:
        if "\n" in line:
            raise InspectError("command contains a newline")
        try:
            self.proc.stdin.write(line.encode("ascii") + b"\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError):
            rc = self.proc.wait()
            raise InspectCrash(f"mc-inspect is not running (status {rc})")
        raw = self._readline()
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            raise InspectError(f"mc-inspect wrote invalid JSON: {raw[:200]!r}")

    # -- API ------------------------------------------------------------------
    def channel_hashes(self) -> Dict[str, str]:
        return {r["name"]: r["channel_hash"] for r in self.config_results
                if r.get("command") == "channel"}

    def frame(self, frame_id: str, raw: bytes) -> Dict:
        """Decode one frame.  On a child crash/hang returns a synthetic record
        with type "inspect_failure" and restarts the child."""
        try:
            return self._request(f"frame {frame_id} {raw.hex()}")
        except InspectCrash as e:
            self.close(kill=True)
            self.restarts += 1
            self._start()
            return {"type": "inspect_failure", "id": frame_id, "message": str(e),
                    "note": "mc-inspect crashed or hung on this frame; it was restarted "
                            "(dedup and learned-contact state were lost)"}

    def reset(self) -> Dict:
        return self._request("reset")

    def close(self, kill: bool = False) -> None:
        if not self.proc:
            return
        try:
            if not kill and self.proc.poll() is None:
                self.proc.stdin.write(b"quit\n")
                self.proc.stdin.flush()
                self.proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            pass
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        for s in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            try:
                s.close()
            except Exception:  # noqa: BLE001
                pass
        self.proc = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
