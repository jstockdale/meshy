#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Concatenate the vector files into one text bundle to embed in firmware.

Usage: make_bundle.py OUT FILE.json [FILE.json ...]

Each file is preceded by a line `@@MESHY-VECTOR-FILE <name>`. That marker
cannot occur inside a JSON document at the start of a line followed by a file
name, and the device runner splits on it.
"""
import os
import sys

out, files = sys.argv[1], sorted(sys.argv[2:], key=os.path.basename)
with open(out, "w", encoding="utf-8", newline="\n") as f:
    for path in files:
        with open(path, encoding="utf-8") as src:
            text = src.read()
        if "\n@@MESHY-VECTOR-FILE " in "\n" + text:
            sys.exit(f"{path}: contains the bundle marker")
        f.write(f"@@MESHY-VECTOR-FILE {os.path.basename(path)}\n")
        f.write(text if text.endswith("\n") else text + "\n")
print(f"bundled {len(files)} vector files into {out}")
