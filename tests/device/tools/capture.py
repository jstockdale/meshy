#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Reset an ESP board over its USB-UART bridge and capture the console.

Usage: capture.py PORT OUTFILE TIMEOUT_S [STOP_REGEX]
       KEYS="30:n,60:1" capture.py ...   also sends keystrokes at the given seconds

Needs pyserial, which the ESP-IDF Python environment provides (run it after
sourcing export.sh). `idf.py monitor` wants an interactive terminal; this
script does not, so it also works from scripts and CI-style runs.

Opens the port with DTR and RTS released, pulses RTS (wired to EN on the
usual auto-reset circuit) so the chip boots normally, then copies everything
it prints to OUTFILE until STOP_REGEX matches a line or the timeout expires.
Exit status: 0 if the stop pattern was seen, 1 on timeout.
"""
import os
import re
import sys
import time

import serial

port, outfile, timeout_s = sys.argv[1], sys.argv[2], float(sys.argv[3])
stop = re.compile(sys.argv[4]) if len(sys.argv) > 4 else None

ser = serial.Serial()
ser.port = port
ser.baudrate = 115200
ser.timeout = 0.2
ser.dtr = False          # IO boot-select line released: normal boot, not download mode
ser.rts = False
ser.open()
ser.reset_input_buffer()
ser.rts = True           # EN low
time.sleep(0.15)
ser.rts = False          # EN high: chip starts
start = time.time()

# Optional keystrokes to send while capturing: KEYS="30:n,60:n" sends 'n' at 30 s and 60 s.
keys = sorted((float(t), c) for t, c in (item.split(":", 1) for item in os.environ.get("KEYS", "").split(",") if item))

seen = False
buf = b""
with open(outfile, "wb") as out:
    while time.time() - start < timeout_s:
        while keys and time.time() - start >= keys[0][0]:
            ser.write(keys.pop(0)[1].encode())
        chunk = ser.read(4096)
        if not chunk:
            continue
        out.write(chunk)
        out.flush()
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            if stop and stop.search(line.decode("utf-8", "replace")):
                seen = True
        if seen:
            # Let the last line finish arriving.
            time.sleep(0.3)
            out.write(ser.read(4096))
            break
ser.close()
print(f"captured {time.time() - start:.1f}s, stop pattern {'seen' if seen else 'NOT seen'}")
sys.exit(0 if seen or stop is None else 1)
