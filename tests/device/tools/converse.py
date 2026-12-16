#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Drive the T3-S3 conversation build from the host.

Usage: converse.py PORT LOGFILE [--script FILE] [--no-reset]

For the firmware built with MESHY_DEVICE_ALLOW_CONVERSE=1 (tests/device/README.md,
"A conversation with a real device"). It resets the board, waits for it to
come up, checks that it is that build, sets its clock from this machine's,
and then passes on what you type:

  * a line that starts with a colon is a conversation command, for example
    ":a" to send an ADVERT or ":m 0 hello" to send a message to peer 0;
    ":?" lists them;
  * a single other character is one of the firmware's keys, for example "n";
  * "quit" ends.

With --script FILE the lines come from the file instead of the keyboard.
Each is "<seconds> <what to send>", the time counted from when the clock was
set, and "<seconds> quit" ends:

    5 :a
    20 :m 0 hello from meshy
    60 quit

Everything the board prints goes to the screen and to LOGFILE, each line with
this machine's time in front. This transmits, on the off-network test tuning
only. Use it where you are allowed to, with the agreement the project asks
for, and flash the default build again afterwards.

Needs pyserial, which the ESP-IDF Python environment provides.
"""
import select
import sys
import time

import serial

BANNER = "ABLE TO HOLD A TEST CONVERSATION"


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    opts = [a for a in sys.argv[1:] if a.startswith("--")]
    script_path = None
    if "--script" in sys.argv:
        i = sys.argv.index("--script")
        if i + 1 >= len(sys.argv):
            print(__doc__, file=sys.stderr)
            return 2
        script_path = sys.argv[i + 1]
        args = [a for a in args if a != script_path]
    if len(args) != 2 or any(o not in ("--script", "--no-reset") for o in opts):
        print(__doc__, file=sys.stderr)
        return 2
    port, logfile = args
    reset = "--no-reset" not in opts

    script = []
    if script_path:
        for n, line in enumerate(open(script_path), 1):
            line = line.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            when, _, what = line.strip().partition(" ")
            try:
                script.append((float(when), what))
            except ValueError:
                print(f"{script_path}:{n}: a line is '<seconds> <what to send>'", file=sys.stderr)
                return 2
        script.sort(key=lambda item: item[0])

    ser = serial.Serial()
    ser.port = port
    ser.baudrate = 115200
    ser.timeout = 0.1
    ser.dtr = False          # boot-select line released: normal boot, not download mode
    ser.rts = False
    ser.open()
    if reset:
        ser.reset_input_buffer()
        ser.rts = True       # EN low
        time.sleep(0.15)
        ser.rts = False      # EN high: the chip starts

    log = open(logfile, "w")
    pending = b""
    state = {"banner": False, "ready": False, "clock": False}

    def show(text):
        stamp = time.strftime("%H:%M:%S") + f".{int(time.time() * 1000) % 1000:03d}"
        print(f"{stamp} {text}", flush=True)
        log.write(f"{time.time():.3f} {text}\n")
        log.flush()

    def pump():
        nonlocal pending
        chunk = ser.read(4096)
        if not chunk:
            return
        pending += chunk
        while b"\n" in pending:
            raw, pending = pending.split(b"\n", 1)
            line = raw.decode("utf-8", "replace").rstrip("\r")
            if BANNER in line:
                state["banner"] = True
            if line.startswith("# TEST ready"):
                state["ready"] = True
            if line.startswith("# CLOCK set"):
                state["clock"] = True
            show(line)

    def send(what):
        if what.startswith(":"):
            ser.write((what + "\n").encode())
        elif len(what) == 1:
            ser.write(what.encode())
        else:
            show(f"(not sent: '{what}' is neither a ':' command nor a single key)")
            return
        show(f">>> {what}")

    try:
        # The board comes up, says what it is, and is given the time.
        deadline = time.time() + 40
        while not state["ready"] and time.time() < deadline:
            pump()
        if not state["ready"]:
            show("(the board did not come up: no '# TEST ready' line in 40 s)")
            return 1
        if not state["banner"]:
            show("(this is not the conversation build: nothing was sent to it)")
            return 1
        ser.write(f"T{int(time.time())}\n".encode())
        deadline = time.time() + 5
        while not state["clock"] and time.time() < deadline:
            pump()
        if not state["clock"]:
            show("(the board did not take the time)")
            return 1
        start = time.time()

        while True:
            pump()
            if script_path:
                if not script:
                    return 0
                if time.time() - start >= script[0][0]:
                    what = script.pop(0)[1]
                    if what == "quit":
                        return 0
                    send(what)
            elif select.select([sys.stdin], [], [], 0)[0]:
                what = sys.stdin.readline()
                if what == "" or what.strip() == "quit":
                    return 0
                if what.strip():
                    send(what.rstrip("\n"))
    finally:
        ser.close()
        log.close()


if __name__ == "__main__":
    sys.exit(main())
