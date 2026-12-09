#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Send one real ADVERT on a MeshCore network from a T3-S3, and listen for it
coming back.

For t3_s3_radio built with -DMESHY_DEVICE_ALLOW_NET_ADVERT=1. This puts a
frame on a network other people use: run it only when that has been agreed
for this run, and read tests/device/README.md first.

Usage: net_advert.py PORT LOGFILE [--tuning-key 2] [--expect-hz 910525000]
                                  [--listen 300] [--mc-inspect PATH]
                                  [--check-only]

What it does, in order:

  1. resets the board and reads its banner: the build must be the one-ADVERT
     build and must not hold the test-frame transmitter;
  2. sets the board's clock from this machine's (key T) and tunes it (the
     tuning key), and checks the frequency the board reports;
  3. has the board build its ADVERT without sending (key p);
  4. checks those bytes here, three ways that do not share code:
       - by hand: the layout, the name, the type, no position, the time;
       - the signature, with the `cryptography` package;
       - meshy's desktop decoder and the specification author's reference
         parser, through `meshy-meshcore-sdr decode-hex`, which must agree
         and report the signature valid;
     and stops here, with nothing sent, if any of them fails or with
     --check-only;
  5. sends it (key A), once, and checks the board sent the bytes checked;
  6. listens for --listen seconds and counts the frames that carry the same
     ADVERT payload behind a longer path: a repeater passing it on.

LOGFILE gets the whole console. It holds other people's traffic when the
network is busy: keep it outside the repository. What this prints is counts,
and our own frame.

Needs pyserial and cryptography, and the repository's tools/meshcore on disk.
Exit status: 0 sent (or checked, with --check-only), 1 not sent, 2 sent, or
possibly sent, and the run did not finish.
"""
import argparse
import json
import os
import re
import struct
import subprocess
import sys
import time

NAME = b"meshy-test"
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))


def say(msg):
    print(msg, flush=True)


def check_frame(frame_hex, now, mc_inspect=""):
    """Every reason not to send these bytes. An empty list means none was
    found."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    why = []
    try:
        raw = bytes.fromhex(frame_hex)
    except ValueError:
        return ["not hex"]
    want_len = 2 + 32 + 4 + 64 + 1 + len(NAME)
    if len(raw) != want_len:
        return ["%d bytes, expected %d" % (len(raw), want_len)]
    if raw[0] != 0x11:
        why.append("header 0x%02x is not flood + ADVERT, version 0" % raw[0])
    if raw[1] != 0x00:
        why.append("path-length byte 0x%02x is not an empty path" % raw[1])
    pub, ts_le, sig, app = raw[2:34], raw[34:38], raw[38:102], raw[102:]
    if pub[0] in (0x00, 0xFF):
        why.append("public key begins 0x%02x, which the specification forbids" % pub[0])
    ts = struct.unpack("<I", ts_le)[0]
    if abs(ts - now) > 120:
        why.append("timestamp %d is %d s from this machine's clock" % (ts, ts - now))
    if app[0] != 0x81:
        why.append("app data flags 0x%02x are not type chat with a name and nothing else" % app[0])
    if app[1:] != NAME:
        why.append("name is %r" % app[1:])
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, pub + ts_le + app)
    except (InvalidSignature, ValueError):
        why.append("the signature does not verify (cryptography package)")

    # meshy on the desktop (another crypto library than the board's) and the
    # specification author's parser.
    env = dict(os.environ)
    env["PYTHONPATH"] = os.path.join(REPO, "tools", "meshcore", "meshy_meshcore_sdr") + os.pathsep + env.get("PYTHONPATH", "")
    cmd = [sys.executable, "-m", "meshy_meshcore_sdr", "decode-hex", "--no-plaintext"]
    if mc_inspect:
        cmd += ["--mc-inspect", mc_inspect]
    out = subprocess.run(cmd + [frame_hex], capture_output=True, text=True, env=env, cwd=REPO)
    text = out.stdout + out.stderr
    first = next((l for l in text.splitlines() if " #0 " in l), "")
    if out.returncode != 0:
        why.append("decode-hex exited %d: %s" % (out.returncode, text.strip()[-200:]))
    if "ADVERT '%s' type=CHAT sig=valid" % NAME.decode() not in first:
        why.append("decode-hex does not report a valid chat ADVERT named %s: %s" % (NAME.decode(), first.strip()))
    if "[agree]" not in first:
        why.append("meshy and the reference parser do not agree: %s" % first.strip())
    return why


def relay_hops(raw_hex, frame_hex):
    """If `raw_hex` is our frame passed on by a repeater, its path-length
    byte; otherwise None. A flooded packet's payload does not change, its
    path grows, so the relayed frame ends with our payload and is longer."""
    payload_hex = frame_hex[4:]
    if not raw_hex.endswith(payload_hex) or len(raw_hex) <= len(frame_hex):
        return None
    # Route types 0 and 3 carry four bytes of transport codes between the
    # header and the path-length byte.
    at = 2 + (8 if (int(raw_hex[0:2], 16) & 0x03) in (0, 3) else 0)
    return int(raw_hex[at:at + 2], 16)


class Console:
    """The board's console: every byte goes to the log, lines come back."""

    def __init__(self, port, logfile):
        import serial
        self.log = open(logfile, "wb")
        self.buf = b""
        self.refused = False        # the last wait() ended on its `refuse` pattern
        self.ser = serial.Serial()
        self.ser.port = port
        self.ser.baudrate = 115200
        self.ser.timeout = 0.2
        self.ser.dtr = False        # as capture.py: normal boot, not download mode
        self.ser.rts = False
        self.ser.open()
        self.ser.reset_input_buffer()
        self.ser.rts = True         # EN low
        time.sleep(0.15)
        self.ser.rts = False        # EN high: the chip starts

    def send(self, text):
        self.ser.write(text.encode())
        self.ser.flush()

    def lines(self, seconds):
        """Yield complete lines for up to `seconds`."""
        end = time.time() + seconds
        while time.time() < end:
            chunk = self.ser.read(4096)
            if chunk:
                self.log.write(chunk)
                self.log.flush()
                self.buf += chunk
            while b"\n" in self.buf:
                line, self.buf = self.buf.split(b"\n", 1)
                yield line.decode("utf-8", "replace").rstrip("\r")

    def wait(self, pattern, seconds, refuse=None):
        """The first line matching `pattern`, or None. A line matching
        `refuse` ends the wait at once."""
        rx = re.compile(pattern)
        no = re.compile(refuse) if refuse else None
        self.refused = False
        for line in self.lines(seconds):
            if rx.search(line):
                return line
            if no and no.search(line):
                say("  board: " + line)
                self.refused = True
                return None
        return None

    def close(self):
        try:
            self.log.close()
            self.ser.close()
        except Exception:
            pass


def run(args, con, state):
    # 1. The build.
    banner = con.wait(r"^# === meshy T3-S3 radio test", 20)
    if not banner or "ABLE TO SEND ONE REAL ADVERT" not in banner:
        say("NOT SENT: this is not the one-ADVERT build: %s" % (banner or "no banner"))
        return 1
    ready = con.wait(r"^# TEST ready", 30, refuse=r"also built with the off-network test transmitter|TEST ABORT|KAT .*FAIL")
    if not ready:
        say("NOT SENT: the board did not come up clean, or it also holds the test-frame transmitter")
        return 1

    # 2. Clock and tuning.
    con.send("T%d\n" % int(time.time()))
    if not con.wait(r"^# CLOCK set to", 5, refuse=r"^# CLOCK refused"):
        say("NOT SENT: the board did not take the time")
        return 1
    con.send(args.tuning_key)
    tuned = con.wait(r"^# RADIO tuned ", 10)
    m = re.search(r"tuned '([^']+)' \(MeshCore\) (\d+) Hz .*sync=0x12.*\(ok\); status=0x[0-9a-f]+ \(mode 5,", tuned or "")
    if not m or int(m.group(2)) != args.expect_hz:
        say("NOT SENT: the board is not receiving MeshCore on %d Hz: %s" % (args.expect_hz, tuned))
        return 1
    say("board: one-ADVERT build, clock set, receiving on '%s' %s Hz" % (m.group(1), m.group(2)))
    con.send("n")
    noise = con.wait(r"^# NOISE", 5)
    if noise:
        say("board: " + noise[2:])

    # 3. Build, without sending.
    con.send("p")
    built = con.wait(r"^# ADVERT built ", 10, refuse=r"^# ADVERT (refused|FAILED)")
    m = re.search(r"timestamp=(\d+) len=(\d+) self_check=ok pubkey=([0-9a-f]{64}) hex=([0-9a-f]+)$", built or "")
    if not m:
        say("NOT SENT: the board did not build the ADVERT")
        return 1
    frame_hex = m.group(4)
    say("board built: %s bytes, timestamp %s, public key %s" % (m.group(2), m.group(1), m.group(3)))

    # 4. Check it here.
    why = check_frame(frame_hex, int(time.time()), args.mc_inspect)
    if why:
        say("NOT SENT: the frame failed the desktop checks:")
        for w in why:
            say("  - " + w)
        return 1
    say("desktop checks passed: layout, signature (cryptography), meshy on the desktop and the reference parser")
    say("frame: " + frame_hex)
    if args.check_only:
        say("--check-only: nothing sent")
        return 0

    # 5. Send, once.
    con.send("A")
    line = con.wait(r"^# ADVERT sent=", 45, refuse=r"^# ADVERT (refused|not sent)")
    m = re.search(r"sent=(-?\d+) tuning=(\S+) freq_hz=(\d+) power_dbm=(-?\d+) len=(\d+) hex=([0-9a-f]+)$", line or "")
    if con.refused or (m and m.group(1) == "-2"):
        say("NOT SENT: the board refused, or the channel stayed in use")
        return 1
    state["sent"] = True
    if not m:
        # No word from the board either way. It may have transmitted.
        say("NOT KNOWN whether it was sent: the board did not report in 45 s")
        return 2
    t_sent = time.time()
    if m.group(6) != frame_hex or int(m.group(3)) != args.expect_hz:
        say("SENT, but the board reports other bytes or another frequency than were checked: %s" % line)
        return 2
    if m.group(1) == "1":
        say("SENT once: %s Hz, %s dBm, %s bytes, the bytes checked above" % (m.group(3), m.group(4), m.group(5)))
    else:
        say("The radio did not report the end of the transmission; it may have gone out. Listening anyway.")

    # 6. Listen.
    good = echoes = board_echo_lines = errors = 0
    for line in con.lines(args.listen):
        if line.startswith("{"):
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            good += 1
            hops_byte = relay_hops(rec.get("raw_frame_hex", ""), frame_hex)
            if hops_byte is not None:
                echoes += 1
                say("ECHO %.1f s after sending: our ADVERT behind a path of %d hop(s), %d-byte hashes, rssi %s dBm, snr %s dB"
                    % (time.time() - t_sent, hops_byte & 0x3F, (hops_byte >> 6) + 1, rec.get("rssi_dbm"), rec.get("snr_db")))
        elif line.startswith("# ECHO"):
            board_echo_lines += 1
        elif line.startswith("# ERR"):
            errors += 1
    con.send("n")
    noise = con.wait(r"^# NOISE", 5)
    if noise:
        say("board: " + noise[2:])
    say("listened %.0f s: %d frame(s) with a good CRC, %d of them our ADVERT passed on (the board counted %d), %d with a CRC or header error"
        % (args.listen, good, echoes, board_echo_lines, errors))
    return 0


def main():
    import serial
    ap = argparse.ArgumentParser()
    ap.add_argument("port")
    ap.add_argument("logfile")
    ap.add_argument("--tuning-key", default="2")
    ap.add_argument("--expect-hz", type=int, default=910525000)
    ap.add_argument("--listen", type=float, default=300.0)
    ap.add_argument("--mc-inspect", default=os.environ.get("MESHY_MESHCORE_SDR_MC_INSPECT", ""))
    ap.add_argument("--check-only", action="store_true")
    args = ap.parse_args()

    state = {"sent": False}
    con = Console(args.port, args.logfile)
    try:
        return run(args, con, state)
    except (serial.SerialException, OSError) as e:
        say("the serial port went away: %s" % e)
        return 2 if state["sent"] else 1
    finally:
        con.close()


if __name__ == "__main__":
    sys.exit(main())
