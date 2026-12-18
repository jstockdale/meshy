#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Analyze an on-device listener capture and its host replay.

Usage: analyze.py <device.log> <host_replay.txt> [--slot-ms N]

Prints aggregate statistics only. Node names, message text and coordinates
from other people's traffic are deliberately not printed.
"""
import collections
import re
import statistics
import sys

dev_path, host_path = sys.argv[1], sys.argv[2]
slot_ms = 13
if "--slot-ms" in sys.argv:
    slot_ms = int(sys.argv[sys.argv.index("--slot-ms") + 1])

KV = re.compile(r"(\w+)=(\"[^\"]*\"|\S+)")


def kv(line):
    return {k: v.strip('"') for k, v in KV.findall(line)}


dev = [l.rstrip("\r\n") for l in open(dev_path, errors="replace")]
host = [l.rstrip("\r\n") for l in open(host_path, errors="replace")]

rx = {}        # n -> dict
mesh = {}      # n -> dict
app = {}       # n -> line
errs = []
nocrc = set()  # n of each frame whose LoRa header declared no CRC
noise = []
stats = []
for l in dev:
    if l.startswith("RX "):
        d = kv(l); rx[int(d["n"])] = d
    elif l.startswith("MESH "):
        d = kv(l); mesh[int(d["n"])] = d
    elif l.startswith("APP "):
        app[int(kv(l)["n"])] = l
    # The T3-S3 firmware prints these two with "# " in front.
    elif l.startswith(("ERR ", "# ERR ")):
        errs.append(l)
    elif l.startswith(("NOCRC ", "# NOCRC ")):
        nocrc.add(int(kv(l)["n"]))
    elif l.startswith("NOISE "):
        noise.append(kv(l))
    elif l.startswith("STAT "):
        stats.append(kv(l))

plain = {}
host_mesh, host_app, bad, relaybad = {}, {}, [], []
for l in host:
    if l.startswith("PLAIN "):
        d = kv(l); plain[int(d["n"])] = (int(d["port"]), bytes.fromhex(d["hex"]))
    elif l.startswith("MESH "):
        host_mesh[int(kv(l)["n"])] = l
    elif l.startswith("APP "):
        host_app[int(kv(l)["n"])] = l
    elif l.startswith("BAD "):
        bad.append(l)
    elif l.startswith("RELAYBAD "):
        relaybad.append(l)

print(f"== capture: {dev_path}")
dur_ms = max((int(d["t"]) for d in rx.values()), default=0)
crc_errors = sum(1 for e in errs if " crc_error " in e)
header_errors = sum(1 for e in errs if " header_error " in e)
print(f"frames with no CRC error: {len(rx)}   CRC errors: {crc_errors}   "
      f"header errors: {header_errors}   span: {dur_ms/1000:.0f} s")
# A frame whose LoRa header declared no CRC is among the frames above: the
# radio raised no error for it because nothing was checked.
print(f"of those frames, LoRa header declared no CRC: {len(nocrc)}"
      + (f"   (n = {', '.join(str(n) for n in sorted(nocrc)[:20])})" if nocrc else ""))
if len(errs) != crc_errors + header_errors:
    print(f"ERR lines of another kind: {len(errs) - crc_errors - header_errors}")
if noise:
    print("noise floor (rssi_inst avg, dBm):", ", ".join(n.get("avg", "?") for n in noise))
print(f"lines the serial link corrupted (skipped by the replay): {len(bad)}")

# ---- device vs host ----------------------------------------------------------
strip = lambda s: re.sub(r" us=\d+$", "", s)
dev_mesh_lines = {int(kv(l)["n"]): strip(l) for l in dev if l.startswith("MESH ")}
# Captures made before the own-echo flag existed have no own= field. Compare those without it.
legacy = bool(dev_mesh_lines) and not any(" own=" in l for l in dev_mesh_lines.values())
if legacy:
    host_mesh = {n: re.sub(r" own=\d", "", l) for n, l in host_mesh.items()}
dev_app_lines = {int(kv(l)["n"]): l for l in dev if l.startswith("APP ")}
common = sorted(set(dev_mesh_lines) & set(host_mesh))
mesh_diff = [n for n in common if dev_mesh_lines[n] != host_mesh[n]]
app_common = sorted(set(dev_app_lines) & set(host_app))
app_diff = [n for n in app_common if dev_app_lines[n] != host_app[n]]
print(f"\n== device vs host (same frames through the desktop build)")
if legacy:
    print("(capture predates the own= field; compared without it)")
print(f"MESH lines compared: {len(common)}, differing: {len(mesh_diff)}")
print(f"APP lines compared:  {len(app_common)}, differing: {len(app_diff)}")
for n in (mesh_diff + app_diff)[:5]:
    print("  DIFF n=%d\n    dev:  %s\n    host: %s" % (n, dev_mesh_lines.get(n, dev_app_lines.get(n)), host_mesh.get(n, host_app.get(n))))
print(f"relay frames the host rebuilt and checked byte for byte: "
      f"{sum(1 for l in host_mesh.values() if int(kv(l)['relay_len']) > 0)}, wrong: {len(relaybad)}")

# ---- header level ------------------------------------------------------------
M = list(mesh.values())
I = lambda d, k: int(d[k], 16) if k in ("to", "from", "id", "ch", "nh", "rn", "req") else int(d[k])
n = len(M)
print(f"\n== headers ({n} frames)")
print("parsed:", sum(I(d, "parsed") for d in M), " decrypted:", sum(I(d, "dec") for d in M),
      " not decrypted:", sum(1 for d in M if not I(d, "dec")))
uniq = collections.OrderedDict()
for seq in sorted(mesh):
    d = mesh[seq]
    uniq.setdefault((d["from"], d["id"]), []).append(seq)
print(f"unique packets (from, id): {len(uniq)}   copies flagged is_duplicate: {sum(I(d, 'dup') for d in M)}"
      f"   expected duplicates (frames - unique): {n - len(uniq)}")
print("distinct senders:", len({d["from"] for d in M}))
print("broadcast vs unicast:", sum(1 for d in M if d["to"] == "ffffffff"), "/", sum(1 for d in M if d["to"] != "ffffffff"))
print("channel byte histogram:", dict(collections.Counter(d["ch"] for d in M).most_common(8)))
print("hop_start histogram:", dict(sorted(collections.Counter(I(d, "hs") for d in M).items())))
print("hops taken (hop_start - hop_limit) histogram:",
      dict(sorted(collections.Counter(I(d, "hs") - I(d, "hl") for d in M).items())))
print("hop_start < hop_limit (inconsistent):", sum(1 for d in M if I(d, "hs") < I(d, "hl")))
print("want_ack set:", sum(I(d, "wa") for d in M), "  via_mqtt set:", sum(I(d, "mq") for d in M),
      "  next_hop non-zero:", sum(1 for d in M if I(d, "nh")))
orig = [d for d in M if I(d, "hs") == I(d, "hl")]
relayed = [d for d in M if I(d, "hs") > I(d, "hl")]
print(f"frames still at full hop budget (heard from the originator): {len(orig)}, relay_node non-zero in {sum(1 for d in orig if I(d, 'rn'))}")
print(f"frames that were relayed at least once: {len(relayed)}, relay_node non-zero in {sum(1 for d in relayed if I(d, 'rn'))}")

# ---- AUD checks against live traffic -----------------------------------------
undec = [d for d in M if not I(d, "dec")]
print(f"\n== behaviour on live traffic")
print(f"undecryptable frames: {len(undec)}; of those marked should_rebroadcast: {sum(I(d, 'relay') for d in undec)}"
      f" (the rest: duplicates {sum(I(d, 'dup') for d in undec)}, hop_limit 0: {sum(1 for d in undec if I(d, 'hl') == 0 and not I(d, 'dup'))})")
print("  undecryptable by channel byte:", dict(collections.Counter(d["ch"] for d in undec).most_common(6)))
print("  undecryptable unicast on channel byte 00 (PKI-shaped):", sum(1 for d in undec if d["ch"] == "00" and d["to"] != "ffffffff"))
first = [mesh[s[0]] for s in uniq.values()]
print(f"first copies: {len(first)}; marked should_rebroadcast: {sum(I(d, 'relay') for d in first)}; "
      f"not relayed because hop_limit was 0: {sum(1 for d in first if I(d, 'hl') == 0)}")
bad_relay = [d for d in M if I(d, "relay") and (I(d, "dup") or I(d, "hl") == 0 or I(d, "relay_len") != int(rx[I(d, 'n')]["len"]))]
print("relay decisions that break the rule (duplicate, no hops left, or wrong length):", len(bad_relay))
print("auto-ACKs built (addressed to us, never sent):", sum(1 for d in M if I(d, "ack_len")))
host_kv = [kv(l) for l in host if l.startswith("MESH ")]
sent = [kv(l) for l in dev if l.startswith("TX ") and kv(l).get("sent") == "1"]
if sent:
    sent_ids = {t["id"] for t in sent}
    ours = [h for h in host_kv if h["id"] in sent_ids]
    print(f"packets we transmitted: {len(sent)}; copies of them heard back: {len(ours)}; "
          f"recognized as our own echo (desktop replay): {sum(1 for h in ours if h.get('own') == '1')}; "
          f"flagged duplicate: {sum(1 for h in ours if h.get('dup') == '1')}; marked for relay: {sum(1 for h in ours if h.get('relay') == '1')}")
print("key mismatches reported:", sum(I(d, "keymis") for d in M))
keys = [int(s["keys"]) for s in stats if "keys" in s]
print("public keys pinned by the end of the capture:", keys[-1] if keys else "n/a")
us = [int(d["us"]) for d in M if "us" in d]
if us:
    print(f"processRx time on device: median {statistics.median(us):.0f} us, max {max(us)} us")

# ---- ports and decoders ------------------------------------------------------
ports = collections.Counter(I(d, "port") for d in M if I(d, "dec"))
NAMES = {1: "TEXT", 3: "POSITION", 4: "NODEINFO", 5: "ROUTING", 6: "ADMIN", 8: "WAYPOINT", 67: "TELEMETRY", 70: "TRACEROUTE", 71: "NEIGHBORINFO"}
print("\n== decrypted payloads by port")
for port, c in ports.most_common():
    print(f"  port {port:>3} {NAMES.get(port, '(not in MeshPortNum)'):<22} {c}")
ok0 = [l for l in dev_app_lines.values() if " ok=0" in l]
print("application decoder failures (ok=0):", len(ok0))
for l in ok0[:5]:
    print("   ", re.sub(r'(long|short|id)="[^"]*"', r'\1="..."', l)[:150])
tel = [kv(l) for l in dev_app_lines.values() if " telemetry " in l]
print(f"telemetry packets: {len(tel)}; with device metrics decoded: {sum(1 for t in tel if t.get('has_dm') == '1')}")
users = [kv(l) for l in dev_app_lines.values() if " user " in l]
print(f"node-info packets: {len(users)}; carrying a 32-byte public key: {sum(1 for u in users if u.get('keylen') == '32')}; "
      f"other key lengths: {dict(collections.Counter(u.get('keylen') for u in users if u.get('keylen') != '32'))}")
pos = [kv(l) for l in dev_app_lines.values() if " position " in l]
print(f"position packets: {len(pos)}; precision_bits non-zero as decoded: {sum(1 for p in pos if p.get('prec') not in ('0', None))}; "
      f"time non-zero: {sum(1 for p in pos if p.get('time') not in ('0', None))}")
texts = [l for l in dev_app_lines.values() if " text=" in l]
print(f"text messages: {len(texts)} (content not shown)")


# ---- protobuf structure on the air -------------------------------------------
def varint(b, i):
    v = 0; s = 0
    while True:
        if i >= len(b): raise ValueError("truncated varint")
        c = b[i]; i += 1
        v |= (c & 0x7F) << s
        if not c & 0x80: return v, i
        s += 7
        if s > 63: raise ValueError("varint too long")


def fields(b):
    out = []; i = 0
    while i < len(b):
        tag, i = varint(b, i)
        f, wt = tag >> 3, tag & 7
        if wt == 0: v, i = varint(b, i)
        elif wt == 1: v = b[i:i + 8]; i += 8
        elif wt == 2:
            ln, i = varint(b, i)
            if i + ln > len(b): raise ValueError("length past end")
            v = b[i:i + ln]; i += ln
        elif wt == 5: v = b[i:i + 4]; i += 4
        else: raise ValueError(f"wire type {wt}")
        if i > len(b): raise ValueError("fixed field past end")
        out.append((f, wt, v))
    return out


KNOWN = {  # field -> wire type that meshy's decoder reads
    "Data": {1: 0, 2: 2, 3: 0, 4: 5, 5: 5, 6: 5, 9: 0},
    3: {1: 5, 2: 5, 3: 0, 4: 5, 9: 0, 23: 0},
    4: {1: 2, 2: 2, 3: 2, 4: 2, 5: 0, 6: 0, 7: 0, 8: 2, 9: 0},
    67: {1: 5, 2: 2},
    5: {3: 0},
}
data_hist = collections.Counter(); inner_hist = collections.defaultdict(collections.Counter)
parse_fail = 0; wt_mismatch = collections.Counter(); dm_hist = collections.Counter()
for seq, (port, b) in plain.items():
    try:
        fs = fields(b)
    except ValueError:
        parse_fail += 1; continue
    for f, wt, v in fs:
        data_hist[(f, wt)] += 1
        if f in KNOWN["Data"] and KNOWN["Data"][f] != wt: wt_mismatch[("Data", f, wt)] += 1
        if f == 2 and wt == 2 and port != 1:      # port 1 payloads are raw text, not protobuf
            try:
                inner = fields(v)
            except ValueError:
                inner_hist[port][("unparseable", "-")] += 1; continue
            for g, gw, gv in inner:
                inner_hist[port][(g, gw)] += 1
                if port in KNOWN and g in KNOWN[port] and KNOWN[port][g] != gw: wt_mismatch[(port, g, gw)] += 1
                if port == 67 and g == 2 and gw == 2:
                    try:
                        for h, hw, _ in fields(gv): dm_hist[(h, hw)] += 1
                    except ValueError:
                        dm_hist[("unparseable", "-")] += 1

WT = {0: "varint", 1: "64-bit", 2: "bytes", 5: "32-bit", "-": "-"}


def show(title, hist, known):
    print(f"  {title}")
    for (f, wt), c in sorted(hist.items(), key=lambda x: (str(x[0][0]).zfill(4), str(x[0][1]))):
        note = "read by meshy" if f in known else "skipped by meshy"
        if f in known and known[f] != wt: note = f"MISMATCH: meshy expects {WT[known[f]]}"
        print(f"    field {f:>3} {WT.get(wt, wt):<7} x{c:<5} {note}")


print(f"\n== protobuf fields seen on the air ({len(plain)} decrypted Data messages, {parse_fail} unparseable)")
show("Data", data_hist, KNOWN["Data"])
for port in sorted(inner_hist):
    show(f"port {port} {NAMES.get(port, '')} payload", inner_hist[port], KNOWN.get(port, {}))
if dm_hist:
    show("Telemetry field 2 (device metrics) contents", dm_hist, {1: 0, 2: 5, 3: 5, 4: 5, 5: 0})
print("wire-type mismatches against meshy's decoders:", dict(wt_mismatch) if wt_mismatch else "none")

# ---- relay timing -------------------------------------------------------------
gaps = []
for key, seqs in uniq.items():
    if len(seqs) < 2: continue
    t0 = int(rx[seqs[0]]["t"])
    for s in seqs[1:]:
        gaps.append(int(rx[s]["t"]) - t0)
if gaps:
    gs = sorted(gaps)
    q = lambda p: gs[min(len(gs) - 1, int(p * len(gs)))]
    print(f"\n== delay from the first copy of a packet to each later copy ({len(gs)} later copies, slot = {slot_ms} ms)")
    print(f"  min {gs[0]} ms, median {q(0.5)} ms, 90th pct {q(0.9)} ms, max {gs[-1]} ms")
    print(f"  in slots: min {gs[0]/slot_ms:.0f}, median {q(0.5)/slot_ms:.0f}, 90th pct {q(0.9)/slot_ms:.0f}, max {gs[-1]/slot_ms:.0f}")
    cli_lo, cli_hi = 16, 271
    print(f"  share inside meshy's CLIENT relay window ({cli_lo}..{cli_hi} slots): "
          f"{100*sum(1 for g in gs if cli_lo <= g/slot_ms <= cli_hi)/len(gs):.0f}%   earlier: "
          f"{100*sum(1 for g in gs if g/slot_ms < cli_lo)/len(gs):.0f}%   later: {100*sum(1 for g in gs if g/slot_ms > cli_hi)/len(gs):.0f}%")

# ---- routing / ACK observations -----------------------------------------------
routing = [d for d in M if I(d, "dec") and I(d, "port") == 5]
if routing:
    print(f"\n== routing-port packets seen: {len(routing)} ({len({(d['from'], d['id']) for d in routing})} unique)")
    print("  hop_start histogram:", dict(sorted(collections.Counter(I(d, 'hs') for d in routing).items())))
    print("  with request_id set (ACK/NAK shape):", sum(1 for d in routing if I(d, "req")))
    by_id = {(d["from"], d["id"]): d for d in reversed(M)}
    matched = 0
    for d in routing:
        req = next((x for x in M if x["id"] == d["req"] and x["from"] == d["to"]), None)
        if req is not None:
            matched += 1
    print("  whose original request was also heard in this capture:", matched)
rssi = [float(d["rssi"]) for d in rx.values()]; snr = [float(d["snr"]) for d in rx.values()]
if rssi:
    print(f"\n== signal: RSSI {min(rssi):.0f}..{max(rssi):.0f} dBm (median {statistics.median(rssi):.0f}), "
          f"SNR {min(snr):.1f}..{max(snr):.1f} dB (median {statistics.median(snr):.1f})")
    lens = [int(d["len"]) for d in rx.values()]
    print(f"   frame length {min(lens)}..{max(lens)} bytes (median {statistics.median(lens):.0f})")
