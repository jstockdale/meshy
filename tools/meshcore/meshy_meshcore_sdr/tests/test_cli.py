# SPDX-License-Identifier: BSD-3-Clause
"""End-to-end CLI behaviour: exit codes, DISAGREEMENT handling, no silent
radio default, secrets and --no-plaintext, JSONL compatibility, the live
rtl_sdr path (with a stand-in rtl_sdr), labels and record/replay."""
import base64
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import KEEPALIVE_PACK, SYNTH_PACK, VECTORS

PY = sys.executable


def run(args, env, cwd, stdin=None, timeout=300):
    p = subprocess.run([PY, "-m", "meshy_meshcore_sdr", *map(str, args)], env=env, cwd=cwd,
                       input=stdin, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def jsonl(path):
    return [json.loads(l) for l in Path(path).read_text().splitlines() if l.strip()]


def pack_hex(pack):
    out = []
    for v in pack["vectors"]:
        if "raw_frame_hex" in v:
            out.append(v["raw_frame_hex"])
        elif "full_frame_on_wire" in v:
            out.append(v["full_frame_on_wire"]["raw_frame_hex"])
    return out


@pytest.fixture(scope="module")
def secrets_and_keys(tmp_path_factory, synth_pack):
    """A keys file with the pack's fixture secrets, and every spelling of
    those secrets that must never appear in output."""
    fx = synth_pack["fixtures"]
    d = tmp_path_factory.mktemp("keys")
    keys = {"channels": [{"name": n, "psk_hex": c["psk_hex"]} for n, c in fx["channels"].items()],
            "identities": [{"name": n, "seed_hex": i["seed_hex"], "pubkey_hex": i["pubkey_hex"]}
                           for n, i in fx["identities"].items()]}
    kf = d / "keys.json"
    kf.write_text(json.dumps(keys))
    kf.chmod(0o600)
    spellings = []
    for c in fx["channels"].values():
        b = bytes.fromhex(c["psk_hex"])
        spellings += [b.hex(), b.hex().upper(), base64.b64encode(b).decode()]
    for i in fx["identities"].values():
        b = bytes.fromhex(i["seed_hex"])
        spellings += [b.hex(), b.hex().upper(), base64.b64encode(b).decode(), b[:16].hex()]
    return kf, spellings, keys


def assert_no_secrets(spellings, *texts):
    for t in texts:
        for s in spellings:
            assert s not in t, "secret leaked"


# ---------------------------------------------------------------------------
# decode-hex
# ---------------------------------------------------------------------------

def test_decode_hex_pack_all_agree(cli_env, tmp_path, synth_pack, keepalive_pack,
                                   secrets_and_keys):
    kf, spellings, _ = secrets_and_keys
    frames = pack_hex(synth_pack) + pack_hex(keepalive_pack)
    (tmp_path / "f.txt").write_text("\n".join(frames) + "\n")
    rc, out, err = run(["decode-hex", "--file", "f.txt", "--keys", kf, "--jsonl", "o.jsonl",
                        "--vectors", "v.json"], cli_env, tmp_path)
    assert rc == 0, err
    recs = jsonl(tmp_path / "o.jsonl")
    assert len(recs) == len(frames)
    assert all(r["crosscheck"]["verdict"] == "agree" for r in recs)
    assert all(r["mc_inspect"]["decoded"] for r in recs)
    assert sum(bool((r["mc_inspect"].get("payload") or {}).get("decrypted")) for r in recs) >= 10
    assert f"cross-check {len(frames)} agree" in out
    assert not list(tmp_path.glob("meshy-meshcore-sdr-disagreements-*"))   # none needed
    assert_no_secrets(spellings, out, err, (tmp_path / "o.jsonl").read_text(),
                      (tmp_path / "v.json").read_text())


def test_decode_hex_no_plaintext(cli_env, tmp_path, synth_pack, secrets_and_keys):
    kf, spellings, _ = secrets_and_keys
    frames = pack_hex(synth_pack)
    (tmp_path / "f.txt").write_text("\n".join(frames) + "\n")
    rc, out1, _ = run(["decode-hex", "--file", "f.txt", "--keys", kf, "--jsonl", "a.jsonl"],
                      cli_env, tmp_path)
    assert rc == 0
    texts = set()

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "plaintext" and isinstance(v, dict) and isinstance(v.get("body"), str):
                    texts.add(v["body"])
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    for r in jsonl(tmp_path / "a.jsonl"):
        walk(r)
    # A text that is also a word of the output's own vocabulary cannot be
    # looked for by substring: the v1.2 pack has a command text "status",
    # and every record has a "decode_status" field.
    keys = set()

    def walk_keys(o):
        if isinstance(o, dict):
            for k, v in o.items():
                keys.add(k)
                walk_keys(v)
        elif isinstance(o, list):
            for v in o:
                walk_keys(v)
    for r in jsonl(tmp_path / "a.jsonl"):
        walk_keys(r)
    texts = {t for t in texts if len(t) >= 4 and not any(t in k for k in keys)}
    assert len(texts) >= 5, "the pack should contain decryptable text messages"
    assert any(t in out1 for t in texts)               # shown without the flag
    rc, out2, err2 = run(["decode-hex", "--file", "f.txt", "--keys", kf, "--jsonl", "b.jsonl",
                          "--vectors", "b.vec", "--no-plaintext"], cli_env, tmp_path)
    assert rc == 0
    allout = out2 + err2 + (tmp_path / "b.jsonl").read_text() + (tmp_path / "b.vec").read_text()
    for t in texts:
        assert t not in allout
        assert t.encode().hex() not in allout
    assert "[withheld: --no-plaintext]" in (tmp_path / "b.jsonl").read_text()
    assert_no_secrets(spellings, allout)


def test_flood_trace_is_a_reported_disagreement(cli_env, tmp_path):
    """A real library/reference difference (flood-routed TRACE) is reported,
    written to the disagreements file, and makes the exit status 1."""
    rc, out, err = run(["decode-hex", "2502aabb0102030405060708000102",
                        "2602aabb0102030405060708000102", "--disagreements", "d.jsonl"],
                       cli_env, tmp_path)
    assert rc == 1
    assert "DISAGREEMENT" in out and "1 agree" in out and "1 DISAGREEMENT" in out
    d = jsonl(tmp_path / "d.jsonl")
    assert len(d) == 1 and d[0]["raw_frame_hex"].startswith("25")
    assert {x["field"] for x in d[0]["crosscheck"]["differences"]} == {"hop_count", "hash_size"}
    assert "flood" in d[0]["crosscheck"]["hint"]


def test_injected_disagreement_with_fake_reference(cli_env, tmp_path, synth_pack):
    """A reference that disagrees on the packet hash: every frame must be a
    DISAGREEMENT, none an agreement, and the exit status 1."""
    real = (VECTORS / "meshcore_synth.py").read_text()
    fake = tmp_path / "fake_ref.py"
    fake.write_text(real + "\n\n_orig_cph = compute_packet_hash\n"
                    "def compute_packet_hash(*a, **k):\n"
                    "    h = _orig_cph(*a, **k)\n"
                    "    return bytes([h[0] ^ 1]) + h[1:]\n")
    frames = pack_hex(synth_pack)[:5]
    rc, out, err = run(["decode-hex", *frames, "--reference", fake, "--jsonl", "o.jsonl"],
                       cli_env, tmp_path)
    assert rc == 1
    recs = jsonl(tmp_path / "o.jsonl")
    assert [r["crosscheck"]["verdict"] for r in recs] == ["DISAGREEMENT"] * 5
    assert all(r["crosscheck"]["differences"][0]["field"] == "packet_hash_hex" for r in recs)
    files = list(tmp_path.glob("meshy-meshcore-sdr-disagreements-*.jsonl"))
    assert len(files) == 1 and len(jsonl(files[0])) == 5
    assert "0 agree" in out


def test_missing_reference_is_never_agreement(cli_env, tmp_path, synth_pack):
    frames = pack_hex(synth_pack)[:3]
    rc, out, err = run(["decode-hex", *frames, "--reference", tmp_path / "nope.py",
                        "--jsonl", "o.jsonl"], cli_env, tmp_path)
    assert "frames will not be cross-checked" in err
    recs = jsonl(tmp_path / "o.jsonl")
    assert [r["crosscheck"]["verdict"] for r in recs] == ["reference_unavailable"] * 3
    assert "0 agree" in out


def test_decode_hex_bad_input(cli_env, tmp_path):
    assert run(["decode-hex"], cli_env, tmp_path)[0] == 2
    rc, _, err = run(["decode-hex", "zz11"], cli_env, tmp_path)
    assert rc == 2 and "not hex" in err
    # an undecodable frame is reported, not hidden; both parsers reject it
    rc, out, _ = run(["decode-hex", "ff"], cli_env, tmp_path)
    assert rc == 0 and "1 both reject" in out


def test_key_errors_do_not_echo_secrets(cli_env, tmp_path):
    secret15 = "ab" * 15 + "cd"[:0]
    seed_odd = "12" * 31 + "3"
    for args, needle in ((["--psk", f"c:{secret15}"], secret15),
                         (["--identity", f"me:{seed_odd}"], seed_odd),
                         (["--psk", f"c:{'7f' * 16}zz"], "7f" * 16)):
        rc, out, err = run(["decode-hex", "1100", *args], cli_env, tmp_path)
        assert rc == 2
        assert needle not in out and needle not in err
        assert needle[:16] not in out + err
    bad = tmp_path / "k.json"
    bad.write_text(json.dumps({"channels": [{"name": "x", "psk_hex": "99" * 17}]}))
    rc, out, err = run(["decode-hex", "1100", "--keys", bad], cli_env, tmp_path)
    assert rc == 2 and "99" * 8 not in out + err


# ---------------------------------------------------------------------------
# listen: radio settings
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def small_capture(tmp_path_factory, cli_env, synth_pack):
    """Three pack frames at the EU/UK narrow preset (869.618 MHz, 62.5 kHz,
    SF8), tuned 200 kHz off, carrier offset -2 kHz, 8 dB SNR."""
    d = tmp_path_factory.mktemp("cap")
    frames = pack_hex(synth_pack)[:3]
    args = ["synth", "--preset", "eu-uk-narrow", "--offset-hz", "200000", "--cfo", "-2000",
            "--snr", "8", "--gap", "0.1", "--cr", "8", "cap.cu8"]
    for f in frames:
        args += ["--hex", f]
    rc, out, err = run(args, cli_env, d)
    assert rc == 0, err
    return d / "cap.cu8", frames


def test_listen_requires_radio_settings(cli_env, tmp_path, small_capture):
    cap, _ = small_capture
    rc, out, err = run(["listen", cap], cli_env, tmp_path)
    assert rc == 2 and "no radio settings" in err and "--preset" in err
    rc, out, err = run(["listen", cap, "--frequency", "869618000", "--bandwidth", "62.5k"],
                       cli_env, tmp_path)
    assert rc == 2 and "missing: --sf" in err
    rc, out, err = run(["listen", cap, "--preset", "nope"], cli_env, tmp_path)
    assert rc == 2 and "unknown preset" in err


def test_listen_unsupported_settings(cli_env, tmp_path, small_capture):
    cap, _ = small_capture
    rc, _, err = run(["listen", cap, "--frequency", "869618000", "--bandwidth", "41.7k",
                      "--sf", "8"], cli_env, tmp_path)
    assert rc == 2 and "not receivable" in err and "41.7" in err
    rc, _, err = run(["listen", cap, "--frequency", "869618000", "--bandwidth", "62.5k",
                      "--sf", "6"], cli_env, tmp_path)
    assert rc == 2 and "SF6 is not receivable" in err
    rc, _, err = run(["listen", "--rtl-sdr", "--preset", "us-ca", "--sample-rate", "500000"],
                     cli_env, tmp_path)
    assert rc == 2 and "not one an RTL-SDR supports" in err


def test_list_presets(cli_env, tmp_path):
    rc, out, _ = run(["list-presets"], cli_env, tmp_path)
    assert rc == 0
    for needle in ("910.525", "869.618", "916.575", "915.075", "915.8", "917.375", "433.65",
                   "docs.meshcore.io", "meshcore.ninja", "2026-11-29", "deprecated"):
        assert needle.lower() in out.lower(), needle


def test_listen_file_end_to_end(cli_env, tmp_path, small_capture, secrets_and_keys):
    cap, frames = small_capture
    kf, spellings, _ = secrets_and_keys
    rc, out, err = run(["listen", cap, "--preset", "eu-uk-narrow", "--keys", kf,
                        "--jsonl", "o.jsonl", "--pcap", "o.pcap", "--vectors", "v.json"],
                       cli_env, tmp_path)
    assert rc == 0, err
    assert "# settings: 869.618000 MHz, BW 62.5 kHz, SF 8 (preset eu-uk-narrow)" in out
    assert "signal offset +200000 Hz" in out
    recs = jsonl(tmp_path / "o.jsonl")
    kinds = [r["kind"] for r in recs]
    assert kinds[0] == "session_start" and kinds[-1] == "session_end"
    rx = [r for r in recs if r["kind"] == "rx_frame"]
    assert [r["raw_frame_hex"] for r in rx] == frames
    for r in rx:
        # meshcore_capture.py sniff fields, same names and meaning
        assert set(r) >= {"kind", "seq", "ts", "raw_frame_hex", "frame_len", "header_decoded"}
        assert r["frame_len"] == len(r["raw_frame_hex"]) // 2
        h = int(r["raw_frame_hex"][:2], 16)
        assert r["header_decoded"] == {"header_byte_hex": f"{h:02x}", "route_type": h & 3,
                                       "payload_type": (h >> 2) & 15,
                                       "payload_version": h >> 6}
        assert "snr_db" not in r and "rssi_dbm" not in r     # radio-only fields omitted
        assert r["phy"]["crc_status"] == "ok" and r["phy"]["sync_word"] == "0x12"
        assert abs(r["phy"]["cfo_hz"] + 2000) < 400
        assert r["crosscheck"]["verdict"] == "agree"
    pcap = (tmp_path / "o.pcap").read_bytes()
    assert pcap[:4] == bytes.fromhex("d4c3b2a1") and int.from_bytes(pcap[20:24], "little") == 270
    assert_no_secrets(spellings, out, err, (tmp_path / "o.jsonl").read_text(),
                      (tmp_path / "v.json").read_text(), pcap.decode("latin-1"))


def test_listen_wrong_sf_decodes_nothing(cli_env, tmp_path, small_capture):
    """Never a false decode: listening at the wrong SF yields no frames."""
    cap, _ = small_capture
    rc, out, err = run(["listen", cap, "--frequency", "869618000", "--bandwidth", "62.5k",
                        "--sf", "7", "--jsonl", "o.jsonl"], cli_env, tmp_path)
    assert rc == 0
    assert not [r for r in jsonl(tmp_path / "o.jsonl") if r["kind"] == "rx_frame"]


# ---------------------------------------------------------------------------
# live path with a stand-in rtl_sdr, labels, record and replay
# ---------------------------------------------------------------------------

def _fake_rtl_sdr(bindir: Path, cu8: Path, argv_log: Path, speed: float = 2.0):
    bindir.mkdir(exist_ok=True)
    script = bindir / "rtl_sdr"
    script.write_text(f"""#!{PY}
import sys, time
open({str(argv_log)!r}, "w").write(" ".join(sys.argv[1:]))
sys.stderr.write("Found 1 device(s): stand-in\\n")
data = open({str(cu8)!r}, "rb").read()
rate = {speed} * 2 * 1_000_000
t0 = time.time()
for i in range(0, len(data), 65536):
    sys.stdout.buffer.write(data[i:i + 65536]); sys.stdout.buffer.flush()
    d = (i + 65536) / rate - (time.time() - t0)
    if d > 0:
        time.sleep(d)
""")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)


def test_live_rtl_sdr_record_and_replay(cli_env, tmp_path, small_capture):
    cap, frames = small_capture
    log = tmp_path / "argv.txt"
    _fake_rtl_sdr(tmp_path / "bin", cap, log)
    env = dict(cli_env, PATH=f"{tmp_path / 'bin'}{os.pathsep}{cli_env['PATH']}")
    rc, out, err = run(["listen", "--rtl-sdr", "--preset", "eu-uk-narrow", "--offset-hz",
                        "200000", "--ppm", "3", "--gain", "30", "--record", "rec.cu8",
                        "--jsonl", "live.jsonl"], env, tmp_path,
                       stdin="antenna on the roof\n")
    assert rc == 0, err
    assert log.read_text() == "-d 0 -f 869418000 -s 1000000 -g 30 -p 3 -"
    assert "WARNING" not in err                      # no dropped samples
    recs = jsonl(tmp_path / "live.jsonl")
    assert [r["raw_frame_hex"] for r in recs if r["kind"] == "rx_frame"] == frames
    labels = [r for r in recs if r["kind"] == "label"]
    assert [l["text"] for l in labels] == ["antenna on the roof"]
    # the recording is the exact stream, with a manifest carrying the label
    assert (tmp_path / "rec.cu8").read_bytes() == cap.read_bytes()
    man = json.loads((tmp_path / "rec.manifest.json").read_text())
    assert man["center_freq_hz"] == 869_418_000 and man["sample_rate"] == 1_000_000
    assert [l["text"] for l in man["labels"]] == ["antenna on the roof"]
    # replay: same frames, label carried over from the manifest
    rc, out, err = run(["listen", "rec.cu8", "--preset", "eu-uk-narrow", "--jsonl", "re.jsonl"],
                       cli_env, tmp_path)
    assert rc == 0, err
    re = jsonl(tmp_path / "re.jsonl")
    assert [r["raw_frame_hex"] for r in re if r["kind"] == "rx_frame"] == frames
    assert [r["text"] for r in re if r["kind"] == "label"] == ["antenna on the roof"]


def test_live_default_offset_is_printed(cli_env, tmp_path, small_capture):
    """Without --offset-hz a 62.5 kHz channel is tuned 200 kHz off (away from
    the DC spike), and the header says so."""
    cap, frames = small_capture
    log = tmp_path / "argv.txt"
    _fake_rtl_sdr(tmp_path / "bin", cap, log)
    env = dict(cli_env, PATH=f"{tmp_path / 'bin'}{os.pathsep}{cli_env['PATH']}")
    rc, out, err = run(["listen", "--rtl-sdr", "--preset", "eu-uk-narrow", "--jsonl", "o.jsonl"],
                       env, tmp_path, stdin="")
    assert rc == 0, err
    assert log.read_text() == "-d 0 -f 869418000 -s 1000000 -"      # AGC, no ppm
    assert "signal offset +200000 Hz" in out
    assert [r["raw_frame_hex"] for r in jsonl(tmp_path / "o.jsonl") if r["kind"] == "rx_frame"] \
        == frames


def test_live_rtl_sdr_failure_is_explained(cli_env, tmp_path):
    b = tmp_path / "bin"
    b.mkdir()
    (b / "rtl_sdr").write_text("#!/bin/sh\necho 'No supported devices found.' >&2\nexit 1\n")
    (b / "rtl_sdr").chmod(0o755)
    env = dict(cli_env, PATH=f"{b}{os.pathsep}{cli_env['PATH']}")
    rc, out, err = run(["listen", "--rtl-sdr", "--preset", "us-ca"], env, tmp_path)
    assert rc == 3
    assert "No supported devices found" in err and "doctor" in err
