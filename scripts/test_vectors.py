#!/usr/bin/env python3
"""Send the capstone test vectors to a running authenticated gateway and
check that each one is accepted or rejected for the right reason.

Run the gateway first (it must write to the two log files below), then run
this against the same target and logs. It sends:

  V1 valid sensor-A                     -> accepted
  V2 valid sensor-B                     -> accepted
  V3 changed reading (tamper after sign)-> rejected: bad_tag
  V4 wrong key (sign A with B's key)    -> rejected: bad_tag
  V5 missing tag                        -> rejected: missing_tag
  V6 replay (resend an accepted message)-> rejected: replay_or_old_seq
  V7 stale timestamp (ts = now - 3600)  -> rejected: stale_timestamp

It then reads the lines both logs gained during the run and prints a PASS/FAIL
table. Exit status is non-zero if any vector did not get its expected result,
so the same script doubles as a regression test.
"""
import argparse
import json
import socket
import time
from pathlib import Path

from auth_common import load_keys, canonical_bytes, compute_tag, make_wire_message


def send(sock, target, port, wire):
    sock.sendto(json.dumps(wire).encode("utf-8"), (target, port))


def tail_new(path, start_offset):
    """Return the records appended to a jsonl file after start_offset bytes."""
    p = Path(path)
    if not p.exists():
        return []
    with p.open("r", encoding="utf-8") as f:
        f.seek(start_offset)
        return [json.loads(line) for line in f if line.strip()]


def main():
    ap = argparse.ArgumentParser(description="Authenticated-telemetry test vectors")
    ap.add_argument("--target", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=56830)
    ap.add_argument("--keys", default="/opt/sdwn-lab/data/device_keys.json")
    ap.add_argument("--accept-log", default="/opt/sdwn-lab/state/iot-gateway-auth.jsonl")
    ap.add_argument("--reject-log", default="/opt/sdwn-lab/state/iot-gateway-rejects.jsonl")
    a = ap.parse_args()

    keys = load_keys(a.keys)
    for need in ("sensor-A", "sensor-B"):
        if need not in keys:
            raise SystemExit(f"STOP: need a key for {need}; run provision_keys.py")

    acc0 = Path(a.accept_log).stat().st_size if Path(a.accept_log).exists() else 0
    rej0 = Path(a.reject_log).stat().st_size if Path(a.reject_log).exists() else 0

    boot = int(time.time())
    now = time.time()
    vectors = []  # (name, wire, expect_result, expect_reason, marker_seq)

    # V1 valid sensor-A
    fa = {"device": "sensor-A", "boot_id": boot, "seq": 1, "ts": round(now, 3), "temp_c": 22.0}
    vectors.append(("V1 valid sensor-A", make_wire_message(keys["sensor-A"], fa), "accepted", None, 1))

    # V2 valid sensor-B
    fb = {"device": "sensor-B", "boot_id": boot, "seq": 1, "ts": round(now, 3), "temp_c": 24.0}
    vectors.append(("V2 valid sensor-B", make_wire_message(keys["sensor-B"], fb), "accepted", None, 1))

    # V3 changed reading: sign a value, then tamper the msg string after signing.
    f3 = {"device": "sensor-A", "boot_id": boot, "seq": 103, "ts": round(now, 3), "temp_c": 22.0}
    w3 = make_wire_message(keys["sensor-A"], f3)
    w3["msg"] = w3["msg"].replace('"temp_c":22.0', '"temp_c":85.0')  # attacker rewrites the reading
    vectors.append(("V3 changed reading", w3, "rejected", "bad_tag", 103))

    # V4 wrong key: sign sensor-A's fields with sensor-B's key.
    f4 = {"device": "sensor-A", "boot_id": boot, "seq": 104, "ts": round(now, 3), "temp_c": 22.0}
    msg4 = canonical_bytes(f4)
    w4 = {"msg": msg4.decode(), "tag": compute_tag(keys["sensor-B"], msg4)}
    vectors.append(("V4 wrong key", w4, "rejected", "bad_tag", 104))

    # V5 missing tag.
    f5 = {"device": "sensor-A", "boot_id": boot, "seq": 105, "ts": round(now, 3), "temp_c": 22.0}
    w5 = {"msg": canonical_bytes(f5).decode()}  # no 'tag'
    vectors.append(("V5 missing tag", w5, "rejected", "missing_tag", 105))

    # V6 replay: first send a valid message (seq 50), then resend the identical bytes.
    f6 = {"device": "sensor-A", "boot_id": boot, "seq": 50, "ts": round(now, 3), "temp_c": 23.0}
    w6 = make_wire_message(keys["sensor-A"], f6)
    vectors.append(("V6a replay priming", w6, "accepted", None, 50))
    vectors.append(("V6b replay copy", w6, "rejected", "replay_or_old_seq", 50))

    # V7 stale timestamp: correctly signed but ts is an hour old.
    f7 = {"device": "sensor-A", "boot_id": boot, "seq": 106, "ts": round(now - 3600, 3), "temp_c": 22.0}
    vectors.append(("V7 stale timestamp", make_wire_message(keys["sensor-A"], f7), "rejected", "stale_timestamp", 106))

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for name, wire, _er, _rr, _ms in vectors:
            send(sock, a.target, a.port, wire)
            time.sleep(0.15)
    time.sleep(0.5)  # let the gateway flush

    accepts = tail_new(a.accept_log, acc0)
    rejects = tail_new(a.reject_log, rej0)

    def found_accept(seq):
        return any(r.get("result") == "accepted" and r.get("seq") == seq for r in accepts)

    def found_reject(seq, reason):
        return any(r.get("result") == "rejected" and r.get("seq") == seq
                   and r.get("reason") == reason for r in rejects)

    print(f"{'Vector':24} {'Expected':28} {'Result'}")
    print("-" * 64)
    all_pass = True
    for name, wire, er, rr, ms in vectors:
        if er == "accepted":
            ok = found_accept(ms)
            exp = "accepted"
        else:
            ok = found_reject(ms, rr)
            exp = f"rejected: {rr}"
        all_pass = all_pass and ok
        print(f"{name:24} {exp:28} {'PASS' if ok else 'FAIL'}")
    print("-" * 64)
    print("OVERALL:", "ALL PASS" if all_pass else "SOME FAILED")
    print(f"(accepted lines this run: {len(accepts)}, rejected lines this run: {len(rejects)})")
    raise SystemExit(0 if all_pass else 1)


if __name__ == "__main__":
    main()
