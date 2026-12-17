#!/usr/bin/env python3
"""Measure what the HMAC authentication costs, for the capstone Results table.

Prints three things:
  1. Bytes per message: the original Session 3 UDP payload vs the authenticated
     one, and the overhead in bytes and percent.
  2. Verification time per message at the gateway: the mean time to run the
     full accept/reject check on a valid message, over many iterations.
  3. End-to-end latency (optional): if --gateway-log is given and a gateway is
     running, send N signed messages to it and measure, per message, the time
     from just-before-send to the accept line appearing in the log.

Parts 1 and 2 need no network and are fully deterministic. Every number is
printed with the quantity it measures so the report can cite it.
"""
import argparse
import json
import socket
import time
from pathlib import Path

from auth_common import (load_keys, make_wire_message, verify_wire_message,
                         canonical_bytes)


def original_payload(device, seq, temp):
    """The exact bytes the Session 3 iot_sender.py would put on the wire."""
    obj = {"device": device[:40], "seq": seq, "temp_c": temp,
           "sent_at": round(time.time(), 3)}
    return json.dumps(obj).encode("utf-8")


def auth_payload(key, device, boot, seq, temp):
    fields = {"device": device, "boot_id": boot, "seq": seq,
              "ts": round(time.time(), 3), "temp_c": temp}
    return json.dumps(make_wire_message(key, fields)).encode("utf-8")


def gateway_check(key, wire, last_seq, window=30.0):
    """Mirror of the gateway's per-message work, for timing (no I/O)."""
    msg_fields = json.loads(wire["msg"])
    device = str(msg_fields["device"])[:40]
    boot_id = int(msg_fields["boot_id"])
    seq = int(msg_fields["seq"])
    ts = float(msg_fields["ts"])
    float(msg_fields["temp_c"])
    if not verify_wire_message(key, wire):
        return False
    now = time.time()
    if ts < now - window or ts > now + window:
        return False
    k = (device, boot_id)
    if k in last_seq and seq <= last_seq[k]:
        return False
    last_seq[k] = seq
    return True


def main():
    ap = argparse.ArgumentParser(description="Authentication overhead measurement")
    ap.add_argument("--keys", default="/opt/sdwn-lab/data/device_keys.json")
    ap.add_argument("--device", default="sensor-A")
    ap.add_argument("--iters", type=int, default=20000)
    ap.add_argument("--target", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=56830)
    ap.add_argument("--gateway-log", default=None,
                    help="accept-log path to enable the end-to-end latency test")
    ap.add_argument("--latency-count", type=int, default=50)
    a = ap.parse_args()

    keys = load_keys(a.keys)
    key = keys[a.device]
    boot = int(time.time())

    # ---- 1. bytes per message ----
    plain = original_payload(a.device, 1, 22.0)
    auth = auth_payload(key, a.device, boot, 1, 22.0)
    print("== 1. Bytes per message ==")
    print(f"  original (Session 3)     : {len(plain)} bytes")
    print(f"  authenticated (HMAC)     : {len(auth)} bytes")
    print(f"  overhead                 : {len(auth) - len(plain)} bytes "
          f"(+{100*(len(auth)-len(plain))/len(plain):.1f}%)")
    print(f"  (HMAC-SHA256 tag alone   : 64 hex chars = 64 bytes on the wire)")

    # ---- 2. verification time per message ----
    fields = {"device": a.device, "boot_id": boot, "seq": 1, "ts": round(time.time(), 3), "temp_c": 22.0}
    wire = make_wire_message(key, fields)
    # warm up
    for _ in range(1000):
        verify_wire_message(key, wire)
    t0 = time.perf_counter()
    for _ in range(a.iters):
        verify_wire_message(key, wire)
    t1 = time.perf_counter()
    verify_us = (t1 - t0) / a.iters * 1e6

    # full gateway check (parse + verify + freshness + seq), fresh seq each time
    last_seq = {}
    seqs = range(1, a.iters + 1)
    wires = [make_wire_message(key, {"device": a.device, "boot_id": boot, "seq": s,
                                     "ts": round(time.time(), 3), "temp_c": 22.0}) for s in list(seqs)[:2000]]
    t0 = time.perf_counter()
    for w in wires:
        gateway_check(key, w, last_seq)
    t1 = time.perf_counter()
    full_us = (t1 - t0) / len(wires) * 1e6

    print("== 2. Verification time per message (gateway) ==")
    print(f"  HMAC verify only         : {verify_us:.2f} µs/msg  (mean of {a.iters} iters)")
    print(f"  full accept/reject check : {full_us:.2f} µs/msg  (parse+verify+freshness+seq)")

    # ---- 3. end-to-end latency (optional) ----
    if a.gateway_log:
        print("== 3. End-to-end latency (send -> accept line in log) ==")
        logp = Path(a.gateway_log)
        offset = logp.stat().st_size if logp.exists() else 0
        lat = []
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for i in range(a.latency_count):
                f = {"device": a.device, "boot_id": boot + 1, "seq": 1000 + i,
                     "ts": round(time.time(), 3), "temp_c": 22.0}
                w = make_wire_message(key, f)
                t_send = time.perf_counter()
                sock.sendto(json.dumps(w).encode("utf-8"), (a.target, a.port))
                # wait for the matching accept line to appear
                deadline = t_send + 2.0
                seen = False
                while time.perf_counter() < deadline:
                    with logp.open("r", encoding="utf-8") as fh:
                        fh.seek(offset)
                        for line in fh:
                            if not line.strip():
                                continue
                            rec = json.loads(line)
                            if rec.get("seq") == 1000 + i and rec.get("result") == "accepted":
                                lat.append((time.perf_counter() - t_send) * 1000.0)
                                offset = logp.stat().st_size
                                seen = True
                                break
                    if seen:
                        break
                    time.sleep(0.002)
        if lat:
            lat.sort()
            mean = sum(lat) / len(lat)
            print(f"  samples                  : {len(lat)}")
            print(f"  mean / median / p95 (ms) : {mean:.2f} / {lat[len(lat)//2]:.2f} / {lat[int(len(lat)*0.95)-1]:.2f}")
        else:
            print("  no accept lines observed; is the gateway running and the log path correct?")


if __name__ == "__main__":
    main()
