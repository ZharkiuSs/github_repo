#!/usr/bin/env python3
"""Authenticated copy of the Session 3 iot_gateway.py.

It accepts a reading only if ALL of these hold, and logs every rejection with
its reason so the evidence file shows exactly why each message was dropped:

  1. the JSON parses and carries the expected fields            (else: malformed_json / missing_field)
  2. the device is known (has a provisioned key)                (else: unknown_device)
  3. a tag is present                                           (else: missing_tag)
  4. the tag verifies with the device key, constant-time        (else: bad_tag)   <- changed reading OR wrong key
  5. the timestamp is fresh (|now - ts| <= window)              (else: stale_timestamp / future_timestamp)
  6. the sequence number is new for this (device, boot_id)      (else: replay_or_old_seq)

Reboot handling: the signed message carries a boot_id. A new boot_id for a
device resets the expected sequence to "accept from 1 again", which is what a
rebooted sensor needs. An attacker cannot forge a new boot_id or resurrect an
old captured message: forging any valid tag needs the device key (rule 4), and
an old capture fails the freshness check (rule 5).

The original behaviour is preserved: accepted readings still get the
application_anomaly flag (temp >= 70) and are written to the telemetry log, so
this gateway is a strict superset of the Session 3 one.
"""
import argparse
import json
import signal
import socket
import time
from pathlib import Path

from auth_common import load_keys, verify_wire_message

RUNNING = True


def shutdown(_signal, _frame):
    global RUNNING
    RUNNING = False


def main():
    p = argparse.ArgumentParser(description="Authenticated UDP telemetry receiver")
    p.add_argument("--bind", default="10.0.0.2")
    p.add_argument("--port", type=int, default=56830)
    p.add_argument("--keys", default="/opt/sdwn-lab/data/device_keys.json")
    p.add_argument("--log", default="/opt/sdwn-lab/state/iot-gateway-auth.jsonl")
    p.add_argument("--reject-log", default="/opt/sdwn-lab/state/iot-gateway-rejects.jsonl")
    p.add_argument("--window", type=float, default=30.0,
                   help="timestamp freshness window in seconds")
    a = p.parse_args()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    keys = load_keys(a.keys)
    Path(a.log).parent.mkdir(parents=True, exist_ok=True)
    Path(a.reject_log).parent.mkdir(parents=True, exist_ok=True)

    # Per-(device, boot_id) highest accepted sequence number.
    last_seq = {}
    accepted = 0
    rejected = 0

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock, \
            open(a.log, "a", encoding="utf-8", buffering=1) as log, \
            open(a.reject_log, "a", encoding="utf-8", buffering=1) as rej:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((a.bind, a.port))
        sock.settimeout(1.0)
        print(f"AUTH-GATEWAY READY on {a.bind}:{a.port} "
              f"(window={a.window}s, devices={len(keys)})", flush=True)

        def reject(reason, src_ip, **extra):
            nonlocal rejected
            rejected += 1
            rec = {"ts": round(time.time(), 3), "src_ip": src_ip,
                   "result": "rejected", "reason": reason}
            rec.update(extra)
            rej.write(json.dumps(rec, sort_keys=True) + "\n")
            print("REJECT " + json.dumps(rec, sort_keys=True), flush=True)

        while RUNNING:
            try:
                data, source = sock.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                break
            src_ip = source[0]

            # 1. outer JSON parses
            try:
                wire = json.loads(data.decode("utf-8"))
                msg_fields = json.loads(wire["msg"])
                device = str(msg_fields["device"])[:40]
                boot_id = int(msg_fields["boot_id"])
                seq = int(msg_fields["seq"])
                ts = float(msg_fields["ts"])
                temp = float(msg_fields["temp_c"])
            except (KeyError, UnicodeError, ValueError, TypeError, json.JSONDecodeError) as exc:
                reject("malformed_json", src_ip, detail=type(exc).__name__)
                continue

            # 2. known device
            if device not in keys:
                reject("unknown_device", src_ip, device=device)
                continue

            # 3 + 4. tag present and verifies (constant time)
            try:
                ok = verify_wire_message(keys[device], wire)
            except KeyError:
                reject("missing_tag", src_ip, device=device, seq=seq)
                continue
            if not ok:
                reject("bad_tag", src_ip, device=device, seq=seq)
                continue

            # 5. freshness
            now = time.time()
            if ts < now - a.window:
                reject("stale_timestamp", src_ip, device=device, seq=seq,
                       age_s=round(now - ts, 3))
                continue
            if ts > now + a.window:
                reject("future_timestamp", src_ip, device=device, seq=seq,
                       skew_s=round(ts - now, 3))
                continue

            # 6. sequence novelty per (device, boot_id)
            k = (device, boot_id)
            if k in last_seq and seq <= last_seq[k]:
                reject("replay_or_old_seq", src_ip, device=device, seq=seq,
                       last_seq=last_seq[k], boot_id=boot_id)
                continue
            last_seq[k] = seq

            # Accept: keep the original gateway's application-anomaly flag.
            accepted += 1
            record = {"ts": round(now, 3), "src_ip": src_ip, "result": "accepted",
                      "device": device, "boot_id": boot_id, "seq": seq,
                      "temp_c": temp, "application_anomaly": bool(temp >= 70)}
            log.write(json.dumps(record, sort_keys=True) + "\n")
            print("ACCEPT " + json.dumps(record, sort_keys=True), flush=True)

    print(f"AUTH-GATEWAY STOPPED (accepted={accepted}, rejected={rejected})", flush=True)


if __name__ == "__main__":
    main()
