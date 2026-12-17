#!/usr/bin/env python3
"""Authenticated copy of the Session 3 iot_sender.py.

Same idea as the original (bounded UDP telemetry inside the 10.0.0.0/24 lab),
but every reading is signed with the device's secret key. The wire message is:

    {"msg": "<canonical signed object>", "tag": "<HMAC-SHA256 hex>"}

The canonical object protects device, boot_id, seq, ts and temp_c, so the
gateway can reject a changed reading, a wrong key, a missing tag, a replay or
a stale message (see iot_gateway_auth.py and test_vectors.py).

Each run of this program is one "boot": boot_id is fixed for the run and the
sequence number starts at 1, which is exactly what a rebooted sensor does.

Safety rails from the original are kept: it only talks to the lab gateway, and
counts/intervals are bounded.
"""
import argparse
import json
import socket
import time

from auth_common import load_keys, make_wire_message


def main():
    p = argparse.ArgumentParser(description="Authenticated IoT sensor traffic")
    p.add_argument("--device", required=True)
    p.add_argument("--target", default="10.0.0.2")
    p.add_argument("--port", type=int, default=56830)
    p.add_argument("--count", type=int, default=5)
    p.add_argument("--interval", type=float, default=0.4)
    p.add_argument("--temp", type=float, default=23.0)
    p.add_argument("--keys", default="/opt/sdwn-lab/data/device_keys.json")
    p.add_argument("--boot-id", type=int, default=None,
                   help="override the boot id (default: current unix time)")
    a = p.parse_args()

    if a.target not in ("10.0.0.2", "127.0.0.1"):
        p.error("only the lab gateway 10.0.0.2 (or local test 127.0.0.1) is allowed")
    if not 1 <= a.count <= 100 or not 0.01 <= a.interval <= 5:
        p.error("count must be 1..100 and interval 0.01..5 seconds")
    if not (0 < a.port < 65536):
        p.error("invalid UDP port")

    keys = load_keys(a.keys)
    if a.device not in keys:
        p.error(f"no key for device {a.device}; run provision_keys.py first")
    key = keys[a.device]
    boot_id = a.boot_id if a.boot_id is not None else int(time.time())

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for seq in range(1, a.count + 1):
            fields = {
                "device": a.device[:40],
                "boot_id": boot_id,
                "seq": seq,
                "ts": round(time.time(), 3),
                "temp_c": a.temp,
            }
            wire = make_wire_message(key, fields)
            sock.sendto(json.dumps(wire).encode("utf-8"), (a.target, a.port))
            time.sleep(a.interval)

    print(f"SENT {a.count} signed packets from {a.device} "
          f"(boot_id={boot_id}) to {a.target}:{a.port}", flush=True)


if __name__ == "__main__":
    main()
