#!/usr/bin/env python3
"""Provision per-device secret keys for the authenticated telemetry lab.

Writes a JSON table { "sensor-A": "<64 hex chars>", ... } with one random
256-bit key per device. The sender loads only its own key; the gateway loads
the whole table. In a real deployment these keys would be provisioned onto
each device at manufacture/enrolment and never travel on the telemetry link;
here we keep them in one file inside the lab's data folder for repeatability.

Usage:
  python3 provision_keys.py --devices sensor-A sensor-B sensor-C sensor-D \
      --out /opt/sdwn-lab/data/device_keys.json
"""
import argparse
import json
import os
import secrets
from pathlib import Path


def main():
    p = argparse.ArgumentParser(description="Generate per-device HMAC keys")
    p.add_argument("--devices", nargs="+", required=True,
                   help="device names, e.g. sensor-A sensor-B")
    p.add_argument("--out", default="/opt/sdwn-lab/data/device_keys.json")
    p.add_argument("--force", action="store_true",
                   help="overwrite an existing key file")
    a = p.parse_args()

    out = Path(a.out)
    if out.exists() and not a.force:
        raise SystemExit(f"STOP: {out} already exists; use --force to overwrite.")
    out.parent.mkdir(parents=True, exist_ok=True)

    table = {dev: secrets.token_hex(32) for dev in a.devices}  # 32 bytes = 256 bit
    out.write_text(json.dumps(table, indent=2, sort_keys=True), encoding="utf-8")
    try:
        os.chmod(out, 0o600)  # keys are secret
    except OSError:
        pass
    print(f"WROTE {len(table)} device keys to {out}")
    for dev in sorted(table):
        print(f"  {dev}: {table[dev][:8]}… (256-bit)")


if __name__ == "__main__":
    main()
