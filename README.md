# RSS Capstone — Option 3: Authenticated IoT Telemetry
Student name: Gherghel Eduard-Mihai

Radio Systems Security lab capstone. The Session 3 IoT gateway trusts the device
name written inside each JSON reading, so any station can claim to be `sensor-A`.
This project adds **message authentication**: every reading carries a per-device
**HMAC-SHA256** tag, and the gateway accepts a reading only if the tag verifies,
the timestamp is fresh, and the sequence number is new for that `(device, boot_id)`.

Built and measured inside the emulated Mininet-WiFi WLAN — no real radios.

## Result

Gateway run (`logs/auth-gw-console.log`): **accepted = 67, rejected = 5** —
0 false accepts, 0 false rejects.

| Attack | Gateway result |
|---|---|
| changed reading | rejected: `bad_tag` |
| wrong key | rejected: `bad_tag` |
| missing tag | rejected: `missing_tag` |
| replay | rejected: `replay_or_old_seq` |
| stale timestamp (−1h) | rejected: `stale_timestamp` |

**Cost of the protection:** 64-byte tag (message 75 → 182 bytes, +142.7%),
HMAC verify 1.42 µs/msg, full accept check 2.59 µs/msg, end-to-end latency
2.33 ms mean over the emulated WLAN.

Full write-up: [`report/`](report/).

## Scripts

| File | Role |
|---|---|
| `scripts/auth_common.py` | canonical form + HMAC sign/verify (shared) |
| `scripts/provision_keys.py` | generate per-device 256-bit keys |
| `scripts/iot_sender_auth.py` | authenticated copy of Session 3 `iot_sender.py` |
| `scripts/iot_gateway_auth.py` | authenticated copy of Session 3 `iot_gateway.py` |
| `scripts/test_vectors.py` | send the 7 test vectors, print PASS/FAIL |
| `scripts/measure_overhead.py` | bytes / verify time / latency |

`diffs/` holds the unified diffs of the two copies against the supplied originals.

## How to run (inside the Session 3 topology)

```bash
# 1. provision keys (once)
python3 scripts/provision_keys.py --devices sensor-A sensor-B sensor-C sensor-D --out device_keys.json

# 2. gateway on sta2, senders on sta1/sta3 (at the mininet-wifi> prompt)
sta2 python3 -u scripts/iot_gateway_auth.py --bind 10.0.0.2 --keys device_keys.json \
     --log iot-gateway-auth.jsonl --reject-log iot-gateway-rejects.jsonl --window 30
sta1 python3 scripts/iot_sender_auth.py --device sensor-A --count 5 --interval 0.4 --temp 22
sta3 python3 scripts/iot_sender_auth.py --device sensor-B --count 5 --interval 0.4 --temp 24

# 3. attacks and overhead (from sta1)
sta1 python3 scripts/test_vectors.py --target 10.0.0.2 --keys device_keys.json \
     --accept-log iot-gateway-auth.jsonl --reject-log iot-gateway-rejects.jsonl
sta1 python3 scripts/measure_overhead.py --keys device_keys.json --device sensor-A \
     --iters 20000 --target 10.0.0.2 --gateway-log iot-gateway-auth.jsonl
```

## Security notes

- HMAC gives **authenticity + integrity**, not confidentiality — the reading is
  still readable on the wire (that would be TLS).
- Keys are secrets: `device_keys.json` is git-ignored and never committed.
- Freshness assumes loosely synchronised clocks (NTP in a real deployment).
