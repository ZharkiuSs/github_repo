#!/usr/bin/env python3
"""Shared authentication helpers for the Option 3 capstone (RSS Lab Capstone).

The original Session 3 gateway trusts the 'device' name written inside each
JSON message, so any station can claim to be sensor-A. This module adds
message authentication: every reading carries an HMAC-SHA256 tag computed
with a per-device secret key over a canonical form of the message.

Design (why it is built this way):
  * The tag is computed over the EXACT bytes of an inner JSON object, and the
    sender puts those exact bytes on the wire as the string field "msg".
    The gateway verifies the tag over the bytes it received, THEN parses them.
    Signing and verifying the same bytes removes any float re-serialisation
    mismatch, which a "sign the fields, re-serialise on the other side"
    scheme would suffer from.
  * The canonical object carries the four fields the capstone asks to protect
    (device, sequence number, timestamp, reading) plus a boot_id, so that a
    sensor that reboots and restarts its sequence counter can be told apart
    from a replay (see iot_gateway_auth.py).
  * Verification uses hmac.compare_digest (constant time) so the gateway does
    not leak, through timing, how much of a forged tag was correct.

Nothing here opens a socket or touches the network; it is pure functions so
the sender, the gateway and the test vectors all share one implementation.
"""
import hashlib
import hmac
import json
from pathlib import Path

# Fields that go inside the signed, canonical object, in a fixed order.
SIGNED_FIELDS = ("device", "boot_id", "seq", "ts", "temp_c")


def canonical_bytes(fields):
    """Return the exact bytes that are signed for a message.

    `fields` is a dict with the SIGNED_FIELDS. We serialise with sorted keys
    and no spaces so the byte string is deterministic for given values.
    """
    obj = {k: fields[k] for k in SIGNED_FIELDS}
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_tag(key_bytes, msg_bytes):
    """HMAC-SHA256 tag (hex) over msg_bytes with key_bytes."""
    return hmac.new(key_bytes, msg_bytes, hashlib.sha256).hexdigest()


def make_wire_message(key_bytes, fields):
    """Build the dict that goes on the wire: the signed string plus its tag."""
    msg = canonical_bytes(fields)
    tag = compute_tag(key_bytes, msg)
    return {"msg": msg.decode("utf-8"), "tag": tag}


def verify_wire_message(key_bytes, wire):
    """Constant-time check that wire['tag'] matches HMAC of wire['msg'].

    Returns True/False. Raises KeyError if the tag field is missing, so the
    gateway can log that as a distinct 'missing_tag' reason.
    """
    tag = wire["tag"]  # KeyError => missing tag
    expected = compute_tag(key_bytes, wire["msg"].encode("utf-8"))
    return hmac.compare_digest(expected, tag)


def load_keys(path):
    """Load the device -> hex-key table written by provision_keys.py."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {dev: bytes.fromhex(hexkey) for dev, hexkey in data.items()}
