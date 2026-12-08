#!/usr/bin/env python3
"""Check vectors/frames.json against an independent implementation of docs/protocol.md.

For every vector it rebuilds the header and nonce from the documented layout, seals the
payload with Python `cryptography` AES-GCM and compares the bytes with the frame the C++
library produced; then it opens the frame and checks that every single-bit change fails.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = 1
HEADER_SIZE = 9
TAG_SIZE = 16
TYPES = {"data": 1, "command": 2, "ack": 3}


def header(msg_type: int, src: int, dst: int, session: int, counter: int) -> bytes:
    if not (0 <= session <= 0xFFFFFF and 0 <= counter <= 0xFFFFFF):
        raise ValueError("session and counter are 24-bit")
    return bytes([(VERSION << 4) | msg_type, src, dst]) + session.to_bytes(3, "big") + counter.to_bytes(3, "big")


def nonce(src: int, session: int, counter: int) -> bytes:
    return bytes([src]) + bytes(5) + session.to_bytes(3, "big") + counter.to_bytes(3, "big")


def seal(key: bytes, msg_type: int, src: int, dst: int, session: int, counter: int, payload: bytes) -> bytes:
    aad = header(msg_type, src, dst, session, counter)
    return aad + AESGCM(key).encrypt(nonce(src, session, counter), payload, aad)


def open_frame(key: bytes, frame: bytes) -> bytes:
    """Returns the payload or raises InvalidTag or ValueError."""
    if len(frame) < HEADER_SIZE + TAG_SIZE or len(frame) > 255:
        raise ValueError("bad length")
    if frame[0] >> 4 != VERSION:
        raise ValueError("bad version")
    src = frame[1]
    session = int.from_bytes(frame[3:6], "big")
    counter = int.from_bytes(frame[6:9], "big")
    aad = frame[:HEADER_SIZE]
    return AESGCM(key).decrypt(nonce(src, session, counter), frame[HEADER_SIZE:], aad)


def check_vector(vec: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    name = vec["name"]
    key = bytes.fromhex(vec["key"])
    payload = bytes.fromhex(vec["payload"])
    frame = bytes.fromhex(vec["frame"])
    expected = seal(key, TYPES[vec["type"]], vec["src"], vec["dst"], vec["session"], vec["counter"], payload)
    if expected != frame:
        errors.append(f"{name}: frame differs from the independent seal")
    if len(frame) != len(payload) + HEADER_SIZE + TAG_SIZE:
        errors.append(f"{name}: unexpected frame length {len(frame)}")
    try:
        if open_frame(key, frame) != payload:
            errors.append(f"{name}: opened payload differs")
    except (InvalidTag, ValueError) as exc:
        errors.append(f"{name}: frame did not open ({type(exc).__name__})")
    for bit in range(len(frame) * 8):
        bad = bytearray(frame)
        bad[bit // 8] ^= 1 << (bit % 8)
        try:
            open_frame(key, bytes(bad))
        except (InvalidTag, ValueError):
            continue
        errors.append(f"{name}: bit {bit} flipped and still accepted")
        break
    return errors


def main(argv: list[str]) -> int:
    path = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parent.parent / "vectors" / "frames.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    vectors = data["vectors"]
    errors = [e for vec in vectors for e in check_vector(vec)]
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        return 1
    print(f"{len(vectors)} vectors match the independent implementation")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
