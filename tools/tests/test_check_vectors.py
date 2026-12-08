from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

import check_vectors as cv

VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "frames.json"


def test_repository_vectors_pass(capsys: pytest.CaptureFixture[str]) -> None:
    assert cv.main(["check_vectors.py", str(VECTORS)]) == 0
    assert "vectors match" in capsys.readouterr().out


def test_vectors_cover_every_type_and_payload_bounds() -> None:
    vectors = json.loads(VECTORS.read_text())["vectors"]
    assert {v["type"] for v in vectors} == set(cv.TYPES)
    lengths = {len(bytes.fromhex(v["payload"])) for v in vectors}
    assert 0 in lengths and 230 in lengths


def test_tampered_frame_is_reported(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    data = json.loads(VECTORS.read_text())
    frame = bytearray(bytes.fromhex(data["vectors"][1]["frame"]))
    frame[-1] ^= 1
    data["vectors"][1]["frame"] = frame.hex()
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(data))
    assert cv.main(["check_vectors.py", str(path)]) == 1
    err = capsys.readouterr().err
    assert "differs from the independent seal" in err
    assert "did not open" in err


def test_open_frame_rejects_format() -> None:
    key = bytes(32)
    frame = cv.seal(key, 1, 2, 1, 1, 0, b"abc")
    assert cv.open_frame(key, frame) == b"abc"
    with pytest.raises(ValueError):
        cv.open_frame(key, frame[:20])
    with pytest.raises(ValueError):
        cv.open_frame(key, bytes([0x21]) + frame[1:])
    with pytest.raises(InvalidTag):
        cv.open_frame(bytes([1]) + bytes(31), frame)


def test_header_rejects_wide_fields() -> None:
    with pytest.raises(ValueError):
        cv.header(1, 1, 2, 1 << 24, 0)


def test_check_vector_reports_length_mismatch_and_accepted_flip() -> None:
    key = bytes(32)
    vec = {
        "name": "x",
        "key": key.hex(),
        "type": "data",
        "src": 2,
        "dst": 1,
        "session": 1,
        "counter": 0,
        "payload": "00",
        "frame": cv.seal(key, 1, 2, 1, 1, 0, b"\x00\x01").hex(),
    }
    errors = cv.check_vector(vec)
    assert any("unexpected frame length" in e for e in errors)
    assert any("opened payload differs" in e for e in errors)


def test_check_vector_reports_a_bit_flip_that_still_opens(monkeypatch: pytest.MonkeyPatch) -> None:
    key = bytes(32)
    frame = cv.seal(key, 1, 2, 1, 1, 0, b"\x00")
    vec = {
        "name": "x",
        "key": key.hex(),
        "type": "data",
        "src": 2,
        "dst": 1,
        "session": 1,
        "counter": 0,
        "payload": "00",
        "frame": frame.hex(),
    }
    assert cv.check_vector(vec) == []
    # An opener that ignores the tag: the first flipped bit must be reported as accepted.
    monkeypatch.setattr(cv, "open_frame", lambda _key, _frame: b"\x00")
    assert cv.check_vector(vec) == ["x: bit 0 flipped and still accepted"]
