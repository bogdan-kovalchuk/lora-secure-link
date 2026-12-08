from __future__ import annotations

import re
from pathlib import Path

import pytest

import provision_keys as pk

MASTER = pk.test_master("unit")


def test_hkdf_matches_rfc5869_test_case_1() -> None:
    # RFC 5869 appendix A.1, through the same library call the tool uses.
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    okm = HKDF(algorithm=hashes.SHA256(), length=42, salt=salt, info=info).derive(ikm)
    assert okm.hex() == ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")


def test_link_key_is_symmetric_and_distinct_per_link() -> None:
    assert pk.link_key(MASTER, 1, 2) == pk.link_key(MASTER, 2, 1)
    keys = {pk.link_key(MASTER, a, b) for a, b in [(1, 2), (1, 3), (2, 3), (1, 255)]}
    assert len(keys) == 4
    assert all(len(k) == 32 for k in keys)
    assert pk.link_key(pk.test_master("other"), 1, 2) != pk.link_key(MASTER, 1, 2)


def test_link_key_known_answer() -> None:
    # Pins the derivation parameters (salt, info layout); changing them breaks deployed nodes.
    # Expected values computed with a plain hmac/hashlib HKDF, independent of `cryptography`.
    assert pk.link_key(pk.test_master("example"), 1, 2).hex().startswith("9a7b442fc9807257")
    assert pk.link_key(pk.test_master("example"), 1, 2, 1).hex().startswith("0bcf7dd5ec291ccd")


def test_protocol_document_known_answers() -> None:
    # docs/protocol.md states the derivation and two known answers; both must match the tool.
    text = (Path(__file__).resolve().parents[2] / "docs" / "protocol.md").read_text(encoding="utf-8")
    master = bytes(range(32))
    found = re.findall(r"^link_key\((\d+), (\d+), (\d+)\) = ([0-9a-f]{64})$", text, flags=re.MULTILINE)
    assert len(found) == 2
    for a, b, generation, key in found:
        assert pk.link_key(master, int(a), int(b), int(generation)).hex() == key


def test_generation_changes_the_key() -> None:
    keys = {pk.link_key(MASTER, 1, 2, g) for g in (0, 1, 2, 255)}
    assert len(keys) == 4
    with pytest.raises(pk.ProvisionError, match="generation"):
        pk.link_key(MASTER, 1, 2, 256)


def test_header_uses_each_links_generation(tmp_path: Path) -> None:
    out = tmp_path / "keys.h"
    argv = ["header", "--test-label", "t", "--node", "1", "--link", "1:2@3", "--link", "1:4", "--out", str(out)]
    assert pk.main(argv) == 0
    tokens = pk.hex_tokens(out.read_text())
    master = pk.test_master("t")
    assert pk.link_key(master, 1, 2, 3) in tokens
    assert pk.link_key(master, 1, 2, 0) not in tokens
    assert pk.link_key(master, 1, 4, 0) in tokens
    assert "key generation 3" in out.read_text()


def test_conflicting_generations_rejected() -> None:
    with pytest.raises(pk.ProvisionError, match="two key generations"):
        pk.peers_of(1, [(1, 2, 0), (2, 1, 1)])


@pytest.mark.parametrize(
    ("a", "b", "message"),
    [(1, 1, "two different"), (0, 2, "outside"), (1, 256, "outside")],
)
def test_link_key_rejects_bad_ids(a: int, b: int, message: str) -> None:
    with pytest.raises(pk.ProvisionError, match=message):
        pk.link_key(MASTER, a, b)


def test_link_key_rejects_short_master() -> None:
    with pytest.raises(pk.ProvisionError, match="32 bytes"):
        pk.link_key(b"short", 1, 2)


def test_parse_link() -> None:
    assert pk.parse_link("1:2") == (1, 2, 0)
    assert pk.parse_link("1:2@7") == (1, 2, 7)
    for bad in ["1-2", "1:1", "0:2", "x:2", "1:2:3"]:
        with pytest.raises(pk.ProvisionError):
            pk.parse_link(bad)


def test_header_holds_only_the_named_links() -> None:
    text = pk.render_header(MASTER, 2, [(1, 2), (2, 3)], "link_keys", None)
    assert "kSelfId = 2;" in text
    assert "kPeerCount = 2;" in text
    tokens = pk.hex_tokens(text)
    assert pk.link_key(MASTER, 1, 2) in tokens
    assert pk.link_key(MASTER, 2, 3) in tokens
    assert pk.link_key(MASTER, 1, 3) not in tokens
    assert not pk.contains_master(MASTER, text.encode())
    assert "Secret" in text


def test_link_that_does_not_name_the_node_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(pk.ProvisionError, match="does not include node 2"):
        pk.render_header(MASTER, 2, [(1, 2), (1, 3)], "link_keys", None)
    out = tmp_path / "keys.h"
    argv = ["header", "--test-label", "cli", "--node", "1", "--link", "1:2", "--link", "2:3", "--out", str(out)]
    assert pk.main(argv) == 2
    assert not out.exists()


def test_header_marks_test_keys_and_validates() -> None:
    text = pk.render_header(MASTER, 1, [(1, 2)], "ns", "unit")
    assert "TEST KEYS" in text
    with pytest.raises(pk.ProvisionError, match="none of the given links"):
        pk.render_header(MASTER, 4, [], "ns", None)
    with pytest.raises(pk.ProvisionError, match="identifier"):
        pk.render_header(MASTER, 1, [(1, 2)], "9bad", None)
    with pytest.raises(pk.ProvisionError, match="supports 8"):
        pk.render_header(MASTER, 1, [(1, n) for n in range(2, 11)], "ns", None)


def test_contains_master_detects_raw_hex_and_c_array() -> None:
    assert pk.contains_master(MASTER, b"xx" + MASTER + b"yy")
    assert pk.contains_master(MASTER, MASTER.hex().upper().encode())
    c_array = ", ".join(f"0x{b:02X}" for b in MASTER)
    assert pk.contains_master(MASTER, f"static const uint8_t k[] = {{\n {c_array} }};".encode())
    assert not pk.contains_master(MASTER, MASTER[:-1] + b"\x00")


def test_test_master_rejects_empty_label() -> None:
    with pytest.raises(pk.ProvisionError):
        pk.test_master("")


def test_cli_header_and_check(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "keys.h"
    assert pk.main(["header", "--test-label", "cli", "--node", "1", "--link", "1:2", "--out", str(out)]) == 0
    assert "TEST KEYS" in out.read_text()
    assert pk.main(["check", "--test-label", "cli", str(out)]) == 0
    leak = tmp_path / "leak.bin"
    leak.write_bytes(b"\x00" + pk.test_master("cli") + b"\x00")
    assert pk.main(["check", "--test-label", "cli", str(out), str(leak)]) == 1
    assert "MASTER KEY FOUND" in capsys.readouterr().err


def test_cli_master_file(tmp_path: Path) -> None:
    master_file = tmp_path / "master.key"
    master_file.write_text(MASTER.hex() + "\n")
    out = tmp_path / "k.h"
    assert (
        pk.main(["header", "--master-file", str(master_file), "--node", "2", "--link", "1:2", "--out", str(out)]) == 0
    )
    assert pk.link_key(MASTER, 1, 2) in pk.hex_tokens(out.read_text())
    master_file.write_text("zz")
    assert (
        pk.main(["header", "--master-file", str(master_file), "--node", "2", "--link", "1:2", "--out", str(out)]) == 2
    )
    master_file.write_text("00" * 16)
    assert pk.main(["check", "--master-file", str(master_file), str(out)]) == 2
    assert pk.main(["check", "--master-file", str(tmp_path / "missing"), str(out)]) == 2


def test_example_headers_are_generated_and_free_of_master() -> None:
    root = Path(__file__).resolve().parents[2]
    for path in root.glob("examples/*/*.h"):
        text = path.read_text()
        if "Generated by tools/provision_keys.py" not in text:
            continue
        label = re.search(r'public label "([^"]+)"', text)
        assert label is not None, f"{path} is not marked as test keys"
        assert not pk.contains_master(pk.test_master(label.group(1)), text.encode())
