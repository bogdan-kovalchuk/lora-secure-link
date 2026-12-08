#!/usr/bin/env python3
"""Derive per-link keys from one master key and write a C++ header for one node.

The master key stays on the provisioning host. A node header holds only the keys of the links
that node is part of, so a captured node exposes those links and no others.

Key derivation (RFC 5869, HKDF with SHA-256):
    link_key(a, b, g) = HKDF(ikm=master, salt=SALT, info=b"link" || min(a, b) || max(a, b) || g, L=32)

Both ends of a link derive the same key; the sender id in the nonce keeps their nonces apart
(docs/adr/0003-keys-and-provisioning.md). g is the link's key generation, 0..255. Recovering a
node whose storage was erased means a new generation for every link of that node: the same
generation gives the same key, and with erased storage the node would reuse nonces.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SALT = b"lora-secure-link/v1"
KEY_SIZE = 32
MASTER_SIZE = 32
TEST_LABEL_PREFIX = b"lora-secure-link test master: "


class ProvisionError(Exception):
    """Invalid input; the message is shown to the user."""


def test_master(label: str) -> bytes:
    """A master key derived from a text label. For tests and examples only."""
    if not label:
        raise ProvisionError("test label must not be empty")
    return hashlib.sha256(TEST_LABEL_PREFIX + label.encode("utf-8")).digest()


def check_node_id(node: int) -> int:
    if not 1 <= node <= 255:
        raise ProvisionError(f"node id {node} outside 1..255")
    return node


def check_generation(generation: int) -> int:
    if not 0 <= generation <= 255:
        raise ProvisionError(f"key generation {generation} outside 0..255")
    return generation


def link_key(master: bytes, a: int, b: int, generation: int = 0) -> bytes:
    """Key shared by nodes a and b at the given generation; symmetric in a and b."""
    if len(master) != MASTER_SIZE:
        raise ProvisionError(f"master key must be {MASTER_SIZE} bytes, got {len(master)}")
    check_node_id(a)
    check_node_id(b)
    if a == b:
        raise ProvisionError("a link needs two different node ids")
    check_generation(generation)
    low, high = sorted((a, b))
    info = b"link" + bytes([low, high, generation])
    hkdf = HKDF(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=SALT, info=info)
    return hkdf.derive(master)


def parse_link(text: str) -> tuple[int, int, int]:
    """A:B, or A:B@G for key generation G (default 0)."""
    match = re.fullmatch(r"(\d+):(\d+)(?:@(\d+))?", text)
    if match is None:
        raise ProvisionError(f"link {text!r} is not of the form A:B or A:B@G")
    a, b = int(match.group(1)), int(match.group(2))
    generation = check_generation(int(match.group(3) or 0))
    check_node_id(a)
    check_node_id(b)
    if a == b:
        raise ProvisionError(f"link {text!r} joins a node to itself")
    return a, b, generation


def link_parts(link: tuple[int, ...]) -> tuple[int, int, int]:
    """(a, b) or (a, b, generation) as (a, b, generation)."""
    if len(link) not in (2, 3):
        raise ProvisionError(f"link {link!r} must be (a, b) or (a, b, generation)")
    return link[0], link[1], check_generation(link[2] if len(link) == 3 else 0)


def generations_of(node: int, links: Sequence[tuple[int, ...]]) -> dict[int, int]:
    """Key generation of each of node's links, by peer id.

    Every link must name the node: a header holds the keys of one node, and a link that does not
    name it is more likely a typing error than a key to leave out silently.
    """
    result: dict[int, int] = {}
    for link in links:
        a, b, generation = link_parts(link)
        if node not in (a, b):
            raise ProvisionError(f"link {a}:{b} does not include node {node}")
        peer = b if a == node else a
        if result.setdefault(peer, generation) != generation:
            raise ProvisionError(f"link {node}:{peer} given with two key generations")
    return result


def peers_of(node: int, links: Sequence[tuple[int, ...]]) -> list[int]:
    peers = sorted(generations_of(node, links))
    if not peers:
        raise ProvisionError(f"node {node} is in none of the given links")
    if len(peers) > 8:
        raise ProvisionError(f"node {node} has {len(peers)} peers; the library supports 8")
    return peers


def c_bytes(data: bytes, indent: str) -> str:
    rows = [", ".join(f"0x{b:02x}" for b in data[i : i + 8]) for i in range(0, len(data), 8)]
    return (",\n" + indent).join(rows)


def render_header(
    master: bytes, node: int, links: Sequence[tuple[int, ...]], namespace: str, test_label: str | None
) -> str:
    peers = peers_of(check_node_id(node), links)
    generations = generations_of(node, links)
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", namespace):
        raise ProvisionError(f"namespace {namespace!r} is not a C++ identifier")
    if test_label is not None:
        banner = f'// TEST KEYS derived from the public label "{test_label}". Never deploy them.'
    else:
        banner = "// Link keys for one node. Secret: keep this file out of version control."
    lines = [
        "// Generated by tools/provision_keys.py; do not edit.",
        banner,
        "#pragma once",
        "",
        '#include "secure_link.h"',
        "",
        f"namespace {namespace} {{",
        "",
        f"constexpr uint8_t kSelfId = {node};",
        f"constexpr size_t kPeerCount = {len(peers)};",
        "static const lsl::PeerKey kPeers[kPeerCount] = {",
    ]
    for peer in peers:
        key = link_key(master, node, peer, generations[peer])
        lines.append(f"    // link {min(node, peer)}:{max(node, peer)}, key generation {generations[peer]}")
        lines.append(f"    {{{peer}, {{{c_bytes(key, '         ')}}}}},")
    lines += ["};", "", f"}}  // namespace {namespace}", ""]
    return "\n".join(lines)


def hex_tokens(text: str) -> bytes:
    """All 0xNN tokens of a C source, in order, as bytes."""
    return bytes(int(tok, 16) for tok in re.findall(r"0[xX]([0-9a-fA-F]{2})\b", text))


def contains_master(master: bytes, data: bytes) -> bool:
    """True if data holds the master key raw, as hex text, or as a C byte array."""
    if master in data:
        return True
    lowered = data.lower()
    if master.hex().encode() in lowered:
        return True
    text = data.decode("latin-1")
    return master in hex_tokens(text)


def load_master(args: argparse.Namespace) -> bytes:
    if args.test_label is not None:
        return test_master(args.test_label)
    if args.master_file is not None:
        text = Path(args.master_file).read_text(encoding="ascii").strip()
        try:
            master = bytes.fromhex(text)
        except ValueError as exc:
            raise ProvisionError("master file must hold the key as hex") from exc
        if len(master) != MASTER_SIZE:
            raise ProvisionError(f"master key must be {MASTER_SIZE} bytes, got {len(master)}")
        return master
    raise ProvisionError("give --master-file or --test-label")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    def add_master(p: argparse.ArgumentParser) -> None:
        group = p.add_mutually_exclusive_group(required=True)
        group.add_argument("--master-file", help="file with the 32-byte master key as hex")
        group.add_argument("--test-label", help="derive a public TEST master key from this label")

    header = sub.add_parser("header", help="write the key header of one node")
    add_master(header)
    header.add_argument("--node", type=int, required=True, help="node id, 1..255")
    header.add_argument(
        "--link",
        action="append",
        required=True,
        help="a link A:B, or A:B@G for key generation G (default 0); repeat for each link",
    )
    header.add_argument("--namespace", default="link_keys")
    header.add_argument("--out", required=True, help="output header path")

    check = sub.add_parser("check", help="fail if any file contains the master key")
    add_master(check)
    check.add_argument("files", nargs="+", help="headers, firmware images or other files to scan")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        master = load_master(args)
        if args.command == "header":
            links = [parse_link(text) for text in args.link]
            text = render_header(master, args.node, links, args.namespace, args.test_label)
            Path(args.out).write_text(text, encoding="ascii")
            print(f"wrote {args.out}: node {args.node}, {len(peers_of(args.node, links))} link key(s)")
            return 0
        found = [name for name in args.files if contains_master(master, Path(name).read_bytes())]
        for name in found:
            print(f"MASTER KEY FOUND: {name}", file=sys.stderr)
        if found:
            return 1
        print(f"master key absent from {len(args.files)} file(s)")
        return 0
    except (ProvisionError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
