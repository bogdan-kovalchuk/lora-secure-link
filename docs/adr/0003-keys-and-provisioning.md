# ADR 0003: Keys and provisioning

Status: accepted, 2026-12-20.

## Decision

- One master key, kept on the provisioning host only. `tools/provision_keys.py` derives one
  32-byte key per pair of nodes with HKDF-SHA-256 (RFC 5869), salt `lora-secure-link/v1`, info
  `"link" || min(id) || max(id) || generation` (one byte, 0..255, `--link A:B@G`, default 0),
  and writes one C++ header per node holding only that node's
  link keys.
- One key per link, shared by both directions; the sender id in the nonce keeps the two
  directions apart, and a frame whose source is the receiver's own id is rejected (ADR 0001).
- Key derivation lives only in the host tool. The Arduino core 2.0.17 is built without
  `CONFIG_MBEDTLS_HKDF_C` (its `tools/sdk/esp32/sdkconfig`, read 2026-12-20), and the nodes have
  no reason to derive keys.
- The examples read keys from a git-ignored `link_keys.h`; the CI workflow copies `link_keys.example.h`,
  generated from the public test label `example` and marked as test keys.
- The CI workflow is configured to run `provision_keys.py check` on the example headers and both
  firmware images (`.bin` and `.elf`; CI verification is pending): the check fails if the master key appears raw, as hex text or as a C byte array.

## Alternatives rejected

- One key per direction: also keeps nonces apart, but doubles the keys per node and the
  provisioning output; the sender id in the nonce costs nothing on the air.
- One network-wide key: a captured node would expose every link.
- Deriving on the node from the master key: puts the master key on every node.

## Consequences

- Capturing a node exposes the links that node is part of: its traffic, past and future, and
  the ability to impersonate the other end of those links towards it. Other links stay safe.
- Replacing a key means a new generation for that link, re-provisioning both ends and erasing
  their storage together. The generation exists because the derivation is deterministic: the
  same master, ids and generation always give the same key, so erasing a node and re-running
  the tool without a new generation would bring back the old key with reset counters (nonce
  reuse). Keep a record of each link's current generation next to the master key.
