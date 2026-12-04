# Protocol, version 1

A frame is one LoRa packet (explicit header, LoRa CRC on). All multi-byte fields are
big-endian. The library code is `lib/secure_link/src/frame.cpp` and `secure_link.cpp`; the
independent re-implementation is `tools/check_vectors.py`.

## Frame

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 1 | version (bits 7..4), type (bits 3..0) | version 1; type 1 data, 2 command, 3 ack |
| 1 | 1 | source node id | 1..255; 0 is invalid |
| 2 | 1 | destination node id | 1..255; 0 is invalid |
| 3 | 3 | session | 0..16,777,215 |
| 6 | 3 | counter | 0..16,777,215 |
| 9 | n | ciphertext | n = 0..230 |
| 9 + n | 16 | AES-256-GCM tag | |

Overhead is 25 bytes; the largest frame is 255 bytes, the SX127x packet limit, so the largest
payload is 230 bytes. Bytes 0..8 are the GCM additional data: every field that is sent in clear
is authenticated (ADR 0001).

## Nonce

The 12-byte GCM nonce is rebuilt by both ends and never sent:

```text
nonce = source id (1) || 00 00 00 00 00 || session (3) || counter (3)
```

This is the deterministic construction of NIST SP 800-38D section 8.2.1: the source id is the
fixed field, session and counter the invocation field. Why it cannot repeat under one key is
in ADR 0001.

## Keys

Each pair of nodes that talks shares one 32-byte link key, derived on the provisioning host
with HKDF-SHA-256 (RFC 5869):

```text
link_key(a, b, g) = HKDF(ikm = master, salt = "lora-secure-link/v1",
                         info = "link" || min(a, b) || max(a, b) || g, length = 32)
```

Node ids and the key generation `g` are one byte each; `g` starts at 0 and is raised whenever a
node of the link is erased or re-keyed (`--link A:B@G`, ADR 0003). A node stores only its own
link keys (`tools/provision_keys.py`). Known answers for master = bytes 0x00, 0x01, ..., 0x1f
(checked by `tools/tests/test_provision_keys.py`):

```text
link_key(1, 2, 0) = b39201d9272baef3a6c90af60d2267e70958e6e1bc6c2fc0be1d2f61807db57c
link_key(1, 2, 1) = dfdc3af18abf13cb191f917496b8038adfdb01f9f9f4129385a17e1615fc4be3
```

## Sending

1. On boot, read the last reserved session from storage (two slots, ADR 0002), add one and
   write it back. Only after that write succeeds may anything be sealed. A fresh node starts
   at session 1.
2. Each frame uses the next counter value, starting at 0. The counter is used up before
   sealing, so a failed seal or a failed transmission never reuses it.
3. When the counter passes its limit (16,777,215), reserve the next session as in step 1 and
   restart the counter at 0. When the session field is used up, sealing stops with
   `session-exhausted` until the node gets a new key.

## Validation order

The receiver stops at the first failing check and returns its status:

| Step | Check | Status |
|---|---|---|
| 1 | length 25..255 bytes | `bad-length` |
| 2 | version is 1 | `bad-version` |
| 3 | type is 1, 2 or 3 | `bad-type` |
| 4 | source and destination are non-zero | `bad-node-id` |
| 5 | destination is this node | `not-for-me` |
| 6 | source is not this node (a reflected frame) | `own-source` |
| 7 | source is a configured peer | `unknown-peer` |
| 7a | that peer's receiver record was readable at `begin()` (not blocked) | `storage-corrupt` |
| 8 | GCM tag, with the peer's link key | `auth-failed` |
| 9 | (session, counter) above the highest accepted from this peer | `replay` |
| 10 | persist a new checkpoint if the frame is beyond the stored one | `storage-error` |

Steps 1 to 7 are cheap and use no key. Plaintext is decrypted into an internal buffer and
copied to the caller only after step 10; on any failure that buffer is cleared. Replay state
and storage change only in step 10, so only authenticated frames can move them. The tests in
`test/test_link` check each row and the order (`test_validation_order`).

## Replay state

Per peer the receiver keeps the highest accepted (session, counter), compared
lexicographically, and a checkpoint in storage that is always at or above it. Frames lost on
the air leave gaps, which are fine; a frame older than the highest accepted one is rejected
even if it was never seen (LoRa point-to-point does not reorder frames, so no window is kept).
The checkpoint logic and its cost are in ADR 0002.

## Demo payloads

The examples, not the library, define these (`examples/common/demo_payload.h`):

| Type | Size | Content |
|---|---|---|
| data | 6 | moisture in 0.1 % (u16, 0..1000), temperature in 0.01 degC (i16), reading number (u16) |
| command | 1 | wanted relay state, 0 or 1 |
| ack | 7 | session (u24) and counter (u24) of the command answered, relay state (u8) |
