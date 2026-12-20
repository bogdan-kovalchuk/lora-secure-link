# ADR 0002: Replay protection and persistence

Status: accepted, 2026-12-20.

## Decision

Per peer, the receiver keeps the highest accepted (session, counter) and accepts only frames
strictly above it. Timestamps are not used: the nodes share no time base, and a clock that
drifts or resets would itself become the attack surface.

Persistence:

- Sender: the session, reserved on every boot (ADR 0001).
- Receiver: a checkpoint per peer. When an authenticated frame lies beyond the stored
  checkpoint, the receiver first writes `(session, counter + step)` (default step 16), then
  accepts. After a reset, the checkpoint becomes the floor.
- Both use the same two-slot record (`record_store.cpp`): sequence number, session, counter,
  CRC-32, 16 bytes per slot. A save writes the record to both slots, first to the slot that
  does not hold the newest valid record, then to the other one, each with the next sequence
  number. While a save is in progress one slot still holds the previous record; after it, both
  slots hold the new one. A save that failed in either write is never used: the receiver rejects
  the frame, the sender seals nothing under the session. So every valid slot holds a record at
  or above every value in use, and `load()` may take a valid slot whatever happened to the
  other: invalid, missing, or unreadable. Only with no valid slot does a read error stop the
  node. The library therefore relies neither on atomic writes nor on a slot surviving forever;
  only the loss of both slots is not covered (it reads as an erase).
- Why both slots: an earlier design wrote only the older slot. Then the two slots held
  different records, and one decayed or lost newest slot (on ESP-IDF NVS a failed CRC on the
  index entry makes the key read as missing, on the data entry the read fails) moved the sender
  back to a session it had used, or a receiver floor back by a checkpoint step. The cost of the change is twice the writes.

## Write rate

| Event | Writes |
|---|---|
| sender boot | 2 |
| sender counter exhaustion | 2 per 16,777,216 frames |
| receiver, per peer | 2 per new peer session, plus 2 per `step` accepted frames |

With one reading per minute and step 16, the base writes two 16-byte values every 16 minutes
per sensor (`test_checkpoint_write_rate` counts 20 writes for 160 frames). NVS spreads writes
over its pages; its endurance was not measured here.

## What a reset does

| Event | Result |
|---|---|
| Sender resets | New session; its first frame (counter 0) is above the old session, accepted at once (`test_replay_from_earlier_session_after_sender_reset`). |
| Receiver resets | Floor = stored checkpoint. No frame accepted before the reset can be accepted again: the checkpoint is written before acceptance and always lies at or above the accepted position. Replay window opened by a reset: none. This holds while storage never goes backwards: one lost, decayed or unreadable slot leaves the same checkpoint in the other, a read error with no valid slot stops `begin()` (`storage-error`), a peer with no valid slot is blocked, and an erase needs new link keys (`failure-modes.md`). The randomized test replays earlier accepted frames across resets, interrupted writes and lost slots, in both storage models, and checks that none is accepted again. |
| Cost of a receiver reset | Up to `step` fresh frames of the current sender session, those with counters between the last accepted one and the checkpoint, are rejected as `replay` (`test_receiver_reset_opens_no_replay_window`). |
| Old-session frame replayed | Session below the floor: rejected. |
| Checkpoint write fails | The frame is rejected with `storage-error`, no plaintext is released, no state changes; the sender's next frame tries again. |

## Alternatives rejected

- Persist every accepted counter: no lost frames after a reset, but one flash write per frame.
- Persist in steps and restore the floor to the last checkpoint below the accepted position:
  no lost frames, but a reset reopens a replay window of up to `step` frames. This
  design makes that window zero and pays in lost frames instead.
- Sliding window (as in IPsec) to accept late frames: a single-hop LoRa link does not reorder
  frames; a window adds state and a way to accept old frames for no benefit here.
- Session state only in RAM, for example a small cache of recent session ids: an unknown
  session id is accepted as new, so after a receiver reset, or once newer sessions have pushed
  it out of the cache, frames of an earlier session are accepted again. This design persists
  the state to close that gap.
