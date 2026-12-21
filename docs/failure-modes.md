# Failure modes

Every record (the sender's session reservation, each receiver checkpoint) is written to two
slots in turn, the slot without the newest record first (`record_store.cpp`). After a
completed write both slots hold the record, and a write that failed was never used (its frame
was rejected, its session never sealed). So every valid slot holds a record at or above every
value in use, and one valid slot is enough, whatever happened to the other one. The tests run
each storage fault against two models of the medium (`test/support/fakes.h`):

- raw flash: a write cut by a power loss leaves a mixture of old and new bytes; decay flips a
  bit. Both show as a CRC mismatch or a value of the wrong size.
- ESP-IDF NVS, the storage of the examples (ESP-IDF v4.4.7 sources and `nvs_flash.rst`, read
  2026-12-21): a write cut by a power loss leaves the old value (or no key) or the whole new
  value ("should not result in loss of data, except for the new key-value pair if it was being
  written"). A blob is an index entry and a data entry, each with a CRC; an entry whose CRC
  fails is erased (`nvs_page.cpp`). A lost index entry makes the key read as not found; a lost
  data entry under a surviving index makes the data read fail (`ESP_ERR_NVS_NOT_FOUND` from
  `Page::readItem` on the read that finds the bad CRC, `ESP_FAIL` from `readMultiPageBlob` in
  `nvs_storage.cpp` afterwards), which the example adapter reports as `kError` in both cases.

| Failure | Detected by | Library behaviour | Test |
|---|---|---|---|
| Power loss while the sender reserves a session, in either of the two writes | raw flash: CRC or size; NVS: old value kept | `begin()` fails, nothing is sent under the new session. The next boot loads whichever record survived (the old one, or the new one if its first write completed) and reserves the session after it | `test_interrupted_session_write_never_reuses_nonce`, `test_tx_torn_reservation_then_decay_never_reuses_a_nonce`, `test_torn_write_keeps_a_committed_record` |
| One sender slot decays, disappears or cannot be read later while the other is valid | raw flash: CRC; NVS: key missing or read error | the other slot holds the same reservation, so no session is lost. One more session is skipped as a margin (`had_invalid_slot()`). Holds on every boot as long as one slot survives between two reservations | `test_tx_slot_damage_on_consecutive_boots_never_reuses_a_nonce`, `test_tx_one_unreadable_slot`, `test_one_damaged_slot_keeps_the_newest_record`, `test_unreadable_slot` |
| Power loss while the receiver writes a checkpoint, in either write | as above | frame rejected (`storage-error`), no plaintext; the stored floor is the old checkpoint or the new one, both at or above every accepted frame | `test_receiver_storage_failure_rejects_and_keeps_state`, `test_torn_write_keeps_a_committed_record` |
| One receiver slot decays, disappears or cannot be read later while the other is valid | raw flash: CRC; NVS: key missing or read error | the other slot holds the same checkpoint: the replay floor does not move | `test_rx_slot_damage_keeps_the_replay_floor`, `test_rx_one_unreadable_slot` |
| Storage read error on a slot while the other slot is missing, invalid or unreadable too | `Storage::Result::kError` | `begin()` returns `storage-error`; the node neither sends nor receives. The unreadable slot may hold the only record, so the library does not guess. A read error on one slot next to a valid one is the row above | `test_tx_storage_read_error_refuses_to_start`, `test_tx_one_unreadable_slot`, `test_rx_one_unreadable_slot`, `test_unreadable_slot` |
| Sender slots present but none valid | raw flash: CRC or size | `begin()` returns `storage-corrupt`; the node does not send, because restarting at session 1 could reuse nonces. Recovery: a new key generation (`--link A:B@G`) for every link of the node, then erase its storage | `test_corrupt_sender_storage_refuses_to_start`, `test_torn_first_save` |
| A peer's receiver slots present but none valid, for example a power loss during the very first checkpoint for that peer on raw flash | raw flash: CRC or size | `begin()` succeeds; that peer alone is blocked (`peer_blocked()`), its frames return `storage-corrupt`; sending and the other peers keep working. Recovery: new key generation for that link on both ends, then erase that peer's two records. With NVS a torn first checkpoint leaves no key, which is correct: its frame was rejected | `test_first_checkpoint_tear_blocks_only_that_peer` |
| Both slots of a record lost, or storage erased, while the key stays | not detectable: reads as never written | a sender restarts at session 1 and would reuse nonces; a receiver accepts that peer's recorded history once more. Any erase must come with a new key generation for every link of that node: re-running the tool with the same generation gives the same key | documented only |
| NVS partition full or written by a newer NVS version | `nvs_flash_init_partition()` fails | the examples keep the records in their own partition `lsl` (`partitions_lsl.csv`), which the Arduino core never formats (it formats only the first NVS partition, `esp32-hal-misc.c` in core 2.0.17); `NvsStorage::begin()` never erases and returns false, and the node halts. Recovery as for an erase | compiled for target only |
| Counter limit reached | counter > limit | next session reserved; on storage error `seal()` returns `storage-error` until a write succeeds | `test_counter_exhaustion_*` |
| Session field used up | session = 16,777,215 and counter exhausted | `seal()` returns `session-exhausted`; receiving still works; the node needs a new key | `test_session_exhaustion`, `test_tx_damaged_slot_at_last_session` |
| Receiver reset | checkpoint | floor = checkpoint; up to `step` fresh frames rejected as `replay`; no old frame accepted | `test_receiver_reset_opens_no_replay_window` |
| Radio transmit error | adapter returns false | `send()` returns `radio-error`; the counter is used up, a retry gets a new nonce | `test_link_node_over_fake_radio` |
| LoRa CRC error, oversize packet | adapter | packet dropped before the library | adapter code only (compiled for target) |
| Misconfiguration (own id 0, duplicate peers, peer equal to own id, step 0 or above 2^24 - 1, counter limit above 2^24 - 1) | `begin()` | `bad-config`, nothing written | `test_bad_config`, `test_counter_limit_above_field_width_rejected` |
