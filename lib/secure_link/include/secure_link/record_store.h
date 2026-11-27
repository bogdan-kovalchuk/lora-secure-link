// A (session, counter) pair kept in two storage slots, so that neither a write torn by a power
// loss nor one slot that is lost or decays later destroys the last committed value
// (docs/adr/0002-replay-and-persistence.md).
//
// Slot layout, 16 bytes: sequence (4, BE) | session (4, BE) | counter (4, BE) | CRC-32 (4, BE)
// over the first 12 bytes. A save writes the record to both slots, first to the slot that does
// not hold the newest valid record. After a completed save both slots hold the record; while a
// save is in progress the other slot still holds the previous one.
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "secure_link/interfaces.h"
#include "secure_link/status.h"

namespace lsl {

struct Record {
    uint32_t session;
    uint32_t counter;
};

constexpr size_t kSlotSize = 16;

// CRC-32 (IEEE 802.3, reflected, polynomial 0xEDB88320); an integrity check against torn
// writes, not a security measure.
uint32_t crc32(const uint8_t* data, size_t len);

class RecordStore {
public:
    RecordStore() = default;
    // key_a and key_b must stay valid for the lifetime of the object.
    RecordStore(Storage& storage, const char* key_a, const char* key_b) { bind(storage, key_a, key_b); }
    void bind(Storage& storage, const char* key_a, const char* key_b);

    // kOk with *found = false: neither slot was ever written.
    // kOk with *found = true: *out holds the newest valid record. The other slot may be
    // invalid, missing or unreadable (see had_invalid_slot()): each valid slot holds a record at
    // or above every value in use, because every save writes both slots and a failed save is
    // never used.
    // kStorageCorrupt: a slot exists but no slot is valid (see failure-modes.md).
    // kStorageError: no slot is valid and at least one could not be read; the unreadable slot
    // may hold the only record, so load() fails closed.
    Status load(Record* out, bool* found);

    // After a successful load(): true when one slot is valid and the other is invalid (torn or
    // decayed), missing or unreadable.
    bool had_invalid_slot() const { return had_invalid_slot_; }

    // Writes the record to both slots, the older one first. load() must have succeeded first.
    // kStorageError when either write fails: the record must then be treated as not saved,
    // although a later load() may return it or the previous record.
    Status save(const Record& record);

private:
    Storage* storage_ = nullptr;
    const char* keys_[2] = {nullptr, nullptr};
    uint32_t newest_sequence_ = 0;
    int newest_slot_ = -1;  // -1: no valid slot yet
    bool had_invalid_slot_ = false;
};

}  // namespace lsl
