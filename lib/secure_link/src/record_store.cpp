#include "secure_link/record_store.h"

namespace lsl {

namespace {

void put_u32(uint8_t* out, uint32_t value) {
    out[0] = static_cast<uint8_t>(value >> 24);
    out[1] = static_cast<uint8_t>(value >> 16);
    out[2] = static_cast<uint8_t>(value >> 8);
    out[3] = static_cast<uint8_t>(value);
}

uint32_t get_u32(const uint8_t* in) {
    return (static_cast<uint32_t>(in[0]) << 24) | (static_cast<uint32_t>(in[1]) << 16) |
           (static_cast<uint32_t>(in[2]) << 8) | static_cast<uint32_t>(in[3]);
}

}  // namespace

uint32_t crc32(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; ++bit) {
            const uint32_t mask = 0u - (crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

void RecordStore::bind(Storage& storage, const char* key_a, const char* key_b) {
    storage_ = &storage;
    keys_[0] = key_a;
    keys_[1] = key_b;
    newest_slot_ = -1;
    newest_sequence_ = 0;
    had_invalid_slot_ = false;
}

Status RecordStore::load(Record* out, bool* found) {
    *found = false;
    newest_slot_ = -1;
    newest_sequence_ = 0;
    had_invalid_slot_ = false;
    bool any_present = false;
    bool any_invalid = false;
    bool any_absent = false;
    bool any_unreadable = false;
    Record best = {0, 0};
    for (int slot = 0; slot < 2; ++slot) {
        uint8_t buf[kSlotSize];
        const Storage::Result result = storage_->read(keys_[slot], buf, sizeof(buf));
        if (result == Storage::Result::kNotFound) {
            any_absent = true;
            continue;
        }
        if (result == Storage::Result::kError) {
            // Nothing is known about this slot. It is used only if the other slot is valid.
            any_unreadable = true;
            continue;
        }
        any_present = true;
        // A value of the wrong size (kCorrupt) or a CRC mismatch is a slot that exists but is
        // invalid, the same as a torn write.
        if (result != Storage::Result::kOk || crc32(buf, kSlotSize - 4) != get_u32(&buf[kSlotSize - 4])) {
            any_invalid = true;
            continue;
        }
        const uint32_t sequence = get_u32(&buf[0]);
        if (newest_slot_ < 0 || sequence > newest_sequence_) {
            newest_slot_ = slot;
            newest_sequence_ = sequence;
            best.session = get_u32(&buf[4]);
            best.counter = get_u32(&buf[8]);
        }
    }
    if (newest_slot_ >= 0) {
        // Every valid slot holds a record at or above every value in use: a completed save
        // leaves the record in both slots, and a save that failed in either write was never
        // used (its frame was rejected or its session never sealed). So the valid slot is safe
        // to use whatever happened to the other one: invalid, missing (an NVS adapter reports a
        // value it lost as not found) or unreadable (an NVS blob whose data entry was lost
        // reads as an error). The damage is reported through had_invalid_slot().
        *out = best;
        *found = true;
        had_invalid_slot_ = any_invalid || any_absent || any_unreadable;
        return Status::kOk;
    }
    if (any_unreadable) {
        // No valid slot, and an unreadable one may hold the only record: fail closed.
        return Status::kStorageError;
    }
    return any_present ? Status::kStorageCorrupt : Status::kOk;
}

Status RecordStore::save(const Record& record) {
    // Write the record to both slots, the one that does not hold the newest record first, each
    // with the next sequence number. After a completed save both slots hold the record, so one
    // slot that is later lost, decays or reads as absent never hides it. A failure or a power
    // loss in either write leaves the previous record or the new one readable; the caller
    // treats the new record as not saved and does not use it.
    const int first = newest_slot_ == 0 ? 1 : 0;
    const int order[2] = {first, 1 - first};
    uint32_t sequence = newest_slot_ < 0 ? 1u : newest_sequence_ + 1u;
    for (const int target : order) {
        uint8_t buf[kSlotSize];
        put_u32(&buf[0], sequence);
        put_u32(&buf[4], record.session);
        put_u32(&buf[8], record.counter);
        put_u32(&buf[12], crc32(buf, kSlotSize - 4));
        if (storage_->write(keys_[target], buf, sizeof(buf)) != Storage::Result::kOk) {
            return Status::kStorageError;
        }
        newest_slot_ = target;
        newest_sequence_ = sequence;
        ++sequence;
    }
    return Status::kOk;
}

}  // namespace lsl
