// Two-slot record store: both-slot writes, torn writes, decay and loss of one slot, storage
// errors. Fault cases run against both storage models of fake::Storage (raw torn bytes and
// ESP-IDF NVS behaviour).
#include <unity.h>

#include <string>

#include "../support/fakes.h"

using namespace lsl;

void setUp() {}
void tearDown() {}

namespace {

using Mode = fake::Storage::Mode;
constexpr Mode kModes[2] = {Mode::kTornBytes, Mode::kNvs};

uint32_t get_u32(const std::vector<uint8_t>& v, size_t at) {
    return (static_cast<uint32_t>(v[at]) << 24) | (static_cast<uint32_t>(v[at + 1]) << 16) |
           (static_cast<uint32_t>(v[at + 2]) << 8) | v[at + 3];
}

// Loads into a fresh store over the same storage, as after a reset.
Status reload(fake::Storage& storage, Record* r, bool* found, bool* invalid = nullptr) {
    RecordStore store(storage, "a", "b");
    const Status s = store.load(r, found);
    if (invalid != nullptr) {
        *invalid = store.had_invalid_slot();
    }
    return s;
}

}  // namespace

static void test_crc32_check_value() {
    // Standard check value of CRC-32/ISO-HDLC for the ASCII string "123456789".
    const uint8_t data[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    TEST_ASSERT_EQUAL_HEX32(0xCBF43926u, crc32(data, sizeof(data)));
}

static void test_empty_storage_is_not_found() {
    fake::Storage storage;
    RecordStore store(storage, "a", "b");
    Record r;
    bool found = true;
    TEST_ASSERT_EQUAL(Status::kOk, store.load(&r, &found));
    TEST_ASSERT_FALSE(found);
}

// Every save writes both slots, the older one first, with consecutive sequence numbers.
static void test_save_writes_both_slots() {
    fake::Storage storage;
    RecordStore store(storage, "a", "b");
    Record r;
    bool found;
    TEST_ASSERT_EQUAL(Status::kOk, store.load(&r, &found));
    for (uint32_t i = 1; i <= 5; ++i) {
        const int before = storage.writes;
        TEST_ASSERT_EQUAL(Status::kOk, store.save(Record{i, i * 10}));
        TEST_ASSERT_EQUAL(2, storage.writes - before);
        for (const char* key : {"a", "b"}) {
            TEST_ASSERT_EQUAL_UINT32(i, get_u32(storage.values[key], 4));
            TEST_ASSERT_EQUAL_UINT32(i * 10, get_u32(storage.values[key], 8));
        }
        const uint32_t seq_a = get_u32(storage.values["a"], 0);
        const uint32_t seq_b = get_u32(storage.values["b"], 0);
        // Save i writes sequences 2i-1 and 2i; the second write goes to the other slot.
        TEST_ASSERT_EQUAL_UINT32(2 * i, seq_a > seq_b ? seq_a : seq_b);
        TEST_ASSERT_EQUAL_UINT32(2 * i - 1, seq_a > seq_b ? seq_b : seq_a);
    }
    TEST_ASSERT_EQUAL_size_t(2, storage.values.size());
    TEST_ASSERT_EQUAL(Status::kOk, reload(storage, &r, &found));
    TEST_ASSERT_TRUE(found);
    TEST_ASSERT_EQUAL_UINT32(5, r.session);
    TEST_ASSERT_EQUAL_UINT32(50, r.counter);
}

// A power loss at every byte position of the first or the second write of a save leaves the
// previous record (first write) or the new record (second write) readable, never anything else,
// and the store keeps working after the reset. Both storage models.
static void test_torn_write_keeps_a_committed_record() {
    for (const Mode mode : kModes) {
        for (int which = 0; which < 2; ++which) {
            for (size_t landed = 0; landed < kSlotSize; ++landed) {
                fake::Storage storage(mode);
                RecordStore store(storage, "a", "b");
                Record r;
                bool found;
                TEST_ASSERT_EQUAL(Status::kOk, store.load(&r, &found));
                TEST_ASSERT_EQUAL(Status::kOk, store.save(Record{1, 0}));
                TEST_ASSERT_EQUAL(Status::kOk, store.save(Record{2, 0}));
                storage.tear_next(landed, which);
                TEST_ASSERT_EQUAL(Status::kStorageError, store.save(Record{3, 0}));

                TEST_ASSERT_EQUAL(Status::kOk, reload(storage, &r, &found));
                TEST_ASSERT_TRUE(found);
                TEST_ASSERT_EQUAL_UINT32(which == 0 ? 2u : 3u, r.session);
                RecordStore after_reset(storage, "a", "b");
                TEST_ASSERT_EQUAL(Status::kOk, after_reset.load(&r, &found));
                TEST_ASSERT_EQUAL(Status::kOk, after_reset.save(Record{4, 0}));
                TEST_ASSERT_EQUAL(Status::kOk, reload(storage, &r, &found));
                TEST_ASSERT_EQUAL_UINT32(4, r.session);
            }
        }
    }
}

// In the NVS model a power loss may also leave the whole new value of the interrupted write.
static void test_nvs_interrupted_write_that_landed() {
    for (int which = 0; which < 2; ++which) {
        fake::Storage storage(Mode::kNvs);
        RecordStore store(storage, "a", "b");
        Record r;
        bool found;
        TEST_ASSERT_EQUAL(Status::kOk, store.load(&r, &found));
        TEST_ASSERT_EQUAL(Status::kOk, store.save(Record{2, 0}));
        storage.tear_next(0, which);
        storage.tear_lands_new = true;
        TEST_ASSERT_EQUAL(Status::kStorageError, store.save(Record{3, 0}));
        TEST_ASSERT_EQUAL(Status::kOk, reload(storage, &r, &found));
        TEST_ASSERT_EQUAL_UINT32(3, r.session);  // newer than any record in use: safe
    }
}

static void test_failed_save_can_be_retried() {
    fake::Storage storage;
    RecordStore store(storage, "a", "b");
    Record r;
    bool found;
    TEST_ASSERT_EQUAL(Status::kOk, store.load(&r, &found));
    TEST_ASSERT_EQUAL(Status::kOk, store.save(Record{1, 0}));
    storage.fail_writes = true;
    TEST_ASSERT_EQUAL(Status::kStorageError, store.save(Record{2, 0}));
    storage.fail_writes = false;
    TEST_ASSERT_EQUAL(Status::kOk, store.save(Record{2, 0}));
    TEST_ASSERT_EQUAL(Status::kOk, reload(storage, &r, &found));
    TEST_ASSERT_EQUAL_UINT32(2, r.session);
}

// The very first save torn in its first write: raw flash leaves a short value (corrupt, no valid
// slot); NVS leaves no key at all (nothing was ever saved).
static void test_torn_first_save() {
    for (const Mode mode : kModes) {
        fake::Storage storage(mode);
        RecordStore store(storage, "a", "b");
        Record r;
        bool found;
        TEST_ASSERT_EQUAL(Status::kOk, store.load(&r, &found));
        storage.tear_next(7);
        TEST_ASSERT_EQUAL(Status::kStorageError, store.save(Record{1, 0}));
        TEST_ASSERT_EQUAL(mode == Mode::kNvs ? Status::kOk : Status::kStorageCorrupt,
                          reload(storage, &r, &found));
        TEST_ASSERT_FALSE(found);
    }
}

// One slot decayed or lost after a completed save: the other slot still holds the newest record,
// and the store reports the damage. Both slots gone: corrupt (raw flash) or, in NVS, nothing
// found, which no two-slot design can tell from an erased store (docs/failure-modes.md).
static void test_one_damaged_slot_keeps_the_newest_record() {
    for (const Mode mode : kModes) {
        for (const char* bad : {"a", "b"}) {
            fake::Storage storage(mode);
            RecordStore store(storage, "a", "b");
            Record r;
            bool found;
            bool invalid = true;
            TEST_ASSERT_EQUAL(Status::kOk, store.load(&r, &found));
            TEST_ASSERT_EQUAL(Status::kOk, store.save(Record{1, 5}));
            TEST_ASSERT_EQUAL(Status::kOk, store.save(Record{2, 6}));
            TEST_ASSERT_EQUAL(Status::kOk, reload(storage, &r, &found, &invalid));
            TEST_ASSERT_FALSE(invalid);
            storage.decay(bad);
            TEST_ASSERT_EQUAL(Status::kOk, reload(storage, &r, &found, &invalid));
            TEST_ASSERT_TRUE(found);
            TEST_ASSERT_EQUAL_UINT32(2, r.session);
            TEST_ASSERT_EQUAL_UINT32(6, r.counter);
            TEST_ASSERT_TRUE(invalid);
            storage.decay(bad[0] == 'a' ? "b" : "a");
            TEST_ASSERT_EQUAL(mode == Mode::kNvs ? Status::kOk : Status::kStorageCorrupt,
                              reload(storage, &r, &found));
            TEST_ASSERT_FALSE(found);
        }
    }
}

// A save after one slot was lost rewrites both slots, so the next loss of a slot is survived too.
static void test_save_after_damage_restores_both_slots() {
    for (const Mode mode : kModes) {
        fake::Storage storage(mode);
        RecordStore store(storage, "a", "b");
        Record r;
        bool found;
        bool invalid;
        TEST_ASSERT_EQUAL(Status::kOk, store.load(&r, &found));
        TEST_ASSERT_EQUAL(Status::kOk, store.save(Record{1, 0}));
        storage.decay("b");
        RecordStore after(storage, "a", "b");
        TEST_ASSERT_EQUAL(Status::kOk, after.load(&r, &found));
        TEST_ASSERT_EQUAL(Status::kOk, after.save(Record{2, 0}));
        storage.decay("a");
        TEST_ASSERT_EQUAL(Status::kOk, reload(storage, &r, &found, &invalid));
        TEST_ASSERT_EQUAL_UINT32(2, r.session);
        TEST_ASSERT_TRUE(invalid);
    }
}

static void test_wrong_size_is_corrupt_and_read_error_fails_closed() {
    fake::Storage storage;
    storage.values["a"] = {1, 2, 3};  // wrong size reads as kCorrupt
    RecordStore store(storage, "a", "b");
    Record r;
    bool found;
    TEST_ASSERT_EQUAL(Status::kStorageCorrupt, store.load(&r, &found));
    storage.fail_reads = true;
    TEST_ASSERT_EQUAL(Status::kStorageError, store.load(&r, &found));
}

// One unreadable slot next to a valid one: the valid slot holds a record at or above every value
// in use, so it is used and the damage is reported. An unreadable slot with no valid slot
// beside it (the other missing or invalid) may hold the only record: load() fails closed.
static void test_unreadable_slot() {
    for (const char* bad : {"a", "b"}) {
        const char* other = bad[0] == 'a' ? "b" : "a";
        fake::Storage storage;
        RecordStore store(storage, "a", "b");
        Record r;
        bool found;
        bool invalid = false;
        TEST_ASSERT_EQUAL(Status::kOk, store.load(&r, &found));
        TEST_ASSERT_EQUAL(Status::kOk, store.save(Record{1, 0}));
        TEST_ASSERT_EQUAL(Status::kOk, store.save(Record{2, 7}));
        storage.fail_read_keys = {bad};
        TEST_ASSERT_EQUAL(Status::kOk, reload(storage, &r, &found, &invalid));
        TEST_ASSERT_TRUE(found);
        TEST_ASSERT_EQUAL_UINT32(2, r.session);
        TEST_ASSERT_EQUAL_UINT32(7, r.counter);
        TEST_ASSERT_TRUE(invalid);
        storage.decay(other);  // other slot invalid too
        TEST_ASSERT_EQUAL(Status::kStorageError, reload(storage, &r, &found));
        TEST_ASSERT_FALSE(found);
        storage.values.erase(other);  // other slot missing
        TEST_ASSERT_EQUAL(Status::kStorageError, reload(storage, &r, &found));
        TEST_ASSERT_FALSE(found);
    }
}

// NVS model: a blob whose data entry was lost keeps its index, so it reads as an error, not as
// missing. With the other slot intact the store keeps working, and the next save rewrites it.
static void test_nvs_lost_data_entry() {
    for (const char* bad : {"a", "b"}) {
        fake::Storage storage(Mode::kNvs);
        RecordStore store(storage, "a", "b");
        Record r;
        bool found;
        bool invalid = false;
        TEST_ASSERT_EQUAL(Status::kOk, store.load(&r, &found));
        TEST_ASSERT_EQUAL(Status::kOk, store.save(Record{3, 4}));
        TEST_ASSERT_TRUE(storage.decay_data(bad));
        RecordStore after(storage, "a", "b");
        TEST_ASSERT_EQUAL(Status::kOk, after.load(&r, &found));
        TEST_ASSERT_TRUE(after.had_invalid_slot());
        TEST_ASSERT_EQUAL_UINT32(3, r.session);
        TEST_ASSERT_EQUAL(Status::kOk, after.save(Record{4, 0}));
        TEST_ASSERT_EQUAL(Status::kOk, reload(storage, &r, &found, &invalid));
        TEST_ASSERT_EQUAL_UINT32(4, r.session);
        TEST_ASSERT_FALSE(invalid);
    }
}

// A valid slot next to a slot of an older, valid record: the higher sequence wins whichever slot
// holds it (state after a save whose second write failed).
static void test_newest_sequence_wins() {
    fake::Storage storage;
    RecordStore store(storage, "a", "b");
    Record r;
    bool found;
    bool invalid;
    TEST_ASSERT_EQUAL(Status::kOk, store.load(&r, &found));
    TEST_ASSERT_EQUAL(Status::kOk, store.save(Record{1, 0}));
    storage.tear_next(0, 1);  // the second write of the next save fails, its slot unchanged
    TEST_ASSERT_EQUAL(Status::kStorageError, store.save(Record{2, 0}));
    TEST_ASSERT_EQUAL(Status::kOk, reload(storage, &r, &found, &invalid));
    TEST_ASSERT_EQUAL_UINT32(2, r.session);
    TEST_ASSERT_FALSE(invalid);  // both slots valid: record 2 and the older record 1
}

// The fake's damage helpers do what the fault tests rely on: decay() changes a value of any
// length inside its bounds and reports when there is nothing to damage; decay_data() exists only
// in the NVS model.
static void test_fake_damage_helpers() {
    fake::Storage raw;
    const uint8_t bytes[kSlotSize] = {1, 2, 3};
    raw.tear_next(0);
    TEST_ASSERT_EQUAL(lsl::Storage::Result::kError, raw.write("empty", bytes, sizeof(bytes)));
    TEST_ASSERT_EQUAL_size_t(0, raw.values["empty"].size());
    TEST_ASSERT_FALSE(raw.decay("empty"));
    TEST_ASSERT_FALSE(raw.decay("absent"));
    raw.tear_next(3);
    TEST_ASSERT_EQUAL(lsl::Storage::Result::kError, raw.write("short", bytes, sizeof(bytes)));
    const std::vector<uint8_t> before = raw.values["short"];
    TEST_ASSERT_TRUE(raw.decay("short"));
    TEST_ASSERT_EQUAL_size_t(3, raw.values["short"].size());
    TEST_ASSERT_TRUE(raw.values["short"] != before);
    TEST_ASSERT_FALSE(raw.decay_data("short"));

    fake::Storage nvs(Mode::kNvs);
    TEST_ASSERT_EQUAL(lsl::Storage::Result::kOk, nvs.write("k", bytes, sizeof(bytes)));
    uint8_t out[kSlotSize];
    TEST_ASSERT_TRUE(nvs.decay_data("k"));
    TEST_ASSERT_EQUAL(lsl::Storage::Result::kError, nvs.read("k", out, sizeof(out)));
    TEST_ASSERT_EQUAL(lsl::Storage::Result::kOk, nvs.write("k", bytes, sizeof(bytes)));
    TEST_ASSERT_EQUAL(lsl::Storage::Result::kOk, nvs.read("k", out, sizeof(out)));
    TEST_ASSERT_TRUE(nvs.decay("k"));
    TEST_ASSERT_EQUAL(lsl::Storage::Result::kNotFound, nvs.read("k", out, sizeof(out)));
    TEST_ASSERT_FALSE(nvs.decay_data("k"));
    // Losing the index entry after the data entry: the key reads as missing, not as an error.
    TEST_ASSERT_EQUAL(lsl::Storage::Result::kOk, nvs.write("k", bytes, sizeof(bytes)));
    TEST_ASSERT_TRUE(nvs.decay_data("k"));
    TEST_ASSERT_TRUE(nvs.decay("k"));
    TEST_ASSERT_EQUAL(lsl::Storage::Result::kNotFound, nvs.read("k", out, sizeof(out)));
}

int main(int, char**) {
    UNITY_BEGIN();
    RUN_TEST(test_crc32_check_value);
    RUN_TEST(test_empty_storage_is_not_found);
    RUN_TEST(test_save_writes_both_slots);
    RUN_TEST(test_torn_write_keeps_a_committed_record);
    RUN_TEST(test_nvs_interrupted_write_that_landed);
    RUN_TEST(test_failed_save_can_be_retried);
    RUN_TEST(test_torn_first_save);
    RUN_TEST(test_one_damaged_slot_keeps_the_newest_record);
    RUN_TEST(test_save_after_damage_restores_both_slots);
    RUN_TEST(test_wrong_size_is_corrupt_and_read_error_fails_closed);
    RUN_TEST(test_unreadable_slot);
    RUN_TEST(test_nvs_lost_data_entry);
    RUN_TEST(test_newest_sequence_wins);
    RUN_TEST(test_fake_damage_helpers);
    return UNITY_END();
}
