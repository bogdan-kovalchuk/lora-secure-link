// Storage faults beyond torn writes (read errors, decay and loss of slots, in both storage models
// of fake::Storage), and the replay floor at the default, smallest and largest checkpoint step.
#include <string.h>
#include <unity.h>

#include <string>
#include <vector>

#include "../support/fakes.h"
#include "secure_link/aead.h"

using namespace lsl;

void setUp() {}
void tearDown() {}

namespace {

constexpr uint8_t kBase = 1;
constexpr uint8_t kSensor = 2;
constexpr uint8_t kOther = 3;
constexpr uint8_t kSeed = 0x10;

Config config_for(uint8_t self, const PeerKey* peers, size_t count, uint32_t step = 16) {
    Config c;
    c.self_id = self;
    c.peers = peers;
    c.peer_count = count;
    c.replay_persist_step = step;
    return c;
}

std::vector<uint8_t> seal_to(SecureLink& link, uint8_t dst) {
    uint8_t frame[kMaxFrameSize];
    size_t len = 0;
    const uint8_t payload[4] = {1, 2, 3, 4};
    TEST_ASSERT_EQUAL(Status::kOk,
                      link.seal(dst, MsgType::kData, payload, sizeof(payload), frame, sizeof(frame), &len));
    return std::vector<uint8_t>(frame, frame + len);
}

Status open_frame(SecureLink& link, const std::vector<uint8_t>& frame) {
    Opened out;
    return link.open(frame.data(), frame.size(), &out);
}

uint32_t slot_sequence(fake::Storage& storage, const char* key) {
    const std::vector<uint8_t>& v = storage.values[key];
    return (static_cast<uint32_t>(v[0]) << 24) | (static_cast<uint32_t>(v[1]) << 16) |
           (static_cast<uint32_t>(v[2]) << 8) | v[3];
}

// Slot with the highest sequence; a slot that is missing or of the wrong size loses.
std::string newest_slot(fake::Storage& storage, const char* a, const char* b) {
    const auto usable = [&](const char* key) {
        return storage.values.count(key) != 0 && storage.values[key].size() == kSlotSize;
    };
    if (!usable(a)) {
        return b;
    }
    if (!usable(b)) {
        return a;
    }
    return slot_sequence(storage, a) > slot_sequence(storage, b) ? a : b;
}

using Mode = fake::Storage::Mode;
constexpr Mode kModes[2] = {Mode::kTornBytes, Mode::kNvs};

// True when no two frames share a nonce: same source id, session and counter.
bool all_nonces_distinct(const std::vector<std::vector<uint8_t>>& frames) {
    for (size_t i = 0; i < frames.size(); ++i) {
        for (size_t j = i + 1; j < frames.size(); ++j) {
            if (frames[i][1] == frames[j][1] && memcmp(&frames[i][3], &frames[j][3], 6) == 0) {
                return false;
            }
        }
    }
    return true;
}

// A genuine frame from kSensor to kBase at any (session, counter), built with the link key.
std::vector<uint8_t> craft(uint32_t session, uint32_t counter) {
    std::vector<uint8_t> frame(kOverhead + 1);
    const Header header = {kVersion, MsgType::kData, kSensor, kBase, session, counter};
    encode_header(header, frame.data());
    uint8_t key[kKeySize];
    fake::fill_key(key, kSeed);
    uint8_t nonce[kNonceSize];
    build_nonce(kSensor, session, counter, nonce);
    const uint8_t payload[1] = {9};
    TEST_ASSERT_TRUE(aead_seal(key, nonce, frame.data(), kHeaderSize, payload, 1, frame.data() + kHeaderSize,
                               frame.data() + kHeaderSize + 1));
    return frame;
}

}  // namespace

// One sender slot unreadable (a read error, or on NVS a blob whose data entry was lost) next to
// a valid one: the sender starts from the valid slot and never reuses a session. With no valid
// slot beside the unreadable one, begin() fails closed.
static void test_tx_one_unreadable_slot() {
    const PeerKey peers[1] = {fake::peer_key(kBase, kSeed)};
    for (int kind = 0; kind < 2; ++kind) {
        for (const char* bad : {"lsl_tx_a", "lsl_tx_b"}) {
            fake::Storage storage(kind == 0 ? Mode::kTornBytes : Mode::kNvs);
            std::vector<std::vector<uint8_t>> sent;
            for (int boot = 0; boot < 2; ++boot) {
                SecureLink s(config_for(kSensor, peers, 1), storage);
                TEST_ASSERT_EQUAL(Status::kOk, s.begin());  // sessions 1, 2
                sent.push_back(seal_to(s, kBase));
            }
            if (kind == 0) {
                storage.fail_read_keys = {bad};
            } else {
                TEST_ASSERT_TRUE(storage.decay_data(bad));
            }
            {
                SecureLink s(config_for(kSensor, peers, 1), storage);
                TEST_ASSERT_EQUAL(Status::kOk, s.begin());
                TEST_ASSERT_EQUAL_UINT32(4, s.session());  // 3 skipped as a margin
                sent.push_back(seal_to(s, kBase));
            }
            TEST_ASSERT_TRUE_MESSAGE(all_nonces_distinct(sent), "nonce reused");
            if (kind == 1) {
                continue;  // the reservation above rewrote the lost slot
            }
            storage.decay(bad[7] == 'a' ? "lsl_tx_b" : "lsl_tx_a");
            SecureLink s(config_for(kSensor, peers, 1), storage);
            TEST_ASSERT_EQUAL(Status::kStorageError, s.begin());
        }
    }
}

// The newest sender slot decays or is lost on two boots in a row (one damaged slot at each boot),
// in both storage models: no session is ever reserved twice.
static void test_tx_slot_damage_on_consecutive_boots_never_reuses_a_nonce() {
    const PeerKey peers[1] = {fake::peer_key(kBase, kSeed)};
    for (const Mode mode : kModes) {
        fake::Storage storage(mode);
        std::vector<std::vector<uint8_t>> sent;
        for (int boot = 0; boot < 2; ++boot) {
            SecureLink s(config_for(kSensor, peers, 1), storage);
            TEST_ASSERT_EQUAL(Status::kOk, s.begin());  // sessions 1, 2
            sent.push_back(seal_to(s, kBase));
        }
        for (int boot = 0; boot < 3; ++boot) {
            storage.decay(newest_slot(storage, "lsl_tx_a", "lsl_tx_b"));
            SecureLink s(config_for(kSensor, peers, 1), storage);
            TEST_ASSERT_EQUAL(Status::kOk, s.begin());
            // The other slot holds the newest reservation; one session is skipped as a margin.
            TEST_ASSERT_EQUAL_UINT32(4 + 2 * boot, s.session());
            sent.push_back(seal_to(s, kBase));
        }
        TEST_ASSERT_TRUE_MESSAGE(all_nonces_distinct(sent), "nonce reused");
    }
}

// A reservation torn by a power loss in either of its two writes, then a later decay or loss of
// the newest slot: no nonce is repeated. Both storage models, every tear offset.
static void test_tx_torn_reservation_then_decay_never_reuses_a_nonce() {
    const PeerKey peers[1] = {fake::peer_key(kBase, kSeed)};
    for (const Mode mode : kModes) {
        for (int which = 0; which < 2; ++which) {
            // Raw flash: every byte offset of the cut. NVS: the old value kept, or the whole new
            // value landed although the write reported an error.
            const size_t variants = mode == Mode::kNvs ? 2 : kSlotSize;
            for (size_t variant = 0; variant < variants; ++variant) {
                fake::Storage storage(mode);
                std::vector<std::vector<uint8_t>> sent;
                for (int boot = 0; boot < 2; ++boot) {
                    SecureLink s(config_for(kSensor, peers, 1), storage);
                    TEST_ASSERT_EQUAL(Status::kOk, s.begin());
                    sent.push_back(seal_to(s, kBase));
                }
                {
                    storage.tear_next(mode == Mode::kNvs ? 0 : variant, which);
                    storage.tear_lands_new = mode == Mode::kNvs && variant == 1;
                    SecureLink s(config_for(kSensor, peers, 1), storage);
                    TEST_ASSERT_EQUAL(Status::kStorageError, s.begin());
                }
                {
                    SecureLink s(config_for(kSensor, peers, 1), storage);
                    TEST_ASSERT_EQUAL(Status::kOk, s.begin());
                    sent.push_back(seal_to(s, kBase));
                }
                TEST_ASSERT_TRUE(storage.decay(newest_slot(storage, "lsl_tx_a", "lsl_tx_b")));
                SecureLink s(config_for(kSensor, peers, 1), storage);
                TEST_ASSERT_EQUAL(Status::kOk, s.begin());
                sent.push_back(seal_to(s, kBase));
                TEST_ASSERT_TRUE_MESSAGE(all_nonces_distinct(sent), "nonce reused");
            }
        }
    }
}

// The margin skip at the last session: with the newest record at kMaxSession and one damaged
// slot, the sender does not skip past the field and reports exhaustion.
static void test_tx_damaged_slot_at_last_session() {
    const PeerKey peers[1] = {fake::peer_key(kBase, kSeed)};
    for (const Mode mode : kModes) {
        fake::Storage storage(mode);
        {
            RecordStore store(storage, "lsl_tx_a", "lsl_tx_b");
            Record r;
            bool found;
            TEST_ASSERT_EQUAL(Status::kOk, store.load(&r, &found));
            TEST_ASSERT_EQUAL(Status::kOk, store.save(Record{kMaxSession, 0}));
        }
        storage.decay("lsl_tx_a");
        SecureLink s(config_for(kSensor, peers, 1), storage);
        TEST_ASSERT_EQUAL(Status::kOk, s.begin());  // open() keeps working
        TEST_ASSERT_EQUAL_UINT32(kMaxSession, s.session());
        uint8_t frame[kMaxFrameSize];
        size_t len = 0;
        const uint8_t payload[1] = {1};
        TEST_ASSERT_EQUAL(Status::kSessionExhausted,
                          s.seal(kBase, MsgType::kData, payload, 1, frame, sizeof(frame), &len));
    }
}

// One receiver slot unreadable next to a valid one: the floor does not move. With no valid slot
// beside the unreadable one, begin() fails closed and nothing is accepted.
static void test_rx_one_unreadable_slot() {
    const PeerKey sensor_peers[1] = {fake::peer_key(kBase, kSeed)};
    const PeerKey base_peers[1] = {fake::peer_key(kSensor, kSeed)};
    for (int kind = 0; kind < 2; ++kind) {
        fake::Storage sensor_storage;
        fake::Storage base_storage(kind == 0 ? Mode::kTornBytes : Mode::kNvs);
        SecureLink sensor(config_for(kSensor, sensor_peers, 1), sensor_storage);
        TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
        std::vector<std::vector<uint8_t>> frames;
        for (int i = 0; i < 20; ++i) {
            frames.push_back(seal_to(sensor, kBase));
        }
        {
            SecureLink base(config_for(kBase, base_peers, 1, 4), base_storage);
            TEST_ASSERT_EQUAL(Status::kOk, base.begin());
            for (const std::vector<uint8_t>& f : frames) {
                TEST_ASSERT_EQUAL(Status::kOk, open_frame(base, f));
            }
        }
        const std::string bad = newest_slot(base_storage, "lsl_rx_02_a", "lsl_rx_02_b");
        const std::string other = bad == "lsl_rx_02_a" ? "lsl_rx_02_b" : "lsl_rx_02_a";
        if (kind == 0) {
            base_storage.fail_read_keys = {bad};
        } else {
            TEST_ASSERT_TRUE(base_storage.decay_data(bad));
        }
        {
            SecureLink base(config_for(kBase, base_peers, 1, 4), base_storage);
            TEST_ASSERT_EQUAL(Status::kOk, base.begin());
            for (const std::vector<uint8_t>& f : frames) {
                TEST_ASSERT_EQUAL(Status::kReplay, open_frame(base, f));
            }
        }
        base_storage.decay(other);
        SecureLink base(config_for(kBase, base_peers, 1, 4), base_storage);
        TEST_ASSERT_EQUAL(Status::kStorageError, base.begin());
        TEST_ASSERT_EQUAL(Status::kNotStarted, open_frame(base, frames.back()));
    }
}

// A power loss during the very first checkpoint for a peer that leaves a torn slot (raw flash
// model) blocks that peer only. The node starts, sends, and keeps receiving from its other peers.
static void test_first_checkpoint_tear_blocks_only_that_peer() {
    const PeerKey sensor_peers[1] = {fake::peer_key(kBase, kSeed)};
    const PeerKey other_peers[1] = {fake::peer_key(kBase, 0x40)};
    const PeerKey base_peers[2] = {fake::peer_key(kSensor, kSeed), fake::peer_key(kOther, 0x40)};
    for (size_t landed = 0; landed < kSlotSize; ++landed) {
        fake::Storage sensor_storage;
        fake::Storage other_storage;
        fake::Storage base_storage;
        SecureLink sensor(config_for(kSensor, sensor_peers, 1), sensor_storage);
        SecureLink other(config_for(kOther, other_peers, 1), other_storage);
        TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
        TEST_ASSERT_EQUAL(Status::kOk, other.begin());
        const std::vector<uint8_t> first = seal_to(sensor, kBase);
        {
            SecureLink base(config_for(kBase, base_peers, 2), base_storage);
            TEST_ASSERT_EQUAL(Status::kOk, base.begin());
            base_storage.tear_next(landed);
            TEST_ASSERT_EQUAL(Status::kStorageError, open_frame(base, first));
        }
        SecureLink base(config_for(kBase, base_peers, 2), base_storage);
        TEST_ASSERT_EQUAL(Status::kOk, base.begin());
        TEST_ASSERT_TRUE(base.peer_blocked(kSensor));
        TEST_ASSERT_FALSE(base.peer_blocked(kOther));
        TEST_ASSERT_FALSE(base.peer_blocked(0x7F));  // not a peer
        TEST_ASSERT_EQUAL(Status::kStorageCorrupt, open_frame(base, seal_to(sensor, kBase)));
        TEST_ASSERT_EQUAL(Status::kOk, open_frame(base, seal_to(other, kBase)));
        TEST_ASSERT_EQUAL(Status::kOk, open_frame(sensor, seal_to(base, kSensor)));
    }
}

// The newest receiver slot decays or is lost after 20 accepted frames: the other slot holds the
// same checkpoint, so none of the 20 is accepted again. Both storage models.
static void test_rx_slot_damage_keeps_the_replay_floor() {
    const PeerKey sensor_peers[1] = {fake::peer_key(kBase, kSeed)};
    const PeerKey base_peers[1] = {fake::peer_key(kSensor, kSeed)};
    for (const Mode mode : kModes) {
        fake::Storage sensor_storage;
        fake::Storage base_storage(mode);
        SecureLink sensor(config_for(kSensor, sensor_peers, 1), sensor_storage);
        TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
        std::vector<std::vector<uint8_t>> frames;
        for (int i = 0; i < 24; ++i) {
            frames.push_back(seal_to(sensor, kBase));
        }
        {
            SecureLink base(config_for(kBase, base_peers, 1, 4), base_storage);
            TEST_ASSERT_EQUAL(Status::kOk, base.begin());
            for (int i = 0; i < 20; ++i) {
                TEST_ASSERT_EQUAL(Status::kOk, open_frame(base, frames[i]));
            }
        }
        base_storage.decay(newest_slot(base_storage, "lsl_rx_02_a", "lsl_rx_02_b"));
        SecureLink base(config_for(kBase, base_peers, 1, 4), base_storage);
        TEST_ASSERT_EQUAL(Status::kOk, base.begin());
        TEST_ASSERT_FALSE(base.peer_blocked(kSensor));
        for (int i = 0; i < 20; ++i) {
            TEST_ASSERT_EQUAL(Status::kReplay, open_frame(base, frames[i]));
        }
        // Checkpoints at 4, 9, 14 and 19 (after counters 0, 5, 10 and 15): 20 is the first fresh.
        TEST_ASSERT_EQUAL(Status::kOk, open_frame(base, frames[20]));
    }
}

// The smallest and the largest checkpoint step keep the floor across a reset.
static void test_replay_floor_at_step_1_and_max() {
    const PeerKey sensor_peers[1] = {fake::peer_key(kBase, kSeed)};
    const PeerKey base_peers[1] = {fake::peer_key(kSensor, kSeed)};
    for (const uint32_t step : {1u, kMaxCounter}) {
        fake::Storage sensor_storage;
        fake::Storage base_storage;
        SecureLink sensor(config_for(kSensor, sensor_peers, 1), sensor_storage);
        TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
        std::vector<std::vector<uint8_t>> frames;
        for (int i = 0; i < 8; ++i) {
            frames.push_back(seal_to(sensor, kBase));
        }
        {
            SecureLink base(config_for(kBase, base_peers, 1, step), base_storage);
            TEST_ASSERT_EQUAL(Status::kOk, base.begin());
            for (int i = 0; i < 5; ++i) {
                TEST_ASSERT_EQUAL(Status::kOk, open_frame(base, frames[i]));
            }
        }
        SecureLink base(config_for(kBase, base_peers, 1, step), base_storage);
        TEST_ASSERT_EQUAL(Status::kOk, base.begin());
        for (int i = 0; i < 5; ++i) {
            TEST_ASSERT_EQUAL(Status::kReplay, open_frame(base, frames[i]));
        }
        // Step 1: the checkpoint after counter 4 is 5, so counter 6 is the first accepted. The
        // largest step puts the floor at the end of the session.
        TEST_ASSERT_EQUAL(step == 1 ? Status::kOk : Status::kReplay, open_frame(base, frames[6]));
    }
}

// Calling begin() again on a running object reserves a new session; no nonce repeats.
static void test_begin_twice_never_reuses_a_nonce() {
    const PeerKey peers[1] = {fake::peer_key(kBase, kSeed)};
    fake::Storage storage;
    SecureLink s(config_for(kSensor, peers, 1), storage);
    std::vector<std::vector<uint8_t>> sent;
    TEST_ASSERT_EQUAL(Status::kOk, s.begin());
    sent.push_back(seal_to(s, kBase));
    TEST_ASSERT_EQUAL(Status::kOk, s.begin());
    sent.push_back(seal_to(s, kBase));
    TEST_ASSERT_TRUE(all_nonces_distinct(sent));
}

// The default step of 16, exactly: after accepting counter 17 (checkpoint 33) and a reset,
// counters up to 33 are rejected and 34 is accepted.
static void test_default_step_boundary() {
    const PeerKey sensor_peers[1] = {fake::peer_key(kBase, kSeed)};
    const PeerKey base_peers[1] = {fake::peer_key(kSensor, kSeed)};
    fake::Storage sensor_storage;
    fake::Storage base_storage;
    SecureLink sensor(config_for(kSensor, sensor_peers, 1), sensor_storage);
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
    std::vector<std::vector<uint8_t>> frames;
    for (int i = 0; i < 40; ++i) {
        frames.push_back(seal_to(sensor, kBase));
    }
    {
        SecureLink base(config_for(kBase, base_peers, 1), base_storage);
        TEST_ASSERT_EQUAL(Status::kOk, base.begin());
        for (int i = 0; i <= 17; ++i) {
            TEST_ASSERT_EQUAL(Status::kOk, open_frame(base, frames[i]));
        }
    }
    SecureLink base(config_for(kBase, base_peers, 1), base_storage);
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    for (int i = 0; i <= 33; ++i) {
        TEST_ASSERT_EQUAL(Status::kReplay, open_frame(base, frames[i]));
    }
    TEST_ASSERT_EQUAL(Status::kOk, open_frame(base, frames[34]));
}

// The checkpoint is clamped at the 24-bit counter edge; the next session is accepted and the
// old one stays rejected, also after a reset.
static void test_receiver_counter_edge() {
    const PeerKey base_peers[1] = {fake::peer_key(kSensor, kSeed)};
    fake::Storage base_storage;
    {
        SecureLink base(config_for(kBase, base_peers, 1), base_storage);
        TEST_ASSERT_EQUAL(Status::kOk, base.begin());
        TEST_ASSERT_EQUAL(Status::kOk, open_frame(base, craft(5, kMaxCounter - 3)));
        TEST_ASSERT_EQUAL(Status::kOk, open_frame(base, craft(5, kMaxCounter)));
        TEST_ASSERT_EQUAL(Status::kReplay, open_frame(base, craft(5, kMaxCounter)));
        TEST_ASSERT_EQUAL(Status::kReplay, open_frame(base, craft(4, kMaxCounter)));
    }
    SecureLink base(config_for(kBase, base_peers, 1), base_storage);
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    TEST_ASSERT_EQUAL(Status::kReplay, open_frame(base, craft(5, kMaxCounter)));
    TEST_ASSERT_EQUAL(Status::kReplay, open_frame(base, craft(5, 0)));
    TEST_ASSERT_EQUAL(Status::kOk, open_frame(base, craft(6, 0)));
    TEST_ASSERT_EQUAL(Status::kReplay, open_frame(base, craft(5, kMaxCounter)));
}

int main(int, char**) {
    UNITY_BEGIN();
    RUN_TEST(test_tx_one_unreadable_slot);
    RUN_TEST(test_tx_slot_damage_on_consecutive_boots_never_reuses_a_nonce);
    RUN_TEST(test_tx_torn_reservation_then_decay_never_reuses_a_nonce);
    RUN_TEST(test_tx_damaged_slot_at_last_session);
    RUN_TEST(test_rx_one_unreadable_slot);
    RUN_TEST(test_first_checkpoint_tear_blocks_only_that_peer);
    RUN_TEST(test_rx_slot_damage_keeps_the_replay_floor);
    RUN_TEST(test_replay_floor_at_step_1_and_max);
    RUN_TEST(test_begin_twice_never_reuses_a_nonce);
    RUN_TEST(test_default_step_boundary);
    RUN_TEST(test_receiver_counter_edge);
    return UNITY_END();
}
