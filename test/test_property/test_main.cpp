// Randomized property: under one link key no two sealed frames ever share a nonce, and no
// frame that a receiver accepted is ever accepted again, with both ends sending, random
// resets, random power losses in storage writes, random decay or loss of one storage slot
// while the other slot of that record is intact, and a small counter limit that forces frequent
// session changes. Runs once for each storage model of fake::Storage. In-order delivery is
// accepted unless a checkpoint write failed or a receiver reset put the floor above the frame
// (checked: more than half of all frames are accepted).
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include <memory>
#include <random>
#include <set>
#include <string>
#include <vector>

#include "../support/fakes.h"

using namespace lsl;

void setUp() {}
void tearDown() {}

namespace {

constexpr uint8_t kA = 1;
constexpr uint8_t kB = 2;

struct Node {
    Node(uint8_t self, uint8_t peer, uint32_t counter_limit, fake::Storage::Mode mode) : storage(mode) {
        peers[0] = fake::peer_key(peer, 0x33);  // one shared link key
        config.self_id = self;
        config.peers = peers;
        config.peer_count = 1;
        config.replay_persist_step = 5;
        config.counter_limit = counter_limit;
    }
    // Simulates a reset: a new object over the same storage. Retries while the reservation
    // write keeps failing, as a node would on its next boot.
    void boot() {
        for (int attempt = 0; attempt < 10; ++attempt) {
            link.reset(new SecureLink(config, storage));
            if (link->begin() == Status::kOk) {
                return;
            }
        }
        TEST_FAIL_MESSAGE("node did not start");
    }
    PeerKey peers[1];
    Config config;
    fake::Storage storage;
    std::unique_ptr<SecureLink> link;
};

// Damages one slot of one record (the sender's, or the receiver record for the peer): a flipped
// bit (raw flash), a lost index entry or a lost data entry (NVS). Only while the other slot of
// that record is valid: losing both slots is the same as an erase, which no storage design can
// tell apart (docs/failure-modes.md). Counts each kind of damage that really changed the stored
// state in damage[kind]: 0 = flipped bit or lost index entry (decay), 1 = lost data entry.
void damage_one_slot(Node& node, uint8_t peer, unsigned pick, size_t damage[2]) {
    char rx_a[16];
    char rx_b[16];
    snprintf(rx_a, sizeof(rx_a), "lsl_rx_%02x_a", peer);
    snprintf(rx_b, sizeof(rx_b), "lsl_rx_%02x_b", peer);
    const bool tx = (pick & 1u) != 0;
    const std::string a = tx ? "lsl_tx_a" : rx_a;
    const std::string b = tx ? "lsl_tx_b" : rx_b;
    const std::string& victim = (pick & 2u) != 0 ? a : b;
    const std::string& other = (pick & 2u) != 0 ? b : a;
    const auto valid = [&](const std::string& key) {
        auto it = node.storage.values.find(key);
        if (it == node.storage.values.end() || it->second.size() != kSlotSize ||
            node.storage.lost_data.count(key) != 0) {
            return false;
        }
        const uint8_t* v = it->second.data();
        const uint32_t stored = (static_cast<uint32_t>(v[12]) << 24) | (static_cast<uint32_t>(v[13]) << 16) |
                                (static_cast<uint32_t>(v[14]) << 8) | v[15];
        return crc32(v, kSlotSize - 4) == stored;
    };
    if (!valid(other)) {
        return;
    }
    // Counted from the state the damage leaves, and only when it really changed.
    const auto before = node.storage.values.find(victim) != node.storage.values.end()
                            ? node.storage.values[victim]
                            : std::vector<uint8_t>();
    const bool was_lost = node.storage.lost_data.count(victim) != 0;
    if ((pick & 4u) != 0 && node.storage.mode == fake::Storage::Mode::kNvs) {
        node.storage.decay_data(victim);  // index kept, data lost: reads as an error
    } else {
        node.storage.decay(victim);
    }
    const auto it = node.storage.values.find(victim);
    const bool value_changed = it == node.storage.values.end() ? !before.empty() : it->second != before;
    const bool data_lost = !was_lost && node.storage.lost_data.count(victim) != 0;
    damage[0] += value_changed ? 1u : 0u;
    damage[1] += data_lost && !value_changed ? 1u : 0u;
}

std::string nonce_of(const uint8_t* frame) {
    uint8_t nonce[kNonceSize];
    Header h;
    TEST_ASSERT_EQUAL(Status::kOk, parse_header(frame, kMinFrameSize, &h));
    build_nonce(h.src, h.session, h.counter, nonce);
    return std::string(reinterpret_cast<const char*>(nonce), kNonceSize);
}

}  // namespace

void run_property(fake::Storage::Mode mode, uint32_t seed) {
    std::mt19937 rng(seed);  // fixed seed: the run is reproducible
    Node a(kA, kB, 7, mode);
    Node b(kB, kA, 7, mode);
    a.boot();
    b.boot();
    std::set<std::string> nonces;
    std::vector<std::vector<uint8_t>> accepted_by_a;
    std::vector<std::vector<uint8_t>> accepted_by_b;
    size_t sealed = 0;
    size_t accepted = 0;
    size_t replays_tried = 0;
    size_t damaged[2] = {0, 0};  // per kind, see damage_one_slot()
    const uint8_t payload[4] = {1, 2, 3, 4};
    for (int step = 0; step < 20000; ++step) {
        const unsigned roll = rng() % 100;
        Node& sender = (rng() & 1u) ? a : b;
        Node& receiver = (&sender == &a) ? b : a;
        if (roll < 3) {
            if (roll == 0) {
                damage_one_slot(sender, receiver.config.self_id, rng(), damaged);
            }
            sender.boot();
            continue;
        }
        std::vector<std::vector<uint8_t>>& accepted_log = (&receiver == &a) ? accepted_by_a : accepted_by_b;
        if (roll >= 95 && !accepted_log.empty()) {
            // Replay a frame this receiver accepted earlier, possibly before several resets.
            const std::vector<uint8_t>& old = accepted_log[rng() % accepted_log.size()];
            Opened replayed;
            TEST_ASSERT_TRUE_MESSAGE(receiver.link->open(old.data(), old.size(), &replayed) != Status::kOk,
                                     "replay accepted");
            ++replays_tried;
            continue;
        }
        if (roll < 6) {
            // Power loss during the next storage write, anywhere in the slot.
            sender.storage.tear_next(rng() % kSlotSize, static_cast<int>(rng() % 2));
            sender.storage.tear_lands_new = (rng() & 1u) != 0;
        }
        uint8_t frame[kMaxFrameSize];
        size_t len = 0;
        const Status s = sender.link->seal(receiver.config.self_id, MsgType::kData, payload, sizeof(payload),
                                           frame, sizeof(frame), &len);
        if (s == Status::kStorageError) {
            sender.boot();  // the node would reset or retry; either way no frame went out
            continue;
        }
        TEST_ASSERT_EQUAL(Status::kOk, s);
        ++sealed;
        TEST_ASSERT_TRUE_MESSAGE(nonces.insert(nonce_of(frame)).second, "nonce reused");
        Opened out;
        const Status r = receiver.link->open(frame, len, &out);
        // In-order delivery is accepted unless the receiver's own checkpoint write failed or
        // a receiver reset put its floor above this frame.
        // kStorageCorrupt: a power loss tore this receiver's first checkpoint for the peer, so
        // the peer is blocked after the next reset (docs/failure-modes.md).
        TEST_ASSERT_TRUE(r == Status::kOk || r == Status::kStorageError || r == Status::kReplay ||
                         r == Status::kStorageCorrupt);
        if (r == Status::kOk) {
            ++accepted;
            accepted_log.emplace_back(frame, frame + len);
        }
    }
    TEST_ASSERT_GREATER_THAN(15000u, sealed);
    TEST_ASSERT_GREATER_THAN(sealed / 2, accepted);
    TEST_ASSERT_GREATER_THAN(500u, replays_tried);
    TEST_ASSERT_GREATER_THAN(50u, damaged[0]);
    if (mode == fake::Storage::Mode::kNvs) {
        TEST_ASSERT_GREATER_THAN(20u, damaged[1]);
    }
}

static void test_no_nonce_reuse_raw_flash_model() {
    run_property(fake::Storage::Mode::kTornBytes, 20261220u);
}

static void test_no_nonce_reuse_nvs_model() { run_property(fake::Storage::Mode::kNvs, 20261221u); }

int main(int, char**) {
    UNITY_BEGIN();
    RUN_TEST(test_no_nonce_reuse_raw_flash_model);
    RUN_TEST(test_no_nonce_reuse_nvs_model);
    return UNITY_END();
}
