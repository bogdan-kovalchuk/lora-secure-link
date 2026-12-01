// Protocol behaviour of SecureLink and LinkNode (docs/protocol.md).
#include <string.h>
#include <unity.h>

#include <new>
#include <vector>

#include "../support/fakes.h"

using namespace lsl;

namespace {

constexpr uint8_t kBase = 1;
constexpr uint8_t kSensor = 2;
constexpr uint8_t kOther = 3;
constexpr uint8_t kLinkSeed = 0x10;   // key of the base <-> sensor link
constexpr uint8_t kOtherSeed = 0x40;  // key of the base <-> other link

Config config_for(uint8_t self, const PeerKey* peers, size_t count, uint32_t step = 4) {
    Config c;
    c.self_id = self;
    c.peers = peers;
    c.peer_count = count;
    c.replay_persist_step = step;
    return c;
}

struct Pair {
    PeerKey base_peers[2] = {fake::peer_key(kSensor, kLinkSeed), fake::peer_key(kOther, kOtherSeed)};
    PeerKey sensor_peers[1] = {fake::peer_key(kBase, kLinkSeed)};
    fake::Storage base_storage;
    fake::Storage sensor_storage;
};

std::vector<uint8_t> seal(SecureLink& link, uint8_t dst, MsgType type, const uint8_t* payload, size_t len) {
    uint8_t frame[kMaxFrameSize];
    size_t frame_len = 0;
    TEST_ASSERT_EQUAL(Status::kOk, link.seal(dst, type, payload, len, frame, sizeof(frame), &frame_len));
    return std::vector<uint8_t>(frame, frame + frame_len);
}

Status open(SecureLink& link, const std::vector<uint8_t>& frame, Opened* out = nullptr) {
    Opened local;
    return link.open(frame.data(), frame.size(), out != nullptr ? out : &local);
}

const uint8_t kReading[6] = {0x01, 0x2C, 0x03, 0xE8, 0x00, 0x07};

}  // namespace

void setUp() {}
void tearDown() {}

static void test_round_trip_each_type_min_and_max_payload() {
    Pair p;
    SecureLink base(config_for(kBase, p.base_peers, 2), p.base_storage);
    SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());

    uint8_t big[kMaxPayload];
    for (size_t i = 0; i < sizeof(big); ++i) {
        big[i] = static_cast<uint8_t>(i);
    }
    const MsgType types[] = {MsgType::kData, MsgType::kCommand, MsgType::kAck};
    const size_t lengths[] = {0, 1, kMaxPayload};
    for (MsgType type : types) {
        for (size_t len : lengths) {
            std::vector<uint8_t> frame = seal(sensor, kBase, type, big, len);
            TEST_ASSERT_EQUAL_size_t(len + kOverhead, frame.size());
            Opened out;
            TEST_ASSERT_EQUAL(Status::kOk, open(base, frame, &out));
            TEST_ASSERT_EQUAL(type, out.header.type);
            TEST_ASSERT_EQUAL_UINT8(kSensor, out.header.src);
            TEST_ASSERT_EQUAL_size_t(len, out.payload_len);
            if (len > 0) {
                TEST_ASSERT_EQUAL_HEX8_ARRAY(big, out.payload, len);
            }
            // And the other direction.
            frame = seal(base, kSensor, type, big, len);
            TEST_ASSERT_EQUAL(Status::kOk, open(sensor, frame, &out));
            TEST_ASSERT_EQUAL_size_t(len, out.payload_len);
        }
    }
}

static void test_payload_too_large_and_small_buffer() {
    Pair p;
    SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
    uint8_t payload[kMaxPayload + 1] = {};
    uint8_t frame[kMaxFrameSize + 1];
    size_t len = 0;
    TEST_ASSERT_EQUAL(Status::kPayloadTooLarge, sensor.seal(kBase, MsgType::kData, payload, kMaxPayload + 1,
                                                            frame, sizeof(frame), &len));
    TEST_ASSERT_EQUAL(Status::kBufferTooSmall,
                      sensor.seal(kBase, MsgType::kData, payload, 10, frame, 10 + kOverhead - 1, &len));
    TEST_ASSERT_EQUAL(Status::kBufferTooSmall,
                      sensor.seal(kBase, MsgType::kData, payload, 10, nullptr, 100, &len));
    TEST_ASSERT_EQUAL(Status::kBadLength, sensor.seal(kBase, MsgType::kData, nullptr, 3, frame, 100, &len));
    TEST_ASSERT_EQUAL(Status::kBadType,
                      sensor.seal(kBase, static_cast<MsgType>(9), payload, 1, frame, sizeof(frame), &len));
    TEST_ASSERT_EQUAL(Status::kUnknownPeer,
                      sensor.seal(kOther, MsgType::kData, payload, 1, frame, sizeof(frame), &len));
    TEST_ASSERT_EQUAL(Status::kOwnSource,
                      sensor.seal(kSensor, MsgType::kData, payload, 1, frame, sizeof(frame), &len));
    // None of the refused calls used up a counter.
    TEST_ASSERT_EQUAL_UINT32(0, sensor.next_counter());
}

static void test_not_started() {
    Pair p;
    SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    uint8_t frame[kMaxFrameSize];
    size_t len = 0;
    TEST_ASSERT_EQUAL(Status::kNotStarted, sensor.seal(kBase, MsgType::kData, kReading, 6, frame, 255, &len));
    Opened out;
    TEST_ASSERT_EQUAL(Status::kNotStarted, sensor.open(frame, 30, &out));
    TEST_ASSERT_EQUAL_UINT32(0, sensor.session());
}

static void test_bad_config() {
    fake::Storage storage;
    PeerKey peers[kMaxPeers + 1];
    for (size_t i = 0; i < kMaxPeers + 1; ++i) {
        peers[i] = fake::peer_key(static_cast<uint8_t>(10 + i), 1);
    }
    TEST_ASSERT_EQUAL(Status::kBadConfig, SecureLink(config_for(0, peers, 1), storage).begin());
    TEST_ASSERT_EQUAL(Status::kBadConfig, SecureLink(config_for(1, peers, 0), storage).begin());
    TEST_ASSERT_EQUAL(Status::kBadConfig, SecureLink(config_for(1, nullptr, 1), storage).begin());
    TEST_ASSERT_EQUAL(Status::kBadConfig, SecureLink(config_for(1, peers, kMaxPeers + 1), storage).begin());
    TEST_ASSERT_EQUAL(Status::kBadConfig, SecureLink(config_for(10, peers, 1), storage).begin());
    TEST_ASSERT_EQUAL(Status::kBadConfig, SecureLink(config_for(1, peers, 1, 0), storage).begin());
    TEST_ASSERT_EQUAL(Status::kBadConfig,
                      SecureLink(config_for(1, peers, 1, kMaxCounter + 1), storage).begin());
    PeerKey dup[2] = {fake::peer_key(5, 1), fake::peer_key(5, 2)};
    TEST_ASSERT_EQUAL(Status::kBadConfig, SecureLink(config_for(1, dup, 2), storage).begin());
    PeerKey zero[1] = {fake::peer_key(0, 1)};
    TEST_ASSERT_EQUAL(Status::kBadConfig, SecureLink(config_for(1, zero, 1), storage).begin());
    TEST_ASSERT_EQUAL(0, storage.write_attempts);
}

// The counter limit must fit the 24-bit counter field: a larger one would let the counter wrap
// to 0 inside one session and repeat a nonce.
static void test_counter_limit_above_field_width_rejected() {
    Pair p;
    Config c = config_for(kSensor, p.sensor_peers, 1);
    c.counter_limit = kMaxCounter + 1;
    TEST_ASSERT_EQUAL(Status::kBadConfig, SecureLink(c, p.sensor_storage).begin());
    c.counter_limit = 0xFFFFFFFFu;
    TEST_ASSERT_EQUAL(Status::kBadConfig, SecureLink(c, p.sensor_storage).begin());
    TEST_ASSERT_EQUAL(0, p.sensor_storage.write_attempts);
    c.counter_limit = kMaxCounter;
    c.replay_persist_step = kMaxCounter;  // both limits inclusive
    SecureLink sensor(c, p.sensor_storage);
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
}

static void test_every_single_bit_flip_rejected() {
    Pair p;
    SecureLink base(config_for(kBase, p.base_peers, 2), p.base_storage);
    SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
    const std::vector<uint8_t> frame = seal(sensor, kBase, MsgType::kData, kReading, sizeof(kReading));
    const int writes_before = p.base_storage.write_attempts;
    for (size_t bit = 0; bit < frame.size() * 8; ++bit) {
        std::vector<uint8_t> bad = frame;
        bad[bit / 8] ^= static_cast<uint8_t>(1u << (bit % 8));
        TEST_ASSERT_NOT_EQUAL_MESSAGE(Status::kOk, open(base, bad), "flipped bit accepted");
    }
    // Rejected frames never touch the replay state or storage.
    TEST_ASSERT_EQUAL(writes_before, p.base_storage.write_attempts);
    TEST_ASSERT_EQUAL(Status::kOk, open(base, frame));
}

static void test_truncated_and_extended_frames_rejected() {
    Pair p;
    SecureLink base(config_for(kBase, p.base_peers, 2), p.base_storage);
    SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
    const std::vector<uint8_t> frame = seal(sensor, kBase, MsgType::kData, kReading, sizeof(kReading));
    std::vector<uint8_t> shorter(frame.begin(), frame.end() - 1);
    TEST_ASSERT_EQUAL(Status::kAuthFailed, open(base, shorter));
    std::vector<uint8_t> longer = frame;
    longer.push_back(0);
    TEST_ASSERT_EQUAL(Status::kAuthFailed, open(base, longer));
    std::vector<uint8_t> header_only(frame.begin(), frame.begin() + kHeaderSize);
    TEST_ASSERT_EQUAL(Status::kBadLength, open(base, header_only));
    TEST_ASSERT_EQUAL(Status::kOk, open(base, frame));
}

static void test_wrong_key_destination_version() {
    Pair p;
    PeerKey wrong[1] = {fake::peer_key(kSensor, 0x99)};
    fake::Storage wrong_storage;
    SecureLink base_wrong_key(config_for(kBase, wrong, 1), wrong_storage);
    SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    TEST_ASSERT_EQUAL(Status::kOk, base_wrong_key.begin());
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
    const std::vector<uint8_t> frame = seal(sensor, kBase, MsgType::kData, kReading, sizeof(kReading));
    TEST_ASSERT_EQUAL(Status::kAuthFailed, open(base_wrong_key, frame));

    // A third node with a link to the sensor receives a frame addressed to the base.
    PeerKey other_peers[1] = {fake::peer_key(kSensor, kLinkSeed)};
    fake::Storage other_storage;
    SecureLink other(config_for(kOther, other_peers, 1), other_storage);
    TEST_ASSERT_EQUAL(Status::kOk, other.begin());
    TEST_ASSERT_EQUAL(Status::kNotForMe, open(other, frame));

    // Rewriting the destination byte to the eavesdropper's id fails the tag.
    std::vector<uint8_t> redirected = frame;
    redirected[2] = kOther;
    TEST_ASSERT_EQUAL(Status::kAuthFailed, open(other, redirected));

    std::vector<uint8_t> versioned = frame;
    versioned[0] = static_cast<uint8_t>((2u << 4) | (versioned[0] & 0x0Fu));
    SecureLink base(config_for(kBase, p.base_peers, 2), p.base_storage);
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    TEST_ASSERT_EQUAL(Status::kBadVersion, open(base, versioned));
    TEST_ASSERT_EQUAL(Status::kOk, open(base, frame));
}

static void test_unknown_peer_rejected() {
    Pair p;
    PeerKey stranger_peers[1] = {fake::peer_key(kBase, kLinkSeed)};
    fake::Storage stranger_storage;
    SecureLink stranger(config_for(9, stranger_peers, 1), stranger_storage);
    SecureLink base(config_for(kBase, p.base_peers, 2), p.base_storage);
    TEST_ASSERT_EQUAL(Status::kOk, stranger.begin());
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    const std::vector<uint8_t> frame = seal(stranger, kBase, MsgType::kData, kReading, 6);
    TEST_ASSERT_EQUAL(Status::kUnknownPeer, open(base, frame));
}

// Both ends of a link share one key; a frame reflected back to its sender must not be
// accepted as if the peer had sent it.
static void test_reflected_frame_rejected_as_own_source() {
    Pair p;
    SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    SecureLink base(config_for(kBase, p.base_peers, 2), p.base_storage);
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    const std::vector<uint8_t> to_base = seal(sensor, kBase, MsgType::kData, kReading, 6);
    // Played back to its own sender unchanged: the destination is the base.
    TEST_ASSERT_EQUAL(Status::kNotForMe, open(sensor, to_base));
    // With source and destination swapped, the sensor sees its own id as source. Without this
    // check only the tag would stop it, and the nonce field would then be the sensor's own.
    std::vector<uint8_t> swapped = to_base;
    swapped[1] = kBase;
    swapped[2] = kSensor;
    TEST_ASSERT_EQUAL(Status::kAuthFailed, open(sensor, swapped));
    std::vector<uint8_t> own = to_base;
    own[1] = kBase;
    TEST_ASSERT_EQUAL(Status::kOwnSource, open(base, own));
}

static void test_replay_of_last_frame_and_older_frames() {
    Pair p;
    SecureLink base(config_for(kBase, p.base_peers, 2), p.base_storage);
    SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
    const std::vector<uint8_t> f0 = seal(sensor, kBase, MsgType::kData, kReading, 6);
    const std::vector<uint8_t> f1 = seal(sensor, kBase, MsgType::kData, kReading, 6);
    const std::vector<uint8_t> f2 = seal(sensor, kBase, MsgType::kData, kReading, 6);
    TEST_ASSERT_EQUAL(Status::kOk, open(base, f0));
    // f1 is lost on the air; f2 still arrives.
    TEST_ASSERT_EQUAL(Status::kOk, open(base, f2));
    TEST_ASSERT_EQUAL(Status::kReplay, open(base, f2));
    TEST_ASSERT_EQUAL(Status::kReplay, open(base, f1));  // late and out of order: rejected
    TEST_ASSERT_EQUAL(Status::kReplay, open(base, f0));
}

static void test_replay_from_earlier_session_after_sender_reset() {
    Pair p;
    SecureLink base(config_for(kBase, p.base_peers, 2), p.base_storage);
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    std::vector<uint8_t> old_frame;
    {
        SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
        TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
        TEST_ASSERT_EQUAL_UINT32(1, sensor.session());
        old_frame = seal(sensor, kBase, MsgType::kData, kReading, 6);
        for (int i = 0; i < 10; ++i) {
            TEST_ASSERT_EQUAL(Status::kOk, open(base, seal(sensor, kBase, MsgType::kData, kReading, 6)));
        }
    }
    // Sender reset: new object on the same storage starts a higher session at counter 0.
    SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
    TEST_ASSERT_EQUAL_UINT32(2, sensor.session());
    Opened out;
    TEST_ASSERT_EQUAL(Status::kOk, open(base, seal(sensor, kBase, MsgType::kData, kReading, 6), &out));
    TEST_ASSERT_EQUAL_UINT32(2, out.header.session);
    TEST_ASSERT_EQUAL_UINT32(0, out.header.counter);
    TEST_ASSERT_EQUAL(Status::kReplay, open(base, old_frame));
}

static void test_receiver_reset_opens_no_replay_window() {
    Pair p;
    SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
    std::vector<std::vector<uint8_t>> frames;
    for (int i = 0; i < 12; ++i) {
        frames.push_back(seal(sensor, kBase, MsgType::kData, kReading, 6));
    }
    {
        SecureLink base(config_for(kBase, p.base_peers, 2, 4), p.base_storage);
        TEST_ASSERT_EQUAL(Status::kOk, base.begin());
        TEST_ASSERT_EQUAL(Status::kOk, open(base, frames[0]));  // checkpoint (1, 4)
        TEST_ASSERT_EQUAL(Status::kOk, open(base, frames[1]));
        TEST_ASSERT_EQUAL(Status::kOk, open(base, frames[2]));
    }
    SecureLink base(config_for(kBase, p.base_peers, 2, 4), p.base_storage);
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    // Every frame accepted before the reset is still rejected.
    for (int i = 0; i <= 2; ++i) {
        TEST_ASSERT_EQUAL(Status::kReplay, open(base, frames[i]));
    }
    // The price: fresh frames up to the checkpoint are lost too (counters 3 and 4).
    TEST_ASSERT_EQUAL(Status::kReplay, open(base, frames[3]));
    TEST_ASSERT_EQUAL(Status::kReplay, open(base, frames[4]));
    TEST_ASSERT_EQUAL(Status::kOk, open(base, frames[5]));
}

static void test_checkpoint_write_rate() {
    Pair p;
    SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    SecureLink base(config_for(kBase, p.base_peers, 2, 16), p.base_storage);
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    const int before = p.base_storage.writes;
    for (int i = 0; i < 160; ++i) {
        TEST_ASSERT_EQUAL(Status::kOk, open(base, seal(sensor, kBase, MsgType::kData, kReading, 6)));
    }
    // Counters 0..159 with step 16: checkpoints at 0, 17, 34, ..., 153 = 10 checkpoints, each
    // written to both slots.
    TEST_ASSERT_EQUAL(20, p.base_storage.writes - before);
}

static void test_receiver_storage_failure_rejects_and_keeps_state() {
    Pair p;
    SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    SecureLink base(config_for(kBase, p.base_peers, 2, 4), p.base_storage);
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    const std::vector<uint8_t> f0 = seal(sensor, kBase, MsgType::kData, kReading, 6);
    p.base_storage.fail_writes = true;
    Opened out;
    out.payload_len = 77;
    TEST_ASSERT_EQUAL(Status::kStorageError, open(base, f0, &out));
    TEST_ASSERT_EQUAL_size_t(77, out.payload_len);  // nothing released
    p.base_storage.fail_writes = false;
    TEST_ASSERT_EQUAL(Status::kOk, open(base, f0));  // not marked as seen
}

// Plaintext is released only after every check has passed: on an authentication failure, a
// replay and a checkpoint write failure the caller's buffer is left exactly as it was.
static void test_rejected_frames_leave_output_untouched() {
    Pair p;
    SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    SecureLink base(config_for(kBase, p.base_peers, 2, 4), p.base_storage);
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    const std::vector<uint8_t> f0 = seal(sensor, kBase, MsgType::kData, kReading, 6);
    const std::vector<uint8_t> f1 = seal(sensor, kBase, MsgType::kData, kReading, 6);
    Opened pattern;
    memset(&pattern, 0xA5, sizeof(pattern));
    Opened out;

    std::vector<uint8_t> forged = f0;
    forged.back() ^= 0x01;
    memcpy(&out, &pattern, sizeof(out));
    TEST_ASSERT_EQUAL(Status::kAuthFailed, open(base, forged, &out));
    TEST_ASSERT_EQUAL_MEMORY(&pattern, &out, sizeof(out));

    p.base_storage.fail_writes = true;
    memcpy(&out, &pattern, sizeof(out));
    TEST_ASSERT_EQUAL(Status::kStorageError, open(base, f0, &out));
    TEST_ASSERT_EQUAL_MEMORY(&pattern, &out, sizeof(out));
    p.base_storage.fail_writes = false;

    TEST_ASSERT_EQUAL(Status::kOk, open(base, f1));
    memcpy(&out, &pattern, sizeof(out));
    TEST_ASSERT_EQUAL(Status::kReplay, open(base, f0, &out));
    TEST_ASSERT_EQUAL_MEMORY(&pattern, &out, sizeof(out));
    memcpy(&out, &pattern, sizeof(out));
    TEST_ASSERT_EQUAL(Status::kReplay, open(base, f1, &out));
    TEST_ASSERT_EQUAL_MEMORY(&pattern, &out, sizeof(out));
}

// The destructor wipes the copied link keys. The object lives in a buffer owned by the test, so
// its bytes can be read after destruction without touching freed memory.
static void test_destructor_wipes_link_keys() {
    Pair p;
    alignas(SecureLink) unsigned char buffer[sizeof(SecureLink)];
    SecureLink* link = new (buffer) SecureLink(config_for(kBase, p.base_peers, 2), p.base_storage);
    TEST_ASSERT_EQUAL(Status::kOk, link->begin());
    const auto contains = [&](const uint8_t* key) {
        for (size_t i = 0; i + kKeySize <= sizeof(buffer); ++i) {
            if (memcmp(buffer + i, key, kKeySize) == 0) {
                return true;
            }
        }
        return false;
    };
    TEST_ASSERT_TRUE(contains(p.base_peers[0].key));
    TEST_ASSERT_TRUE(contains(p.base_peers[1].key));
    link->~SecureLink();
    TEST_ASSERT_FALSE(contains(p.base_peers[0].key));
    TEST_ASSERT_FALSE(contains(p.base_peers[1].key));
}

static void test_counter_exhaustion_starts_new_session() {
    Pair p;
    Config c = config_for(kSensor, p.sensor_peers, 1);
    c.counter_limit = 3;
    SecureLink sensor(c, p.sensor_storage);
    SecureLink base(config_for(kBase, p.base_peers, 2), p.base_storage);
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    Opened out;
    for (uint32_t i = 0; i < 4; ++i) {
        TEST_ASSERT_EQUAL(Status::kOk, open(base, seal(sensor, kBase, MsgType::kData, kReading, 6), &out));
        TEST_ASSERT_EQUAL_UINT32(1, out.header.session);
        TEST_ASSERT_EQUAL_UINT32(i, out.header.counter);
    }
    TEST_ASSERT_EQUAL(Status::kOk, open(base, seal(sensor, kBase, MsgType::kData, kReading, 6), &out));
    TEST_ASSERT_EQUAL_UINT32(2, out.header.session);
    TEST_ASSERT_EQUAL_UINT32(0, out.header.counter);
}

static void test_counter_exhaustion_with_storage_failure_refuses() {
    Pair p;
    Config c = config_for(kSensor, p.sensor_peers, 1);
    c.counter_limit = 0;
    SecureLink sensor(c, p.sensor_storage);
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
    seal(sensor, kBase, MsgType::kData, kReading, 6);
    p.sensor_storage.fail_writes = true;
    uint8_t frame[kMaxFrameSize];
    size_t len = 0;
    TEST_ASSERT_EQUAL(Status::kStorageError,
                      sensor.seal(kBase, MsgType::kData, kReading, 6, frame, sizeof(frame), &len));
    TEST_ASSERT_EQUAL(Status::kStorageError,
                      sensor.seal(kBase, MsgType::kData, kReading, 6, frame, sizeof(frame), &len));
    p.sensor_storage.fail_writes = false;
    TEST_ASSERT_EQUAL(Status::kOk,
                      sensor.seal(kBase, MsgType::kData, kReading, 6, frame, sizeof(frame), &len));
    TEST_ASSERT_EQUAL_UINT32(2, sensor.session());
}

static void test_session_exhaustion() {
    Pair p;
    {
        RecordStore tx(p.sensor_storage, "lsl_tx_a", "lsl_tx_b");
        Record r;
        bool found;
        TEST_ASSERT_EQUAL(Status::kOk, tx.load(&r, &found));
        TEST_ASSERT_EQUAL(Status::kOk, tx.save(Record{kMaxSession - 1, 0}));
    }
    Config c = config_for(kSensor, p.sensor_peers, 1);
    c.counter_limit = 1;
    {
        SecureLink sensor(c, p.sensor_storage);
        TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
        TEST_ASSERT_EQUAL_UINT32(kMaxSession, sensor.session());
        seal(sensor, kBase, MsgType::kData, kReading, 6);
        seal(sensor, kBase, MsgType::kData, kReading, 6);
        uint8_t frame[kMaxFrameSize];
        size_t len = 0;
        TEST_ASSERT_EQUAL(Status::kSessionExhausted,
                          sensor.seal(kBase, MsgType::kData, kReading, 6, frame, sizeof(frame), &len));
    }
    // After a reset the link stays exhausted for sending but still receives.
    SecureLink sensor(c, p.sensor_storage);
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
    uint8_t frame[kMaxFrameSize];
    size_t len = 0;
    TEST_ASSERT_EQUAL(Status::kSessionExhausted,
                      sensor.seal(kBase, MsgType::kData, kReading, 6, frame, sizeof(frame), &len));
    SecureLink base(config_for(kBase, p.base_peers, 2), p.base_storage);
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    TEST_ASSERT_EQUAL(Status::kOk, open(sensor, seal(base, kSensor, MsgType::kCommand, kReading, 1)));
}

// Power loss while the sender reserves its session, at every byte of the slot write.
static void test_interrupted_session_write_never_reuses_nonce() {
    for (size_t landed = 0; landed < kSlotSize; ++landed) {
        Pair p;
        std::vector<std::vector<uint8_t>> sent;
        {
            SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
            TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());  // session 1
            sent.push_back(seal(sensor, kBase, MsgType::kData, kReading, 6));
        }
        {
            SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
            TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());  // session 2
            sent.push_back(seal(sensor, kBase, MsgType::kData, kReading, 6));
        }
        {
            // Third boot: the reservation of session 3 tears; nothing may be sent.
            p.sensor_storage.tear_next(landed);
            SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
            TEST_ASSERT_EQUAL(Status::kStorageError, sensor.begin());
            uint8_t frame[kMaxFrameSize];
            size_t len = 0;
            TEST_ASSERT_EQUAL(Status::kNotStarted,
                              sensor.seal(kBase, MsgType::kData, kReading, 6, frame, sizeof(frame), &len));
        }
        SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
        TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
        // Session 3 while the torn slot still holds a valid record (no byte that differs has
        // landed yet); once it is invalid, one session is skipped as a precaution, so 4.
        const uint32_t session = sensor.session();
        TEST_ASSERT_TRUE(session == 3u || session == 4u);
        TEST_ASSERT_EQUAL_UINT32(landed >= kSlotSize - 4 ? 4u : session, session);
        sent.push_back(seal(sensor, kBase, MsgType::kData, kReading, 6));
        // Session and counter bytes (offsets 3..8) of all frames differ: no nonce reuse.
        for (size_t i = 0; i < sent.size(); ++i) {
            for (size_t j = i + 1; j < sent.size(); ++j) {
                TEST_ASSERT_NOT_EQUAL(0, memcmp(&sent[i][3], &sent[j][3], 6));
            }
        }
    }
}

static void test_corrupt_sender_storage_refuses_to_start() {
    Pair p;
    p.sensor_storage.values["lsl_tx_a"] = std::vector<uint8_t>(kSlotSize, 0x5A);
    SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    TEST_ASSERT_EQUAL(Status::kStorageCorrupt, sensor.begin());
    Pair q;
    q.base_storage.values["lsl_rx_02_a"] = std::vector<uint8_t>(kSlotSize, 0x5A);
    SecureLink base(config_for(kBase, q.base_peers, 2), q.base_storage);
    // A corrupt receiver record blocks that peer only; the node still starts.
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    TEST_ASSERT_TRUE(base.peer_blocked(kSensor));
    SecureLink sensor_q(config_for(kSensor, q.sensor_peers, 1), q.sensor_storage);
    TEST_ASSERT_EQUAL(Status::kOk, sensor_q.begin());
    std::vector<uint8_t> f = seal(sensor_q, kBase, MsgType::kData, kReading, 6);
    Opened out;
    TEST_ASSERT_EQUAL(Status::kStorageCorrupt, open(base, f, &out));
}

static void test_tx_storage_read_error_refuses_to_start() {
    Pair p;
    SecureLink seeded(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    TEST_ASSERT_EQUAL(Status::kOk, seeded.begin());
    p.sensor_storage.fail_reads = true;
    SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    TEST_ASSERT_EQUAL(Status::kStorageError, sensor.begin());
}

// Format is checked before the tag, the tag before replay state.
static void test_validation_order() {
    Pair p;
    SecureLink base(config_for(kBase, p.base_peers, 2), p.base_storage);
    SecureLink sensor(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    TEST_ASSERT_EQUAL(Status::kOk, base.begin());
    TEST_ASSERT_EQUAL(Status::kOk, sensor.begin());
    const std::vector<uint8_t> frame = seal(sensor, kBase, MsgType::kData, kReading, 6);
    TEST_ASSERT_EQUAL(Status::kOk, open(base, frame));

    // Replayed and with a broken tag: the tag check reports first.
    std::vector<uint8_t> replay_bad_tag = frame;
    replay_bad_tag.back() ^= 1;
    TEST_ASSERT_EQUAL(Status::kAuthFailed, open(base, replay_bad_tag));
    // Bad version and broken tag: the format check reports first.
    std::vector<uint8_t> bad_both = replay_bad_tag;
    bad_both[0] = static_cast<uint8_t>((3u << 4) | 1u);
    TEST_ASSERT_EQUAL(Status::kBadVersion, open(base, bad_both));

    // A forged frame with a high counter but a bad tag does not move the replay state:
    // the next genuine frame is still accepted.
    std::vector<uint8_t> forged = seal(sensor, kBase, MsgType::kData, kReading, 6);
    const std::vector<uint8_t> genuine = forged;
    forged[6] = 0x7F;  // counter byte
    TEST_ASSERT_EQUAL(Status::kAuthFailed, open(base, forged));
    TEST_ASSERT_EQUAL(Status::kOk, open(base, genuine));
}

static void test_link_node_over_fake_radio() {
    Pair p;
    fake::Air air;
    fake::Radio base_radio(air);
    fake::Radio sensor_radio(air);
    SecureLink base_link(config_for(kBase, p.base_peers, 2), p.base_storage);
    SecureLink sensor_link(config_for(kSensor, p.sensor_peers, 1), p.sensor_storage);
    TEST_ASSERT_EQUAL(Status::kOk, base_link.begin());
    TEST_ASSERT_EQUAL(Status::kOk, sensor_link.begin());
    LinkNode base(base_link, base_radio);
    LinkNode sensor(sensor_link, sensor_radio);

    Opened out;
    RxInfo info;
    TEST_ASSERT_EQUAL(Status::kNoFrame, base.poll(&out, &info));
    TEST_ASSERT_EQUAL(Status::kOk, sensor.send(kBase, MsgType::kData, kReading, 6));
    TEST_ASSERT_EQUAL(Status::kOk, base.poll(&out, &info));
    TEST_ASSERT_EQUAL_FLOAT(-42.0f, info.rssi_dbm);
    const uint8_t relay_on[1] = {1};
    TEST_ASSERT_EQUAL(Status::kOk, base.send(kSensor, MsgType::kCommand, relay_on, 1));
    TEST_ASSERT_EQUAL(Status::kOk, sensor.poll(&out, &info));
    TEST_ASSERT_EQUAL(MsgType::kCommand, out.header.type);
    TEST_ASSERT_EQUAL(Status::kOk, sensor.send(kBase, MsgType::kAck, nullptr, 0));
    TEST_ASSERT_EQUAL(Status::kOk, base.poll(&out, &info));
    TEST_ASSERT_EQUAL(MsgType::kAck, out.header.type);

    // A third radio records the air and replays the first frame later.
    base_radio.inject(air.log[0]);
    TEST_ASSERT_EQUAL(Status::kReplay, base.poll(&out, &info));

    sensor_radio.fail_transmit = true;
    const uint32_t counter = sensor_link.next_counter();
    TEST_ASSERT_EQUAL(Status::kRadioError, sensor.send(kBase, MsgType::kData, kReading, 6));
    TEST_ASSERT_EQUAL_UINT32(counter + 1, sensor_link.next_counter());
    TEST_ASSERT_EQUAL(Status::kUnknownPeer, sensor.send(kOther, MsgType::kData, kReading, 6));
}

int main(int, char**) {
    UNITY_BEGIN();
    RUN_TEST(test_round_trip_each_type_min_and_max_payload);
    RUN_TEST(test_payload_too_large_and_small_buffer);
    RUN_TEST(test_not_started);
    RUN_TEST(test_bad_config);
    RUN_TEST(test_counter_limit_above_field_width_rejected);
    RUN_TEST(test_every_single_bit_flip_rejected);
    RUN_TEST(test_truncated_and_extended_frames_rejected);
    RUN_TEST(test_wrong_key_destination_version);
    RUN_TEST(test_unknown_peer_rejected);
    RUN_TEST(test_reflected_frame_rejected_as_own_source);
    RUN_TEST(test_replay_of_last_frame_and_older_frames);
    RUN_TEST(test_replay_from_earlier_session_after_sender_reset);
    RUN_TEST(test_receiver_reset_opens_no_replay_window);
    RUN_TEST(test_checkpoint_write_rate);
    RUN_TEST(test_rejected_frames_leave_output_untouched);
    RUN_TEST(test_destructor_wipes_link_keys);
    RUN_TEST(test_receiver_storage_failure_rejects_and_keeps_state);
    RUN_TEST(test_counter_exhaustion_starts_new_session);
    RUN_TEST(test_counter_exhaustion_with_storage_failure_refuses);
    RUN_TEST(test_session_exhaustion);
    RUN_TEST(test_interrupted_session_write_never_reuses_nonce);
    RUN_TEST(test_corrupt_sender_storage_refuses_to_start);
    RUN_TEST(test_tx_storage_read_error_refuses_to_start);
    RUN_TEST(test_validation_order);
    RUN_TEST(test_link_node_over_fake_radio);
    return UNITY_END();
}
