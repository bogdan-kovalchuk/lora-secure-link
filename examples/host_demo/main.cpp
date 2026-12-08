// Seals one sensor reading on node 2 and opens it on node 1, then shows that a replay of the
// same frame is rejected. Runs on the host with RAM storage and the public demo test keys.
#include <stdio.h>

#include "demo_base_keys.h"
#include "demo_sensor_keys.h"
#include "memory_storage.h"
#include "secure_link.h"

static void print_hex(const char* label, const uint8_t* data, size_t len) {
    printf("%s", label);
    for (size_t i = 0; i < len; ++i) {
        printf("%02x", data[i]);
    }
    printf("\n");
}

int main() {
    MemoryStorage sensor_storage;
    MemoryStorage base_storage;

    lsl::Config sensor_config;
    sensor_config.self_id = sensor_keys::kSelfId;
    sensor_config.peers = sensor_keys::kPeers;
    sensor_config.peer_count = sensor_keys::kPeerCount;
    lsl::SecureLink sensor(sensor_config, sensor_storage);

    lsl::Config base_config;
    base_config.self_id = base_keys::kSelfId;
    base_config.peers = base_keys::kPeers;
    base_config.peer_count = base_keys::kPeerCount;
    lsl::SecureLink base(base_config, base_storage);

    if (sensor.begin() != lsl::Status::kOk || base.begin() != lsl::Status::kOk) {
        printf("begin failed\n");
        return 1;
    }

    // Soil moisture 30.0 %, temperature 10.00 degC, battery 7 (example payload, docs/protocol.md).
    const uint8_t reading[6] = {0x01, 0x2C, 0x03, 0xE8, 0x00, 0x07};
    uint8_t frame[lsl::kMaxFrameSize];
    size_t frame_len = 0;
    lsl::Status status = sensor.seal(base_keys::kSelfId, lsl::MsgType::kData, reading, sizeof(reading), frame,
                                     sizeof(frame), &frame_len);
    printf("seal: %s, %u payload bytes -> %u frame bytes (overhead %u)\n", lsl::to_string(status),
           static_cast<unsigned>(sizeof(reading)), static_cast<unsigned>(frame_len),
           static_cast<unsigned>(lsl::kOverhead));
    print_hex("frame: ", frame, frame_len);

    lsl::Opened opened;
    status = base.open(frame, frame_len, &opened);
    printf("open: %s, from node %u, session %lu, counter %lu\n", lsl::to_string(status), opened.header.src,
           static_cast<unsigned long>(opened.header.session),
           static_cast<unsigned long>(opened.header.counter));
    print_hex("payload: ", opened.payload, opened.payload_len);

    status = base.open(frame, frame_len, &opened);
    printf("replay of the same frame: %s\n", lsl::to_string(status));
    return status == lsl::Status::kReplay ? 0 : 1;
}
