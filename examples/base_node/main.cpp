// Base node (id 1): receives readings from its sensor nodes, logs each frame with RSSI and SNR,
// and after every kCommandEvery readings from a sensor sends it a relay command, toggling the
// state, then logs the acknowledgement. Rejected frames are logged with the reason.
//
// Serial commands at 115200 baud, for the bench session (docs/hardware-acceptance.md):
//   P  pass the last received raw frame through open() again (local replay check)
#include <Arduino.h>
#include <string.h>

#include "board_config.h"
#include "demo_payload.h"
#include "link_keys.h"
#include "nvs_storage.h"
#include "radiolib_radio.h"
#include "secure_link.h"

namespace {

constexpr uint16_t kCommandEvery = 3;

NvsStorage g_storage;
RadioLibRadio g_radio;
lsl::SecureLink* g_link = nullptr;
lsl::LinkNode* g_node = nullptr;
uint8_t g_relay[256] = {};  // last commanded relay state per sensor id
uint8_t g_raw[lsl::kMaxFrameSize];
size_t g_raw_len = 0;

[[noreturn]] void halt(const char* what, int code) {
    Serial.printf("FATAL %s (%d)\n", what, code);
    while (true) {
        delay(1000);
    }
}

void log_header(const char* what, const lsl::Opened& msg, const lsl::RxInfo& info) {
    Serial.printf("RX %s from=%u session=%lu counter=%lu rssi=%.1f snr=%.1f", what, msg.header.src,
                  static_cast<unsigned long>(msg.header.session),
                  static_cast<unsigned long>(msg.header.counter), info.rssi_dbm, info.snr_db);
}

void handle_frame(const lsl::Opened& msg, const lsl::RxInfo& info) {
    if (msg.header.type == lsl::MsgType::kData) {
        demo::Reading reading;
        if (!demo::decode_reading(msg.payload, msg.payload_len, &reading)) {
            log_header("data (bad payload)", msg, info);
            Serial.println();
            return;
        }
        log_header("data", msg, info);
        char temperature[12];
        demo::format_centi(reading.temperature_centi, temperature, sizeof(temperature));
        Serial.printf(" seq=%u moisture=%u.%u%% temp=%sC\n", reading.sequence, reading.moisture_permille / 10,
                      reading.moisture_permille % 10, temperature);
        if (reading.sequence % kCommandEvery == kCommandEvery - 1) {
            const uint8_t state = g_relay[msg.header.src] ? 0 : 1;
            const lsl::Status status = g_node->send(msg.header.src, lsl::MsgType::kCommand, &state, 1);
            if (status == lsl::Status::kOk) {
                g_relay[msg.header.src] = state;
            }
            Serial.printf("TX command to=%u relay=%u status=%s\n", msg.header.src, state,
                          lsl::to_string(status));
        }
        return;
    }
    if (msg.header.type == lsl::MsgType::kAck) {
        demo::Ack ack;
        if (demo::decode_ack(msg.payload, msg.payload_len, &ack)) {
            log_header("ack", msg, info);
            Serial.printf(" for session=%lu counter=%lu relay=%u\n",
                          static_cast<unsigned long>(ack.command_session),
                          static_cast<unsigned long>(ack.command_counter), ack.relay_state);
            return;
        }
    }
    log_header("ignored", msg, info);
    Serial.println();
}

// Receives through the radio directly so the raw frame is kept for the replay command.
void poll_radio() {
    lsl::RxInfo info = {0.0f, 0.0f};
    size_t len = 0;
    uint8_t buf[lsl::kMaxFrameSize];
    if (!g_radio.receive(buf, sizeof(buf), &len, &info)) {
        return;
    }
    memcpy(g_raw, buf, len);
    g_raw_len = len;
    lsl::Opened msg;
    const lsl::Status status = g_link->open(buf, len, &msg);
    if (status == lsl::Status::kOk) {
        handle_frame(msg, info);
    } else {
        Serial.printf("RX rejected %s len=%u rssi=%.1f snr=%.1f\n", lsl::to_string(status),
                      static_cast<unsigned>(len), info.rssi_dbm, info.snr_db);
    }
}

}  // namespace

void setup() {
    Serial.begin(115200);
    if (!g_storage.begin(board::kStoragePartition, "lsl_base")) {
        halt("nvs", 0);
    }
    const int16_t radio_status = g_radio.begin();
    if (radio_status != RADIOLIB_ERR_NONE) {
        halt("radio begin", radio_status);
    }
    static lsl::Config config;
    config.self_id = link_keys::kSelfId;
    config.peers = link_keys::kPeers;
    config.peer_count = link_keys::kPeerCount;
    static lsl::SecureLink link(config, g_storage);
    const lsl::Status status = link.begin();
    if (status != lsl::Status::kOk) {
        halt(lsl::to_string(status), 0);
    }
    static lsl::LinkNode node(link, g_radio);
    g_link = &link;
    g_node = &node;
    Serial.printf("BOOT base id=%u peers=%u\n", link_keys::kSelfId,
                  static_cast<unsigned>(link_keys::kPeerCount));
}

void loop() {
    poll_radio();
    if (Serial.available() > 0 && Serial.read() == 'P' && g_raw_len > 0) {
        lsl::Opened msg;
        Serial.printf("LOCAL replay of last raw frame: %s\n",
                      lsl::to_string(g_link->open(g_raw, g_raw_len, &msg)));
    }
}
