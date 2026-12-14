// Sensor node (id 2): sends a reading to the base every kReadingPeriodMs, acts on relay
// commands from the base and answers each with an acknowledgement. Readings are synthetic.
//
// Serial commands at 115200 baud, for the bench session (docs/hardware-acceptance.md):
//   R  retransmit the last sent frame unchanged (acts as a replaying attacker)
#include <Arduino.h>

#include "board_config.h"
#include "demo_payload.h"
#include "link_keys.h"
#include "nvs_storage.h"
#include "radiolib_radio.h"
#include "secure_link.h"

namespace {

constexpr uint32_t kReadingPeriodMs = 10000;

NvsStorage g_storage;
RadioLibRadio g_radio;
lsl::SecureLink* g_link = nullptr;
lsl::LinkNode* g_node = nullptr;
uint16_t g_sequence = 0;
uint32_t g_last_reading_ms = 0;
uint8_t g_relay = 0;
uint8_t g_last_frame[lsl::kMaxFrameSize];
size_t g_last_frame_len = 0;

[[noreturn]] void halt(const char* what, int code) {
    Serial.printf("FATAL %s (%d)\n", what, code);
    while (true) {
        delay(1000);
    }
}

// Seals into g_last_frame so the bench replay command can send it again.
lsl::Status seal_and_send(lsl::MsgType type, const uint8_t* payload, size_t len) {
    const lsl::Status status = g_link->seal(board::kBaseId, type, payload, len, g_last_frame,
                                            sizeof(g_last_frame), &g_last_frame_len);
    if (status != lsl::Status::kOk) {
        return status;
    }
    return g_radio.transmit(g_last_frame, g_last_frame_len) ? lsl::Status::kOk : lsl::Status::kRadioError;
}

void send_reading() {
    // Synthetic values: a slow ramp, so the base log shows them changing.
    demo::Reading reading = {static_cast<uint16_t>(300 + g_sequence % 100),
                             static_cast<int16_t>(1000 + (g_sequence % 50) * 10), g_sequence};
    uint8_t payload[demo::kReadingSize];
    demo::encode_reading(reading, payload);
    const uint32_t counter = g_link->next_counter();
    const lsl::Status status = seal_and_send(lsl::MsgType::kData, payload, sizeof(payload));
    Serial.printf("TX data seq=%u session=%lu counter=%lu len=%u status=%s\n", g_sequence,
                  static_cast<unsigned long>(g_link->session()), static_cast<unsigned long>(counter),
                  static_cast<unsigned>(g_last_frame_len), lsl::to_string(status));
    ++g_sequence;
}

void handle_frame(const lsl::Opened& msg, const lsl::RxInfo& info) {
    uint8_t state = 0;
    if (msg.header.type != lsl::MsgType::kCommand ||
        !demo::decode_command(msg.payload, msg.payload_len, &state)) {
        Serial.printf("RX ignored type=%u len=%u\n", static_cast<unsigned>(msg.header.type),
                      static_cast<unsigned>(msg.payload_len));
        return;
    }
    g_relay = state;
    digitalWrite(board::kRelayPin, g_relay ? HIGH : LOW);
    Serial.printf("RX command relay=%u session=%lu counter=%lu rssi=%.1f snr=%.1f\n", g_relay,
                  static_cast<unsigned long>(msg.header.session),
                  static_cast<unsigned long>(msg.header.counter), info.rssi_dbm, info.snr_db);
    const demo::Ack ack = {msg.header.session, msg.header.counter, g_relay};
    uint8_t payload[demo::kAckSize];
    demo::encode_ack(ack, payload);
    Serial.printf("TX ack status=%s\n",
                  lsl::to_string(seal_and_send(lsl::MsgType::kAck, payload, sizeof(payload))));
}

}  // namespace

void setup() {
    Serial.begin(115200);
    pinMode(board::kRelayPin, OUTPUT);
    digitalWrite(board::kRelayPin, LOW);
    if (!g_storage.begin(board::kStoragePartition, "lsl_sensor")) {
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
    Serial.printf("BOOT sensor id=%u session=%lu\n", link_keys::kSelfId,
                  static_cast<unsigned long>(link.session()));
}

void loop() {
    lsl::Opened msg;
    lsl::RxInfo info = {0.0f, 0.0f};
    const lsl::Status status = g_node->poll(&msg, &info);
    if (status == lsl::Status::kOk) {
        handle_frame(msg, info);
    } else if (status != lsl::Status::kNoFrame) {
        Serial.printf("RX rejected %s rssi=%.1f snr=%.1f\n", lsl::to_string(status), info.rssi_dbm,
                      info.snr_db);
    }
    if (millis() - g_last_reading_ms >= kReadingPeriodMs) {
        g_last_reading_ms = millis();
        send_reading();
    }
    if (Serial.available() > 0 && Serial.read() == 'R' && g_last_frame_len > 0) {
        Serial.printf("TX replay of last frame (%u bytes) radio=%d\n",
                      static_cast<unsigned>(g_last_frame_len),
                      g_radio.transmit(g_last_frame, g_last_frame_len) ? 1 : 0);
    }
}
