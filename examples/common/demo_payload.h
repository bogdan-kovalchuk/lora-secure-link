// Payloads of the sensor/base demo. The library carries bytes; this fixed big-endian layout is
// the example application's choice (docs/protocol.md, "Demo payloads").
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

namespace demo {

// kData from a sensor node: 6 bytes.
struct Reading {
    uint16_t moisture_permille;  // 0..1000, soil moisture in 0.1 % steps
    int16_t temperature_centi;   // degrees Celsius times 100
    uint16_t sequence;           // reading number since boot, wraps at 65535
};
constexpr size_t kReadingSize = 6;

// kCommand from the base node: 1 byte, the wanted relay state (0 off, 1 on).
constexpr size_t kCommandSize = 1;

// kAck from a sensor node: 7 bytes, the session and counter of the command it answers and the
// relay state after acting on it.
struct Ack {
    uint32_t command_session;  // 24 bits used
    uint32_t command_counter;  // 24 bits used
    uint8_t relay_state;
};
constexpr size_t kAckSize = 7;

inline void put_u16(uint8_t* out, uint16_t v) {
    out[0] = static_cast<uint8_t>(v >> 8);
    out[1] = static_cast<uint8_t>(v);
}
inline uint16_t get_u16(const uint8_t* in) { return static_cast<uint16_t>((in[0] << 8) | in[1]); }
inline void put_u24(uint8_t* out, uint32_t v) {
    out[0] = static_cast<uint8_t>(v >> 16);
    out[1] = static_cast<uint8_t>(v >> 8);
    out[2] = static_cast<uint8_t>(v);
}
inline uint32_t get_u24(const uint8_t* in) {
    return (static_cast<uint32_t>(in[0]) << 16) | (static_cast<uint32_t>(in[1]) << 8) | in[2];
}

inline void encode_reading(const Reading& r, uint8_t out[kReadingSize]) {
    put_u16(&out[0], r.moisture_permille);
    put_u16(&out[2], static_cast<uint16_t>(r.temperature_centi));
    put_u16(&out[4], r.sequence);
}

// Returns false for a wrong length or a moisture value above 1000.
inline bool decode_reading(const uint8_t* in, size_t len, Reading* out) {
    if (len != kReadingSize) {
        return false;
    }
    const uint16_t moisture = get_u16(&in[0]);
    if (moisture > 1000) {
        return false;
    }
    out->moisture_permille = moisture;
    out->temperature_centi = static_cast<int16_t>(get_u16(&in[2]));
    out->sequence = get_u16(&in[4]);
    return true;
}

// Returns false for a wrong length or a state other than 0 or 1.
inline bool decode_command(const uint8_t* in, size_t len, uint8_t* relay_state) {
    if (len != kCommandSize || in[0] > 1) {
        return false;
    }
    *relay_state = in[0];
    return true;
}

inline void encode_ack(const Ack& a, uint8_t out[kAckSize]) {
    put_u24(&out[0], a.command_session);
    put_u24(&out[3], a.command_counter);
    out[6] = a.relay_state;
}

// Writes a temperature in hundredths of a degree as text with two decimals, for example "-0.50"
// for -50. Returns what snprintf returns.
inline int format_centi(int16_t centi, char* out, size_t cap) {
    const int32_t value = centi;
    const uint32_t magnitude = static_cast<uint32_t>(value < 0 ? -value : value);
    return snprintf(out, cap, "%s%u.%02u", value < 0 ? "-" : "", static_cast<unsigned>(magnitude / 100u),
                    static_cast<unsigned>(magnitude % 100u));
}

inline bool decode_ack(const uint8_t* in, size_t len, Ack* out) {
    if (len != kAckSize || in[6] > 1) {
        return false;
    }
    out->command_session = get_u24(&in[0]);
    out->command_counter = get_u24(&in[3]);
    out->relay_state = in[6];
    return true;
}

}  // namespace demo
