// Wiring and modem settings shared by both example nodes. Both nodes must use the same modem
// settings. Frequency, output power and duty cycle are the operator's responsibility (README).
#pragma once

#include <stdint.h>

namespace board {

// ESP32 DevKit V1 to Ra-02 (SX1278), wired as in the README table "Hardware and wiring".
constexpr uint32_t kLoraCsPin = 5;
constexpr uint32_t kLoraResetPin = 14;
constexpr uint32_t kLoraDio0Pin = 2;
// Active-high load (LED with series resistor, or a relay driver that is off while the pin is low).
// The sensor node drives the pin low at start-up, which would switch on an active-low relay module.
constexpr uint8_t kRelayPin = 4;

// 433 MHz matches the Ra-02 (SX1278) modules of the bench set-up. Whether this frequency,
// the power and the duty cycle are allowed is the operator's responsibility (README).
constexpr uint32_t kFrequencyHz = 433000000UL;
constexpr uint32_t kBandwidthHz = 125000UL;
constexpr uint8_t kSpreadingFactor = 9;
constexpr uint8_t kCodingRateDenominator = 5;  // coding rate 4/5
constexpr uint16_t kPreambleSymbols = 8;
constexpr int8_t kPowerDbm = 10;

// NVS partition holding the link records (partitions_lsl.csv).
constexpr const char* kStoragePartition = "lsl";

// Node ids, matching the example key headers.
constexpr uint8_t kBaseId = 1;
constexpr uint8_t kSensorId = 2;

}  // namespace board
