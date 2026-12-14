#include "radiolib_radio.h"

#include "board_config.h"

namespace {

Module g_module(board::kLoraCsPin, board::kLoraDio0Pin, board::kLoraResetPin);
SX1278 g_radio(&g_module);
volatile bool g_packet_flag = false;

void IRAM_ATTR on_dio0() { g_packet_flag = true; }

}  // namespace

int16_t RadioLibRadio::begin() {
    ConfigLoRa_t config;
    config.frequency = board::kFrequencyHz;
    config.bandwidth = board::kBandwidthHz;
    config.spreadingFactor = board::kSpreadingFactor;
    config.codingRate = board::kCodingRateDenominator;
    config.power = board::kPowerDbm;
    config.preambleLength = board::kPreambleSymbols;
    last_error_ = g_radio.begin(config);
    if (last_error_ != RADIOLIB_ERR_NONE) {
        return last_error_;
    }
    g_radio.setIrqAction(on_dio0);
    last_error_ = g_radio.startReceive();
    return last_error_;
}

bool RadioLibRadio::transmit(const uint8_t* data, size_t len) {
    last_error_ = g_radio.transmit(data, len);
    // transmit() blocks until DIO0 signals TX done, which also sets the flag: clear it and
    // go back to listening.
    g_packet_flag = false;
    const int16_t rx = g_radio.startReceive();
    if (last_error_ == RADIOLIB_ERR_NONE) {
        last_error_ = rx;
    }
    return last_error_ == RADIOLIB_ERR_NONE;
}

bool RadioLibRadio::receive(uint8_t* buf, size_t cap, size_t* len, lsl::RxInfo* info) {
    if (!g_packet_flag) {
        return false;
    }
    g_packet_flag = false;
    const size_t packet_len = g_radio.getPacketLength();
    bool ok = false;
    if (packet_len > 0 && packet_len <= cap) {
        last_error_ = g_radio.readData(buf, packet_len);
        ok = last_error_ == RADIOLIB_ERR_NONE;  // a LoRa CRC error drops the packet here
        if (ok) {
            *len = packet_len;
            info->rssi_dbm = g_radio.getRSSI();
            info->snr_db = g_radio.getSNR();
        }
    }
    g_radio.startReceive();
    return ok;
}
