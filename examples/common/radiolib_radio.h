// lsl::Radio over RadioLib's SX1278 driver, interrupt-driven receive on DIO0.
#pragma once

#include <RadioLib.h>

#include "secure_link.h"

class RadioLibRadio : public lsl::Radio {
public:
    // Configures the modem from board_config.h and starts receiving. Returns RadioLib's status
    // code (RADIOLIB_ERR_NONE on success).
    int16_t begin();
    bool transmit(const uint8_t* data, size_t len) override;
    bool receive(uint8_t* buf, size_t cap, size_t* len, lsl::RxInfo* info) override;

    // Last RadioLib status code, for logging.
    int16_t last_error() const { return last_error_; }

private:
    int16_t last_error_ = RADIOLIB_ERR_NONE;
};
