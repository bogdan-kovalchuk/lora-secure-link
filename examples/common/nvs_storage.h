// lsl::Storage over the ESP-IDF NVS API. The raw API is used instead of Arduino Preferences
// because Preferences::isKey() reports any read error as "no such key", and a sender that
// mistakes an error for an empty store would restart at session 1 and reuse nonces.
//
// The records live in their own NVS partition ("lsl" in partitions_lsl.csv), not in the
// default "nvs" partition: the Arduino core erases the first NVS partition at start-up when
// nvs_flash_init() reports no free pages or a new NVS version (esp32-hal-misc.c, core 2.0.17),
// which would silently restart the sender at session 1 under the same key.
#pragma once

#include <nvs.h>

#include "secure_link.h"

class NvsStorage : public lsl::Storage {
public:
    // Initialises the partition and opens the namespace read-write. Never erases: when the
    // partition cannot be initialised (full, or written by a newer NVS version) it returns
    // false and the node must not run; recovery is an erase plus new link keys
    // (docs/failure-modes.md).
    bool begin(const char* partition_label, const char* name_space);
    Result read(const char* key, uint8_t* buf, size_t len) override;
    Result write(const char* key, const uint8_t* buf, size_t len) override;

private:
    nvs_handle_t handle_ = 0;
    bool open_ = false;
};
