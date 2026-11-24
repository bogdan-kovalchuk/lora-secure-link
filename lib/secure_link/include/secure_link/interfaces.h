// Platform seams. The library calls nothing else outside itself: no clock, no random source,
// no radio or flash driver. Examples provide ESP32 adapters; tests provide fakes.
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace lsl {

// Persistent key-value storage, for example ESP32 NVS. Keys are at most 15 characters
// (NVS key-name limit).
class Storage {
public:
    enum class Result : uint8_t { kOk, kNotFound, kCorrupt, kError };
    virtual ~Storage() = default;
    // Reads exactly len bytes stored under key. kNotFound: no value is stored, because the key
    // was never written or because the medium lost or erased the value (ESP-IDF NVS erases an
    // entry whose own CRC fails and then reports it as not found); the two-slot records survive
    // the loss of one slot. kCorrupt: a value exists but has a different size (for example a
    // torn first write on a raw flash).
    // kError: the read itself failed, so nothing is known about the value. The library then
    // uses the other slot of the record if that one is valid, and otherwise refuses to start
    // (docs/failure-modes.md). The example NVS adapter also returns kError for a blob whose
    // data entry was lost while its index entry survived.
    virtual Result read(const char* key, uint8_t* buf, size_t len) = 0;
    // Writes len bytes under key and commits them. kOk means the value survives a reset.
    // After a failure or a power loss during the call, the stored value may be the old value,
    // the new value, no value or a torn mixture: the library does not rely on atomic writes.
    virtual Result write(const char* key, const uint8_t* buf, size_t len) = 0;
};

struct RxInfo {
    float rssi_dbm;
    float snr_db;
};

// One half-duplex packet radio, for example an SX1278 driven by RadioLib.
class Radio {
public:
    virtual ~Radio() = default;
    // Sends one packet; returns false when the driver reports an error.
    virtual bool transmit(const uint8_t* data, size_t len) = 0;
    // Non-blocking. Returns true and fills buf, *len and *info when a packet is waiting.
    // Packets longer than cap are dropped by the adapter and reported as not received.
    virtual bool receive(uint8_t* buf, size_t cap, size_t* len, RxInfo* info) = 0;
};

}  // namespace lsl
