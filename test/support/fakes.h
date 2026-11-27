// Host fakes for the injected interfaces.
#pragma once

#include <stdint.h>
#include <string.h>

#include <algorithm>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "secure_link.h"

namespace fake {

// In-memory storage that simulates power loss and decay in one of two ways.
//
// Mode::kTornBytes, a raw flash without its own integrity check: a power loss in the middle of
// a write lands the first tear_after bytes of the new value and keeps the rest of the old value
// (with no old value, a value of only tear_after bytes is left, which reads as kCorrupt), and
// decay() flips one bit, which the record CRC detects.
//
// Mode::kNvs, ESP-IDF NVS as documented for v4.4: a write interrupted by a power loss leaves
// either the old value (or no key, for a new key) or the whole new value, never a mixture
// (tear_lands_new picks which). A blob is an index entry plus data entries, each with its own
// CRC; NVS erases an entry whose CRC fails. decay(key) models a lost index entry: the key reads
// as not found. decay_data(key) models a lost data entry while the index survives: the size
// query still succeeds and the data read fails, which the example adapter reports as kError,
// until the key is written again.
//
// In both modes the interrupted write reports an error. Reads fail for every key (fail_reads)
// or for the keys in fail_read_keys.
class Storage : public lsl::Storage {
public:
    enum class Mode { kTornBytes, kNvs };

    explicit Storage(Mode m = Mode::kTornBytes) : mode(m) {}

    Result read(const char* key, uint8_t* buf, size_t len) override {
        ++reads;
        if (fail_reads || fail_read_keys.count(key) != 0 || lost_data.count(key) != 0) {
            return Result::kError;
        }
        auto it = values.find(key);
        if (it == values.end()) {
            return Result::kNotFound;
        }
        if (it->second.size() != len) {
            return Result::kCorrupt;
        }
        memcpy(buf, it->second.data(), len);
        return Result::kOk;
    }

    Result write(const char* key, const uint8_t* buf, size_t len) override {
        ++write_attempts;
        if (fail_writes) {
            return Result::kError;
        }
        if (tear_next_write && tear_skip_writes > 0) {
            --tear_skip_writes;
        } else if (tear_next_write) {
            tear_next_write = false;
            if (mode == Mode::kNvs) {
                if (tear_lands_new) {
                    values[key].assign(buf, buf + len);
                    lost_data.erase(key);
                }
                return Result::kError;
            }
            std::vector<uint8_t>& value = values[key];
            if (value.size() != len) {
                value.assign(buf, buf + tear_after);
            } else {
                memcpy(value.data(), buf, tear_after);
            }
            return Result::kError;
        }
        values[key].assign(buf, buf + len);
        lost_data.erase(key);
        ++writes;
        return Result::kOk;
    }

    // The power loss hits the write after skip_writes more successful writes.
    void tear_next(size_t bytes_landed, int skip_writes = 0) {
        tear_next_write = true;
        tear_after = bytes_landed;
        tear_lands_new = false;
        tear_skip_writes = skip_writes;
    }

    // Damages the stored value of key the way the mode's medium would. Returns false when
    // there was nothing to damage (no value, or an empty one).
    bool decay(const std::string& key) {
        auto it = values.find(key);
        if (it == values.end() || it->second.empty()) {
            return false;
        }
        if (mode == Mode::kNvs) {
            values.erase(it);
            lost_data.erase(key);
        } else {
            // Flips one bit inside the value; a short value from a torn first write included.
            it->second[std::min<size_t>(9, it->second.size() - 1)] ^= 0x01;
        }
        return true;
    }

    // NVS model only: the data entry of key is lost, its index entry survives (see above).
    bool decay_data(const std::string& key) {
        if (mode != Mode::kNvs || values.count(key) == 0) {
            return false;
        }
        lost_data.insert(key);
        return true;
    }

    Mode mode;
    std::map<std::string, std::vector<uint8_t>> values;
    bool fail_reads = false;
    std::set<std::string> fail_read_keys;
    std::set<std::string> lost_data;
    bool fail_writes = false;
    bool tear_next_write = false;
    size_t tear_after = 0;
    bool tear_lands_new = false;
    int tear_skip_writes = 0;
    int reads = 0;
    int writes = 0;
    int write_attempts = 0;
};

// A shared medium: every transmitted packet is delivered to every other attached radio and
// kept in a log, from which tests replay recorded frames.
class Air;

class Radio : public lsl::Radio {
public:
    explicit Radio(Air& air);
    bool transmit(const uint8_t* data, size_t len) override;
    bool receive(uint8_t* buf, size_t cap, size_t* len, lsl::RxInfo* info) override {
        if (inbox.empty()) {
            return false;
        }
        std::vector<uint8_t> packet = inbox.front();
        inbox.pop_front();
        if (packet.size() > cap) {
            return false;
        }
        memcpy(buf, packet.data(), packet.size());
        *len = packet.size();
        info->rssi_dbm = -42.0f;
        info->snr_db = 9.5f;
        return true;
    }
    void inject(const std::vector<uint8_t>& packet) { inbox.push_back(packet); }

    Air& air;
    std::deque<std::vector<uint8_t>> inbox;
    bool fail_transmit = false;
};

class Air {
public:
    void attach(Radio* radio) { radios.push_back(radio); }
    void deliver(const Radio* from, const uint8_t* data, size_t len) {
        log.emplace_back(data, data + len);
        for (Radio* radio : radios) {
            if (radio != from) {
                radio->inbox.emplace_back(data, data + len);
            }
        }
    }
    std::vector<Radio*> radios;
    std::vector<std::vector<uint8_t>> log;
};

inline Radio::Radio(Air& a) : air(a) { air.attach(this); }

inline bool Radio::transmit(const uint8_t* data, size_t len) {
    if (fail_transmit) {
        return false;
    }
    air.deliver(this, data, len);
    return true;
}

// Test keys: fixed byte patterns, never used outside tests.
inline void fill_key(uint8_t* key, uint8_t seed) {
    for (size_t i = 0; i < lsl::kKeySize; ++i) {
        key[i] = static_cast<uint8_t>(seed + i * 7u);
    }
}

inline lsl::PeerKey peer_key(uint8_t peer_id, uint8_t seed) {
    lsl::PeerKey pk;
    pk.peer_id = peer_id;
    fill_key(pk.key, seed);
    return pk;
}

}  // namespace fake
