// RAM-backed lsl::Storage for host programs. Contents are lost when the program exits.
#pragma once

#include <string.h>

#include <map>
#include <string>
#include <vector>

#include "secure_link.h"

class MemoryStorage : public lsl::Storage {
public:
    Result read(const char* key, uint8_t* buf, size_t len) override {
        auto it = values_.find(key);
        if (it == values_.end()) {
            return Result::kNotFound;
        }
        if (it->second.size() != len) {
            return Result::kError;
        }
        memcpy(buf, it->second.data(), len);
        return Result::kOk;
    }
    Result write(const char* key, const uint8_t* buf, size_t len) override {
        values_[key].assign(buf, buf + len);
        return Result::kOk;
    }

private:
    std::map<std::string, std::vector<uint8_t>> values_;
};
