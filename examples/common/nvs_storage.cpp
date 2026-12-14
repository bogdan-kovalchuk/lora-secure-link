#include "nvs_storage.h"

#include <nvs_flash.h>

bool NvsStorage::begin(const char* partition_label, const char* name_space) {
    open_ = false;
    if (nvs_flash_init_partition(partition_label) != ESP_OK) {
        return false;
    }
    open_ = nvs_open_from_partition(partition_label, name_space, NVS_READWRITE, &handle_) == ESP_OK;
    return open_;
}

lsl::Storage::Result NvsStorage::read(const char* key, uint8_t* buf, size_t len) {
    if (!open_) {
        return Result::kError;
    }
    size_t stored = 0;
    const esp_err_t err = nvs_get_blob(handle_, key, nullptr, &stored);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return Result::kNotFound;
    }
    if (err != ESP_OK) {
        return Result::kError;
    }
    if (stored != len) {
        return Result::kCorrupt;
    }
    size_t got = len;
    return nvs_get_blob(handle_, key, buf, &got) == ESP_OK && got == len ? Result::kOk : Result::kError;
}

lsl::Storage::Result NvsStorage::write(const char* key, const uint8_t* buf, size_t len) {
    if (!open_ || nvs_set_blob(handle_, key, buf, len) != ESP_OK) {
        return Result::kError;
    }
    return nvs_commit(handle_) == ESP_OK ? Result::kOk : Result::kError;
}
