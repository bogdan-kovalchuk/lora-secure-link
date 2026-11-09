#pragma once

#include <stdint.h>

namespace lsl {

// Every library call returns one of these. Receive-side values are listed in the order the
// receiver checks them (docs/protocol.md, "Validation order").
enum class Status : uint8_t {
    kOk = 0,
    // Format checks (cheap, before any cryptography).
    kBadLength,
    kBadVersion,
    kBadType,
    kBadNodeId,
    kNotForMe,
    kOwnSource,
    kUnknownPeer,
    // Authentication.
    kAuthFailed,
    // Replay state.
    kReplay,
    // Local errors.
    kPayloadTooLarge,
    kBufferTooSmall,
    kNotStarted,
    kStorageError,
    kStorageCorrupt,
    kSessionExhausted,
    kCryptoError,
    kRadioError,
    kNoFrame,
    kBadConfig,
};

const char* to_string(Status status);

}  // namespace lsl
