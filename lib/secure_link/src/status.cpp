#include "secure_link/status.h"

namespace lsl {

const char* to_string(Status status) {
    switch (status) {
        case Status::kOk:
            return "ok";
        case Status::kBadLength:
            return "bad-length";
        case Status::kBadVersion:
            return "bad-version";
        case Status::kBadType:
            return "bad-type";
        case Status::kBadNodeId:
            return "bad-node-id";
        case Status::kNotForMe:
            return "not-for-me";
        case Status::kOwnSource:
            return "own-source";
        case Status::kUnknownPeer:
            return "unknown-peer";
        case Status::kAuthFailed:
            return "auth-failed";
        case Status::kReplay:
            return "replay";
        case Status::kPayloadTooLarge:
            return "payload-too-large";
        case Status::kBufferTooSmall:
            return "buffer-too-small";
        case Status::kNotStarted:
            return "not-started";
        case Status::kStorageError:
            return "storage-error";
        case Status::kStorageCorrupt:
            return "storage-corrupt";
        case Status::kSessionExhausted:
            return "session-exhausted";
        case Status::kCryptoError:
            return "crypto-error";
        case Status::kRadioError:
            return "radio-error";
        case Status::kNoFrame:
            return "no-frame";
        case Status::kBadConfig:
            return "bad-config";
    }
    return "unknown";
}

}  // namespace lsl
