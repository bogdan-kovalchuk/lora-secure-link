// Wire format of one secure-link frame (docs/protocol.md).
//
// | offset | size | field                                   |
// |--------|------|-----------------------------------------|
// | 0      | 1    | version (high nibble), type (low nibble) |
// | 1      | 1    | source node id                          |
// | 2      | 1    | destination node id                     |
// | 3      | 3    | session, big-endian                     |
// | 6      | 3    | counter, big-endian                     |
// | 9      | n    | ciphertext, n = 0..230                  |
// | 9 + n  | 16   | AES-256-GCM tag                         |
//
// The 9 header bytes are the GCM additional data. The 12-byte nonce is not sent: both ends
// rebuild it from the source id, session and counter (build_nonce).
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "secure_link/status.h"

namespace lsl {

constexpr uint8_t kVersion = 1;
constexpr size_t kHeaderSize = 9;
constexpr size_t kTagSize = 16;
constexpr size_t kNonceSize = 12;
constexpr size_t kKeySize = 32;
constexpr size_t kOverhead = kHeaderSize + kTagSize;
// SX127x FIFO and payload-length register hold at most 255 bytes (RadioLib
// RADIOLIB_SX127X_MAX_PACKET_LENGTH).
constexpr size_t kMaxFrameSize = 255;
constexpr size_t kMinFrameSize = kOverhead;
constexpr size_t kMaxPayload = kMaxFrameSize - kOverhead;  // 230
// Session and counter are 24-bit fields.
constexpr uint32_t kMaxSession = 0xFFFFFFu;
constexpr uint32_t kMaxCounter = 0xFFFFFFu;
// Node id 0 is reserved and never valid on the air.
constexpr uint8_t kInvalidNodeId = 0;

enum class MsgType : uint8_t {
    kData = 1,     // application data, for example a sensor reading
    kCommand = 2,  // a command the receiver should act on
    kAck = 3,      // an application-level acknowledgement
};

// True for the message types defined by protocol version 1.
bool is_known_type(uint8_t raw_type);

struct Header {
    uint8_t version;
    MsgType type;
    uint8_t src;
    uint8_t dst;
    uint32_t session;  // 0..kMaxSession
    uint32_t counter;  // 0..kMaxCounter
};

// Writes the 9 header bytes. Session and counter are masked to 24 bits by the caller's
// contract: values above the maximum are a programming error and are truncated.
void encode_header(const Header& header, uint8_t out[kHeaderSize]);

// Format checks only, no cryptography: frame length within [kMinFrameSize, kMaxFrameSize],
// version, known type, non-zero ids. Returns kOk and fills *out, or the first failing check.
Status parse_header(const uint8_t* frame, size_t frame_len, Header* out);

// nonce = src (1) || 5 zero bytes || session (3, BE) || counter (3, BE).
// The fixed field is the sender id, the invocation field session || counter
// (NIST SP 800-38D section 8.2.1, deterministic construction).
void build_nonce(uint8_t src, uint32_t session, uint32_t counter, uint8_t nonce[kNonceSize]);

}  // namespace lsl
