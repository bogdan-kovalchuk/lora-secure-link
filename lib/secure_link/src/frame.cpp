#include "secure_link/frame.h"

#include <string.h>

namespace lsl {

namespace {

void put_u24(uint8_t* out, uint32_t value) {
    out[0] = static_cast<uint8_t>((value >> 16) & 0xFFu);
    out[1] = static_cast<uint8_t>((value >> 8) & 0xFFu);
    out[2] = static_cast<uint8_t>(value & 0xFFu);
}

uint32_t get_u24(const uint8_t* in) {
    return (static_cast<uint32_t>(in[0]) << 16) | (static_cast<uint32_t>(in[1]) << 8) |
           static_cast<uint32_t>(in[2]);
}

}  // namespace

bool is_known_type(uint8_t raw_type) {
    return raw_type == static_cast<uint8_t>(MsgType::kData) ||
           raw_type == static_cast<uint8_t>(MsgType::kCommand) ||
           raw_type == static_cast<uint8_t>(MsgType::kAck);
}

void encode_header(const Header& header, uint8_t out[kHeaderSize]) {
    out[0] =
        static_cast<uint8_t>(((header.version & 0x0Fu) << 4) | (static_cast<uint8_t>(header.type) & 0x0Fu));
    out[1] = header.src;
    out[2] = header.dst;
    put_u24(&out[3], header.session);
    put_u24(&out[6], header.counter);
}

Status parse_header(const uint8_t* frame, size_t frame_len, Header* out) {
    if (frame == nullptr || frame_len < kMinFrameSize || frame_len > kMaxFrameSize) {
        return Status::kBadLength;
    }
    const uint8_t version = static_cast<uint8_t>(frame[0] >> 4);
    const uint8_t type = static_cast<uint8_t>(frame[0] & 0x0Fu);
    if (version != kVersion) {
        return Status::kBadVersion;
    }
    if (!is_known_type(type)) {
        return Status::kBadType;
    }
    if (frame[1] == kInvalidNodeId || frame[2] == kInvalidNodeId) {
        return Status::kBadNodeId;
    }
    out->version = version;
    out->type = static_cast<MsgType>(type);
    out->src = frame[1];
    out->dst = frame[2];
    out->session = get_u24(&frame[3]);
    out->counter = get_u24(&frame[6]);
    return Status::kOk;
}

void build_nonce(uint8_t src, uint32_t session, uint32_t counter, uint8_t nonce[kNonceSize]) {
    memset(nonce, 0, kNonceSize);
    nonce[0] = src;
    put_u24(&nonce[6], session);
    put_u24(&nonce[9], counter);
}

}  // namespace lsl
