#include "secure_link/link_node.h"

namespace lsl {

Status LinkNode::send(uint8_t dst, MsgType type, const uint8_t* payload, size_t len) {
    size_t frame_len = 0;
    const Status status = link_.seal(dst, type, payload, len, buffer_, sizeof(buffer_), &frame_len);
    if (status != Status::kOk) {
        return status;
    }
    return radio_.transmit(buffer_, frame_len) ? Status::kOk : Status::kRadioError;
}

Status LinkNode::poll(Opened* out, RxInfo* info) {
    size_t len = 0;
    if (!radio_.receive(buffer_, sizeof(buffer_), &len, info)) {
        return Status::kNoFrame;
    }
    return link_.open(buffer_, len, out);
}

}  // namespace lsl
