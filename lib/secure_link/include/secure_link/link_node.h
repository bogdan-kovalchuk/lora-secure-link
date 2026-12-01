// LinkNode: a SecureLink bound to a radio. It adds no protocol logic, only moves frames.
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "secure_link/interfaces.h"
#include "secure_link/secure_link.h"

namespace lsl {

class LinkNode {
public:
    LinkNode(SecureLink& link, Radio& radio) : link_(link), radio_(radio) {}

    // Seals and transmits one frame. kRadioError when the radio reports a failure; the
    // counter is used up either way, so a retry gets a fresh nonce.
    Status send(uint8_t dst, MsgType type, const uint8_t* payload, size_t len);

    // Takes one waiting packet from the radio and opens it. kNoFrame when nothing is waiting.
    // *info is filled for every received packet, also for rejected ones, so callers can log
    // RSSI and SNR of attacks and noise.
    Status poll(Opened* out, RxInfo* info);

private:
    SecureLink& link_;
    Radio& radio_;
    uint8_t buffer_[kMaxFrameSize];
};

}  // namespace lsl
