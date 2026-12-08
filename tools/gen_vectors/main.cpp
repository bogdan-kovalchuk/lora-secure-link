// Prints vectors/frames.json: frames sealed by the library, each also opened by a fresh
// receiver before it is printed. Usage: run the gen_vectors program, redirect stdout.
#include <stdio.h>
#include <string.h>

#include "../../examples/host_demo/memory_storage.h"
#include "secure_link.h"

namespace {

struct Case {
    const char* name;
    lsl::MsgType type;
    uint8_t src;
    uint8_t dst;
    uint32_t stored_session;  // sender's last reserved session before this boot; 0 = fresh
    uint32_t skip;            // frames sealed and discarded before the vector frame
    size_t payload_len;
};

const char* type_name(lsl::MsgType type) {
    switch (type) {
        case lsl::MsgType::kData:
            return "data";
        case lsl::MsgType::kCommand:
            return "command";
        case lsl::MsgType::kAck:
            return "ack";
    }
    return "?";
}

void print_hex(const uint8_t* data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        printf("%02x", data[i]);
    }
}

}  // namespace

int main() {
    // Test key: bytes 0x00..0x1f. Not derived from any master key.
    lsl::PeerKey to_dst;
    lsl::PeerKey to_src;
    for (size_t i = 0; i < lsl::kKeySize; ++i) {
        to_dst.key[i] = static_cast<uint8_t>(i);
        to_src.key[i] = static_cast<uint8_t>(i);
    }
    const Case cases[] = {
        {"data-empty-payload", lsl::MsgType::kData, 2, 1, 0, 0, 0},
        {"data-sensor-reading", lsl::MsgType::kData, 2, 1, 0, 1, 6},
        {"command-one-byte", lsl::MsgType::kCommand, 1, 2, 0, 0, 1},
        {"ack-empty", lsl::MsgType::kAck, 2, 1, 41, 2, 0},
        {"data-max-payload", lsl::MsgType::kData, 3, 1, 0x00FFFE, 5, lsl::kMaxPayload},
        {"command-high-ids", lsl::MsgType::kCommand, 0xFE, 0xFD, 0x123455, 0, 32},
    };
    printf(
        "{\n  \"description\": \"Frames sealed by lib/secure_link (tools/gen_vectors). "
        "Test key 000102..1f; checked by tools/check_vectors.py.\",\n  \"vectors\": [\n");
    const size_t count = sizeof(cases) / sizeof(cases[0]);
    for (size_t n = 0; n < count; ++n) {
        const Case& c = cases[n];
        MemoryStorage sender_storage;
        MemoryStorage receiver_storage;
        if (c.stored_session != 0) {
            lsl::RecordStore tx(sender_storage, "lsl_tx_a", "lsl_tx_b");
            lsl::Record r;
            bool found;
            if (tx.load(&r, &found) != lsl::Status::kOk ||
                tx.save(lsl::Record{c.stored_session, 0}) != lsl::Status::kOk) {
                return 1;
            }
        }
        to_dst.peer_id = c.dst;
        to_src.peer_id = c.src;
        lsl::Config sc;
        sc.self_id = c.src;
        sc.peers = &to_dst;
        sc.peer_count = 1;
        lsl::Config rc;
        rc.self_id = c.dst;
        rc.peers = &to_src;
        rc.peer_count = 1;
        lsl::SecureLink sender(sc, sender_storage);
        lsl::SecureLink receiver(rc, receiver_storage);
        if (sender.begin() != lsl::Status::kOk || receiver.begin() != lsl::Status::kOk) {
            return 1;
        }
        uint8_t payload[lsl::kMaxPayload];
        for (size_t i = 0; i < c.payload_len; ++i) {
            payload[i] = static_cast<uint8_t>(0xA0u + i);
        }
        uint8_t frame[lsl::kMaxFrameSize];
        size_t len = 0;
        for (uint32_t i = 0; i <= c.skip; ++i) {
            if (sender.seal(c.dst, c.type, payload, c.payload_len, frame, sizeof(frame), &len) !=
                lsl::Status::kOk) {
                return 1;
            }
        }
        lsl::Opened opened;
        if (receiver.open(frame, len, &opened) != lsl::Status::kOk || opened.payload_len != c.payload_len ||
            memcmp(opened.payload, payload, c.payload_len) != 0) {
            fprintf(stderr, "vector %s did not open\n", c.name);
            return 1;
        }
        printf(
            "    {\"name\": \"%s\", \"type\": \"%s\", \"src\": %u, \"dst\": %u, \"session\": %lu, "
            "\"counter\": %lu,\n     \"key\": \"",
            c.name, type_name(c.type), c.src, c.dst, static_cast<unsigned long>(opened.header.session),
            static_cast<unsigned long>(opened.header.counter));
        print_hex(to_dst.key, lsl::kKeySize);
        printf("\",\n     \"payload\": \"");
        print_hex(payload, c.payload_len);
        printf("\",\n     \"frame\": \"");
        print_hex(frame, len);
        printf("\"}%s\n", n + 1 < count ? "," : "");
    }
    printf("  ]\n}\n");
    return 0;
}
