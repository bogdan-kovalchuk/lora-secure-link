// SecureLink: seals frames for and opens frames from a fixed set of peers.
//
// Sender: one session number per boot, reserved in storage before the first frame of that
// session is sealed, and a 24-bit counter in RAM. When the counter runs out, a new session is
// reserved. A nonce therefore never repeats under one key, also after a power loss during a
// storage write (docs/adr/0001-frame-and-nonce.md).
//
// Receiver: per peer, the highest (session, counter) accepted. A checkpoint is persisted ahead
// of the accepted position in steps of replay_persist_step, so a receiver reset opens no
// replay window; the cost is that up to that many fresh frames after the reset are rejected
// (docs/adr/0002-replay-and-persistence.md).
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "secure_link/frame.h"
#include "secure_link/interfaces.h"
#include "secure_link/record_store.h"
#include "secure_link/status.h"

namespace lsl {

constexpr size_t kMaxPeers = 8;

struct PeerKey {
    uint8_t peer_id;
    uint8_t key[kKeySize];  // link key shared by this node and the peer only
};

struct Config {
    uint8_t self_id = kInvalidNodeId;
    const PeerKey* peers = nullptr;  // copied by the constructor
    size_t peer_count = 0;           // 1..kMaxPeers
    // Receiver checkpoint distance, 1..kMaxCounter. Flash writes per peer: one per session
    // plus one per this many accepted frames.
    uint32_t replay_persist_step = 16;
    // Highest counter value used before a new session is reserved, 0..kMaxCounter; tests lower
    // it to reach exhaustion quickly. A larger value fails begin() with kBadConfig.
    uint32_t counter_limit = kMaxCounter;
};

struct Opened {
    Header header;
    uint8_t payload[kMaxPayload];
    size_t payload_len;
};

class SecureLink {
public:
    SecureLink(const Config& config, Storage& storage);
    // Wipes the copied link keys.
    ~SecureLink();
    SecureLink(const SecureLink&) = delete;
    SecureLink& operator=(const SecureLink&) = delete;

    // Loads the sender and receiver state and reserves this boot's session. Must succeed
    // before seal() or open(). kStorageError (a record with no valid slot and an unreadable
    // one, or a failed reservation write) and kStorageCorrupt (sender record unusable) leave
    // the link unusable. A peer whose receiver record is present but has no valid slot does
    // not fail begin(): that peer alone is blocked, and open() returns kStorageCorrupt for its
    // frames (docs/failure-modes.md).
    Status begin();

    // Seals payload for peer dst into frame (capacity cap, at least len + kOverhead).
    Status seal(uint8_t dst, MsgType type, const uint8_t* payload, size_t len, uint8_t* frame, size_t cap,
                size_t* frame_len);

    // Checks format, then the tag, then replay state, persists the receiver checkpoint when
    // needed, and only then fills *out. On any failure *out is untouched and no state changes.
    Status open(const uint8_t* frame, size_t len, Opened* out);

    uint8_t self_id() const { return config_.self_id; }
    // True when frames from peer id are refused because its receiver record is corrupt.
    bool peer_blocked(uint8_t id) const;
    // Session used by the next seal(); 0 before begin().
    uint32_t session() const { return session_; }
    uint32_t next_counter() const { return next_counter_; }

private:
    struct PeerState {
        uint8_t id;
        uint8_t key[kKeySize];
        char key_a[16];
        char key_b[16];
        RecordStore store;
        Record last;       // highest accepted (session, counter); {0, 0} = nothing yet
        Record persisted;  // checkpoint in storage; after a reset, last = persisted
        bool any_accepted;
        bool blocked;  // receiver record present but no valid slot: refuse this peer's frames
        PeerState();
    };

    PeerState* find_peer(uint8_t id);
    Status reserve_next_session();

    Config config_;
    Storage& storage_;
    PeerState peers_[kMaxPeers];
    size_t peer_count_ = 0;
    RecordStore tx_store_;
    uint32_t session_ = 0;
    uint32_t next_counter_ = 0;
    bool started_ = false;
    bool exhausted_ = false;
    uint8_t scratch_[kMaxPayload];
};

}  // namespace lsl
