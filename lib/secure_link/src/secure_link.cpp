#include "secure_link/secure_link.h"

#include <mbedtls/platform_util.h>
#include <stdio.h>
#include <string.h>

#include "secure_link/aead.h"

namespace lsl {

namespace {

// Storage keys stay within the 15-character NVS limit.
constexpr const char* kTxKeyA = "lsl_tx_a";
constexpr const char* kTxKeyB = "lsl_tx_b";

// Lexicographic order on (session, counter).
bool greater(uint32_t session_a, uint32_t counter_a, const Record& b) {
    return session_a > b.session || (session_a == b.session && counter_a > b.counter);
}

}  // namespace

SecureLink::PeerState::PeerState()
    : id(kInvalidNodeId),
      key{},
      key_a{},
      key_b{},
      last{0, 0},
      persisted{0, 0},
      any_accepted(false),
      blocked(false) {}

SecureLink::SecureLink(const Config& config, Storage& storage)
    : config_(config), storage_(storage), tx_store_(storage, kTxKeyA, kTxKeyB), scratch_{} {
    config_.peers = nullptr;  // only the copies below are used
    if (config.peers == nullptr) {
        return;
    }
    const size_t count = config.peer_count < kMaxPeers ? config.peer_count : kMaxPeers;
    for (size_t i = 0; i < count; ++i) {
        PeerState& peer = peers_[i];
        peer.id = config.peers[i].peer_id;
        memcpy(peer.key, config.peers[i].key, kKeySize);
        snprintf(peer.key_a, sizeof(peer.key_a), "lsl_rx_%02x_a", peer.id);
        snprintf(peer.key_b, sizeof(peer.key_b), "lsl_rx_%02x_b", peer.id);
        peer.store.bind(storage_, peer.key_a, peer.key_b);
    }
    peer_count_ = count;
}

SecureLink::~SecureLink() {
    for (PeerState& peer : peers_) {
        mbedtls_platform_zeroize(peer.key, sizeof(peer.key));
    }
}

bool SecureLink::peer_blocked(uint8_t id) const {
    for (size_t i = 0; i < peer_count_; ++i) {
        if (peers_[i].id == id) {
            return peers_[i].blocked;
        }
    }
    return false;
}

SecureLink::PeerState* SecureLink::find_peer(uint8_t id) {
    for (size_t i = 0; i < peer_count_; ++i) {
        if (peers_[i].id == id) {
            return &peers_[i];
        }
    }
    return nullptr;
}

Status SecureLink::begin() {
    started_ = false;
    if (config_.self_id == kInvalidNodeId || peer_count_ == 0 || config_.peer_count > kMaxPeers ||
        config_.replay_persist_step == 0 || config_.replay_persist_step > kMaxCounter ||
        config_.counter_limit > kMaxCounter) {
        // A counter limit above the 24-bit field would let the counter wrap inside one session
        // and repeat a nonce.
        return Status::kBadConfig;
    }
    for (size_t i = 0; i < peer_count_; ++i) {
        if (peers_[i].id == kInvalidNodeId || peers_[i].id == config_.self_id) {
            return Status::kBadConfig;
        }
        for (size_t j = 0; j < i; ++j) {
            if (peers_[j].id == peers_[i].id) {
                return Status::kBadConfig;
            }
        }
    }

    for (size_t i = 0; i < peer_count_; ++i) {
        PeerState& peer = peers_[i];
        bool found = false;
        Record record = {0, 0};
        const Status status = peer.store.load(&record, &found);
        peer.blocked = false;
        if (status == Status::kStorageCorrupt) {
            // No safe floor for this peer: block it, keep the rest of the node working. This
            // is also the state after a power loss during the first checkpoint for a new peer.
            peer.blocked = true;
            continue;
        }
        if (status != Status::kOk) {
            return status;
        }
        peer.persisted = found ? record : Record{0, 0};
        peer.last = peer.persisted;
        // A checkpoint means frames up to it were (or may have been) accepted before the reset.
        peer.any_accepted = found;
    }

    // Sender: the next session is always one above the last reserved one.
    bool found = false;
    Record tx = {0, 0};
    Status status = tx_store_.load(&tx, &found);
    if (status != Status::kOk) {
        return status;
    }
    session_ = found ? tx.session : 0;
    if (found && tx_store_.had_invalid_slot() && session_ < kMaxSession) {
        // Every completed reservation is in both slots, so a damaged slot next to a valid one
        // never hides a session in use. Skipping one session anyway costs nothing and keeps a
        // margin if the medium damaged more than this store can see.
        ++session_;
    }
    exhausted_ = false;
    status = reserve_next_session();
    if (status == Status::kStorageError) {
        return status;
    }
    started_ = true;  // also when exhausted: open() keeps working, seal() reports it
    return Status::kOk;
}

Status SecureLink::reserve_next_session() {
    if (session_ >= kMaxSession) {
        exhausted_ = true;
        return Status::kSessionExhausted;
    }
    const uint32_t next = session_ + 1u;
    // Persist before use: if this write fails or tears, nothing has been sealed under `next`.
    const Status status = tx_store_.save(Record{next, 0});
    if (status != Status::kOk) {
        return Status::kStorageError;
    }
    session_ = next;
    next_counter_ = 0;
    return Status::kOk;
}

Status SecureLink::seal(uint8_t dst, MsgType type, const uint8_t* payload, size_t len, uint8_t* frame,
                        size_t cap, size_t* frame_len) {
    if (!started_) {
        return Status::kNotStarted;
    }
    if (!is_known_type(static_cast<uint8_t>(type))) {
        return Status::kBadType;
    }
    if (dst == config_.self_id) {
        return Status::kOwnSource;
    }
    PeerState* peer = find_peer(dst);
    if (peer == nullptr) {
        return Status::kUnknownPeer;
    }
    if (len > kMaxPayload) {
        return Status::kPayloadTooLarge;
    }
    if (len > 0 && payload == nullptr) {
        return Status::kBadLength;
    }
    if (frame == nullptr || cap < len + kOverhead) {
        return Status::kBufferTooSmall;
    }
    if (exhausted_) {
        return Status::kSessionExhausted;
    }
    if (next_counter_ > config_.counter_limit) {
        const Status status = reserve_next_session();
        if (status != Status::kOk) {
            return status;
        }
    }

    const Header header = {kVersion, type, config_.self_id, dst, session_, next_counter_};
    encode_header(header, frame);
    uint8_t nonce[kNonceSize];
    build_nonce(config_.self_id, session_, next_counter_, nonce);
    // The counter is consumed before sealing, so even a failed seal never reuses it.
    ++next_counter_;
    if (!aead_seal(peer->key, nonce, frame, kHeaderSize, payload, len, frame + kHeaderSize,
                   frame + kHeaderSize + len)) {
        return Status::kCryptoError;
    }
    *frame_len = len + kOverhead;
    return Status::kOk;
}

Status SecureLink::open(const uint8_t* frame, size_t len, Opened* out) {
    if (!started_) {
        return Status::kNotStarted;
    }
    // 1. Format: length, version, type, ids, addressing. No cryptography yet.
    Header header;
    Status status = parse_header(frame, len, &header);
    if (status != Status::kOk) {
        return status;
    }
    if (header.dst != config_.self_id) {
        return Status::kNotForMe;
    }
    if (header.src == config_.self_id) {
        // A reflected copy of our own frame. Defence in depth: a genuine frame never has
        // src == dst, and without this check the frame would still fail as unknown-peer.
        return Status::kOwnSource;
    }
    PeerState* peer = find_peer(header.src);
    if (peer == nullptr) {
        return Status::kUnknownPeer;
    }
    if (peer->blocked) {
        return Status::kStorageCorrupt;
    }

    // 2. Tag. Decrypt into scratch so no plaintext leaves before every check has passed.
    const size_t payload_len = len - kOverhead;
    uint8_t nonce[kNonceSize];
    build_nonce(header.src, header.session, header.counter, nonce);
    if (!aead_open(peer->key, nonce, frame, kHeaderSize, frame + kHeaderSize, payload_len,
                   frame + kHeaderSize + payload_len, scratch_)) {
        return Status::kAuthFailed;
    }

    // 3. Replay: strictly above the highest (session, counter) accepted from this peer.
    if (peer->any_accepted && !greater(header.session, header.counter, peer->last)) {
        memset(scratch_, 0, payload_len);
        return Status::kReplay;
    }

    // 4. Persist a checkpoint before accepting a position beyond the stored one, so that a
    // reset can never move the floor below a frame that was already released.
    if (!peer->any_accepted || greater(header.session, header.counter, peer->persisted)) {
        const uint32_t room = kMaxCounter - header.counter;
        const uint32_t step = config_.replay_persist_step < room ? config_.replay_persist_step : room;
        const Record checkpoint = {header.session, header.counter + step};
        if (peer->store.save(checkpoint) != Status::kOk) {
            memset(scratch_, 0, payload_len);
            return Status::kStorageError;
        }
        peer->persisted = checkpoint;
    }

    peer->last = Record{header.session, header.counter};
    peer->any_accepted = true;
    out->header = header;
    memcpy(out->payload, scratch_, payload_len);
    out->payload_len = payload_len;
    memset(scratch_, 0, payload_len);
    return Status::kOk;
}

}  // namespace lsl
