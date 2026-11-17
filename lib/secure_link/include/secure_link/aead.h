// AES-256-GCM through Mbed TLS (2.28 on both the ESP32 Arduino core 2.0.17 and the host).
// A thin wrapper so the rest of the library never touches the Mbed TLS API.
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "secure_link/frame.h"

namespace lsl {

// Encrypts len bytes of plaintext into ciphertext (same length; may alias) and writes the
// 16-byte tag. Returns false only if Mbed TLS reports an error.
bool aead_seal(const uint8_t key[kKeySize], const uint8_t nonce[kNonceSize], const uint8_t* aad,
               size_t aad_len, const uint8_t* plaintext, size_t len, uint8_t* ciphertext,
               uint8_t tag[kTagSize]);

// Verifies the tag and decrypts. Returns false on a tag mismatch or a library error; the
// output buffer is then cleared to zero and must not be used.
bool aead_open(const uint8_t key[kKeySize], const uint8_t nonce[kNonceSize], const uint8_t* aad,
               size_t aad_len, const uint8_t* ciphertext, size_t len, const uint8_t tag[kTagSize],
               uint8_t* plaintext);

}  // namespace lsl
