#include <mbedtls/gcm.h>
#include <string.h>

#include "secure_link/aead.h"

namespace lsl {

namespace {

// Owns one GCM context for the duration of a call and always frees it.
class GcmContext {
public:
    GcmContext() { mbedtls_gcm_init(&ctx_); }
    ~GcmContext() { mbedtls_gcm_free(&ctx_); }
    GcmContext(const GcmContext&) = delete;
    GcmContext& operator=(const GcmContext&) = delete;
    bool set_key(const uint8_t key[kKeySize]) {
        return mbedtls_gcm_setkey(&ctx_, MBEDTLS_CIPHER_ID_AES, key, kKeySize * 8u) == 0;
    }
    mbedtls_gcm_context* get() { return &ctx_; }

private:
    mbedtls_gcm_context ctx_;
};

}  // namespace

bool aead_seal(const uint8_t key[kKeySize], const uint8_t nonce[kNonceSize], const uint8_t* aad,
               size_t aad_len, const uint8_t* plaintext, size_t len, uint8_t* ciphertext,
               uint8_t tag[kTagSize]) {
    GcmContext gcm;
    if (!gcm.set_key(key)) {
        return false;
    }
    return mbedtls_gcm_crypt_and_tag(gcm.get(), MBEDTLS_GCM_ENCRYPT, len, nonce, kNonceSize, aad, aad_len,
                                     plaintext, ciphertext, kTagSize, tag) == 0;
}

bool aead_open(const uint8_t key[kKeySize], const uint8_t nonce[kNonceSize], const uint8_t* aad,
               size_t aad_len, const uint8_t* ciphertext, size_t len, const uint8_t tag[kTagSize],
               uint8_t* plaintext) {
    GcmContext gcm;
    bool ok = gcm.set_key(key) && mbedtls_gcm_auth_decrypt(gcm.get(), len, nonce, kNonceSize, aad, aad_len,
                                                           tag, kTagSize, ciphertext, plaintext) == 0;
    if (!ok && len > 0) {
        // Mbed TLS 2.28 zeroes the output on a tag mismatch itself (library/gcm.c,
        // mbedtls_gcm_auth_decrypt); clearing it here keeps the contract of aead.h for any
        // version and for a failure in set_key().
        memset(plaintext, 0, len);
    }
    return ok;
}

}  // namespace lsl
