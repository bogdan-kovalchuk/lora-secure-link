// Frame codec, nonce construction, AEAD wrapper and status strings.
#include <string.h>
#include <unity.h>

#include "secure_link.h"

using namespace lsl;

void setUp() {}
void tearDown() {}

static void test_header_layout() {
    const Header h = {kVersion, MsgType::kCommand, 0x01, 0x02, 0x0A0B0C, 0x112233};
    uint8_t out[kHeaderSize];
    encode_header(h, out);
    const uint8_t expected[kHeaderSize] = {0x12, 0x01, 0x02, 0x0A, 0x0B, 0x0C, 0x11, 0x22, 0x33};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, out, kHeaderSize);
}

static void test_header_round_trip_at_field_maximum() {
    const Header h = {kVersion, MsgType::kAck, 0xFF, 0xFE, kMaxSession, kMaxCounter};
    uint8_t frame[kMinFrameSize] = {};
    encode_header(h, frame);
    Header parsed;
    TEST_ASSERT_EQUAL(Status::kOk, parse_header(frame, sizeof(frame), &parsed));
    TEST_ASSERT_EQUAL_UINT32(kMaxSession, parsed.session);
    TEST_ASSERT_EQUAL_UINT32(kMaxCounter, parsed.counter);
    TEST_ASSERT_EQUAL_UINT8(0xFF, parsed.src);
    TEST_ASSERT_EQUAL_UINT8(0xFE, parsed.dst);
    TEST_ASSERT_EQUAL(MsgType::kAck, parsed.type);
}

static void test_constants() {
    TEST_ASSERT_EQUAL_size_t(25, kOverhead);
    TEST_ASSERT_EQUAL_size_t(230, kMaxPayload);
}

static void test_parse_rejects_lengths() {
    uint8_t frame[kMaxFrameSize + 1] = {};
    const Header h = {kVersion, MsgType::kData, 1, 2, 1, 0};
    encode_header(h, frame);
    Header parsed;
    TEST_ASSERT_EQUAL(Status::kBadLength, parse_header(frame, kMinFrameSize - 1, &parsed));
    TEST_ASSERT_EQUAL(Status::kBadLength, parse_header(frame, kMaxFrameSize + 1, &parsed));
    TEST_ASSERT_EQUAL(Status::kBadLength, parse_header(nullptr, kMinFrameSize, &parsed));
    TEST_ASSERT_EQUAL(Status::kOk, parse_header(frame, kMinFrameSize, &parsed));
    TEST_ASSERT_EQUAL(Status::kOk, parse_header(frame, kMaxFrameSize, &parsed));
}

static void test_parse_rejects_version_type_and_ids() {
    uint8_t frame[kMinFrameSize] = {};
    const Header h = {kVersion, MsgType::kData, 1, 2, 1, 0};
    Header parsed;
    for (uint8_t version = 0; version < 16; ++version) {
        encode_header(h, frame);
        frame[0] = static_cast<uint8_t>((version << 4) | 0x01);
        const Status expected = version == kVersion ? Status::kOk : Status::kBadVersion;
        TEST_ASSERT_EQUAL(expected, parse_header(frame, sizeof(frame), &parsed));
    }
    for (uint8_t type = 0; type < 16; ++type) {
        encode_header(h, frame);
        frame[0] = static_cast<uint8_t>((kVersion << 4) | type);
        const Status expected = (type >= 1 && type <= 3) ? Status::kOk : Status::kBadType;
        TEST_ASSERT_EQUAL(expected, parse_header(frame, sizeof(frame), &parsed));
    }
    encode_header(h, frame);
    frame[1] = 0;
    TEST_ASSERT_EQUAL(Status::kBadNodeId, parse_header(frame, sizeof(frame), &parsed));
    encode_header(h, frame);
    frame[2] = 0;
    TEST_ASSERT_EQUAL(Status::kBadNodeId, parse_header(frame, sizeof(frame), &parsed));
}

static void test_nonce_layout() {
    uint8_t nonce[kNonceSize];
    build_nonce(0x07, 0x010203, 0x040506, nonce);
    const uint8_t expected[kNonceSize] = {0x07, 0, 0, 0, 0, 0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, nonce, kNonceSize);
}

static void test_nonce_differs_by_sender() {
    uint8_t a[kNonceSize];
    uint8_t b[kNonceSize];
    build_nonce(1, 5, 9, a);
    build_nonce(2, 5, 9, b);
    TEST_ASSERT_NOT_EQUAL(0, memcmp(a, b, kNonceSize));
}

// GCM specification (McGrew and Viega), test cases 13 and 14: AES-256, zero key, zero IV.
static void test_aead_known_answers() {
    const uint8_t key[kKeySize] = {};
    const uint8_t nonce[kNonceSize] = {};
    uint8_t tag[kTagSize];
    TEST_ASSERT_TRUE(aead_seal(key, nonce, nullptr, 0, nullptr, 0, nullptr, tag));
    const uint8_t tag13[kTagSize] = {0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9,
                                     0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb, 0x73, 0x8b};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(tag13, tag, kTagSize);

    const uint8_t plain[16] = {};
    uint8_t cipher[16];
    TEST_ASSERT_TRUE(aead_seal(key, nonce, nullptr, 0, plain, sizeof(plain), cipher, tag));
    const uint8_t c14[16] = {0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e,
                             0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18};
    const uint8_t t14[kTagSize] = {0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0,
                                   0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(c14, cipher, sizeof(c14));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(t14, tag, kTagSize);

    uint8_t back[16];
    TEST_ASSERT_TRUE(aead_open(key, nonce, nullptr, 0, cipher, sizeof(cipher), tag, back));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(plain, back, sizeof(plain));
}

// The aead_open() contract: on a tag mismatch the output holds no plaintext. Mbed TLS 2.28
// already zeroes the output in mbedtls_gcm_auth_decrypt(); the wrapper clears it again so that
// the contract does not depend on the library version, so this test checks the contract, not
// which of the two does it.
static void test_aead_open_clears_output_on_failure() {
    const uint8_t key[kKeySize] = {};
    const uint8_t nonce[kNonceSize] = {};
    const uint8_t plain[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t cipher[8];
    uint8_t tag[kTagSize];
    TEST_ASSERT_TRUE(aead_seal(key, nonce, nullptr, 0, plain, sizeof(plain), cipher, tag));
    tag[0] ^= 1;
    uint8_t out[8];
    memset(out, 0xAA, sizeof(out));
    TEST_ASSERT_FALSE(aead_open(key, nonce, nullptr, 0, cipher, sizeof(cipher), tag, out));
    const uint8_t zeros[8] = {};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(zeros, out, sizeof(out));
}

static void test_status_strings_are_distinct() {
    const int last = static_cast<int>(Status::kBadConfig);
    for (int a = 0; a <= last; ++a) {
        TEST_ASSERT_NOT_EQUAL(0, strcmp("unknown", to_string(static_cast<Status>(a))));
        for (int b = a + 1; b <= last; ++b) {
            TEST_ASSERT_NOT_EQUAL(
                0, strcmp(to_string(static_cast<Status>(a)), to_string(static_cast<Status>(b))));
        }
    }
    TEST_ASSERT_EQUAL_STRING("unknown", to_string(static_cast<Status>(200)));
}

int main(int, char**) {
    UNITY_BEGIN();
    RUN_TEST(test_header_layout);
    RUN_TEST(test_header_round_trip_at_field_maximum);
    RUN_TEST(test_constants);
    RUN_TEST(test_parse_rejects_lengths);
    RUN_TEST(test_parse_rejects_version_type_and_ids);
    RUN_TEST(test_nonce_layout);
    RUN_TEST(test_nonce_differs_by_sender);
    RUN_TEST(test_aead_known_answers);
    RUN_TEST(test_aead_open_clears_output_on_failure);
    RUN_TEST(test_status_strings_are_distinct);
    return UNITY_END();
}
