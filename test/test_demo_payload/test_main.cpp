// The example application's payload layout (examples/common/demo_payload.h): encoding,
// validation of received bytes, and the temperature text the base node prints.
#include <string.h>
#include <unity.h>

#include "../../examples/common/demo_payload.h"

void setUp() {}
void tearDown() {}

static void test_reading_round_trip_and_layout() {
    const demo::Reading in = {1000, -1234, 65535};
    uint8_t bytes[demo::kReadingSize];
    demo::encode_reading(in, bytes);
    const uint8_t expected[demo::kReadingSize] = {0x03, 0xE8, 0xFB, 0x2E, 0xFF, 0xFF};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, bytes, sizeof(bytes));
    demo::Reading out;
    TEST_ASSERT_TRUE(demo::decode_reading(bytes, sizeof(bytes), &out));
    TEST_ASSERT_EQUAL_UINT16(1000, out.moisture_permille);
    TEST_ASSERT_EQUAL_INT16(-1234, out.temperature_centi);
    TEST_ASSERT_EQUAL_UINT16(65535, out.sequence);
}

static void test_reading_rejects_length_and_moisture_above_1000() {
    uint8_t bytes[demo::kReadingSize + 1] = {0x03, 0xE8, 0, 0, 0, 0, 0};
    demo::Reading out;
    TEST_ASSERT_FALSE(demo::decode_reading(bytes, demo::kReadingSize - 1, &out));
    TEST_ASSERT_FALSE(demo::decode_reading(bytes, demo::kReadingSize + 1, &out));
    bytes[1] = 0xE9;  // 1001
    TEST_ASSERT_FALSE(demo::decode_reading(bytes, demo::kReadingSize, &out));
}

static void test_command_accepts_only_0_and_1() {
    uint8_t state = 9;
    const uint8_t on[1] = {1};
    const uint8_t off[1] = {0};
    const uint8_t two[1] = {2};
    TEST_ASSERT_TRUE(demo::decode_command(on, 1, &state));
    TEST_ASSERT_EQUAL_UINT8(1, state);
    TEST_ASSERT_TRUE(demo::decode_command(off, 1, &state));
    TEST_ASSERT_EQUAL_UINT8(0, state);
    TEST_ASSERT_FALSE(demo::decode_command(two, 1, &state));
    TEST_ASSERT_FALSE(demo::decode_command(on, 0, &state));
    TEST_ASSERT_FALSE(demo::decode_command(on, 2, &state));
}

static void test_ack_round_trip_and_validation() {
    const demo::Ack in = {0xFFFFFF, 0x123456, 1};
    uint8_t bytes[demo::kAckSize];
    demo::encode_ack(in, bytes);
    const uint8_t expected[demo::kAckSize] = {0xFF, 0xFF, 0xFF, 0x12, 0x34, 0x56, 0x01};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, bytes, sizeof(bytes));
    demo::Ack out;
    TEST_ASSERT_TRUE(demo::decode_ack(bytes, sizeof(bytes), &out));
    TEST_ASSERT_EQUAL_UINT32(0xFFFFFF, out.command_session);
    TEST_ASSERT_EQUAL_UINT32(0x123456, out.command_counter);
    TEST_ASSERT_EQUAL_UINT8(1, out.relay_state);
    TEST_ASSERT_FALSE(demo::decode_ack(bytes, sizeof(bytes) - 1, &out));
    bytes[6] = 2;
    TEST_ASSERT_FALSE(demo::decode_ack(bytes, sizeof(bytes), &out));
}

// Temperatures between -0.99 and -0.01 degrees keep their sign.
static void test_temperature_text() {
    const struct {
        int16_t centi;
        const char* text;
    } cases[] = {{0, "0.00"},     {5, "0.05"},     {-5, "-0.05"},     {-50, "-0.50"},    {-99, "-0.99"},
                 {-100, "-1.00"}, {2345, "23.45"}, {-1234, "-12.34"}, {32767, "327.67"}, {-32768, "-327.68"}};
    for (const auto& c : cases) {
        char text[12];
        TEST_ASSERT_EQUAL_INT(static_cast<int>(strlen(c.text)),
                              demo::format_centi(c.centi, text, sizeof(text)));
        TEST_ASSERT_EQUAL_STRING(c.text, text);
    }
}

int main(int, char**) {
    UNITY_BEGIN();
    RUN_TEST(test_reading_round_trip_and_layout);
    RUN_TEST(test_reading_rejects_length_and_moisture_above_1000);
    RUN_TEST(test_command_accepts_only_0_and_1);
    RUN_TEST(test_ack_round_trip_and_validation);
    RUN_TEST(test_temperature_text);
    return UNITY_END();
}
