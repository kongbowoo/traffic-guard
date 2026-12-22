#include "unity.h"
#include "core/token_bucket.h"

#define NS_PER_SEC UINT64_C(1000000000)

void setUp(void) {}
void tearDown(void) {}

void test_bucket_starts_full_and_enforces_burst(void)
{
    struct token_bucket bucket;

    TEST_ASSERT_EQUAL_INT(0, token_bucket_init(&bucket, 3, 1, 0));
    TEST_ASSERT_TRUE(token_bucket_allow(&bucket, 0));
    TEST_ASSERT_TRUE(token_bucket_allow(&bucket, 0));
    TEST_ASSERT_TRUE(token_bucket_allow(&bucket, 0));
    TEST_ASSERT_FALSE(token_bucket_allow(&bucket, 0));
}

void test_bucket_refills_at_configured_rate(void)
{
    struct token_bucket bucket;

    TEST_ASSERT_EQUAL_INT(0, token_bucket_init(&bucket, 4, 2, 0));
    TEST_ASSERT_TRUE(token_bucket_allow(&bucket, 0));
    TEST_ASSERT_TRUE(token_bucket_allow(&bucket, 0));
    TEST_ASSERT_TRUE(token_bucket_allow(&bucket, 0));
    TEST_ASSERT_TRUE(token_bucket_allow(&bucket, 0));
    TEST_ASSERT_FALSE(token_bucket_allow(&bucket, 0));

    TEST_ASSERT_EQUAL_UINT64(2, token_bucket_available(&bucket, NS_PER_SEC));
    TEST_ASSERT_TRUE(token_bucket_allow(&bucket, NS_PER_SEC));
    TEST_ASSERT_TRUE(token_bucket_allow(&bucket, NS_PER_SEC));
    TEST_ASSERT_FALSE(token_bucket_allow(&bucket, NS_PER_SEC));
}

void test_bucket_preserves_fractional_refill(void)
{
    struct token_bucket bucket;

    TEST_ASSERT_EQUAL_INT(0, token_bucket_init(&bucket, 2, 1, 0));
    TEST_ASSERT_TRUE(token_bucket_allow(&bucket, 0));
    TEST_ASSERT_TRUE(token_bucket_allow(&bucket, 0));
    TEST_ASSERT_FALSE(token_bucket_allow(&bucket, 0));

    TEST_ASSERT_EQUAL_UINT64(0, token_bucket_available(&bucket, NS_PER_SEC / 2));
    TEST_ASSERT_EQUAL_UINT64(1, token_bucket_available(&bucket, NS_PER_SEC));
}

void test_bucket_does_not_refill_when_clock_moves_backwards(void)
{
    struct token_bucket bucket;

    TEST_ASSERT_EQUAL_INT(0, token_bucket_init(&bucket, 1, 1, NS_PER_SEC));
    TEST_ASSERT_TRUE(token_bucket_allow(&bucket, NS_PER_SEC));
    TEST_ASSERT_FALSE(token_bucket_allow(&bucket, 0));
    TEST_ASSERT_EQUAL_UINT64(0, token_bucket_available(&bucket, NS_PER_SEC));
}

void test_bucket_caps_tokens_at_capacity(void)
{
    struct token_bucket bucket;

    TEST_ASSERT_EQUAL_INT(0, token_bucket_init(&bucket, 2, 10, 0));
    TEST_ASSERT_TRUE(token_bucket_allow(&bucket, 0));
    TEST_ASSERT_EQUAL_UINT64(2, token_bucket_available(&bucket, 10 * NS_PER_SEC));
}

void test_bucket_rejects_invalid_configuration(void)
{
    struct token_bucket bucket;

    TEST_ASSERT_EQUAL_INT(-1, token_bucket_init(NULL, 1, 1, 0));
    TEST_ASSERT_EQUAL_INT(-1, token_bucket_init(&bucket, 0, 1, 0));
    TEST_ASSERT_EQUAL_INT(-1, token_bucket_init(&bucket, 1,
        UINT64_MAX / NS_PER_SEC + 1, 0));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_bucket_starts_full_and_enforces_burst);
    RUN_TEST(test_bucket_refills_at_configured_rate);
    RUN_TEST(test_bucket_preserves_fractional_refill);
    RUN_TEST(test_bucket_does_not_refill_when_clock_moves_backwards);
    RUN_TEST(test_bucket_caps_tokens_at_capacity);
    RUN_TEST(test_bucket_rejects_invalid_configuration);
    return UNITY_END();
}
