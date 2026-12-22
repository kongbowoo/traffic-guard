#include "unity.h"
#include "core/syn_rate_limiter.h"

#include <string.h>

#define NS_PER_SEC UINT64_C(1000000000)

void setUp(void) {}
void tearDown(void) {}

void test_source_has_independent_burst_budget(void)
{
    struct syn_rate_limiter limiter;

    TEST_ASSERT_EQUAL_INT(0, syn_rate_limiter_init(&limiter, 2, 1, 10 * NS_PER_SEC));
    TEST_ASSERT_TRUE(syn_rate_limiter_allow(&limiter, UINT32_C(0x0100000a), 0));
    TEST_ASSERT_TRUE(syn_rate_limiter_allow(&limiter, UINT32_C(0x0100000a), 0));
    TEST_ASSERT_FALSE(syn_rate_limiter_allow(&limiter, UINT32_C(0x0100000a), 0));
    TEST_ASSERT_TRUE(syn_rate_limiter_allow(&limiter, UINT32_C(0x0200000a), 0));
}

void test_source_refills_after_elapsed_time(void)
{
    struct syn_rate_limiter limiter;
    const uint32_t source = UINT32_C(0x0100000a);

    TEST_ASSERT_EQUAL_INT(0, syn_rate_limiter_init(&limiter, 1, 1, 10 * NS_PER_SEC));
    TEST_ASSERT_TRUE(syn_rate_limiter_allow(&limiter, source, 0));
    TEST_ASSERT_FALSE(syn_rate_limiter_allow(&limiter, source, 0));
    TEST_ASSERT_TRUE(syn_rate_limiter_allow(&limiter, source, NS_PER_SEC));
}

void test_idle_entry_is_reinitialized(void)
{
    struct syn_rate_limiter limiter;
    const uint32_t source = UINT32_C(0x0100000a);

    TEST_ASSERT_EQUAL_INT(0, syn_rate_limiter_init(&limiter, 1, 0, NS_PER_SEC));
    TEST_ASSERT_TRUE(syn_rate_limiter_allow(&limiter, source, 0));
    TEST_ASSERT_FALSE(syn_rate_limiter_allow(&limiter, source, 0));
    TEST_ASSERT_TRUE(syn_rate_limiter_allow(&limiter, source, 2 * NS_PER_SEC));
}

void test_table_has_fixed_capacity(void)
{
    struct syn_rate_limiter limiter;

    TEST_ASSERT_EQUAL_INT(0, syn_rate_limiter_init(&limiter, 1, 0, NS_PER_SEC));
    TEST_ASSERT_EQUAL_UINT32(SYN_RATE_LIMITER_CAPACITY,
                             SYN_RATE_LIMITER_SET_COUNT * SYN_RATE_LIMITER_WAYS);
    TEST_ASSERT_EQUAL_UINT32(SYN_RATE_LIMITER_CAPACITY,
                             sizeof(limiter.entries) / sizeof(limiter.entries[0]));
}

void test_same_set_replacement_is_bounded_and_deterministic(void)
{
    struct syn_rate_limiter limiter;
    const uint32_t sources[] = {0u, 256u, 512u, 768u, 1024u};

    TEST_ASSERT_EQUAL_INT(0, syn_rate_limiter_init(&limiter, 1, 0, 100 * NS_PER_SEC));
    for (uint32_t i = 0; i < 5; i++) {
        TEST_ASSERT_TRUE(syn_rate_limiter_allow(&limiter, sources[i], i));
    }

    /* Five colliding sources exceed the four-way set; the oldest is evicted. */
    TEST_ASSERT_TRUE(syn_rate_limiter_allow(&limiter, sources[0], 10));
}

void test_invalid_arguments_are_rejected(void)
{
    struct syn_rate_limiter limiter;

    TEST_ASSERT_EQUAL_INT(-1, syn_rate_limiter_init(NULL, 1, 1, 1));
    TEST_ASSERT_EQUAL_INT(-1, syn_rate_limiter_init(&limiter, 0, 1, 1));
    TEST_ASSERT_EQUAL_INT(-1, syn_rate_limiter_init(&limiter, 1, 1, 0));
    TEST_ASSERT_EQUAL_INT(-1, syn_rate_limiter_init(
        &limiter, 1, UINT64_MAX / NS_PER_SEC + 1, NS_PER_SEC));
    TEST_ASSERT_FALSE(syn_rate_limiter_allow(NULL, 1, 0));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_source_has_independent_burst_budget);
    RUN_TEST(test_source_refills_after_elapsed_time);
    RUN_TEST(test_idle_entry_is_reinitialized);
    RUN_TEST(test_table_has_fixed_capacity);
    RUN_TEST(test_same_set_replacement_is_bounded_and_deterministic);
    RUN_TEST(test_invalid_arguments_are_rejected);
    return UNITY_END();
}
