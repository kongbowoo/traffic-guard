#include <gtest/gtest.h>
#include <cstdint>

extern "C" {
#include "core/token_bucket.h"
}

namespace {
constexpr std::uint64_t kSecond = 1000000000ULL;

TEST(TokenBucket, ExhaustsInitialBurstWithoutRefill)
{
    token_bucket bucket{};
    ASSERT_EQ(token_bucket_init(&bucket, 3, 1, 0), 0);
    EXPECT_TRUE(token_bucket_take(&bucket, 3, 0));
    EXPECT_FALSE(token_bucket_allow(&bucket, 0));
}

TEST(TokenBucket, AccumulatesFractionalRefill)
{
    token_bucket bucket{};
    ASSERT_EQ(token_bucket_init(&bucket, 2, 1, 0), 0);
    ASSERT_TRUE(token_bucket_take(&bucket, 2, 0));
    EXPECT_EQ(token_bucket_available(&bucket, kSecond / 2), 0U);
    EXPECT_EQ(token_bucket_available(&bucket, kSecond), 1U);
    EXPECT_TRUE(token_bucket_allow(&bucket, kSecond));
    EXPECT_FALSE(token_bucket_allow(&bucket, kSecond));
}

TEST(TokenBucket, RejectedCostDoesNotSpendTokens)
{
    token_bucket bucket{};
    ASSERT_EQ(token_bucket_init(&bucket, 2, 1, 0), 0);
    EXPECT_FALSE(token_bucket_take(&bucket, 3, 0));
    EXPECT_EQ(token_bucket_available(&bucket, 0), 2U);
    EXPECT_FALSE(token_bucket_take(&bucket, 0, 0));
    EXPECT_EQ(token_bucket_available(&bucket, 0), 2U);
}

TEST(TokenBucket, RejectsInvalidCapacity)
{
    token_bucket bucket{};
    EXPECT_EQ(token_bucket_init(&bucket, 0, 1, 0), -1);
    EXPECT_FALSE(token_bucket_allow(&bucket, kSecond));
}
} // namespace
