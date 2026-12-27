#include "core/token_bucket.h"

#include <limits.h>
#include <stddef.h>

#define NS_PER_SECOND UINT64_C(1000000000)

/*
 * The fractional refill calculation multiplies a sub-second nanosecond
 * remainder by rate_per_sec. Reject rates that could overflow that product.
 */
int
token_bucket_init(struct token_bucket *bucket, uint64_t capacity,
                  uint64_t rate_per_sec, uint64_t now_ns)
{
    if (bucket == NULL || capacity == 0 ||
        rate_per_sec > (UINT64_MAX - (NS_PER_SECOND - 1)) / NS_PER_SECOND) {
        return -1;
    }

    bucket->capacity = capacity;
    bucket->tokens = capacity;
    bucket->rate_per_sec = rate_per_sec;
    bucket->last_refill_ns = now_ns;
    bucket->refill_remainder = 0;
    bucket->initialized = true;
    return 0;
}

static void
token_bucket_refill(struct token_bucket *bucket, uint64_t now_ns)
{
    uint64_t elapsed;
    uint64_t whole_seconds;
    uint64_t remaining_ns;
    uint64_t added;
    uint64_t fractional_numerator;
    uint64_t fractional_tokens;

    if (bucket == NULL || !bucket->initialized ||
        now_ns <= bucket->last_refill_ns ||
        bucket->tokens == bucket->capacity) {
        if (bucket != NULL && bucket->initialized &&
            now_ns > bucket->last_refill_ns) {
            bucket->last_refill_ns = now_ns;
            bucket->refill_remainder = 0;
        }
        return;
    }

    elapsed = now_ns - bucket->last_refill_ns;
    bucket->last_refill_ns = now_ns;

    whole_seconds = elapsed / NS_PER_SECOND;
    remaining_ns = elapsed % NS_PER_SECOND;

    if (whole_seconds != 0 &&
        bucket->rate_per_sec > UINT64_MAX / whole_seconds) {
        bucket->tokens = bucket->capacity;
        bucket->refill_remainder = 0;
        return;
    }
    added = whole_seconds * bucket->rate_per_sec;

    fractional_numerator =
        remaining_ns * bucket->rate_per_sec + bucket->refill_remainder;
    fractional_tokens = fractional_numerator / NS_PER_SECOND;
    bucket->refill_remainder = fractional_numerator % NS_PER_SECOND;

    if (added > UINT64_MAX - fractional_tokens) {
        bucket->tokens = bucket->capacity;
        bucket->refill_remainder = 0;
        return;
    }
    added += fractional_tokens;

    if (added >= bucket->capacity - bucket->tokens) {
        bucket->tokens = bucket->capacity;
        bucket->refill_remainder = 0;
    } else {
        bucket->tokens += added;
    }
}

bool
token_bucket_take(struct token_bucket *bucket, uint64_t cost, uint64_t now_ns)
{
    if (bucket == NULL || !bucket->initialized || cost == 0) {
        return false;
    }

    token_bucket_refill(bucket, now_ns);
    if (bucket->tokens < cost) {
        return false;
    }

    bucket->tokens -= cost;
    return true;
}

bool
token_bucket_allow(struct token_bucket *bucket, uint64_t now_ns)
{
    return token_bucket_take(bucket, 1, now_ns);
}

uint64_t
token_bucket_available(struct token_bucket *bucket, uint64_t now_ns)
{
    if (bucket == NULL || !bucket->initialized) {
        return 0;
    }

    token_bucket_refill(bucket, now_ns);
    return bucket->tokens;
}
