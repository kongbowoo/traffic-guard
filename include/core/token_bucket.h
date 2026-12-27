#ifndef TOKEN_BUCKET_H
#define TOKEN_BUCKET_H

#include <stdbool.h>
#include <stdint.h>

/*
 * A worker-local token bucket.
 *
 * Time is supplied by the caller in monotonically increasing nanoseconds.
 * One successful consume() call spends one token. The object is not internally
 * synchronized; keep one bucket per worker or provide external synchronization.
 */
struct token_bucket {
    uint64_t capacity;
    uint64_t tokens;
    uint64_t rate_per_sec;
    uint64_t last_refill_ns;
    uint64_t refill_remainder;
    bool initialized;
};

/* Returns 0 on success, -1 for invalid arguments/configuration. */
int token_bucket_init(struct token_bucket *bucket,
                      uint64_t capacity,
                      uint64_t rate_per_sec,
                      uint64_t now_ns);

/* Returns true when one token was available and consumed. */
bool token_bucket_allow(struct token_bucket *bucket, uint64_t now_ns);

/* Consume a nonzero cost (e.g. bytes); failure does not spend tokens. */
bool token_bucket_take(struct token_bucket *bucket, uint64_t cost, uint64_t now_ns);

/* Returns the current whole-token balance after applying elapsed refill. */
uint64_t token_bucket_available(struct token_bucket *bucket, uint64_t now_ns);

#endif
