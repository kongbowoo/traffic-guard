#ifndef SYN_RATE_LIMITER_H
#define SYN_RATE_LIMITER_H

#include "core/token_bucket.h"

#include <stdbool.h>
#include <stdint.h>

/* Fixed memory footprint: 256 hash sets, four entries per set. */
#define SYN_RATE_LIMITER_SET_COUNT 256u
#define SYN_RATE_LIMITER_WAYS 4u
#define SYN_RATE_LIMITER_CAPACITY (SYN_RATE_LIMITER_SET_COUNT * SYN_RATE_LIMITER_WAYS)

struct syn_rate_entry {
    uint32_t source_ipv4;
    uint64_t last_seen_ns;
    bool occupied;
    struct token_bucket bucket;
};

struct syn_rate_limiter {
    uint64_t per_source_burst;
    uint64_t per_source_rate;
    uint64_t idle_timeout_ns;
    struct syn_rate_entry entries[SYN_RATE_LIMITER_CAPACITY];
};

/* Initialize a bounded, worker-local IPv4 source SYN limiter. */
int syn_rate_limiter_init(struct syn_rate_limiter *limiter,
                          uint64_t per_source_burst,
                          uint64_t per_source_rate,
                          uint64_t idle_timeout_ns);

/*
 * Consume one token for source_ipv4.
 * Returns false when the source exceeds its configured rate.
 * The caller supplies monotonic nanoseconds.
 *
 * The table is bounded and set-associative. On a full set, the least recently
 * seen entry is replaced; deployments should combine this with a global cap
 * to reduce state churn under spoofed-source floods.
 */
bool syn_rate_limiter_allow(struct syn_rate_limiter *limiter,
                            uint32_t source_ipv4,
                            uint64_t now_ns);

#endif
