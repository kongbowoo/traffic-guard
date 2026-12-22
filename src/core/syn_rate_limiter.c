#include "core/syn_rate_limiter.h"

#include <stddef.h>
#include <string.h>

static uint32_t
syn_source_set(uint32_t source_ipv4)
{
    /* Knuth multiplicative hash; source is kept in network byte order. */
    return (source_ipv4 * UINT32_C(2654435761)) &
           (SYN_RATE_LIMITER_SET_COUNT - 1u);
}

int
syn_rate_limiter_init(struct syn_rate_limiter *limiter,
                      uint64_t per_source_burst,
                      uint64_t per_source_rate,
                      uint64_t idle_timeout_ns)
{
    if (limiter == NULL || per_source_burst == 0 ||
        idle_timeout_ns == 0) {
        return -1;
    }

    {
        struct token_bucket validation_bucket;
        if (token_bucket_init(&validation_bucket, per_source_burst,
                              per_source_rate, 0) != 0) {
            return -1;
        }
    }

    memset(limiter, 0, sizeof(*limiter));
    limiter->per_source_burst = per_source_burst;
    limiter->per_source_rate = per_source_rate;
    limiter->idle_timeout_ns = idle_timeout_ns;
    return 0;
}

bool
syn_rate_limiter_allow(struct syn_rate_limiter *limiter,
                       uint32_t source_ipv4,
                       uint64_t now_ns)
{
    struct syn_rate_entry *set_entries;
    struct syn_rate_entry *candidate = NULL;
    uint32_t set_index;

    if (limiter == NULL || limiter->per_source_burst == 0 ||
        limiter->idle_timeout_ns == 0) {
        return false;
    }

    set_index = syn_source_set(source_ipv4);
    set_entries = &limiter->entries[set_index * SYN_RATE_LIMITER_WAYS];

    for (uint32_t way = 0; way < SYN_RATE_LIMITER_WAYS; way++) {
        struct syn_rate_entry *entry = &set_entries[way];

        if (entry->occupied && entry->source_ipv4 == source_ipv4) {
            if (now_ns >= entry->last_seen_ns &&
                now_ns - entry->last_seen_ns >= limiter->idle_timeout_ns) {
                entry->occupied = false;
                candidate = entry;
                break;
            }

            if (now_ns >= entry->last_seen_ns) {
                entry->last_seen_ns = now_ns;
            }
            return token_bucket_allow(&entry->bucket, now_ns);
        }

        if (!entry->occupied) {
            candidate = entry;
            break;
        }

        if (candidate == NULL ||
            entry->last_seen_ns < candidate->last_seen_ns) {
            candidate = entry;
        }
    }

    if (candidate == NULL) {
        return false;
    }

    candidate->source_ipv4 = source_ipv4;
    candidate->last_seen_ns = now_ns;
    candidate->occupied = true;

    if (token_bucket_init(&candidate->bucket,
                          limiter->per_source_burst,
                          limiter->per_source_rate,
                          now_ns) != 0) {
        candidate->occupied = false;
        return false;
    }

    return token_bucket_allow(&candidate->bucket, now_ns);
}
