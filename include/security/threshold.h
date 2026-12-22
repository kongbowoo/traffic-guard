#ifndef TG_THRESHOLD_H
#define TG_THRESHOLD_H
#include "security/detection.h"

enum tg_metric { TG_PPS, TG_BPS, TG_TCP, TG_UDP, TG_METRICS };
/* Counters are interval deltas, never cumulative values. */
typedef struct {
    uint64_t seconds, packets, bytes, tcp, udp;
} tg_interval;

/* Build a complete immutable policy. Reject the whole generation on error. */
typedef struct tg_policy tg_policy;
tg_policy *tg_compile(size_t count, const uint32_t *metrics, const uint64_t *limits);
void tg_release(tg_policy *policy);
/* Per-rule flags are returned in input order. No allocation in evaluation. */
int tg_match(const tg_policy *policy, const tg_interval *sample, uint8_t *flags, size_t capacity);
#endif
