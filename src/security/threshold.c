#include "security/threshold.h"
#include <stdlib.h>

struct threshold { uint32_t metric; uint64_t limit; };
struct tg_policy {
    ta_engine engine;
    struct threshold rules[TA_DETECTOR_CAPACITY];
};

static int threshold(const ta_window *w, const void *config, ta_detection *out)
{
    const struct threshold *rule = config;
    const uint64_t values[] = {w->packets, w->bytes * 8, w->tcp_packets, w->udp_packets};
    uint64_t elapsed = (w->end_ns - w->start_ns) / 1000000000ULL;
    if (!elapsed || rule->metric >= TG_METRICS) return -1;
    /* Exact integer comparison, even when limit * elapsed would overflow. */
    out->risk = values[rule->metric] / elapsed >= rule->limit ? TA_SUSPICIOUS : TA_NORMAL;
    out->reason = out->risk == TA_SUSPICIOUS ? 200 + rule->metric : 0;
    return 0;
}

tg_policy *tg_compile(size_t n, const uint32_t *metrics, const uint64_t *limits)
{
    if (n > TA_DETECTOR_CAPACITY || (n && (!metrics || !limits))) return NULL;
    tg_policy *p = calloc(1, sizeof(*p));
    if (!p) return NULL;
    for (size_t i=0; i<n; ++i) {
        p->rules[i] = (struct threshold){metrics[i], limits[i]};
        if (metrics[i] >= TG_METRICS || !limits[i] ||
            ta_register(&p->engine, (ta_detector){(uint32_t)i+1, threshold, &p->rules[i]})) {
            free(p);
            return NULL;
        }
    }
    return p;
}

void tg_release(tg_policy *p) { free(p); }

int tg_match(const tg_policy *p, const tg_interval *s, uint8_t *flags, size_t cap)
{
    if (!p || !s || !s->seconds || s->seconds > 86400 || s->bytes > UINT64_MAX/8 ||
        s->tcp > s->packets || s->udp > s->packets-s->tcp ||
        cap < p->engine.count || (p->engine.count && !flags)) return -1;
    ta_window w = {.end_ns=s->seconds*1000000000ULL, .packets=s->packets,
                   .bytes=s->bytes, .tcp_packets=s->tcp, .udp_packets=s->udp};
    ta_detection out[TA_DETECTOR_CAPACITY];
    size_t written;
    int rc = ta_evaluate_window(&p->engine, &w, out, TA_DETECTOR_CAPACITY, &written);
    if (rc) return rc;
    for (size_t i=0; i<written; ++i) flags[i] = out[i].risk == TA_SUSPICIOUS;
    return 0;
}
