#include "security/rate_detector.h"
#include <math.h>
static int evaluate(const ta_window *w, const ta_rate_config *c,
                    ta_detection *r, uint64_t count, uint32_t reason)
{
    if (!w || !c || !r || w->end_ns <= w->start_ns ||
        count > w->packets || !isfinite(c->min_pps) ||
        !isfinite(c->min_fraction) || c->min_pps <= 0 ||
        c->min_fraction <= 0 || c->min_fraction > 1 || !c->min_samples)
        return -1;
    double pps = (double)count * 1e9 / (double)(w->end_ns-w->start_ns);
    double fraction = w->packets ? (double)count / (double)w->packets : 0;
    r->risk = count >= c->min_samples && pps >= c->min_pps &&
              fraction >= c->min_fraction ? TA_SUSPICIOUS : TA_NORMAL;
    r->reason = r->risk == TA_SUSPICIOUS ? reason : 0;
    return 0;
}
int ta_syn_evaluate(const ta_window *w, const void *c, ta_detection *r)
{ return w ? evaluate(w,c,r,w->initial_syn,TA_REASON_SYN_RATE) : -1; }
int ta_udp_evaluate(const ta_window *w, const void *c, ta_detection *r)
{ return w ? evaluate(w,c,r,w->udp_packets,TA_REASON_UDP_RATE) : -1; }
