#include "security/detection.h"

int ta_register(ta_engine *e, ta_detector d)
{
    if (!e || !d.id || !d.evaluate || e->count >= TA_DETECTOR_CAPACITY)
        return -1;
    for (size_t i = 0; i < e->count; ++i)
        if (e->modules[i].id == d.id) return -1;
    e->modules[e->count++] = d;
    return 0;
}

int ta_evaluate_window(const ta_engine *e, const ta_window *w,
                       ta_detection *out, size_t capacity, size_t *written)
{
    if (!written) return -1;
    *written = 0;
    if (!e || !w || e->count > TA_DETECTOR_CAPACITY ||
        w->end_ns <= w->start_ns || w->initial_syn > w->packets ||
        w->udp_packets > w->packets - w->initial_syn ||
        capacity < e->count || (e->count && !out)) return -1;
    for (size_t i = 0; i < e->count; ++i) {
        const ta_detector *d = &e->modules[i];
        ta_detection result = {0};
        if (!d->evaluate || d->evaluate(w, d->config, &result) ||
            (result.risk != TA_NORMAL && result.risk != TA_SUSPICIOUS))
            return -2;
        result.detector_id = d->id;
        result.service_id = w->service_id;
        result.start_ns = w->start_ns;
        result.end_ns = w->end_ns;
        out[i] = result;
    }
    *written = e->count;
    return 0;
}
