#ifndef TG_QUEUE_PLAN_H
#define TG_QUEUE_PLAN_H
#include <stdbool.h>
#include <stddef.h>

/* Reserve local workers for every port before considering remote fallbacks.
 * Workers are indexed in port-major, then queue-major order. */
static inline int tg_plan(const int *ports, unsigned nports, unsigned queues,
                          const int *cores, unsigned count, bool allow_remote,
                          int *assignment)
{
    if (!nports || nports > 2 || !queues || queues > count/nports) return -1;
    unsigned slots = nports * queues;
    for (unsigned i = 0; i < slots; ++i) assignment[i] = -1;
    for (unsigned pass = 0; pass <= (unsigned)allow_remote; ++pass) {
        for (unsigned c = 0; c < count; ++c) {
            bool used = false;
            for (unsigned i = 0; i < slots; ++i)
                if (assignment[i] == (int)c) used = true;
            if (used) continue;
            for (unsigned i = 0; i < slots; ++i) {
                if (assignment[i] >= 0) continue;
                int node = ports[i/queues];
                if (!pass && (node < 0 || cores[c] != node)) continue;
                assignment[i] = (int)c;
                break;
            }
        }
    }
    for (unsigned i = 0; i < slots; ++i)
        if (assignment[i] < 0) return -1;
    return 0;
}
#endif
