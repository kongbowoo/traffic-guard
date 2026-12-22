#ifndef TG_DATAPLANE_H
#define TG_DATAPLANE_H
#include <stdatomic.h>
#include "stats_collector.h"
#include "display/renderer.h"
struct tg_options {
    const char *port, *peer;
    uint16_t queues, ring;
    bool inline_mode, allow_remote, fixed_queues;
};
int tg_run(const struct tg_options *, atomic_bool *, struct stats_collector *, struct renderer *);
#endif
