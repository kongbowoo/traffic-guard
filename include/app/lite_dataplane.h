#ifndef TG_LITE_DATAPLANE_H
#define TG_LITE_DATAPLANE_H
#include <signal.h>
#include <stdbool.h>
struct stats_collector;
struct renderer;
struct tg_lite_options {
    const char *interface, *peer, *defense_policy;
    bool inline_mode, enforce, promiscuous;
};
int tg_lite_run(const struct tg_lite_options *, volatile sig_atomic_t *,
                struct stats_collector *, struct renderer *);
#endif
