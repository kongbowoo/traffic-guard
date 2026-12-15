#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include <rte_cycles.h>
#include <rte_debug.h>
#include <rte_eal.h>
#include <rte_lcore.h>
#include <rte_timer.h>

static volatile sig_atomic_t timer_fired;

static void
timer_callback(struct rte_timer *timer, void *arg)
{
    (void)timer;
    (void)arg;
    timer_fired = 1;
}

int
main(int argc, char **argv)
{
    struct rte_timer timer;
    uint64_t ticks;
    int ret = EXIT_FAILURE;

    if (rte_eal_init(argc, argv) < 0)
        rte_exit(EXIT_FAILURE, "EAL initialization failed\n");

    if (rte_timer_subsystem_init() < 0) {
        fprintf(stderr, "timer subsystem init failed\n");
        goto cleanup_eal;
    }

    rte_timer_init(&timer);
    ticks = rte_get_timer_hz();
    if (rte_timer_reset(&timer, ticks, SINGLE, rte_lcore_id(),
                        timer_callback, NULL) < 0) {
        fprintf(stderr, "timer reset failed\n");
        goto cleanup_timer;
    }

    while (!timer_fired)
        rte_timer_manage();

    printf("Timer fired on lcore %u\n", rte_lcore_id());
    ret = EXIT_SUCCESS;

cleanup_timer:
    (void)rte_timer_stop(&timer);
    if (rte_timer_subsystem_finalize() != 0) {
        fprintf(stderr, "timer subsystem finalize failed\\n");
        ret = EXIT_FAILURE;
    }
cleanup_eal:
    if (rte_eal_cleanup() != 0)
        ret = EXIT_FAILURE;
    return ret;
}
