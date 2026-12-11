#include <inttypes.h>
#include <stdalign.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define DEMO_CACHE_LINE_SIZE 64
#define WORKER_COUNT 4

struct worker_counters {
    alignas(DEMO_CACHE_LINE_SIZE) uint64_t packets;
    uint64_t bytes;
    uint64_t drops;
    unsigned char padding[DEMO_CACHE_LINE_SIZE - 3 * sizeof(uint64_t)];
};

_Static_assert(sizeof(struct worker_counters) == DEMO_CACHE_LINE_SIZE,
               "worker_counters must occupy one demo cache line");

int
main(void)
{
    struct worker_counters counters[WORKER_COUNT] = {0};

    for (unsigned int i = 0; i < WORKER_COUNT; i++) {
        counters[i].packets = (uint64_t)(i + 1) * 1000;
        counters[i].bytes = counters[i].packets * 128;
        counters[i].drops = i;
    }

    for (unsigned int i = 0; i < WORKER_COUNT; i++) {
        printf("worker=%u packets=%" PRIu64 " bytes=%" PRIu64
               " drops=%" PRIu64 "\\n",
               i, counters[i].packets, counters[i].bytes, counters[i].drops);
    }

    return EXIT_SUCCESS;
}
