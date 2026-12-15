#include <stdio.h>
#include <stdlib.h>

#include <rte_debug.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_ring.h>

int
main(int argc, char **argv)
{
    struct rte_ring *ring;
    int values[] = {10, 20, 30, 40};
    int *value;
    void *obj = NULL;
    int ret = EXIT_FAILURE;

    if (rte_eal_init(argc, argv) < 0)
        rte_exit(EXIT_FAILURE, "EAL initialization failed\n");

    ring = rte_ring_create("demo_ring", 8, rte_socket_id(), 0);
    if (ring == NULL) {
        fprintf(stderr, "ring create failed: %s\n", rte_strerror(rte_errno));
        goto cleanup;
    }

    for (unsigned int i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        if (rte_ring_enqueue(ring, &values[i]) != 0) {
            fprintf(stderr, "enqueue failed at index %u\n", i);
            goto cleanup_ring;
        }
    }

    while (rte_ring_dequeue(ring, &obj) == 0) {
        value = obj;
        printf("dequeued: %d\n", *value);
    }

    ret = EXIT_SUCCESS;

cleanup_ring:
    rte_ring_free(ring);
cleanup:
    if (rte_eal_cleanup() != 0)
        ret = EXIT_FAILURE;
    return ret;
}
