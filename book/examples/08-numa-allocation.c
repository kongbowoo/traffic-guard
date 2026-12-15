#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_debug.h>
#include <rte_eal.h>
#include <rte_lcore.h>
#include <rte_memory.h>
#include <rte_malloc.h>

#define ALLOC_SIZE 4096
#define ALIGNMENT 64

int
main(int argc, char **argv)
{
    unsigned int socket_id;
    void *memory;
    int ret = EXIT_FAILURE;

    if (rte_eal_init(argc, argv) < 0)
        rte_exit(EXIT_FAILURE, "EAL initialization failed\n");

    socket_id = rte_socket_id();
    if (socket_id == (unsigned int)SOCKET_ID_ANY) {
        fprintf(stderr, "Current lcore has no valid NUMA socket mapping\n");
        goto cleanup;
    }

    memory = rte_malloc_socket("numa_demo", ALLOC_SIZE, ALIGNMENT, (int)socket_id);
    if (memory == NULL) {
        fprintf(stderr, "rte_malloc_socket failed on socket %u\n", socket_id);
        goto cleanup;
    }

    memset(memory, 0xA5, ALLOC_SIZE);
    printf("lcore=%u socket=%u allocated=%u bytes at %p\n",
           rte_lcore_id(), socket_id, (unsigned int)ALLOC_SIZE, memory);

    rte_free(memory);
    ret = EXIT_SUCCESS;

cleanup:
    if (rte_eal_cleanup() != 0)
        ret = EXIT_FAILURE;
    return ret;
}
