#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_debug.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>

#define POOL_SIZE 1024
#define CACHE_SIZE 0
#define DATA_ROOM_SIZE RTE_MBUF_DEFAULT_BUF_SIZE

int
main(int argc, char **argv)
{
    struct rte_mempool *pool = NULL;
    struct rte_mbuf *m = NULL;
    char *data;
    const char payload[] = "DPDK mbuf lifecycle demo";
    int ret = EXIT_FAILURE;

    if (rte_eal_init(argc, argv) < 0) {
        rte_exit(EXIT_FAILURE, "EAL initialization failed\n");
    }

    pool = rte_pktmbuf_pool_create("demo_pool", POOL_SIZE, CACHE_SIZE, 0,
                                   DATA_ROOM_SIZE, rte_socket_id());
    if (pool == NULL) {
        fprintf(stderr, "mempool creation failed: %s\n", rte_strerror(rte_errno));
        goto out;
    }

    m = rte_pktmbuf_alloc(pool);
    if (m == NULL) {
        fprintf(stderr, "mbuf allocation failed\n");
        goto out;
    }

    data = (char *)rte_pktmbuf_append(m, sizeof(payload));
    if (data == NULL) {
        fprintf(stderr, "not enough tailroom\n");
        goto out;
    }

    memcpy(data, payload, sizeof(payload));
    printf("packet length: %u\n", rte_pktmbuf_pkt_len(m));
    printf("payload: %s\n", rte_pktmbuf_mtod(m, char *));

    ret = EXIT_SUCCESS;

out:
    if (m != NULL) {
        rte_pktmbuf_free(m);
    }
    if (pool != NULL) {
        rte_mempool_free(pool);
    }
    {
        int cleanup_ret = rte_eal_cleanup();
        if (cleanup_ret != 0) {
            fprintf(stderr, "EAL cleanup failed: %d\n", cleanup_ret);
            ret = EXIT_FAILURE;
        }
    }
    return ret;
}
