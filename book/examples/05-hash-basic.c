#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include <rte_debug.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_hash.h>
#include <rte_jhash.h>

int
main(int argc, char **argv)
{
    struct rte_hash_parameters params = {
        .name = "demo_hash",
        .entries = 1024,
        .key_len = sizeof(uint32_t),
        .hash_func = rte_jhash,
        .hash_func_init_val = 0,
        .socket_id = rte_socket_id(),
        .extra_flag = 0
    };
    struct rte_hash *hash = NULL;
    uint32_t key = 42;
    uint64_t stored_value = 2026;
    void *data = NULL;
    int ret = EXIT_FAILURE;

    if (rte_eal_init(argc, argv) < 0)
        rte_exit(EXIT_FAILURE, "EAL initialization failed\n");

    hash = rte_hash_create(&params);
    if (hash == NULL) {
        fprintf(stderr, "hash create failed: %s\n", rte_strerror(rte_errno));
        goto cleanup;
    }

    if (rte_hash_add_key_data(hash, &key, &stored_value) < 0) {
        fprintf(stderr, "hash insert failed\n");
        goto cleanup_hash;
    }

    if (rte_hash_lookup_data(hash, &key, &data) < 0) {
        fprintf(stderr, "hash lookup failed\n");
        goto cleanup_hash;
    }

    printf("key=%u value=%llu\n", key, (unsigned long long)*(uint64_t *)data);
    if (rte_hash_del_key(hash, &key) < 0) {
        fprintf(stderr, "hash delete failed\n");
        goto cleanup_hash;
    }

    ret = EXIT_SUCCESS;

cleanup_hash:
    rte_hash_free(hash);
cleanup:
    if (rte_eal_cleanup() != 0)
        ret = EXIT_FAILURE;
    return ret;
}
