#include <stdio.h>
#include <stdlib.h>

#include <rte_debug.h>
#include <rte_eal.h>
#include <rte_lcore.h>

int
main(int argc, char **argv)
{
    int ret = rte_eal_init(argc, argv);
    if (ret < 0) {
        rte_exit(EXIT_FAILURE, "EAL initialization failed\n");
    }

    printf("EAL initialized successfully\n");
    printf("Main lcore: %u\n", rte_get_main_lcore());
    printf("Enabled lcores: %u\n", rte_lcore_count());

    ret = rte_eal_cleanup();
    if (ret != 0) {
        fprintf(stderr, "EAL cleanup failed: %d\n", ret);
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
