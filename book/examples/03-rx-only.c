#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include <rte_debug.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_pause.h>

#define RX_BURST 32
#define NUM_MBUFS 8191
#define MBUF_CACHE 256
#define RX_DESC 1024

static volatile sig_atomic_t force_quit;

static void
handle_signal(int signum)
{
    (void)signum;
    force_quit = 1;
}

int
main(int argc, char **argv)
{
    uint16_t port_id = 0;
    struct rte_mempool *pool = NULL;
    struct rte_eth_conf port_conf = {0};
    struct rte_eth_dev_info dev_info;
    struct rte_eth_rxconf rx_conf;
    uint16_t nb_ports;
    uint16_t nb_rx_queues;
    uint16_t nb_tx_queues;
    uint16_t nb_desc = RX_DESC;
    /* Descriptor adjustment validates both directions even with no TX queue. */
    uint16_t nb_tx_desc = RX_DESC;
    int ret = EXIT_FAILURE;
    int port_started = 0;
    int port_configured = 0;
    uint64_t packets = 0;
    uint64_t bytes = 0;

    if (rte_eal_init(argc, argv) < 0)
        rte_exit(EXIT_FAILURE, "EAL initialization failed\n");

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    nb_ports = rte_eth_dev_count_avail();
    if (nb_ports == 0) {
        fprintf(stderr, "No available DPDK Ethernet port\n");
        goto cleanup_eal;
    }
    if (!rte_eth_dev_is_valid_port(port_id)) {
        fprintf(stderr, "Port %u is not valid\n", port_id);
        goto cleanup_eal;
    }

    if (rte_eth_dev_info_get(port_id, &dev_info) != 0) {
        fprintf(stderr, "Cannot query port %u information\n", port_id);
        goto cleanup_eal;
    }
    nb_rx_queues = 1;
    nb_tx_queues = 0;

    pool = rte_pktmbuf_pool_create("rx_only_pool", NUM_MBUFS, MBUF_CACHE, 0,
                                   RTE_MBUF_DEFAULT_BUF_SIZE, rte_eth_dev_socket_id(port_id));
    if (pool == NULL) {
        fprintf(stderr, "Cannot create mbuf pool\n");
        goto cleanup_eal;
    }

    ret = rte_eth_dev_configure(port_id, nb_rx_queues, nb_tx_queues, &port_conf);
    if (ret < 0) {
        fprintf(stderr, "Port configure failed: %d\n", ret);
        goto cleanup_pool;
    }

    port_configured = 1;

    ret = rte_eth_dev_adjust_nb_rx_tx_desc(port_id, &nb_desc, &nb_tx_desc);
    if (ret < 0) {
        fprintf(stderr, "Descriptor adjustment failed: %d\n", ret);
        goto cleanup_port;
    }

    rx_conf = dev_info.default_rxconf;
    ret = rte_eth_rx_queue_setup(port_id, 0, nb_desc,
                                 rte_eth_dev_socket_id(port_id),
                                 &rx_conf, pool);
    if (ret < 0) {
        fprintf(stderr, "RX queue setup failed: %d\n", ret);
        goto cleanup_port;
    }

    ret = rte_eth_dev_start(port_id);
    if (ret < 0) {
        fprintf(stderr, "Port start failed: %d\n", ret);
        goto cleanup_port;
    }

    printf("Receiving on DPDK port %u, RX queue 0. Press Ctrl+C to stop.\n",
           port_id);
    port_started = 1;
    ret = EXIT_SUCCESS;

    while (!force_quit) {
        struct rte_mbuf *pkts[RX_BURST];
        uint16_t n = rte_eth_rx_burst(port_id, 0, pkts, RX_BURST);

        for (uint16_t i = 0; i < n; i++) {
            packets++;
            bytes += rte_pktmbuf_pkt_len(pkts[i]);
            rte_pktmbuf_free(pkts[i]);
        }

        if (n == 0)
            rte_pause();

        if ((packets != 0) && ((packets & ((1U << 20) - 1)) == 0))
            printf("RX packets=%" PRIu64 " bytes=%" PRIu64 "\n", packets, bytes);
    }

    printf("Final RX packets=%" PRIu64 " bytes=%" PRIu64 "\n", packets, bytes);

cleanup_port:
    if (port_configured) {
        if (port_started && rte_eth_dev_stop(port_id) != 0)
            ret = EXIT_FAILURE;
        if (rte_eth_dev_close(port_id) != 0)
            ret = EXIT_FAILURE;
    }
cleanup_pool:
    if (pool != NULL)
        rte_mempool_free(pool);
cleanup_eal:
    if (rte_eal_cleanup() != 0)
        ret = EXIT_FAILURE;
    return ret;
}
