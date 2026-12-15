#include "dpdk_adapter.h"
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <rte_ethdev.h>
#include <rte_memory.h>

/* Ethernet configuration */
static const struct rte_eth_conf eth_conf = {
    .rxmode = {
        .max_rx_pkt_len = RTE_ETHER_MAX_LEN,
        .split_hdr_size = 0,
    },
    .rx_adv_conf = {
        .rss_conf = {
            .rss_key = NULL,
            .rss_hf = ETH_RSS_IP,
        },
    },
    .txmode = {
        .mq_mode = ETH_MQ_TX_NONE,
    },
};

/* Initialize DPDK environment and context */
int dpdk_init(struct dpdk_context *ctx, const struct dpdk_port_config *config)
{
    if (!ctx || !config) {
        fprintf(stderr, "Invalid parameters\n");
        return -1;
    }

    if (config->nb_rx_queues == 0 || config->nb_tx_queues == 0 ||
        config->rx_ring_size == 0 || config->tx_ring_size == 0 ||
        config->num_mbufs == 0 || !config->port_name) {
        fprintf(stderr, "Invalid DPDK port configuration\n");
        return -1;
    }

    memset(ctx, 0, sizeof(struct dpdk_context));
    ctx->nb_rx_queues = config->nb_rx_queues;
    ctx->nb_tx_queues = config->nb_tx_queues;
    strncpy(ctx->port_name, config->port_name, RTE_ETH_NAME_MAX_LEN - 1);

    /* Find the requested port; never silently attach to another NIC. */
    uint16_t port_id = 0;
    RTE_ETH_FOREACH_DEV(port_id) {
        char name[RTE_ETH_NAME_MAX_LEN];
        if (rte_eth_dev_get_name_by_port(port_id, name) == 0 &&
            strcmp(name, config->port_name) == 0) {
            ctx->port_id = port_id;
            ctx->port_valid = true;
            break;
        }
    }

    if (!ctx->port_valid || !rte_eth_dev_is_valid_port(ctx->port_id)) {
        fprintf(stderr, "No valid DPDK port found\n");
        return -1;
    }

    struct rte_eth_dev_info dev_info;
    if (rte_eth_dev_info_get(ctx->port_id, &dev_info) != 0) {
        fprintf(stderr, "Cannot query DPDK port %u capabilities\n", ctx->port_id);
        return -1;
    }
    if (config->nb_rx_queues > dev_info.max_rx_queues ||
        config->nb_tx_queues > dev_info.max_tx_queues) {
        fprintf(stderr, "Requested queues exceed port %u capabilities (RX=%u TX=%u)\n",
                ctx->port_id, dev_info.max_rx_queues, dev_info.max_tx_queues);
        return -1;
    }

    int socket_id = rte_eth_dev_socket_id(ctx->port_id);
    if (socket_id == SOCKET_ID_ANY)
        socket_id = (int)rte_socket_id();

    uint16_t rx_desc = config->rx_ring_size;
    uint16_t tx_desc = config->tx_ring_size;
    int ret = rte_eth_dev_adjust_nb_rx_tx_desc(ctx->port_id, &rx_desc, &tx_desc);
    if (ret < 0) {
        fprintf(stderr, "Invalid RX/TX descriptor counts for port %u: %d\n",
                ctx->port_id, ret);
        return -1;
    }

    /* Create mbuf pool */
    char pool_name[64];
    snprintf(pool_name, sizeof(pool_name), "mbuf_pool_%u", ctx->port_id);

    ctx->mbuf_pool = rte_pktmbuf_pool_create(
        pool_name,
        config->num_mbufs,
        DPDK_MBUF_CACHE_SIZE,
        0,
        DPDK_MBUF_SIZE,
        socket_id
    );

    if (!ctx->mbuf_pool) {
        fprintf(stderr, "Failed to create mbuf pool\n");
        dpdk_cleanup(ctx);
        return -1;
    }

    /* Configure the port */
    struct rte_eth_conf port_conf = eth_conf;
    struct rte_eth_rxconf rx_conf;
    struct rte_eth_txconf tx_conf;

    memset(&rx_conf, 0, sizeof(rx_conf));
    rx_conf.rx_thresh.pthresh = 8;
    rx_conf.rx_thresh.hthresh = 4;
    rx_conf.rx_thresh.wthresh = 4;
    rx_conf.rx_free_thresh = 32;

    memset(&tx_conf, 0, sizeof(tx_conf));
    tx_conf.tx_thresh.pthresh = 32;
    tx_conf.tx_thresh.hthresh = 0;
    tx_conf.tx_thresh.wthresh = 0;
    tx_conf.tx_free_thresh = 32;

    ret = rte_eth_dev_configure(ctx->port_id,
                                     config->nb_rx_queues,
                                     config->nb_tx_queues,
                                     &port_conf);
    if (ret < 0) {
        fprintf(stderr, "Failed to configure port %u: %s\n",
                ctx->port_id, rte_strerror(-ret));
        dpdk_cleanup(ctx);
        return -1;
    }

    ctx->port_configured = true;

    /* Setup RX queues */
    for (uint16_t q = 0; q < config->nb_rx_queues; q++) {
        ret = rte_eth_rx_queue_setup(ctx->port_id, q,
                                      rx_desc,
                                      socket_id,
                                      &rx_conf,
                                      ctx->mbuf_pool);
        if (ret < 0) {
            fprintf(stderr, "Failed to setup RX queue %u: %s\n",
                    q, rte_strerror(-ret));
            dpdk_cleanup(ctx);
            return -1;
        }
    }

    /* Setup TX queues */
    for (uint16_t q = 0; q < config->nb_tx_queues; q++) {
        ret = rte_eth_tx_queue_setup(ctx->port_id, q,
                                      tx_desc,
                                      socket_id,
                                      &tx_conf);
        if (ret < 0) {
            fprintf(stderr, "Failed to setup TX queue %u: %s\n",
                    q, rte_strerror(-ret));
            dpdk_cleanup(ctx);
            return -1;
        }
    }

    /* Start the port */
    ret = rte_eth_dev_start(ctx->port_id);
    if (ret < 0) {
        fprintf(stderr, "Failed to start port %u: %s\n",
                ctx->port_id, rte_strerror(-ret));
        dpdk_cleanup(ctx);
        return -1;
    }
    ctx->port_started = true;

    /* Set promiscuous mode; report unsupported or failed configuration. */
    ret = rte_eth_promiscuous_enable(ctx->port_id);
    if (ret < 0)
        fprintf(stderr, "Warning: promiscuous mode unavailable on port %u: %d\n",
                ctx->port_id, ret);

    ctx->initialized = true;

    printf("DPDK initialized successfully on port %u (%s)\n",
           ctx->port_id, ctx->port_name);

    return 0;
}

/* Cleanup DPDK resources */
void dpdk_cleanup(struct dpdk_context *ctx)
{
    if (!ctx) {
        return;
    }

    if (ctx->port_valid && ctx->port_configured) {
        if (ctx->port_started && rte_eth_dev_stop(ctx->port_id) < 0)
            fprintf(stderr, "Warning: failed to stop DPDK port %u\n", ctx->port_id);
        if (rte_eth_dev_close(ctx->port_id) < 0)
            fprintf(stderr, "Warning: failed to close DPDK port %u\n", ctx->port_id);
    }
    ctx->port_started = false;
    ctx->port_configured = false;
    ctx->initialized = false;

    if (ctx->mbuf_pool) {
        rte_mempool_free(ctx->mbuf_pool);
        ctx->mbuf_pool = NULL;
    }
}

/* Receive burst of packets */
uint16_t dpdk_rx_burst(struct dpdk_context *ctx,
                        struct rte_mbuf **pkts,
                        uint16_t nb_pkts,
                        uint16_t queue_id)
{
    if (!ctx || !ctx->initialized) {
        return 0;
    }

    if (queue_id >= ctx->nb_rx_queues) {
        return 0;
    }

    return rte_eth_rx_burst(ctx->port_id, queue_id, pkts, nb_pkts);
}

/* Transmit burst of packets */
uint16_t dpdk_tx_burst(struct dpdk_context *ctx,
                        struct rte_mbuf **pkts,
                        uint16_t nb_pkts,
                        uint16_t queue_id)
{
    if (!ctx || !ctx->initialized) {
        return 0;
    }

    if (queue_id >= ctx->nb_tx_queues) {
        return 0;
    }

    return rte_eth_tx_burst(ctx->port_id, queue_id, pkts, nb_pkts);
}

/* Check if DPDK is initialized */
bool dpdk_is_initialized(const struct dpdk_context *ctx)
{
    return ctx ? ctx->initialized : false;
}

/* Get port MAC address */
int dpdk_get_mac_addr(struct dpdk_context *ctx, struct rte_ether_addr *mac_addr)
{
    if (!ctx || !ctx->initialized || !mac_addr) {
        return -1;
    }

    return rte_eth_macaddr_get(ctx->port_id, mac_addr);
}

/* Get port MTU */
int dpdk_get_mtu(struct dpdk_context *ctx, uint16_t *mtu)
{
    if (!ctx || !ctx->initialized || !mtu) {
        return -1;
    }

    struct rte_eth_dev_info dev_info;
    rte_eth_dev_info_get(ctx->port_id, &dev_info);
    *mtu = dev_info.mtu;

    return 0;
}

/* Set promiscuous mode */
int dpdk_set_promiscuous(struct dpdk_context *ctx, bool enable)
{
    if (!ctx || !ctx->initialized) {
        return -1;
    }

    if (enable) {
        rte_eth_promiscuous_enable(ctx->port_id);
    } else {
        rte_eth_promiscuous_disable(ctx->port_id);
    }

    return 0;
}

/* Print port statistics */
void dpdk_print_stats(struct dpdk_context *ctx)
{
    if (!ctx || !ctx->initialized) {
        return;
    }

    struct rte_eth_stats stats;
    if (rte_eth_stats_get(ctx->port_id, &stats) == 0) {
        printf("\n=== Port %u Statistics ===\n", ctx->port_id);
        printf("  RX packets: %lu\n", stats.ipackets);
        printf("  RX bytes:   %lu\n", stats.ibytes);
        printf("  RX errors:  %lu\n", stats.ierrors);
        printf("  RX missed:  %lu\n", stats.imissed);
        printf("  TX packets: %lu\n", stats.opackets);
        printf("  TX bytes:   %lu\n", stats.obytes);
        printf("  TX errors:  %lu\n", stats.oerrors);
        printf("========================\n\n");
    }
}

/* Reset port statistics */
void dpdk_reset_stats(struct dpdk_context *ctx)
{
    if (!ctx || !ctx->initialized) {
        return;
    }

    rte_eth_stats_reset(ctx->port_id);
}