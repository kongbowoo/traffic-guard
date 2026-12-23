#ifndef DPDK_ADAPTER_H
#define DPDK_ADAPTER_H

#include <stdint.h>
#include <stdbool.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>

#define DPDK_MBUF_SIZE          (2048 + sizeof(struct rte_mbuf) + RTE_PKTMBUF_HEADROOM)
#define DPDK_MBUF_CACHE_SIZE    32
#define DPDK_NUM_MBUFS          8191
#define DPDK_BURST_SIZE         32
#define DPDK_RX_RING_SIZE       512
#define DPDK_TX_RING_SIZE       512

struct dpdk_context {
    uint16_t port_id;
    struct rte_mempool *mbuf_pool;
    uint16_t nb_rx_queues;
    uint16_t nb_tx_queues;
    char port_name[RTE_ETH_NAME_MAX_LEN];
    bool port_valid;
    bool port_configured;
    bool port_started;
    bool initialized;
};

struct dpdk_port_config {
    const char *port_name;
    uint16_t nb_rx_queues;
    uint16_t nb_tx_queues;
    uint16_t rx_ring_size;
    uint16_t tx_ring_size;
    uint32_t num_mbufs;
    bool fixed_queues;
    int pool_socket;
};

int dpdk_init(struct dpdk_context *ctx, const struct dpdk_port_config *config);
int dpdk_close_port(struct dpdk_context *ctx);
void dpdk_cleanup(struct dpdk_context *ctx);

uint16_t dpdk_rx_burst(struct dpdk_context *ctx, struct rte_mbuf **pkts,
                       uint16_t nb_pkts, uint16_t queue_id);
uint16_t dpdk_tx_burst(struct dpdk_context *ctx, struct rte_mbuf **pkts,
                       uint16_t nb_pkts, uint16_t queue_id);

static inline void *dpdk_pkt_data(struct rte_mbuf *mbuf)
{
    return rte_pktmbuf_mtod(mbuf, void *);
}

static inline uint32_t dpdk_pkt_len(struct rte_mbuf *mbuf)
{
    return rte_pktmbuf_pkt_len(mbuf);
}

static inline void dpdk_pkt_free(struct rte_mbuf *mbuf)
{
    rte_pktmbuf_free(mbuf);
}

static inline void dpdk_pkt_ref(struct rte_mbuf *mbuf)
{
    rte_pktmbuf_refcnt_update(mbuf, 1);
}

bool dpdk_is_initialized(const struct dpdk_context *ctx);
int dpdk_get_mac_addr(struct dpdk_context *ctx, struct rte_ether_addr *mac_addr);
int dpdk_get_mtu(struct dpdk_context *ctx, uint16_t *mtu);
int dpdk_set_promiscuous(struct dpdk_context *ctx, bool enable);
void dpdk_print_stats(struct dpdk_context *ctx);
void dpdk_reset_stats(struct dpdk_context *ctx);

#endif /* DPDK_ADAPTER_H */
