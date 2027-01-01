#ifndef TG_TCP_SESSION_H
#define TG_TCP_SESSION_H

#include "security/defense.h"

/* Bounded shared IPv4 TCP state. The caller allocates tg_tcp_table_size()
 * bytes with normal malloc alignment or a NUMA-aware allocator, initializes
 * once, and frees after all workers and the sweeper have stopped. */
struct tg_tcp_table;
size_t tg_tcp_table_size(void);
int tg_tcp_init(struct tg_tcp_table *, const struct tg_def_config *,
                uint32_t seed, uint64_t now_ns);

enum tg_tcp_event {
    TG_TCP_NEW = 1u << 0,
    TG_TCP_ESTABLISHED = 1u << 1,
    TG_TCP_RETRANSMIT = 1u << 2,
    TG_TCP_ORPHAN = 1u << 3,
    TG_TCP_INVALID = 1u << 4,
    TG_TCP_RATE = 1u << 5,
    TG_TCP_CONCURRENT = 1u << 6,
    TG_TCP_RESOURCE = 1u << 7,
    TG_TCP_CLOSING = 1u << 8,
    TG_TCP_HALF_OPEN = 1u << 9
};
struct tg_tcp_quota_result { uint8_t checked, exceeded, miss; };
struct tg_tcp_result {
    uint32_t events;
    bool block;  /* policy recommendation, even in monitor mode */
    struct tg_tcp_quota_result quota[TG_QUOTA_KINDS];
};
/* Stateless drops must be decided before calling this function. Monitor
 * records observed admissions even over quota, enforce does not admit them.
 * Caller provides monotonic time (per-lane sample order may differ). */
struct tg_tcp_result tg_tcp_process(struct tg_tcp_table *,
                                    const struct tg_def_packet *,
                                    uint64_t now_ns, bool enforce);
/* Main worker periodically sweeps a bounded range of sets. Safe while workers
 * poll; try-lock contention defers reclamation, never frees live pointers. */
void tg_tcp_sweep(struct tg_tcp_table *, uint64_t now_ns);
struct tg_tcp_stats {
    uint32_t active, established, closing, half_open;
    uint64_t expired;
};
/* Individual gauges are atomic; simultaneous updates can skew a live sample.
 * After joining workers, the gauges are consistent. */
struct tg_tcp_stats tg_tcp_snapshot(const struct tg_tcp_table *);

#endif
