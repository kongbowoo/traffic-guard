#ifndef TG_LITE_POLICY_H
#define TG_LITE_POLICY_H
#include "app/frame_pipeline.h"
#include "security/policy_pipeline.h"

/* One owner for both RX directions; one rate budget for both ports. */
/* TG5 object interval counters, same ordering as the DPDK collector. */
enum tg_lite_metric { L_RX,L_BYTES,L_HITS,L_DROPS,L_RATE,L_ACL,L_BLOCK,L_TCP,L_MISS,L_PROTOCOL,L_COUNT };
struct tg_lite_policy {
    struct tg_def_worker *worker;
    struct tg_tcp_table *sessions;
    const struct tg_blocklist *blocks;
    bool enforce;
    struct tg_tcp_result wire;
    struct tg_def_packet packet;
    uint64_t challenges, authenticated;
    uint64_t classified, unclassified, hits, state_miss;
    uint64_t acl_deny, dynamic_deny, protocol_hits, rate_hits, tcp_hits;
    uint64_t objects[TG_DEF_OBJECTS][L_COUNT];
};
/* Return the recommendation (even in monitor mode), not the actual TX action.
 * Unclassified traffic uses the same pass-through behavior as DPDK. */
enum tg_frame_action tg_lite_policy_frame(struct tg_lite_policy *,
                                          const struct tg_frame_view *, uint64_t);
#endif
