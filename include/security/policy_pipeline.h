#ifndef TG_POLICY_PIPELINE_H
#define TG_POLICY_PIPELINE_H
#include "security/defense.h"
#include "security/blocklist.h"
#include "security/tcp_session.h"
struct tg_policy_decision {
    int object;
    enum tg_def_access access;
    bool static_deny, dynamic_deny, protocol_hit, rate, state_miss;
    bool tcp_checked, hit, drop;
    struct tg_tcp_result tcp;
};
/* Worker-owned state; caller supplies validated packet and monotonic time.
 * No backend-specific buffers, allocation or telemetry dependencies. */
struct tg_policy_decision tg_policy_inspect(struct tg_def_worker *,
    const struct tg_blocklist *, struct tg_tcp_table *,
    const struct tg_def_packet *, uint64_t, bool);
#endif
