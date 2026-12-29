#include "app/lite_policy.h"

enum tg_frame_action tg_lite_policy_frame(struct tg_lite_policy *policy,
                                          const struct tg_frame_view *frame,
                                          uint64_t now_ns)
{
    if (!policy || !policy->worker) return TG_FRAME_PASS;
    struct tg_def_packet packet;
    size_t n = frame->captured_len;
    if (n > TG_DEF_PREFIX_BYTES) n = TG_DEF_PREFIX_BYTES;
    if (!tg_def_classify(frame->data, n, frame->wire_len, &packet)) {
        ++policy->unclassified;
        return TG_FRAME_PASS;
    }
    ++policy->classified;
    struct tg_policy_decision d = tg_policy_inspect(policy->worker, policy->blocks,
        policy->sessions, &packet, now_ns, policy->enforce);
    policy->hits += d.hit;
    policy->state_miss += d.state_miss;
    policy->acl_deny += d.static_deny;
    policy->dynamic_deny += d.dynamic_deny;
    policy->protocol_hits += d.protocol_hit;
    policy->rate_hits += d.rate;
    policy->tcp_hits += d.tcp.block;
    return d.hit ? TG_FRAME_DROP : TG_FRAME_PASS;
}
