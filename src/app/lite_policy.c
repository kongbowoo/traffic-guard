#include "app/lite_policy.h"
#include "security/tcp_wire.h"

enum tg_frame_action tg_lite_policy_frame(struct tg_lite_policy *policy,
                                          const struct tg_frame_view *frame,
                                          uint64_t now_ns)
{
    if (!policy || !policy->worker) return TG_FRAME_PASS;
    struct tg_def_packet packet;
    policy->wire=(struct tg_tcp_result){0};
    size_t n = frame->captured_len;
    if (n > TG_DEF_PREFIX_BYTES) n = TG_DEF_PREFIX_BYTES;
    if (!tg_def_classify(frame->data, n, frame->wire_len, &packet)) {
        ++policy->unclassified;
        return TG_FRAME_PASS;
    }
    ++policy->classified;
    if(policy->enforce && tg_tcp_proxy_target(policy->worker->config,&packet)>=0) {
        packet.proxy_route=frame->ingress;
        tg_tcp_wire_prepare(&packet,frame->data,frame->captured_len);
    }
    struct tg_policy_decision d = tg_policy_inspect(policy->worker, policy->blocks,
        policy->sessions, &packet, now_ns, policy->enforce);
    policy->wire=d.tcp;policy->packet=packet;
    policy->challenges+=!!(d.tcp.events&TG_TCP_CHALLENGE);
    policy->authenticated+=!!(d.tcp.events&TG_TCP_AUTHENTICATED);
    policy->hits += d.hit;
    policy->state_miss += d.state_miss;
    policy->acl_deny += d.static_deny;
    policy->dynamic_deny += d.dynamic_deny;
    policy->protocol_hits += d.protocol_hit;
    policy->rate_hits += d.rate;
    policy->tcp_hits += d.tcp.block;
    if (d.object>=0) {
        uint64_t *v=policy->objects[d.object];
        ++v[L_RX]; v[L_BYTES]+=packet.ip_bytes; v[L_HITS]+=d.hit; v[L_DROPS]+=d.drop;
        v[L_RATE]+=d.rate; v[L_ACL]+=d.static_deny; v[L_BLOCK]+=d.dynamic_deny;
        v[L_TCP]+=d.tcp.block; v[L_MISS]+=d.state_miss; v[L_PROTOCOL]+=d.protocol_hit;
    }
    return d.hit ? TG_FRAME_DROP : TG_FRAME_PASS;
}
