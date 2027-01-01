#include "security/policy_pipeline.h"
#include "security/tcp_wire.h"
struct tg_policy_decision tg_policy_inspect(struct tg_def_worker *w,
    const struct tg_blocklist *blocks, struct tg_tcp_table *sessions,
    const struct tg_def_packet *p, uint64_t now_ns, bool enforce)
{
    struct tg_policy_decision d = {.object=-1};
    if (!w || !p) return d;
    d.object=tg_def_match_endpoint(w->config,p,false);
    d.access=tg_def_access_check(w,p,d.object);
    d.static_deny=d.access==TG_DEF_ACCESS_DENY;
    d.dynamic_deny=d.access==TG_DEF_ACCESS_NONE &&
        tg_block_contains(blocks,d.object,p->src,now_ns);
    bool denied=d.static_deny || d.dynamic_deny;
    d.protocol_hit=!denied && tg_def_discard_check(w,p,d.object);
    denied |= d.protocol_hit;
    if (!denied) d.rate=tg_def_rate_check(w,p,d.object,now_ns,&d.state_miss);
    d.hit=denied || d.rate;
    if (sessions && !denied && (!d.hit || !enforce)) {
        d.tcp_checked=true;
        int target=enforce?tg_tcp_proxy_target(w->config,p):-1;
        if(target>=0 && !p->proxy_wire_ok) {
            d.tcp=(struct tg_tcp_result){.block=true,.events=TG_TCP_PROXY_INVALID,.owner=(uint8_t)target,
                .advanced_checked=1u<<TG_TCP_ADV_PROXY,.advanced_exceeded=1u<<TG_TCP_ADV_PROXY};
        } else d.tcp=tg_tcp_process(sessions,p,now_ns,enforce);
        if(d.tcp.advanced_checked && d.tcp.owner<w->config->objects)
            for(unsigned k=0;k<TG_TCP_ADV_KINDS;++k) {
                unsigned bit=1u<<k;
                if(d.tcp.advanced_checked&bit) {
                    struct tg_def_rule_stats *r=&w->interval.advanced[d.tcp.owner][k];
                    ++r->matched;r->exceeded+=!!(d.tcp.advanced_exceeded&bit);
                    r->state_miss+=!!(d.tcp.advanced_miss&bit);
                }
            }
        /* Only inbound new-flow admissions return quota results; reverse
         * packets and existing-flow retransmissions are not quota matches. */
        if (d.object>=0 && (d.tcp.quota[TG_QUOTA_NEW].checked ||
            d.tcp.quota[TG_QUOTA_CONCURRENT].checked || d.tcp.quota[TG_QUOTA_HALF_OPEN].checked))
            for (unsigned k=0;k<TG_QUOTA_KINDS;++k)
                for (unsigned scope=0;scope<TG_DEF_SCOPES;++scope) {
                    unsigned bit=1u<<scope;
                    const struct tg_tcp_quota_result *q=&d.tcp.quota[k];
                    if (q->checked & bit) {
                        struct tg_def_rule_stats *r=&w->interval.tcp[d.object][k][scope];
                        ++r->matched;
                        r->exceeded+=!!(q->exceeded & bit);
                        r->state_miss+=!!(q->miss & bit);
                    }
                }
        d.hit |= d.tcp.block;
        d.state_miss |= !!(d.tcp.events & TG_TCP_RESOURCE);
    }
    d.drop=d.hit && enforce;
    return d;
}
