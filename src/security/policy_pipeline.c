#include "security/policy_pipeline.h"
#include "security/tcp_wire.h"
#include "security/udp_session.h"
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
    if (!denied) {
        struct tg_def_packet tagged;
        const struct tg_def_packet *rate_packet=p;
        enum tg_udp_association assoc=TG_UDP_NOT_CANDIDATE;
        if(d.object>=0 && w->config->object[d.object].udp_correlation)
            assoc=tg_udp_response(w->udp,p,(unsigned)d.object,now_ns);
        if(assoc==TG_UDP_UNMATCHED){
            tagged=*p;
            tagged.categories|=UINT64_C(1)<<TG_DEF_UDP_UNMATCHED_RESPONSE;
            rate_packet=&tagged;
        }
        d.rate=tg_def_rate_check(w,rate_packet,d.object,now_ns,&d.state_miss);
        if(assoc==TG_UDP_UNKNOWN){
            /* Unknown is not a rate violation; count uncertainty in the
             * corresponding rule and retain independent stateless limits. */
            d.state_miss=true;
            const struct tg_def_object *o=&w->config->object[d.object];
            for(unsigned i=0;i<o->count;++i){
                unsigned id=o->rules[i];
                if(w->config->rule[id].selector==TG_DEF_UDP_UNMATCHED_RESPONSE){
                    ++w->stats[id].matched;++w->stats[id].state_miss;
                    ++w->interval.rate[id].matched;++w->interval.rate[id].state_miss;
                }
            }
        }
    }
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
    if(w->udp && !d.drop && p->transport==17 && p->ports_valid){
        int source=tg_def_match_endpoint(w->config,p,true);
        if(source>=0 && w->config->object[source].udp_correlation &&
           !tg_udp_record(w->udp,p,(unsigned)source,now_ns))d.state_miss=true;
    }
    return d;
}
