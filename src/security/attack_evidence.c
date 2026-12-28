#include "security/attack_evidence.h"
#include <string.h>
#define HAS(p,c) ((p)->categories & (UINT32_C(1) << (c)))

enum tg_attack_feature tg_attack_feature(const struct tg_def_packet *p)
{
    if (HAS(p,TG_DEF_TCP_MALFORMED)) return TG_AF_TCP_MALFORMED;
    if (HAS(p,TG_DEF_TCP_FRAG)) return TG_AF_TCP_FRAG;
    if (HAS(p,TG_DEF_SYN)) return TG_AF_TCP_SYN;
    if (HAS(p,TG_DEF_SYN_ACK)) return TG_AF_TCP_SYN_ACK;
    if (HAS(p,TG_DEF_TCP))
        return HAS(p,TG_DEF_ACK) && p->tcp_valid && !p->tcp_payload ?
            TG_AF_TCP_ACK_ONLY : TG_AF_TCP_OTHER;
    if (HAS(p,TG_DEF_UDP_FRAG)) return TG_AF_UDP_FRAG;
    if (HAS(p,TG_DEF_DNS_QUERY)) return TG_AF_DNS_QUERY;
    if (HAS(p,TG_DEF_DNS_REPLY)) return TG_AF_DNS_REPLY;
    if (HAS(p,TG_DEF_DNS_SHORT)) return TG_AF_DNS_SHORT;
    if (HAS(p,TG_DEF_QUIC_PORT)) return TG_AF_UDP_443;
    if (HAS(p,TG_DEF_UDP_ALL)) return TG_AF_UDP_OTHER;
    if (HAS(p,TG_DEF_ICMP)) return TG_AF_ICMP;
    return TG_AF_OTHER;
}

static unsigned bucket(uint32_t ip,uint32_t seed)
{
    uint32_t h=ip^seed;
    h^=h>>16; h*=UINT32_C(0x7feb352d); h^=h>>15;
    h*=UINT32_C(0x846ca68b); h^=h>>16;
    return h%TG_SRC_SETS;
}

static void offer(struct tg_attack_evidence *e,uint32_t ip,uint64_t hits,
                  uint64_t bytes,uint64_t drops,uint32_t seed)
{
    if (!hits) return;
    struct tg_source_candidate *row=e->sets[bucket(ip,seed)], *min=&row[0];
    for (unsigned i=0;i<TG_SRC_WAYS;++i) {
        struct tg_source_candidate *s=&row[i];
        if (s->hits && s->ip==ip) {
            s->score+=hits;s->hits+=hits;s->bytes+=bytes;s->drops+=drops;return;
        }
        if (s->score<min->score) min=s;
    }
    *min=(struct tg_source_candidate){.score=min->score+hits,.hits=hits,
                                      .bytes=bytes,.drops=drops,.ip=ip};
}

void tg_attack_observe(struct tg_attack_evidence *e,const struct tg_def_packet *p,
                       bool hit,bool diagnostic_hit,bool dropped,uint32_t seed)
{
    enum tg_attack_feature f=tg_attack_feature(p);
    ++e->traffic[f];
    if (!hit) return;
    ++e->features[f];
    e->signals[f]+=diagnostic_hit;
    e->hit_bytes+=p->ip_bytes;
    offer(e,p->src,1,p->ip_bytes,dropped,seed);
}

void tg_attack_record(struct tg_attack_evidence *e,const struct tg_def_packet *p,
                      bool diagnostic_hit,bool dropped,uint32_t seed)
{
    tg_attack_observe(e,p,true,diagnostic_hit,dropped,seed);
}

void tg_attack_merge(struct tg_attack_evidence *dst,const struct tg_attack_evidence *src,
                     uint32_t seed)
{
    dst->hit_bytes+=src->hit_bytes;
    for (unsigned i=0;i<TG_AF_COUNT;++i) {
        dst->features[i]+=src->features[i];dst->signals[i]+=src->signals[i];
        dst->traffic[i]+=src->traffic[i];
    }
    for (unsigned i=0;i<TG_SRC_SETS;++i)
        for (unsigned j=0;j<TG_SRC_WAYS;++j) {
            const struct tg_source_candidate *s=&src->sets[i][j];
            offer(dst,s->ip,s->hits,s->bytes,s->drops,seed);
        }
}

static bool better(const struct tg_source_candidate *a,const struct tg_source_candidate *b)
{
    return a->hits>b->hits || (a->hits==b->hits && a->ip<b->ip);
}

unsigned tg_attack_top(const struct tg_attack_evidence *e,struct tg_source_candidate out[TG_SRC_TOP])
{
    unsigned n=0;
    for (unsigned i=0;i<TG_SRC_SETS;++i)
        for (unsigned j=0;j<TG_SRC_WAYS;++j) {
            const struct tg_source_candidate *s=&e->sets[i][j];
            if (!s->hits) continue;
            unsigned pos=0;
            while (pos<n && better(&out[pos],s)) ++pos;
            if (pos==TG_SRC_TOP) continue;
            if (n<TG_SRC_TOP) ++n;
            memmove(&out[pos+1],&out[pos],(n-pos-1)*sizeof(*out));
            out[pos]=*s;
        }
    return n;
}
