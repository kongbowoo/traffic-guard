#include "security/udp_session.h"
#include <stdatomic.h>
#include <string.h>
#define SETS 1024u
#define WAYS 4u
#define TRIES 32u
#define BIT(x) (UINT64_C(1) << (x))
_Static_assert(SETS*WAYS==TG_UDP_CORRELATION_CAPACITY,"UDP capacity");

struct udp_key {
    uint32_t local, remote;
    uint16_t local_port, remote_port, dns_id, object;
};
struct udp_slot {
    struct udp_key key;
    uint64_t seen;
    bool used;
};
struct udp_set {
    atomic_bool lock, missed;
    uint64_t uncertain_since;
    bool uncertain;
    struct udp_slot slots[WAYS];
};
struct tg_udp_table {
    uint32_t seed;
    uint64_t created;
    struct udp_set sets[SETS];
};

size_t tg_udp_table_size(void) { return sizeof(struct tg_udp_table); }

bool tg_udp_needed(const struct tg_def_config *cfg)
{
    if (!cfg) return false;
    for (unsigned i=0;i<cfg->objects;++i)
        if (cfg->object[i].udp_correlation) return true;
    return false;
}
int tg_udp_init(struct tg_udp_table *t,uint32_t seed,uint64_t now)
{
    if (!t) return -1;
    memset(t,0,sizeof(*t)); t->seed=seed; t->created=now;
    for(unsigned i=0;i<SETS;++i) {
        atomic_init(&t->sets[i].lock,false);
        atomic_init(&t->sets[i].missed,false);
    }
    return 0;
}
static bool valid(const struct tg_def_packet *p)
{
    return p && p->transport==17 && p->ports_valid &&
        (p->categories&BIT(TG_DEF_UDP_ALL)) &&
        !(p->categories&(BIT(TG_DEF_IP_FRAG)|BIT(TG_DEF_UDP_MALFORMED)));
}
static bool unicast(uint32_t ip)
{
    return ip && (ip>>24)<224u && (ip>>24)!=0u;
}
/* SSDP multicast responses do not reverse the original request's IP tuple.
 * Keep SSDP on its independent stateless rule instead of false attribution. */
static bool hinted(uint16_t port)
{
    return port==123 || port==389 || port==11211 || port==161;
}
static bool service(uint16_t port)
{
    return port==53 || port==1900 || hinted(port);
}
static bool request(const struct tg_def_packet *p)
{
    if(!valid(p)||!unicast(p->src)||!unicast(p->dst))return false;
    if(p->dst_port==53)return !!(p->categories&BIT(TG_DEF_DNS_QUERY)) &&
        !(p->categories&BIT(TG_DEF_DNS_MALFORMED));
    return hinted(p->dst_port) && !service(p->src_port);
}
static bool response(const struct tg_def_packet *p)
{
    if(!valid(p)||!unicast(p->src)||!unicast(p->dst))return false;
    if(p->src_port==53)return !!(p->categories&BIT(TG_DEF_DNS_REPLY));
    return hinted(p->src_port) && !service(p->dst_port);
}
static struct udp_key key(const struct tg_def_packet *p,unsigned object,bool reverse)
{
    return (struct udp_key){
        .local=reverse?p->dst:p->src,.remote=reverse?p->src:p->dst,
        .local_port=reverse?p->dst_port:p->src_port,.remote_port=reverse?p->src_port:p->dst_port,
        .dns_id=(reverse?p->src_port:p->dst_port)==53?p->dns_id:0,.object=(uint16_t)object};
}
static bool equal(struct udp_key a,struct udp_key b)
{
    return a.local==b.local&&a.remote==b.remote&&a.local_port==b.local_port&&
        a.remote_port==b.remote_port&&a.dns_id==b.dns_id&&a.object==b.object;
}
static uint32_t mix(uint32_t x)
{
    x^=x>>16;x*=UINT32_C(0x7feb352d);x^=x>>15;
    x*=UINT32_C(0x846ca68b);return x^(x>>16);
}
static struct udp_set *set_for(struct tg_udp_table *t,struct udp_key k)
{
    return &t->sets[mix(mix(k.local^t->seed)^mix(k.remote)^
        mix((uint32_t)k.local_port<<16|k.remote_port)^
        mix((uint32_t)k.object<<16|k.dns_id))%SETS];
}
static bool recent(uint64_t now,uint64_t seen)
{
    return now<seen || now-seen<TG_UDP_CORRELATION_NS;
}
static bool lock_set(struct udp_set *s,uint64_t now)
{
    for(unsigned i=0;i<TRIES;++i){
        bool expected=false;
        if(atomic_compare_exchange_weak_explicit(&s->lock,&expected,true,
              memory_order_acquire,memory_order_relaxed)){
            if(atomic_exchange_explicit(&s->missed,false,memory_order_acq_rel)){
                s->uncertain=true;
                if(now>s->uncertain_since)s->uncertain_since=now;
            }
            return true;
        }
    }
    /* A lost request could otherwise induce false positives on another lane. */
    atomic_store_explicit(&s->missed,true,memory_order_release);
    return false;
}
static void unlock_set(struct udp_set *s)
{
    atomic_store_explicit(&s->lock,false,memory_order_release);
}
bool tg_udp_record(struct tg_udp_table *t,const struct tg_def_packet *p,unsigned object,uint64_t now)
{
    if(!request(p)||object>=TG_DEF_OBJECTS)return true;
    if(!t)return false;
    struct udp_key k=key(p,object,false);
    struct udp_set *s=set_for(t,k);
    if(!lock_set(s,now))return false;
    struct udp_slot *free_slot=NULL;
    for(unsigned i=0;i<WAYS;++i){
        struct udp_slot *e=&s->slots[i];
        if(e->used&&equal(e->key,k)){
            if(now>e->seen)e->seen=now;
            unlock_set(s);return true;
        }
        if(!free_slot&&(!e->used||!recent(now,e->seen)))free_slot=e;
    }
    if(free_slot)*free_slot=(struct udp_slot){.key=k,.seen=now,.used=true};
    else{
        s->uncertain=true;
        if(now>s->uncertain_since)s->uncertain_since=now;
    }
    unlock_set(s);
    return free_slot!=NULL;
}
enum tg_udp_association tg_udp_response(struct tg_udp_table *t,const struct tg_def_packet *p,
                                      unsigned object,uint64_t now)
{
    if(!response(p)||object>=TG_DEF_OBJECTS)return TG_UDP_NOT_CANDIDATE;
    if(!t)return TG_UDP_UNKNOWN;
    struct udp_key k=key(p,object,true);
    struct udp_set *s=set_for(t,k);
    if(!lock_set(s,now))return TG_UDP_UNKNOWN;
    enum tg_udp_association result=TG_UDP_UNMATCHED;
    for(unsigned i=0;i<WAYS;++i){
        const struct udp_slot *e=&s->slots[i];
        if(e->used&&equal(e->key,k)&&recent(now,e->seen)){
            result=TG_UDP_MATCHED;break;
        }
    }
    if(result==TG_UDP_UNMATCHED&&(recent(now,t->created)||
       (s->uncertain&&recent(now,s->uncertain_since))||
       atomic_load_explicit(&s->missed,memory_order_acquire)))result=TG_UDP_UNKNOWN;
    unlock_set(s);
    return result;
}
