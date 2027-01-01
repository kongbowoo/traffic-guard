#include "security/tcp_session.h"

#include <stdatomic.h>
#include <string.h>

#define NS UINT64_C(1000000000)
#define FLOW_SETS 4096u
#define FLOW_WAYS 8u
#define IP_SETS 256u
#define IP_WAYS 4u
#define LOCK_TRIES 64u
#define FIN 0x01u
#define SYN 0x02u
#define RST 0x04u
#define ACK 0x10u
_Static_assert(FLOW_SETS * FLOW_WAYS == TG_TCP_MAX_FLOWS, "flow capacity");

enum phase { OPENING, REPLY, ESTABLISHED, CLOSING };

struct endpoint {
    uint32_t ip;
    uint16_t port;
};
struct key {
    struct endpoint lo, hi;
};
struct quota {
    struct token_bucket rate;
    uint32_t active, pending, ip;
    uint64_t seen;
    bool used;
};
struct object_state {
    atomic_bool lock;
    struct quota object;
    struct quota src[IP_SETS][IP_WAYS], dst[IP_SETS][IP_WAYS];
};
struct flow {
    struct key key;
    uint64_t created, last, closing_since;
    uint32_t client_seq, server_seq, client_ack, expect_client, expect_server;
    uint16_t client_payload, server_payload;
    uint8_t owner, fins;
    enum phase phase;
    bool used, initiator_lo, inbound;
    struct quota *src, *dst; /* slots pinned by active references */
};
struct flow_set {
    atomic_bool lock;
    struct flow slot[FLOW_WAYS];
};
struct tg_tcp_table {
    const struct tg_def_config *cfg;
    uint32_t seed;
    atomic_uint active, established, closing, half_open;
    atomic_uint_fast64_t expired;
    struct flow_set sets[FLOW_SETS];
    struct object_state objects[TG_DEF_OBJECTS];
};

size_t tg_tcp_table_size(void) { return sizeof(struct tg_tcp_table); }

static bool take_lock(atomic_bool *lock)
{
    for (unsigned i = 0; i < LOCK_TRIES; ++i) {
        bool expected = false;
        if (atomic_compare_exchange_weak_explicit(lock, &expected, true,
                                                  memory_order_acquire, memory_order_relaxed))
            return true;
    }
    return false;
}
static void unlock(atomic_bool *lock)
{
    atomic_store_explicit(lock, false, memory_order_release);
}
static uint32_t mix(uint32_t x)
{
    x ^= x >> 16; x *= UINT32_C(0x7feb352d);
    x ^= x >> 15; x *= UINT32_C(0x846ca68b);
    return x ^ (x >> 16);
}
static bool eq(struct endpoint a, struct endpoint b)
{
    return a.ip == b.ip && a.port == b.port;
}
static bool key_eq(struct key a, struct key b)
{
    return eq(a.lo, b.lo) && eq(a.hi, b.hi);
}
static struct key key_of(const struct tg_def_packet *p, bool *from_lo)
{
    struct endpoint s = {p->src, p->src_port}, d = {p->dst, p->dst_port};
    *from_lo = s.ip < d.ip || (s.ip == d.ip && s.port < d.port);
    return *from_lo ? (struct key){s, d} : (struct key){d, s};
}
static unsigned hash_key(struct key k, uint32_t seed)
{
    return mix(mix(k.lo.ip ^ seed) ^ mix(k.hi.ip) ^
               ((uint32_t)k.lo.port << 16 | k.hi.port)) % FLOW_SETS;
}
static bool elapsed(uint64_t now, uint64_t start, uint64_t age)
{
    return now >= start && now - start >= age;
}
static void touch(uint64_t *last, uint64_t now)
{
    if (now > *last) *last = now;
}

int tg_tcp_init(struct tg_tcp_table *t, const struct tg_def_config *cfg,
                uint32_t seed, uint64_t now)
{
    if (!t || !cfg || !cfg->objects || cfg->objects > TG_DEF_OBJECTS) return -1;
    memset(t, 0, sizeof(*t));
    t->cfg = cfg;
    t->seed = seed;
    atomic_init(&t->active, 0);
    atomic_init(&t->established, 0);
    atomic_init(&t->closing, 0);
    atomic_init(&t->half_open, 0);
    atomic_init(&t->expired, 0);
    for (unsigned i = 0; i < FLOW_SETS; ++i) atomic_init(&t->sets[i].lock, false);
    for (unsigned i = 0; i < cfg->objects; ++i) {
        atomic_init(&t->objects[i].lock, false);
        const struct tg_tcp_policy *p = &cfg->object[i].tcp;
        if (!p->enabled) continue;
        if (!p->syn_seconds || !p->idle_seconds || !p->close_seconds) return -1;
        for (unsigned j = 0; j < TG_DEF_SCOPES; ++j)
            if (p->new_rate[j] > UINT64_C(1000000000) ||
                p->concurrent[j] > TG_TCP_MAX_FLOWS || p->half_open[j] > TG_TCP_MAX_FLOWS) return -1;
        if (p->new_rate[TG_DEF_OBJECT] &&
            token_bucket_init(&t->objects[i].object.rate, p->new_rate[TG_DEF_OBJECT],
                              p->new_rate[TG_DEF_OBJECT], now)) return -1;
    }
    return 0;
}

static struct quota *ip_quota(struct quota array[IP_SETS][IP_WAYS], uint32_t ip,
                              uint32_t seed, uint64_t rate, uint64_t now)
{
    struct quota *set = array[mix(ip ^ seed) % IP_SETS], *free = NULL;
    for (unsigned i = 0; i < IP_WAYS; ++i) {
        struct quota *q = &set[i];
        if (q->used && q->ip == ip) {
            touch(&q->seen, now);
            return q;
        }
        /* One-second idle is sufficient for a one-second token bucket to
         * refill, and active references prevent replacement. */
        if (!free && (!q->used || (!q->active && elapsed(now, q->seen, NS)))) free = q;
    }
    if (!free) return NULL;
    *free = (struct quota){.used = true, .ip = ip, .seen = now};
    if (rate && token_bucket_init(&free->rate, rate, rate, now)) return NULL;
    return free;
}

static bool expired(const struct tg_tcp_table *t, const struct flow *f, uint64_t now)
{
    const struct tg_tcp_policy *p = &t->cfg->object[f->owner].tcp;
    if (f->phase == CLOSING) return elapsed(now, f->closing_since, (uint64_t)p->close_seconds * NS);
    if (f->phase == ESTABLISHED) return elapsed(now, f->last, (uint64_t)p->idle_seconds * NS);
    /* Retransmitted SYN or SYN-ACK cannot extend the pending lifetime. */
    return elapsed(now, f->created, (uint64_t)p->syn_seconds * NS);
}

static bool opening(const struct flow *f)
{
    return f->phase==OPENING || f->phase==REPLY;
}
static bool pending_enabled(const struct tg_tcp_policy *p)
{
    return p->half_open[TG_DEF_OBJECT] || p->half_open[TG_DEF_SRC] || p->half_open[TG_DEF_DST];
}
static void pending_dec(struct object_state *o, struct flow *f)
{
    --o->object.pending;
    if (f->src) --f->src->pending;
    if (f->dst) --f->dst->pending;
}
/* Transition only after acquiring the object admission lock. A failed lock
 * does not modify phase or quota references, allowing a retried handshake. */
static bool complete_pending(struct tg_tcp_table *t, struct flow *f)
{
    if (f->inbound && pending_enabled(&t->cfg->object[f->owner].tcp)) {
        struct object_state *o=&t->objects[f->owner];
        if (!take_lock(&o->lock)) return false;
        pending_dec(o,f);
        unlock(&o->lock);
    }
    atomic_fetch_sub_explicit(&t->half_open,1,memory_order_relaxed);
    return true;
}

/* Lock order: flow set, then its object's admission lock. Never the reverse.
 * All flow/slot references remain inside preallocated storage. */
static bool retire(struct tg_tcp_table *t, struct flow *f)
{
    if (f->inbound) {
        struct object_state *o = &t->objects[f->owner];
        if (!take_lock(&o->lock)) return false;
        if (opening(f) && pending_enabled(&t->cfg->object[f->owner].tcp)) pending_dec(o,f);
        --o->object.active;
        if (f->src) --f->src->active;
        if (f->dst) --f->dst->active;
        unlock(&o->lock);
    }
    if (opening(f)) atomic_fetch_sub_explicit(&t->half_open,1,memory_order_relaxed);
    if (f->phase == ESTABLISHED) atomic_fetch_sub_explicit(&t->established, 1, memory_order_relaxed);
    if (f->phase == CLOSING) atomic_fetch_sub_explicit(&t->closing, 1, memory_order_relaxed);
    atomic_fetch_sub_explicit(&t->active, 1, memory_order_relaxed);
    memset(f, 0, sizeof(*f));
    atomic_fetch_add_explicit(&t->expired, 1, memory_order_relaxed);
    return true;
}

static bool ack_in(uint32_t ack, uint32_t isn, uint16_t payload)
{
    uint32_t delta = ack - isn; /* TCP sequence wraparound */
    return delta >= 1 && delta <= (uint32_t)payload + 1;
}

static struct tg_tcp_result issue(uint32_t events, bool strict)
{
    return (struct tg_tcp_result){.events = events, .block = strict};
}

/* Only use this once a distinct inbound SYN admission is known. If the
 * flow-set lock itself failed we cannot distinguish retransmits and report
 * that failure in the global resource counter instead. */
static struct tg_tcp_result admission_miss(const struct tg_tcp_policy *p,bool inbound)
{
    struct tg_tcp_result r=issue(TG_TCP_RESOURCE,p->strict);
    if (inbound)
        for (unsigned i=0;i<TG_DEF_SCOPES;++i) {
            uint8_t bit=(uint8_t)(1u<<i);
            bool configured[TG_QUOTA_KINDS]={p->new_rate[i]!=0,p->concurrent[i]!=0,p->half_open[i]!=0};
            for (unsigned k=0;k<TG_QUOTA_KINDS;++k)
                if (configured[k]) {
                    r.quota[k].checked|=bit;
                    r.quota[k].miss|=bit;
                }
        }
    return r;
}

static struct tg_tcp_result admit(struct tg_tcp_table *t, struct flow *f,
                                  struct key key, bool from_lo, unsigned owner,
                                  bool inbound, const struct tg_def_packet *pkt,
                                  uint64_t now, bool enforce)
{
    const struct tg_tcp_policy *p = &t->cfg->object[owner].tcp;
    struct object_state *o = &t->objects[owner];
    struct quota *q[TG_DEF_SCOPES] = {0};
    struct tg_tcp_result r = {0};
    if (inbound) {
        if (!take_lock(&o->lock)) return admission_miss(p,inbound);
        q[TG_DEF_OBJECT] = &o->object;
        if (p->new_rate[TG_DEF_SRC] || p->concurrent[TG_DEF_SRC] || p->half_open[TG_DEF_SRC])
            q[TG_DEF_SRC] = ip_quota(o->src, pkt->src, t->seed, p->new_rate[TG_DEF_SRC], now);
        if (p->new_rate[TG_DEF_DST] || p->concurrent[TG_DEF_DST] || p->half_open[TG_DEF_DST])
            q[TG_DEF_DST] = ip_quota(o->dst, pkt->dst, t->seed, p->new_rate[TG_DEF_DST], now);

        /* Independent quotas account attempted admissions, even if a
         * different quota rejects the same candidate. */
        for (unsigned i = 0; i < TG_DEF_SCOPES; ++i) {
            uint8_t bit=(uint8_t)(1u<<i);
            bool configured[TG_QUOTA_KINDS]={p->new_rate[i]!=0,p->concurrent[i]!=0,p->half_open[i]!=0};
            if (!configured[0] && !configured[1] && !configured[2]) continue;
            for (unsigned k=0;k<TG_QUOTA_KINDS;++k)
                if (configured[k]) {
                    r.quota[k].checked |= bit;
                    if (!q[i]) r.quota[k].miss |= bit;
                }
            if (!q[i]) {
                r.events |= TG_TCP_RESOURCE;
                if (p->strict) r.block = true;
                continue;
            }
            if (p->new_rate[i] && !token_bucket_allow(&q[i]->rate, now)) {
                r.events |= TG_TCP_RATE; r.quota[TG_QUOTA_NEW].exceeded |= bit;
                r.block = true;
            }
            if (p->concurrent[i] && q[i]->active >= p->concurrent[i]) {
                r.events |= TG_TCP_CONCURRENT; r.quota[TG_QUOTA_CONCURRENT].exceeded |= bit;
                r.block = true;
            }
            if (p->half_open[i] && q[i]->pending >= p->half_open[i]) {
                r.events |= TG_TCP_HALF_OPEN; r.quota[TG_QUOTA_HALF_OPEN].exceeded |= bit;
                r.block = true;
            }
        }
        /* If a quota could not obtain storage, do not create a flow with an
         * unaccounted source/destination reference. Keep other quota results. */
        if ((r.events & TG_TCP_RESOURCE) || (enforce && r.block)) {
            unlock(&o->lock);
            return r;
        }
        ++o->object.active;
        if (q[TG_DEF_SRC]) ++q[TG_DEF_SRC]->active;
        if (q[TG_DEF_DST]) ++q[TG_DEF_DST]->active;
        if (pending_enabled(p)) {
            ++o->object.pending;
            if (q[TG_DEF_SRC]) ++q[TG_DEF_SRC]->pending;
            if (q[TG_DEF_DST]) ++q[TG_DEF_DST]->pending;
        }
        unlock(&o->lock);
    }
    *f = (struct flow){.key = key, .created = now, .last = now,
                      .client_seq = pkt->tcp_seq, .client_payload = pkt->tcp_payload,
                      .owner = (uint8_t)owner, .phase = OPENING, .used = true,
                      .initiator_lo = from_lo, .inbound = inbound,
                      .src = q[TG_DEF_SRC], .dst = q[TG_DEF_DST]};
    atomic_fetch_add_explicit(&t->active, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&t->half_open,1,memory_order_relaxed);
    r.events |= TG_TCP_NEW;
    return r;
}

static struct tg_tcp_result in_flow(struct tg_tcp_table *t, struct flow *f,
                                    const struct tg_def_packet *p, bool from_lo,
                                    uint64_t now)
{
    bool initiator = f->initiator_lo == from_lo;
    bool strict = t->cfg->object[f->owner].tcp.strict;
    unsigned flags = p->tcp_flags;
    struct tg_tcp_result r = {0};
    if (flags & SYN) {
        if (initiator && !(flags & ACK) && p->tcp_seq == f->client_seq &&
            p->tcp_payload == f->client_payload && f->phase != CLOSING)
            return issue(TG_TCP_RETRANSMIT, false);
        if (!initiator && (flags & ACK) && ack_in(p->tcp_ack, f->client_seq, f->client_payload)) {
            if (f->phase == OPENING) {
                f->phase = REPLY;
                f->server_seq = p->tcp_seq;
                f->server_payload = p->tcp_payload;
                f->client_ack = p->tcp_ack;
                return r;
            }
            if ((f->phase == REPLY || f->phase == ESTABLISHED) &&
                p->tcp_seq == f->server_seq && p->tcp_payload == f->server_payload &&
                p->tcp_ack == f->client_ack)
                return issue(TG_TCP_RETRANSMIT, false);
        }
        return issue(TG_TCP_INVALID, strict);
    }
    if (f->phase == CLOSING) return r; /* bounded grace, never refreshed */
    if (flags & RST) {
        if (f->phase != ESTABLISHED) {
            bool valid = initiator ? ack_in(p->tcp_seq, f->client_seq, f->client_payload) :
                ((flags & ACK) && ack_in(p->tcp_ack, f->client_seq, f->client_payload));
            if (!valid) return issue(TG_TCP_INVALID, strict);
        }
        if (f->phase == ESTABLISHED) {
            /* Receiver-observed ACK is an approximation of RCV.NXT. A
             * different reset may be legitimate under reordering; forward
             * it, but do not prematurely expire a healthy tracked flow. */
            if (p->tcp_seq != (initiator ? f->expect_client : f->expect_server))
                return issue(TG_TCP_INVALID, false);
            atomic_fetch_sub_explicit(&t->established, 1, memory_order_relaxed);
        }
        if (opening(f) && !complete_pending(t,f)) return issue(TG_TCP_RESOURCE,strict);
        f->phase = CLOSING;
        f->closing_since = now > f->last ? now : f->last;
        atomic_fetch_add_explicit(&t->closing, 1, memory_order_relaxed);
        return issue(TG_TCP_CLOSING, false);
    }
    if (f->phase != ESTABLISHED) {
        if (f->phase != REPLY || !initiator || !(flags & ACK) ||
            !ack_in(p->tcp_ack, f->server_seq, f->server_payload) ||
            p->tcp_seq != f->client_ack)
            return issue(TG_TCP_INVALID, strict);
        if (!complete_pending(t,f)) return issue(TG_TCP_RESOURCE,strict);
        f->phase = ESTABLISHED;
        f->expect_client = f->client_ack;
        f->expect_server = p->tcp_ack;
        atomic_fetch_add_explicit(&t->established, 1, memory_order_relaxed);
        r.events |= TG_TCP_ESTABLISHED;
    }
    /* No established-window validation in this phase of development. */
    if (!(flags & ACK)) return issue(TG_TCP_INVALID, strict);
    uint32_t *expected = initiator ? &f->expect_server : &f->expect_client;
    uint32_t advance = p->tcp_ack - *expected;
    if (advance && advance < UINT32_C(0x80000000)) *expected = p->tcp_ack;
    touch(&f->last, now);
    if (flags & FIN) {
        f->fins |= initiator ? 1u : 2u;
        if (f->fins == 3) {
            atomic_fetch_sub_explicit(&t->established, 1, memory_order_relaxed);
            f->phase = CLOSING;
            f->closing_since = f->last;
            atomic_fetch_add_explicit(&t->closing, 1, memory_order_relaxed);
            r.events |= TG_TCP_CLOSING;
        }
    }
    return r;
}

struct tg_tcp_result tg_tcp_process(struct tg_tcp_table *t,
                                    const struct tg_def_packet *p,
                                    uint64_t now, bool enforce)
{
    if (!t || !p || !p->tcp_valid) return issue(0, false);
    int dst = tg_def_match_endpoint(t->cfg,p,false);
    int src = tg_def_match_endpoint(t->cfg,p,true);
    if (dst >= 0 && !t->cfg->object[dst].tcp.enabled) dst = -1;
    if (src >= 0 && !t->cfg->object[src].tcp.enabled) src = -1;
    if (dst < 0 && src < 0) return issue(0, false);

    unsigned owner = (unsigned)(dst >= 0 ? dst : src);
    bool strict = t->cfg->object[owner].tcp.strict, from_lo;
    struct key key = key_of(p, &from_lo);
    /* Equal endpoints are not a meaningful direction pair. */
    if (eq(key.lo, key.hi)) return issue(TG_TCP_INVALID, strict);
    struct flow_set *set = &t->sets[hash_key(key, t->seed)];
    if (!take_lock(&set->lock)) return issue(TG_TCP_RESOURCE, strict);
    struct flow *f = NULL, *free = NULL;
    struct tg_tcp_result r;
    for (unsigned i = 0; i < FLOW_WAYS; ++i) {
        struct flow *item = &set->slot[i];
        if (item->used && key_eq(item->key, key)) {
            f = item;
            break;
        }
        if (!free && !item->used) free = item;
    }
    if (f && expired(t, f, now)) {
        if (!retire(t, f)) {
            r = issue(TG_TCP_RESOURCE, t->cfg->object[f->owner].tcp.strict);
            goto done;
        }
        free = f;
        f = NULL;
    }
    if (f) {
        r = in_flow(t, f, p, from_lo, now);
        goto done;
    }
    if ((p->tcp_flags & (SYN | ACK)) != SYN) {
        r = issue(TG_TCP_ORPHAN, strict);
        goto done;
    }
    if (!free) {
        for (unsigned i = 0; i < FLOW_WAYS; ++i) {
            if (expired(t, &set->slot[i], now) && retire(t, &set->slot[i])) {
                free = &set->slot[i];
                break;
            }
        }
    }
    r = free ? admit(t, free, key, from_lo, owner, dst >= 0, p, now, enforce) :
               admission_miss(&t->cfg->object[owner].tcp,dst>=0);
done:
    unlock(&set->lock);
    return r;
}

void tg_tcp_sweep(struct tg_tcp_table *t, uint64_t now)
{
    if (!t) return;
    for (unsigned i = 0; i < FLOW_SETS; ++i) {
        struct flow_set *set = &t->sets[i];
        if (!take_lock(&set->lock)) continue;
        for (unsigned j = 0; j < FLOW_WAYS; ++j) {
            struct flow *f = &set->slot[j];
            if (f->used && expired(t, f, now)) (void)retire(t, f);
        }
        unlock(&set->lock);
    }
}

struct tg_tcp_stats tg_tcp_snapshot(const struct tg_tcp_table *t)
{
    if (!t) return (struct tg_tcp_stats){0};
    return (struct tg_tcp_stats){
        .active = atomic_load_explicit(&t->active, memory_order_relaxed),
        .established = atomic_load_explicit(&t->established, memory_order_relaxed),
        .closing = atomic_load_explicit(&t->closing, memory_order_relaxed),
        .half_open = atomic_load_explicit(&t->half_open,memory_order_relaxed),
        .expired = atomic_load_explicit(&t->expired, memory_order_relaxed)
    };
}
