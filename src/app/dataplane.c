#include <netinet/in.h>
#include <arpa/inet.h>
#include "app/dataplane.h"
#include "app/queue_plan.h"
#include "dpdk_adapter.h"
#include "security/defense.h"
#include "security/rule_telemetry.h"
#include "security/policy_pipeline.h"
#include "security/tcp_session.h"
#include "security/udp_session.h"
#include "security/blocklist.h"
#include "security/attack_evidence.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <string.h>
#include <stdlib.h>
#include <rte_malloc.h>
#include <rte_ring.h>
#include "security/tcp_wire.h"
#include <rte_random.h>
#include <time.h>
#include <rte_cycles.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <inttypes.h>
#include <stdio.h>
#include <unistd.h>

struct totals {
    uint64_t rx, bytes, tcp, udp, tx, unsent;
    uint64_t defense_hits, policy_drop, state_miss, unclassified, acl_allow, acl_deny, protocol_hits;
    uint64_t tcp_new, tcp_established, tcp_retransmit, tcp_orphan, tcp_invalid;
    uint64_t tcp_rate, tcp_concurrent, tcp_resource, tcp_drop, tcp_closing, tcp_half_open;
    uint64_t challenge, authenticated, wire_error;
};
enum object_metric { M_RX, M_BYTES, M_HIT, M_DROP, M_RATE, M_ACL, M_BLOCK, M_TCP, M_MISS, M_PROTOCOL, M_COUNT };
struct object_counters { uint64_t value[M_COUNT]; };
struct object_report {
    struct object_counters previous[TG_DEF_OBJECTS];
    time_t start;
    const char *path;
    bool collecting, attack_enabled;
    uint32_t attack_seed;
    struct tg_attack_evidence pending[TG_DEF_OBJECTS];
};
struct lane {
    struct dpdk_context *in, *out;
    struct rte_ring *wire_ring, *reply_ring;
    struct stats_collector *detail;
    struct renderer *renderer;
    struct tg_def_worker *defense;
    struct tg_tcp_table *sessions;
    bool enforce, object_metrics;
    const struct tg_blocklist *blocks, *pending_blocks;
    atomic_bool block_pending, policy_pending;
    const struct tg_def_config *pending_policy;
    unsigned index, lanes;
    uint64_t generation, pending_generation, snapshot_generation;
    struct tg_def_interval rule_snapshot;
    struct object_counters objects[TG_DEF_OBJECTS], object_snapshot[TG_DEF_OBJECTS];
    struct tg_attack_evidence *attack, *attack_snapshot;
    uint32_t attack_seed;
    atomic_bool *running, *ready;
    uint16_t q;
    unsigned core;
    /* Main requests a copy. The worker clears the flag after publishing it. */
    atomic_bool requested;
    struct totals snapshot;
    struct totals counters;
} __rte_cache_aligned;

static uint64_t monotonic_ns(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return 0;
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}

static void defense_report(const struct totals *c)
{
    printf("DEFENSE hits=%" PRIu64 " policy_drop=%" PRIu64
           " state_miss=%" PRIu64 " unclassified=%" PRIu64 " acl_allow=%" PRIu64 " acl_deny=%" PRIu64 " protocol_hits=%" PRIu64 "\n",
           c->defense_hits,c->policy_drop,c->state_miss,c->unclassified,c->acl_allow,c->acl_deny,c->protocol_hits);
}

static void tcp_lane_report(const struct totals *c)
{
    printf("TCP_SESSION new=%" PRIu64 " established=%" PRIu64 " retransmit=%" PRIu64
           " orphan=%" PRIu64 " invalid=%" PRIu64 " rate=%" PRIu64 " concurrent=%" PRIu64
           " resource=%" PRIu64 " dropped=%" PRIu64 " closing=%" PRIu64 " half_open_limit=%" PRIu64 "\n",
           c->tcp_new,c->tcp_established,c->tcp_retransmit,c->tcp_orphan,c->tcp_invalid,
           c->tcp_rate,c->tcp_concurrent,c->tcp_resource,c->tcp_drop,c->tcp_closing,c->tcp_half_open);
}

static void tcp_table_report(struct tg_tcp_table *sessions)
{
    struct tg_tcp_stats s = tg_tcp_snapshot(sessions);
    printf("TCP_TABLE active=%u established=%u closing=%u expired=%" PRIu64 " half_open=%u\n",
           s.active,s.established,s.closing,s.expired,s.half_open);
}

static void tcp_count(struct totals *c, struct tg_tcp_result r, bool enforce)
{
    c->challenge+=!!(r.events&TG_TCP_CHALLENGE);
    c->authenticated+=!!(r.events&TG_TCP_AUTHENTICATED);
    c->tcp_new += !!(r.events & TG_TCP_NEW);
    c->tcp_established += !!(r.events & TG_TCP_ESTABLISHED);
    c->tcp_retransmit += !!(r.events & TG_TCP_RETRANSMIT);
    c->tcp_orphan += !!(r.events & TG_TCP_ORPHAN);
    c->tcp_invalid += !!(r.events & TG_TCP_INVALID);
    c->tcp_rate += !!(r.events & TG_TCP_RATE);
    c->tcp_concurrent += !!(r.events & TG_TCP_CONCURRENT);
    c->tcp_half_open += !!(r.events & TG_TCP_HALF_OPEN);
    c->tcp_resource += !!(r.events & TG_TCP_RESOURCE);
    c->tcp_closing += !!(r.events & TG_TCP_CLOSING);
    c->tcp_drop += r.block && enforce;
}

static void render_detail(struct lane *l)
{
    stats_collector_snapshot(l->detail);
    const struct stats_snapshot *s = stats_collector_get_snapshot(l->detail);
    if (s)
        renderer_render_all(l->renderer,&s->stats,s->bandwidth,
            (struct flow_entry **)s->top_flows,(struct ip_entry **)s->top_src_ips,
            (struct ip_entry **)s->top_dst_ips,(struct fingerprint_entry **)s->top_fingerprints,
            stats_collector_get_geo_db(l->detail));
}

/* Only the lane which owns the egress TX queue calls tx_burst.
 * Replies/retries use bounded MP/SC rings; no shared TX queue writes. */
static struct rte_mbuf *wire_alloc(struct lane *l,const uint8_t *data,size_t len)
{
    struct rte_mbuf *m=rte_pktmbuf_alloc(l->in->mbuf_pool);
    if(!m)return NULL;
    void *buf=rte_pktmbuf_append(m,(uint16_t)len);
    if(!buf){rte_pktmbuf_free(m);return NULL;}
    memcpy(buf,data,len);return m;
}
static bool enqueue_wire(struct rte_ring *ring,struct rte_mbuf *m)
{
    if(!m)return false;
    if(!ring||rte_ring_enqueue(ring,m)){rte_pktmbuf_free(m);return false;}
    return true;
}
static void retry_wire(void *arg,uint32_t route,const uint8_t *data,size_t len)
{
    struct lane *lanes=arg;
    if(route>=lanes[0].lanes||len!=TG_TCP_CONTROL_BYTES)return;
    struct lane *l=&lanes[route];
    (void)enqueue_wire(l->wire_ring,wire_alloc(l,data,len));
}
static void drain_wire(struct lane *l)
{
    if(!l->wire_ring)return;
    struct rte_mbuf *batch[DPDK_BURST_SIZE];
    uint16_t n=(uint16_t)rte_ring_dequeue_burst(l->wire_ring,(void **)batch,DPDK_BURST_SIZE,NULL);
    if(!n)return;
    uint16_t sent=rte_eth_tx_burst(l->out->port_id,l->q,batch,n);
    l->counters.tx+=sent;l->counters.unsent+=n-sent;
    for(uint16_t i=sent;i<n;++i)rte_pktmbuf_free(batch[i]);
}
/* 0: keep (possibly replaced); 1: consumed, -1: wire failure (caller frees). */
static int apply_wire(struct lane *l,struct rte_mbuf **m,const struct tg_def_packet *p,
                      const struct tg_tcp_result *r)
{
    uint8_t data[TG_TCP_CONTROL_BYTES];
    if(r->reply.mode==TG_TCP_CONTROL) {
        size_t n=tg_tcp_wire_control(p,r->reply,true,data,sizeof(data));
        if(!n||!enqueue_wire(l->reply_ring,wire_alloc(l,data,n)))return -1;
    }
    switch(r->forward.mode){
        case TG_TCP_KEEP:return 0;
        case TG_TCP_SUPPRESS:return 1;
        case TG_TCP_CONTROL:{
            size_t n=tg_tcp_wire_control(p,r->forward,false,data,sizeof(data));
            struct rte_mbuf *new=n?wire_alloc(l,data,n):NULL;
            if(!new)return -1;
            rte_pktmbuf_free(*m);*m=new;return 0;
        }
        case TG_TCP_REWRITE:
            if(rte_pktmbuf_linearize(*m)||
              !tg_tcp_wire_rewrite(p,r->forward,rte_pktmbuf_mtod(*m,uint8_t *),rte_pktmbuf_pkt_len(*m)))return -1;
            return 0;
    }
    return -1;
}
static int poll_lane(void *arg)
{
    struct lane *l = arg;
    struct rte_mbuf *batch[DPDK_BURST_SIZE];
    struct totals *c = &l->counters;
    const uint64_t interval = rte_get_timer_hz();
    while (!atomic_load(l->ready))
        if (!atomic_load(l->running)) return 0;
    uint64_t next = rte_get_timer_cycles()+interval;
    while (atomic_load_explicit(l->running,memory_order_relaxed)) {
        if (atomic_load_explicit(&l->block_pending,memory_order_acquire)) {
            l->blocks=l->pending_blocks;
            atomic_store_explicit(&l->block_pending,false,memory_order_release);
        }
        if (atomic_load_explicit(&l->policy_pending,memory_order_acquire)) {
            tg_def_worker_apply(l->defense,l->pending_policy,l->index,l->lanes,monotonic_ns());
            l->generation=l->pending_generation;
            atomic_store_explicit(&l->policy_pending,false,memory_order_release);
        }
        drain_wire(l);
        uint16_t n = rte_eth_rx_burst(l->in->port_id,l->q,batch,DPDK_BURST_SIZE);
        c->rx += n;
        uint16_t kept = 0;
        uint64_t now_ns = l->defense && n ? monotonic_ns() : 0;
        for (uint16_t i=0; i<n; ++i) {
            struct packet_info info;
            c->bytes += rte_pktmbuf_pkt_len(batch[i]);
            if (!packet_parse_mbuf(batch[i],&info) && info.valid) {
                c->tcp += info.ip_protocol == IPPROTO_TCP;
                c->udp += info.ip_protocol == IPPROTO_UDP;
                if (l->detail) stats_collector_process(l->detail,&info,info.total_len);
            }
            bool drop = false, consumed=false;
            if (l->defense) {
                uint8_t scratch[TG_DEF_PREFIX_BYTES];
                struct tg_def_packet p;
                uint32_t frame = rte_pktmbuf_pkt_len(batch[i]);
                uint32_t plen = frame < sizeof(scratch) ? frame : sizeof(scratch);
                const uint8_t *prefix = rte_pktmbuf_read(batch[i], 0, plen, scratch);
                if (!now_ns || !tg_def_classify(prefix, plen, frame, &p)) {
                    ++c->unclassified;
                } else {
                    if(l->enforce && tg_tcp_proxy_target(l->defense->config,&p)>=0) {
                        p.proxy_route=l->index;
                        if(!rte_pktmbuf_linearize(batch[i]))
                            tg_tcp_wire_prepare(&p,rte_pktmbuf_mtod(batch[i],const uint8_t *),frame);
                    }
                    struct tg_policy_decision decision = tg_policy_inspect(l->defense,
                        l->blocks,l->sessions,&p,now_ns,l->enforce);
                    bool miss=decision.state_miss, rate=decision.rate, tcp_hit=decision.tcp.block;
                    int object=decision.object;
                    bool static_deny=decision.static_deny, dynamic_deny=decision.dynamic_deny;
                    bool protocol_hit=decision.protocol_hit, hit=decision.hit;
                    c->protocol_hits += protocol_hit;
                    c->acl_allow += decision.access == TG_DEF_ACCESS_ALLOW;
                    c->acl_deny += static_deny;
                    if (decision.tcp_checked) tcp_count(c,decision.tcp,l->enforce);
                    c->state_miss += miss;
                    c->defense_hits += hit;
                    drop = decision.drop;
                    if(l->enforce && !drop &&
                       (decision.tcp.forward.mode!=TG_TCP_KEEP||decision.tcp.reply.mode!=TG_TCP_KEEP)){
                        int rc=apply_wire(l,&batch[i],&p,&decision.tcp);
                        if(rc<0)++c->wire_error;
                        consumed=rc!=0;
                    }
                    if (l->object_metrics && object>=0) {
                        uint64_t *v=l->objects[object].value;
                        ++v[M_RX]; v[M_BYTES]+=p.ip_bytes; v[M_HIT]+=hit; v[M_DROP]+=drop;
                        v[M_RATE]+=rate; v[M_ACL]+=static_deny; v[M_BLOCK]+=dynamic_deny;
                        v[M_TCP]+=tcp_hit; v[M_MISS]+=miss; v[M_PROTOCOL]+=protocol_hit;
                        if (l->attack)
                            tg_attack_observe(&l->attack[object],&p,hit,rate||tcp_hit,drop,l->attack_seed);
                    }
                }
            }
            if (drop) {
                ++c->policy_drop;
                rte_pktmbuf_free(batch[i]);
            } else if(consumed) {
                rte_pktmbuf_free(batch[i]);
            } else {
                batch[kept++] = batch[i];
            }
        }
        n = kept;
        /* TX takes ownership of exactly the accepted prefix. Mirror frees all. */
        uint16_t sent = 0;
        if (n && l->out) {
            sent = rte_eth_tx_burst(l->out->port_id,l->q,batch,n);
            c->tx += sent;
            c->unsent += n-sent;
        }
        for (uint16_t i=sent;i<n;i++) rte_pktmbuf_free(batch[i]);
        if (l->detail) {
            uint64_t now = rte_get_timer_cycles();
            if (now >= next) {
                render_detail(l);
                if (l->defense) defense_report(c);
                if (l->sessions) tcp_lane_report(c);
                next = now + interval;
            }
        }
        if (atomic_load_explicit(&l->requested, memory_order_acquire)) {
            l->snapshot = *c;
            if (l->object_metrics) {
                memcpy(l->object_snapshot,l->objects,sizeof(l->objects));
                l->snapshot_generation=l->generation;
                if (l->defense) tg_rule_snapshot(l->defense,&l->rule_snapshot);
            }
            if (l->attack) {
                size_t bytes=l->defense->config->objects*sizeof(*l->attack);
                memcpy(l->attack_snapshot,l->attack,bytes);
                memset(l->attack,0,bytes);
            }
            atomic_store_explicit(&l->requested, false, memory_order_release);
        }
    }
    return 0;
}

/* Sent only by the main lcore. Successful datagrams advance the interval;
 * failed sends retain the baseline so a later successful send includes the gap. */
static void publish_objects(struct object_report *r, const struct tg_def_config *cfg,
                            bool enforce, const struct object_counters *sum)
{
    time_t end=time(NULL);
    if (!r->path || end<=r->start) return;
    // Avoid publishing an invalid multi-day interval if the receiver was offline.
    if (end-r->start>86400) {
        memcpy(r->previous,sum,sizeof(r->previous));
        memset(r->pending,0,sizeof(r->pending));r->start=end;return;
    }
    struct sockaddr_un dst={.sun_family=AF_UNIX};
    if (strlen(r->path)>=sizeof(dst.sun_path)) return;
    strcpy(dst.sun_path,r->path);
    char buffer[65536];
    int len=snprintf(buffer,sizeof(buffer),"%s %jd %jd %s\n","TG5",(intmax_t)end,(intmax_t)r->start,
                     enforce?"enforce":"monitor");
    if (len<=0 || (size_t)len>=sizeof(buffer)) return;
    size_t offset=(size_t)len;
    for (unsigned i=0;i<cfg->objects;++i) {
        const struct tg_def_object *obj=&cfg->object[i];
        uint32_t ip=obj->network;
        len=snprintf(buffer+offset,sizeof(buffer)-offset,"%s %u.%u.%u.%u/%u",obj->name,
                     ip>>24,(ip>>16)&255,(ip>>8)&255,ip&255,obj->prefix);
        if (len<=0 || (size_t)len>=sizeof(buffer)-offset) return;
        offset+=(size_t)len;
        for (unsigned m=0;m<M_COUNT;++m) {
            len=snprintf(buffer+offset,sizeof(buffer)-offset," %" PRIu64,
                         sum[i].value[m]-r->previous[i].value[m]);
            if (len<=0 || (size_t)len>=sizeof(buffer)-offset) return;
            offset+=(size_t)len;
        }
        if (r->attack_enabled) {
            const struct tg_attack_evidence *e=&r->pending[i];
            for (unsigned j=0;j<TG_AF_COUNT;++j) {
                len=snprintf(buffer+offset,sizeof(buffer)-offset," %" PRIu64,e->traffic[j]);
                if (len<=0 || (size_t)len>=sizeof(buffer)-offset) return;
                offset+=(size_t)len;
            }
            len=snprintf(buffer+offset,sizeof(buffer)-offset," %" PRIu64,e->hit_bytes);
            if (len<=0 || (size_t)len>=sizeof(buffer)-offset) return;
            offset+=(size_t)len;
            for (unsigned kind=0;kind<2;++kind)
                for (unsigned j=0;j<TG_AF_COUNT;++j) {
                    uint64_t value=kind?e->signals[j]:e->features[j];
                    len=snprintf(buffer+offset,sizeof(buffer)-offset," %" PRIu64,value);
                    if (len<=0 || (size_t)len>=sizeof(buffer)-offset) return;
                    offset+=(size_t)len;
                }
            struct tg_source_candidate top[TG_SRC_TOP];
            unsigned n=tg_attack_top(e,top);
            len=snprintf(buffer+offset,sizeof(buffer)-offset," %u",n);
            if (len<=0 || (size_t)len>=sizeof(buffer)-offset) return;
            offset+=(size_t)len;
            for (unsigned j=0;j<n;++j) {
                uint32_t src=top[j].ip;
                len=snprintf(buffer+offset,sizeof(buffer)-offset,
                    " %u.%u.%u.%u %" PRIu64 " %" PRIu64 " %" PRIu64,
                    src>>24,(src>>16)&255,(src>>8)&255,src&255,
                    top[j].hits,top[j].bytes,top[j].drops);
                if (len<=0 || (size_t)len>=sizeof(buffer)-offset) return;
                offset+=(size_t)len;
            }
        }
        if (offset==sizeof(buffer)) return;
        buffer[offset++]='\n';
    }
    int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if (fd<0) return;
    if (sendto(fd,buffer,offset,MSG_DONTWAIT,(struct sockaddr*)&dst,sizeof(dst))==(ssize_t)offset) {
        memcpy(r->previous,sum,sizeof(r->previous));
        memset(r->pending,0,sizeof(r->pending));
        r->start=end;
    }
    close(fd);
}

static void aggregate(struct lane *lanes, unsigned count, struct stats_collector *collector,
                      const struct tg_def_config *cfg, struct object_report *report,uint64_t generation)
{
    struct traffic_stats sum = {0};
    struct totals security = {0};
    struct object_counters objects[TG_DEF_OBJECTS]={0};
    /* Complete a requested round before requesting another. A timed-out
     * worker must not cause its peers' already-reset sketches to be lost. */
    if (!report->collecting) {
        for (unsigned i=0;i<count;++i)
            atomic_store_explicit(&lanes[i].requested,true,memory_order_release);
        report->collecting=true;
    }
    uint64_t deadline = rte_get_timer_cycles() + rte_get_timer_hz() / 10;
    for (unsigned i=0;i<count;++i) {
        while (atomic_load_explicit(&lanes[i].requested,memory_order_acquire)) {
            if (rte_get_timer_cycles()>=deadline) return;
            rte_delay_us_sleep(50);
        }
    }
    report->collecting=false;
    for (unsigned i=0;i<count;++i) {
        const struct totals t = lanes[i].snapshot;
        if (report->path && cfg)
            for (unsigned j=0;j<cfg->objects;++j)
                for (unsigned m=0;m<M_COUNT;++m)
                    objects[j].value[m]+=lanes[i].object_snapshot[j].value[m];
        if (report->attack_enabled && cfg)
            for (unsigned j=0;j<cfg->objects;++j)
                tg_attack_merge(&report->pending[j],&lanes[i].attack_snapshot[j],report->attack_seed);
        sum.total_packets += t.rx;
        sum.total_bytes += t.bytes;
        sum.tcp_packets += t.tcp;
        sum.udp_packets += t.udp;
        security.defense_hits += t.defense_hits;
        security.policy_drop += t.policy_drop;
        security.state_miss += t.state_miss;
        security.unclassified += t.unclassified;
        security.acl_allow += t.acl_allow;
        security.acl_deny += t.acl_deny;
        security.protocol_hits += t.protocol_hits;
        security.tcp_new += t.tcp_new;
        security.tcp_established += t.tcp_established;
        security.tcp_retransmit += t.tcp_retransmit;
        security.tcp_orphan += t.tcp_orphan;
        security.tcp_invalid += t.tcp_invalid;
        security.tcp_rate += t.tcp_rate;
        security.tcp_concurrent += t.tcp_concurrent;
        security.tcp_half_open += t.tcp_half_open;
        security.tcp_resource += t.tcp_resource;
        security.tcp_drop += t.tcp_drop;
        security.tcp_closing += t.tcp_closing;
    }
    if (cfg && report->path) {
        publish_objects(report,cfg,lanes[0].enforce,objects);
        bool coherent=generation!=0;
        struct tg_def_interval rules={0};
        for (unsigned i=0;i<count;++i) {
            if (lanes[i].snapshot_generation!=generation) coherent=false;
            tg_rule_merge(&rules,&lanes[i].rule_snapshot);
        }
        if (coherent) tg_rule_publish(report->path,cfg,generation,lanes[0].enforce,time(NULL),&rules);
    }
    // The single mirror worker owns its detailed collector.
    if (count==1) return;
    collector->stats = sum;
    stats_collector_snapshot(collector);
    printf("Aggregate RX=%" PRIu64 " bytes=%" PRIu64 " TCP=%" PRIu64 " UDP=%" PRIu64 "\n",
           sum.total_packets,sum.total_bytes,sum.tcp_packets,sum.udp_packets);
    if (lanes[0].defense) defense_report(&security);
    if (lanes[0].sessions) tcp_lane_report(&security);
}

/* Double-buffered immutable blocklists. Do not reuse a bank until every
 * worker acknowledges the previous switch at its burst boundary. */
static void refresh_blocks(struct lane *lanes,unsigned count,const struct tg_def_config *cfg,
                           const char *path,struct tg_blocklist banks[2],unsigned *active)
{
    if (!path) return;
    for (unsigned i=0;i<count;++i)
        if (atomic_load_explicit(&lanes[i].block_pending,memory_order_acquire)) return;
    unsigned next=1-*active;
    if (tg_block_load(path,cfg,(uint64_t)time(NULL),monotonic_ns(),&banks[next]) ||
        banks[next].revision<=banks[*active].revision) return;
    for (unsigned i=0;i<count;++i) {
        lanes[i].pending_blocks=&banks[next];
        atomic_store_explicit(&lanes[i].block_pending,true,memory_order_release);
    }
    *active=next;
    printf("Timed blocklist published revision=%" PRIu64 "\n",banks[next].revision);
}

/* Policy bank lifetime is bounded by all worker acknowledgements. The
 * startup TCP configuration never changes; its session table stays live. */
struct live_policy {
    struct tg_def_config bank[2];
    unsigned active;
    bool pending;
    uint64_t applied, requested;
    const char *path, *status, *accepted;
    const char *state;
};

static void policy_status(const struct live_policy *p,unsigned count)
{
    if (p->status) (void)tg_def_write_status(p->status,p->applied,p->requested,count,p->state);
}

static void refresh_policy(struct live_policy *p,struct lane *lanes,unsigned count)
{
    if (!p->path) return;
    if (p->pending) {
        for (unsigned i=0;i<count;++i)
            if (atomic_load_explicit(&lanes[i].policy_pending,memory_order_acquire)) return;
        p->active=1-p->active;
        p->applied=p->requested;
        p->pending=false;
        p->state="applied";
        printf("Defense generation applied=%" PRIu64 "\n",p->applied);
    }
    unsigned next=1-p->active;
    uint64_t revision=0;
    char error[192];
    if (access(p->path,F_OK)) {
        p->state=p->applied?"applied":"idle";return;
    }
    if (tg_def_load_generation(p->path,&p->bank[next],&revision,error,sizeof(error))) {
        p->requested=revision;p->state="invalid";return;
    }
    p->requested=revision;
    if (revision<=p->applied) {
        p->state=revision==p->applied?"applied":"stale";return;
    }
    if (!tg_def_hot_compatible(&p->bank[p->active],&p->bank[next])) {
        p->state="restart_required";return;
    }
    if (tg_def_validate_lanes(&p->bank[next],count)) {
        p->state="invalid_rate";return;
    }
    if (!monotonic_ns()) { p->state="invalid";return; }
    if (tg_def_save_generation(p->accepted,&p->bank[next],revision)) { p->state="persist_failed";return; }
    p->pending=true;p->state="pending";
    for (unsigned i=0;i<count;++i) {
        lanes[i].pending_policy=&p->bank[next];
        lanes[i].pending_generation=revision;
        atomic_store_explicit(&lanes[i].policy_pending,true,memory_order_release);
    }
}

int tg_run(const struct tg_options *o, atomic_bool *running, struct stats_collector *collector,
           struct renderer *renderer)
{
    const unsigned np = o->inline_mode ? 2 : 1, count = np*o->queues;
    const char *names[] = {o->port,o->peer};
    struct dpdk_context ports[2] = {0};
    struct tg_def_config policy;
    struct live_policy live={.state="idle"};
    char status_path[4096], accepted_path[4096];
    live.path=o->defense_policy?getenv("TG_DEFENSE_LIVE_FILE"):NULL;
    if (live.path && !*live.path) live.path=NULL;
    if (live.path) {
        int n=snprintf(status_path,sizeof(status_path),"%s.status",live.path);
        if (n<0 || (size_t)n>=sizeof(status_path)) return EXIT_FAILURE;
        live.status=status_path;
        n=snprintf(accepted_path,sizeof(accepted_path),"%s.accepted",live.path);
        if (n<0 || (size_t)n>=sizeof(accepted_path)) return EXIT_FAILURE;
        live.accepted=accepted_path;
    }
    struct tg_blocklist blocks[2]={0};
    unsigned block_active=0;
    const char *block_path=o->defense_policy?getenv("TG_BLOCKLIST_FILE"):NULL;
    struct object_report report={.path=o->defense_policy?getenv("TG_OBJECT_SOCKET"):NULL};
    if (block_path && !*block_path) block_path=NULL;
    if (report.path && !*report.path) report.path=NULL;
    const char *attack_opt=getenv("TG_ATTACK_ANALYSIS");
    report.attack_enabled=report.path && (!attack_opt || strcmp(attack_opt,"0"));
    report.attack_seed=(uint32_t)rte_rand();
    struct tg_tcp_table *sessions = NULL;
    struct tg_udp_table *udp = NULL;
    struct lane lanes[RTE_MAX_LCORE] = {0};
    int nodes[2], sockets[RTE_MAX_LCORE], assignment[RTE_MAX_LCORE];
    uint16_t ids[2];
    unsigned cores[RTE_MAX_LCORE], nc=0, core, launched=0;
    atomic_bool ready = false;
    int rc = EXIT_FAILURE;
    RTE_LCORE_FOREACH_WORKER(core) {
        cores[nc] = core;
        sockets[nc++] = (int)rte_lcore_to_socket_id(core);
    }
    for (unsigned p=0;p<np;p++) {
        if (rte_eth_dev_get_port_by_name(names[p],&ids[p]) || (p && ids[0]==ids[1])) {
            fprintf(stderr,"Unknown or duplicate port: %s\n",names[p]);
            return EXIT_FAILURE;
        }
        nodes[p] = rte_eth_dev_socket_id(ids[p]);
    }
    if (tg_plan(nodes,np,o->queues,sockets,nc,o->allow_remote,assignment)) {
        fprintf(stderr,"Need %u workers plus main, with local NUMA placement unless --allow-remote\n",count);
        return EXIT_FAILURE;
    }
    if (o->defense_policy) {
        char error[192];
        if (tg_def_load(o->defense_policy, &policy, error, sizeof(error))) {
            fprintf(stderr, "Defense policy rejected: %s\n", error);
            return EXIT_FAILURE;
        }
        live.bank[0]=policy;
        if (live.accepted && !access(live.accepted,F_OK)) {
            if (tg_def_load_generation(live.accepted,&live.bank[1],&live.applied,error,sizeof(error)) ||
                !tg_def_hot_compatible(&policy,&live.bank[1]) || tg_def_validate_lanes(&live.bank[1],count)) {
                fprintf(stderr,"Accepted policy incompatible; review/reset accepted file before restart\n");
                return EXIT_FAILURE;
            }
            live.active=1;live.requested=live.applied;live.state="applied";
        }
        if (live.path && !access(live.path,F_OK)) {
            unsigned next=1-live.active;
            if (tg_def_load_generation(live.path,&live.bank[next],&live.requested,error,sizeof(error)))
                live.state="invalid";
            else if (live.requested<=live.applied)
                live.state=live.requested==live.applied?"applied":"stale";
            else if (!tg_def_hot_compatible(&policy,&live.bank[next]))
                live.state="restart_required";
            else if (tg_def_validate_lanes(&live.bank[next],count))
                live.state="invalid_rate";
            else if (tg_def_save_generation(live.accepted,&live.bank[next],live.requested))
                live.state="persist_failed";
            else {
                live.active=next;live.applied=live.requested;live.state="applied";
            }
        }
        uint64_t now_ns = monotonic_ns();
        if (!now_ns) return EXIT_FAILURE;
        if (block_path && tg_block_load(block_path,&policy,(uint64_t)time(NULL),now_ns,&blocks[0]))
            fprintf(stderr,"Timed blocklist unavailable at startup; static defense remains active\n");
        bool needs_sessions = false;
        for (unsigned i=0; i<policy.objects; ++i) needs_sessions |= policy.object[i].tcp.enabled;
        if (needs_sessions) {
            sessions = rte_zmalloc_socket("tcp_sessions", tg_tcp_table_size(),
                                         RTE_CACHE_LINE_SIZE, rte_socket_id());
            if (!sessions || tg_tcp_init(sessions, &policy, (uint32_t)rte_rand(), now_ns)) {
                fprintf(stderr, "TCP session table initialization rejected\n");
                goto done;
            }
            printf("TCP sessions capacity=%u bytes=%zu\n", TG_TCP_MAX_FLOWS,tg_tcp_table_size());
        }
        if(tg_udp_needed(&policy)){
            udp=rte_zmalloc_socket("udp_correlation",tg_udp_table_size(),RTE_CACHE_LINE_SIZE,rte_socket_id());
            if(!udp||tg_udp_init(udp,(uint32_t)rte_rand(),now_ns)){
                fprintf(stderr,"UDP correlation initialization rejected\n");goto done;
            }
        }
        for (unsigned i=0; i<count; ++i) {
            lanes[i].sessions = sessions;
            lanes[i].defense = rte_zmalloc_socket("defense", sizeof(struct tg_def_worker),
                                  RTE_CACHE_LINE_SIZE, sockets[assignment[i]]);
            if (!lanes[i].defense ||
                tg_def_worker_init(lanes[i].defense, &live.bank[live.active], i, count,
                                   (uint32_t)rte_rand(), now_ns)) {
                fprintf(stderr, "Defense policy rate or allocation rejected on lane %u\n", i);
                goto done;
            }
            lanes[i].defense->udp=udp;
            if (report.attack_enabled) {
                size_t bytes=policy.objects*sizeof(struct tg_attack_evidence);
                lanes[i].attack=rte_zmalloc_socket("attack_evidence",2*bytes,
                                      RTE_CACHE_LINE_SIZE,sockets[assignment[i]]);
                if (!lanes[i].attack) {
                    fprintf(stderr,"Attack telemetry allocation failed on lane %u\n",i);
                    goto done;
                }
                lanes[i].attack_snapshot=lanes[i].attack+policy.objects;
                lanes[i].attack_seed=(uint32_t)rte_rand();
            }
            lanes[i].enforce = o->defense_enforce;
        }
        printf("Defense mode=%s objects=%u rules=%u budget_lanes=%u\n",
               o->defense_enforce ? "enforce" : "monitor",policy.objects,policy.rules,count);
    }
    for (unsigned p=0;p<np;p++) {
        struct dpdk_port_config cfg = {
            .port_name=names[p], .nb_rx_queues=o->queues, .nb_tx_queues=o->queues,
            .rx_ring_size=o->ring, .tx_ring_size=o->ring, .num_mbufs=DPDK_NUM_MBUFS,
            .fixed_queues=o->fixed_queues,
            .pool_socket=nodes[p]<0 ? sockets[assignment[p*o->queues]] : nodes[p]
        };
        if (dpdk_init(&ports[p],&cfg)) goto done;
        if (o->inline_mode && rte_eth_promiscuous_get(ids[p]) != 1) {
            fprintf(stderr,"Inline requires promiscuous mode on %s\n",names[p]);
            goto done;
        }
    }
    if (o->inline_mode) {
        uint16_t a,b;
        if (dpdk_get_mtu(&ports[0],&a) || dpdk_get_mtu(&ports[1],&b) || a!=b) {
            fprintf(stderr,"Inline ports require equal known MTUs\n");
            goto done;
        }
    }
    bool active_proxy=o->defense_policy&&o->defense_enforce&&policy.proxy_objects;
    if(active_proxy) {
        for(unsigned i=0;i<count;++i) {
            char name[32];snprintf(name,sizeof(name),"tg_wire_%u",i);
            lanes[i].wire_ring=rte_ring_create(name,256,rte_socket_id(),RING_F_SC_DEQ);
            if(!lanes[i].wire_ring){fprintf(stderr,"TCP wire ring allocation failed\n");goto done;}
        }
        for(unsigned i=0;i<count;++i)lanes[i].reply_ring=lanes[(i+o->queues)%count].wire_ring;
    }
    for (unsigned i=0;i<count;i++) {
        unsigned p=i/o->queues;
        struct lane *l=&lanes[i];
        l->in=&ports[p];
        l->out=o->inline_mode ? &ports[1-p] : NULL;
        l->core=cores[assignment[i]];
        l->q=i%o->queues;
        l->ready=&ready;
        l->running=running;
        atomic_init(&l->requested,false);
        atomic_init(&l->block_pending,false);
        atomic_init(&l->policy_pending,false);
        l->index=i;l->lanes=count;l->generation=live.applied;
        l->blocks=block_path?&blocks[block_active]:NULL;
        l->object_metrics=report.path!=NULL;
        if (count==1) {
            l->detail=collector;
            l->renderer=renderer;
        }
        printf("RX=%s q=%u node=%d lcore=%u cpu_node=%d TX=%s\n",
               names[p],l->q,nodes[p],l->core,sockets[assignment[i]],l->out?names[1-p]:"mirror");
        if (rte_eal_remote_launch(poll_lane,l,l->core)) goto done;
        launched++;
    }
    /* Baseline starts after port setup, without exporting an empty interval. */
    collector->current.timestamp = time(NULL);
    report.start=collector->current.timestamp;
    atomic_store(&ready,true);
    policy_status(&live,count);
    puts("Dataplane ready");
    fflush(stdout);
    while (atomic_load(running)) {
        sleep(1);
        if (atomic_load(running) && (count>1 || report.path))
            aggregate(lanes,count,collector,o->defense_policy?&live.bank[live.active]:NULL,&report,live.pending?0:live.applied);
        if (live.path && atomic_load(running)) { refresh_policy(&live,lanes,count);policy_status(&live,count); }
        if (block_path && atomic_load(running)) refresh_blocks(lanes,count,&policy,block_path,blocks,&block_active);
        if (sessions && atomic_load(running)) {
            uint64_t now_ns = monotonic_ns();
            if (now_ns) tg_tcp_sweep_send(sessions,now_ns,active_proxy?retry_wire:NULL,lanes);
            tcp_table_report(sessions);
        }
    }
    rc=EXIT_SUCCESS;
done:
    atomic_store(running,false);
    for (unsigned i=0;i<launched;i++) {
        struct lane *l=&lanes[i];
        if (rte_eal_wait_lcore(l->core)) rc=EXIT_FAILURE;
        printf("FINAL port=%s q=%u rx=%" PRIu64 " tx=%" PRIu64 " unsent=%" PRIu64 "\n",
               l->in->port_name,l->q,l->counters.rx,l->counters.tx,l->counters.unsent);
        if (l->sessions) {
            printf("FINAL TCP port=%s q=%u ", l->in->port_name,l->q);
            tcp_lane_report(&l->counters);
            printf("FINAL TCP_PROXY port=%s q=%u challenge=%" PRIu64 " authenticated=%" PRIu64
                   " wire_error=%" PRIu64 "\n",l->in->port_name,l->q,l->counters.challenge,l->counters.authenticated,l->counters.wire_error);
        }
        if (l->defense) {
            printf("FINAL DEFENSE port=%s q=%u hits=%" PRIu64 " policy_drop=%" PRIu64
                   " state_miss=%" PRIu64 " unclassified=%" PRIu64 " acl_allow=%" PRIu64 " acl_deny=%" PRIu64 " protocol_hits=%" PRIu64 "\n",
                   l->in->port_name,l->q,l->counters.defense_hits,l->counters.policy_drop,
                   l->counters.state_miss,l->counters.unclassified,l->counters.acl_allow,l->counters.acl_deny,l->counters.protocol_hits);
            const struct tg_def_config *current=l->defense->config;
            for (unsigned id=0; id<current->acl_rules; ++id) {
                const struct tg_def_acl *r = &current->acl[id];
                printf("ACL_RULE port=%s q=%u id=%u object=%s src=%u.%u.%u.%u/%u action=%s matched=%" PRIu64 "\n",
                       l->in->port_name,l->q,id,current->object[r->object].name,
                       (unsigned)(r->network >> 24),(unsigned)((r->network >> 16) & 255),
                       (unsigned)((r->network >> 8) & 255),(unsigned)(r->network & 255),(unsigned)r->prefix,
                       r->action == TG_DEF_ACCESS_ALLOW ? "allow" : "deny",l->defense->acl_matches[id]);
            }
            for (unsigned obj=0;obj<current->objects;++obj)
                for (unsigned sel=0;sel<TG_DEF_SELECTORS;++sel)
                    if (current->object[obj].discard_mask & (UINT64_C(1)<<sel))
                        printf("DISCARD_RULE port=%s q=%u object=%s selector=%s matched=%" PRIu64 "\n",
                               l->in->port_name,l->q,current->object[obj].name,
                               tg_def_selector_name((enum tg_def_selector)sel),l->defense->discard_matches[obj][sel]);
            for (unsigned id=0; id<current->rules; ++id) {
                const struct tg_def_rule_stats *s = &l->defense->stats[id];
                printf("RULE port=%s q=%u id=%u object=%s selector=%s matched=%" PRIu64
                       " exceeded=%" PRIu64 " state_miss=%" PRIu64 "\n",
                       l->in->port_name,l->q,id,current->object[current->rule[id].object].name,
                       tg_def_selector_name(current->rule[id].selector),s->matched,s->exceeded,s->state_miss);
            }
        }
    }
    if (sessions && launched) tcp_table_report(sessions);
    live.state="stopped";policy_status(&live,count);
    rte_free(sessions);
    rte_free(udp);
    for (unsigned i=0; i<count; ++i) {
        if(lanes[i].wire_ring){
            void *m;
            while(!rte_ring_dequeue(lanes[i].wire_ring,&m))rte_pktmbuf_free(m);
            rte_ring_free(lanes[i].wire_ring);
        }
        rte_free(lanes[i].defense);rte_free(lanes[i].attack);
    }
    bool closed=true;
    for (unsigned p=0;p<np;p++)
        if (dpdk_close_port(&ports[p])) closed=false;
    if (!closed) {
        fprintf(stderr,"Port shutdown incomplete; retaining pools until exit\n");
        return EXIT_FAILURE;
    }
    for (unsigned p=0;p<np;p++) dpdk_cleanup(&ports[p]);
    return rc;
}
