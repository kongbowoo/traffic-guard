#include "app/lite_dataplane.h"
#include "security/udp_session.h"
#include "app/lite_policy.h"
#include "security/rule_telemetry.h"
#include "security/tcp_wire.h"
#include "app/packet_socket.h"
#include "app/stats_collector.h"
#include "display/renderer.h"
#include <errno.h>
#include <inttypes.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>

#define NS UINT64_C(1000000000)
#define RX_BUDGET 32
#define FRAME_CAP (65536u+64u)

struct lite_live {
    struct tg_def_config bank[2];
    unsigned active;
    uint64_t applied, requested;
    const char *path, *state;
    char accepted[4096], status[4096];
};

/* A single AF_PACKET owner switches only between RX bursts. TCP/session
 * object indices stay stable; structural changes explicitly require restart. */
static void refresh_live(struct lite_live *l,struct tg_def_worker *worker,uint64_t now)
{
    if (!l->path) return;
    unsigned next=1-l->active;
    uint64_t revision=0;
    char error[192];
    if (access(l->path,F_OK) && errno==ENOENT) {
        l->state=l->applied?"applied":"idle";
        return;
    }
    if (tg_def_load_generation(l->path,&l->bank[next],&revision,error,sizeof(error))) {
        l->requested=revision; l->state="invalid"; return;
    }
    l->requested=revision;
    if (revision<=l->applied) { l->state=revision==l->applied?"applied":"stale"; return; }
    if (!tg_def_hot_compatible(&l->bank[l->active],&l->bank[next])) {
        l->state="restart_required"; return;
    }
    if (tg_def_validate_lanes(&l->bank[next],1)) { l->state="invalid_rate"; return; }
    if (tg_def_save_generation(l->accepted,&l->bank[next],revision)) {
        l->state="persist_failed"; return;
    }
    tg_def_worker_apply(worker,&l->bank[next],0,1,now);
    l->active=next; l->applied=revision; l->state="applied";
}

/* Same bounded interval grammar as DPDK, without claiming attack-source
 * evidence. Non-blocking export: discard missed windows, never stall RX. */
static void publish_objects(struct tg_lite_policy *p,const char *path,time_t *start)
{
    if (!path || !*path || !p->worker) return;
    time_t end=time(NULL);
    if (end<=*start) return;
    char buffer[16384];
    struct sockaddr_un to={.sun_family=AF_UNIX};
    if (strlen(path)>=sizeof(to.sun_path)) return;
    strcpy(to.sun_path,path);
    int n=snprintf(buffer,sizeof(buffer),"TG5 %jd %jd %s\n",(intmax_t)end,
        (intmax_t)*start,p->enforce?"enforce":"monitor");
    if (n<0 || (size_t)n>=sizeof(buffer)) return;
    size_t used=(size_t)n;
    const struct tg_def_config *cfg=p->worker->config;
    for (unsigned i=0;i<cfg->objects;++i) {
        const struct tg_def_object *o=&cfg->object[i]; uint32_t ip=o->network;
        n=snprintf(buffer+used,sizeof(buffer)-used,"%s %u.%u.%u.%u/%u",o->name,
            ip>>24,(ip>>16)&255,(ip>>8)&255,ip&255,o->prefix);
        if (n<0 || (size_t)n>=sizeof(buffer)-used) return;
        used+=(size_t)n;
        for (unsigned j=0;j<L_COUNT;++j) {
            n=snprintf(buffer+used,sizeof(buffer)-used," %" PRIu64,p->objects[i][j]);
            if (n<0 || (size_t)n>=sizeof(buffer)-used) return;
            used+=(size_t)n;
        }
        if (used==sizeof(buffer)) return;
        buffer[used++]='\n';
    }
    int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if (fd>=0) {
        (void)sendto(fd,buffer,used,MSG_DONTWAIT,(struct sockaddr*)&to,sizeof(to));
        close(fd);
    }
    memset(p->objects,0,sizeof(p->objects)); *start=end;
}

struct lite_context {
    struct tg_packet_socket port[2];
    struct tg_lite_policy policy;
    struct stats_collector *collector;
    uint64_t now;
    uint8_t *wire_buffer;
    uint64_t retry_errors;
};

static uint64_t monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return 0;
    return (uint64_t)ts.tv_sec * NS + (uint64_t)ts.tv_nsec;
}

static enum tg_frame_action inspect(void *arg, const struct tg_frame_view *frame)
{
    struct lite_context *c = arg;
    struct packet_info info;
    if (packet_parse_buffer(frame->data, frame->captured_len, &info) == 0 && info.valid)
        stats_collector_process(c->collector, &info, info.total_len);
    return tg_lite_policy_frame(&c->policy, frame, c->now);
}

static int forward(void *arg, unsigned peer, const struct tg_frame_view *frame)
{
    struct lite_context *c = arg;
    for (unsigned i = 0; i < 2; ++i)
        if (c->port[i].ifindex == peer)
            return tg_packet_socket_send(&c->port[i], frame);
    errno = EINVAL;
    return -1;
}

static int transform(void *arg,unsigned peer,const struct tg_frame_view *f)
{
    struct lite_context *c=arg;
    const struct tg_tcp_result *r=&c->policy.wire;
    if(r->forward.mode==TG_TCP_KEEP && r->reply.mode==TG_TCP_KEEP)return 0;
    uint8_t control[TG_TCP_CONTROL_BYTES];
    struct tg_frame_view tx={.data=control,.captured_len=sizeof(control),.wire_len=sizeof(control)};
    if(r->reply.mode==TG_TCP_CONTROL) {
        if(!tg_tcp_wire_control(&c->policy.packet,r->reply,true,control,sizeof(control))||
           forward(c,f->ingress,&tx))return -1;
    }
    if(r->forward.mode==TG_TCP_SUPPRESS)return 1;
    if(r->forward.mode==TG_TCP_CONTROL){
        if(!tg_tcp_wire_control(&c->policy.packet,r->forward,false,control,sizeof(control)))return -1;
    }else if(r->forward.mode==TG_TCP_REWRITE){
        if(!c->wire_buffer||f->captured_len>FRAME_CAP)return -1;
        memcpy(c->wire_buffer,f->data,f->captured_len);
        if(!tg_tcp_wire_rewrite(&c->policy.packet,r->forward,c->wire_buffer,f->captured_len))return -1;
        tx=*f;tx.data=c->wire_buffer;
    }else return -1;
    return forward(c,peer,&tx)?-1:1;
}
static void retry(void *arg,uint32_t route,const uint8_t *data,size_t len)
{
    struct lite_context *c=arg;
    unsigned peer=c->port[0].ifindex==route?c->port[1].ifindex:c->port[0].ifindex;
    struct tg_frame_view f={.data=data,.captured_len=len,.wire_len=len,.ingress=route};
    if((route!=c->port[0].ifindex&&route!=c->port[1].ifindex)||forward(c,peer,&f))++c->retry_errors;
}
static void report(const struct lite_context *c, const struct tg_frame_pipeline *p)
{
    printf("LITE_FRAME rx=%" PRIu64 " forwarded=%" PRIu64 " observed=%" PRIu64
        " would_drop=%" PRIu64 " dropped=%" PRIu64 " rejected=%" PRIu64
        " tx_errors=%" PRIu64 "\n", p->received, p->forwarded, p->observed,
        p->would_drop, p->dropped, p->rejected, p->tx_errors);
    if (c->policy.worker)
        printf("LITE_DEFENSE classified=%" PRIu64 " unclassified=%" PRIu64
            " hits=%" PRIu64 " state_miss=%" PRIu64 " acl_deny=%" PRIu64
            " dynamic_deny=%" PRIu64 " protocol_hits=%" PRIu64
            " rate_hits=%" PRIu64 " tcp_hits=%" PRIu64 "\n",
            c->policy.classified, c->policy.unclassified, c->policy.hits,
            c->policy.state_miss, c->policy.acl_deny, c->policy.dynamic_deny,
            c->policy.protocol_hits, c->policy.rate_hits, c->policy.tcp_hits);
    if (c->policy.sessions) {
        printf("TCP_PROXY challenge=%" PRIu64 " authenticated=%" PRIu64 " transformed=%" PRIu64
            " retry_errors=%" PRIu64 "\n",c->policy.challenges,c->policy.authenticated,p->transformed,c->retry_errors);
        struct tg_tcp_stats s=tg_tcp_snapshot(c->policy.sessions);
        printf("TCP_TABLE active=%u established=%u closing=%u expired=%" PRIu64 " half_open=%u\n",
               s.active,s.established,s.closing,s.expired,s.half_open);
    }
    fflush(stdout);
}

int tg_lite_run(const struct tg_lite_options *o, volatile sig_atomic_t *running,
                struct stats_collector *collector, struct renderer *renderer)
{
    if (!o || !running || !collector || !o->interface ||
        (o->inline_mode ? (!o->peer || !o->promiscuous || !strcmp(o->interface,o->peer)) : o->peer != NULL) ||
        (o->enforce && (!o->inline_mode || !o->defense_policy))) return EXIT_FAILURE;
    struct lite_context c = {.port={{.fd=-1},{.fd=-1}}, .collector=collector};
    struct tg_def_config cfg;
    struct lite_live live={.state="idle"};
    struct tg_blocklist blocks={0}, candidate;
    const char *block_path=NULL, *object_path=NULL;
    time_t sample_start=time(NULL);
    struct tg_frame_pipeline pipeline = {.inline_mode=o->inline_mode, .enforce=o->enforce,
        .inspect=inspect, .send=forward, .transform=transform, .context=&c};
    int rc = EXIT_FAILURE;
    unsigned count = o->inline_mode ? 2 : 1;
    uint8_t *buffer = malloc(FRAME_CAP);
    c.now = monotonic_ns();
    if (!buffer || !c.now) goto done;
    c.policy.enforce = o->enforce;
    if (o->defense_policy) {
        char error[192];
        uint32_t seed;
        if (tg_def_load(o->defense_policy,&cfg,error,sizeof(error))) {
            fprintf(stderr,"Defense policy rejected: %s\n",error);
            goto done;
        }
        if(o->enforce && cfg.proxy_objects){
            c.wire_buffer=malloc(FRAME_CAP);
            if(!c.wire_buffer)goto done;
        }
        live.bank[0]=cfg;
        live.path=getenv("TG_DEFENSE_LIVE_FILE");
        if (live.path && !*live.path) live.path=NULL;
        if (live.path) {
            int a=snprintf(live.accepted,sizeof(live.accepted),"%s.accepted",live.path);
            int b=snprintf(live.status,sizeof(live.status),"%s.status",live.path);
            if (a<0 || b<0 || (size_t)a>=sizeof(live.accepted) || (size_t)b>=sizeof(live.status)) {
                live.path=NULL; goto done;
            }
            if (!access(live.accepted,F_OK)) {
                if (tg_def_load_generation(live.accepted,&live.bank[1],&live.applied,error,sizeof(error)) ||
                    !tg_def_hot_compatible(&cfg,&live.bank[1]) || tg_def_validate_lanes(&live.bank[1],1)) {
                    fprintf(stderr,"Accepted policy incompatible; review before restart\n");
                    live.path=NULL; goto done;
                }
                live.active=1; live.requested=live.applied; live.state="applied";
            } else if (errno!=ENOENT) { live.path=NULL; goto done; }
        }
        if (getrandom(&seed,sizeof(seed),0) != sizeof(seed)) goto done;
        c.policy.worker = calloc(1,sizeof(*c.policy.worker));
        if (!c.policy.worker || tg_def_worker_init(c.policy.worker,&live.bank[live.active],0,1,seed,c.now)) {
            fprintf(stderr,"Defense worker initialization rejected\n");
            goto done;
        }
        if(tg_udp_needed(&cfg)){
            c.policy.worker->udp=calloc(1,tg_udp_table_size());
            if(!c.policy.worker->udp||tg_udp_init(c.policy.worker->udp,seed,c.now)){
                fprintf(stderr,"UDP correlation initialization rejected\n");goto done;
            }
        }
        for (unsigned i=0; i<cfg.objects; ++i)
            if (cfg.object[i].tcp.enabled) {
                c.policy.sessions = calloc(1,tg_tcp_table_size());
                if (!c.policy.sessions || tg_tcp_init(c.policy.sessions,&cfg,seed,c.now)) {
                    fprintf(stderr,"TCP session initialization rejected\n");
                    goto done;
                }
                break;
            }
        block_path=getenv("TG_BLOCKLIST_FILE");
        if (block_path && *block_path) {
            if (tg_block_load(block_path,&cfg,(uint64_t)time(NULL),c.now,&blocks))
                fprintf(stderr,"Timed blocklist unavailable; static defense remains active\n");
            c.policy.blocks=&blocks;
        }
        object_path=getenv("TG_OBJECT_SOCKET");
        if (live.path) refresh_live(&live,c.policy.worker,c.now);
    }
    const char *names[2]={o->interface,o->peer};
    struct pollfd fds[2]={0};
    for (unsigned i=0; i<count; ++i) {
        if (tg_packet_socket_open(&c.port[i],names[i]) ||
            (i && c.port[0].ifindex==c.port[i].ifindex) ||
            (o->promiscuous && tg_packet_socket_promisc(&c.port[i]))) {
            fprintf(stderr,"AF_PACKET interface %s rejected: %s\n",names[i],strerror(errno));
            goto done;
        }
        pipeline.ports[i]=c.port[i].ifindex;
        fds[i]=(struct pollfd){.fd=c.port[i].fd,.events=POLLIN};
    }
    printf("AF_PACKET ready mode=%s defense=%s budget_lanes=1\n",
        o->inline_mode?"inline":"mirror",o->enforce?"enforce":"monitor");
    fflush(stdout);
    if (live.path) (void)tg_def_write_status(live.status,live.applied,live.requested,1,live.state);
    sample_start=time(NULL);
    uint64_t next = c.now + NS;
    while (*running) {
        int ready=poll(fds,count,100);
        if (ready<0) {
            if (errno==EINTR) continue;
            perror("AF_PACKET poll"); goto done;
        }
        c.now=monotonic_ns();
        if (!c.now) goto done;
        for (unsigned i=0; i<count && *running; ++i) {
            if (fds[i].revents & (POLLERR|POLLHUP|POLLNVAL)) {
                fprintf(stderr,"AF_PACKET port unavailable: %s\n",names[i]); goto done;
            }
            if (!(fds[i].revents & POLLIN)) continue;
            for (unsigned n=0; n<RX_BUDGET && *running; ++n) {
                struct tg_frame_view frame;
                int got=tg_packet_socket_receive(&c.port[i],buffer,FRAME_CAP,&frame);
                if (got<0) { perror("AF_PACKET receive"); goto done; }
                if (!got) break;
                /* Errors increment pipeline counters; never retry indefinitely. */
                (void)tg_frame_process(&pipeline,&frame);
            }
        }
        if (c.now>=next) {
            publish_objects(&c.policy,object_path,&sample_start);
            if (object_path && c.policy.worker) {
                struct tg_def_interval rules;
                tg_rule_snapshot(c.policy.worker,&rules);
                tg_rule_publish(object_path,c.policy.worker->config,live.applied,c.policy.enforce,time(NULL),&rules);
            }
            if (live.path) {
                refresh_live(&live,c.policy.worker,c.now);
                (void)tg_def_write_status(live.status,live.applied,live.requested,1,live.state);
            }
            if (block_path && *block_path &&
                !tg_block_load(block_path,&cfg,(uint64_t)time(NULL),c.now,&candidate) &&
                candidate.revision>blocks.revision) blocks=candidate;
            if (c.policy.sessions) tg_tcp_sweep_send(c.policy.sessions,c.now,c.wire_buffer?retry:NULL,&c);
            stats_collector_snapshot(collector);
            const struct stats_snapshot *s=stats_collector_get_snapshot(collector);
            if (renderer && s)
                renderer_render_all(renderer,&s->stats,s->bandwidth,
                    (struct flow_entry **)s->top_flows,(struct ip_entry **)s->top_src_ips,
                    (struct ip_entry **)s->top_dst_ips,(struct fingerprint_entry **)s->top_fingerprints,
                    stats_collector_get_geo_db(collector));
            report(&c,&pipeline);
            next=c.now+NS;
        }
    }
    rc=EXIT_SUCCESS;
done:
    if (live.path) (void)tg_def_write_status(live.status,live.applied,live.requested,1,"stopped");
    report(&c,&pipeline);
    for (unsigned i=0; i<2; ++i) tg_packet_socket_close(&c.port[i]);
    free(c.policy.sessions);
    if(c.policy.worker)free(c.policy.worker->udp);
    free(c.policy.worker);
    free(buffer);
    free(c.wire_buffer);
    return rc;
}
