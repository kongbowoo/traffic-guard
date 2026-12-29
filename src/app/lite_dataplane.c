#include "app/lite_dataplane.h"
#include "app/lite_policy.h"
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

#define NS UINT64_C(1000000000)
#define RX_BUDGET 32
#define FRAME_CAP (65536u+64u)

struct lite_context {
    struct tg_packet_socket port[2];
    struct tg_lite_policy policy;
    struct stats_collector *collector;
    uint64_t now;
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
    struct tg_blocklist blocks;
    struct tg_frame_pipeline pipeline = {.inline_mode=o->inline_mode, .enforce=o->enforce,
        .inspect=inspect, .send=forward, .context=&c};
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
        if (getrandom(&seed,sizeof(seed),0) != sizeof(seed)) goto done;
        c.policy.worker = calloc(1,sizeof(*c.policy.worker));
        if (!c.policy.worker || tg_def_worker_init(c.policy.worker,&cfg,0,1,seed,c.now)) {
            fprintf(stderr,"Defense worker initialization rejected\n");
            goto done;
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
        const char *block_path=getenv("TG_BLOCKLIST_FILE");
        if (block_path && *block_path) {
            if (tg_block_load(block_path,&cfg,(uint64_t)time(NULL),c.now,&blocks)) {
                fprintf(stderr,"Timed blocklist rejected\n");
                goto done;
            }
            c.policy.blocks=&blocks;
        }
        /* Do not silently claim that the management-plane live generation
         * protocol is supported by this initial backend. */
        const char *live=getenv("TG_DEFENSE_LIVE_FILE");
        const char *objects=getenv("TG_OBJECT_SOCKET");
        if ((live && *live) || (objects && *objects)) {
            fprintf(stderr,"Lite AF_PACKET does not yet support live policy or object telemetry transport\n");
            goto done;
        }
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
            if (c.policy.sessions) tg_tcp_sweep(c.policy.sessions,c.now);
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
    report(&c,&pipeline);
    for (unsigned i=0; i<2; ++i) tg_packet_socket_close(&c.port[i]);
    free(c.policy.sessions);
    free(c.policy.worker);
    free(buffer);
    return rc;
}
