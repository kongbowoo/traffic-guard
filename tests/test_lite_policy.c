#include "app/lite_policy.h"
#include "security/rule_telemetry.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"line %d: %s\n",__LINE__,#x); exit(1); } } while (0)
static struct tg_def_config cfg;
static struct tg_def_worker worker;
static struct tg_lite_policy policy;
static unsigned last_peer, sends;
static enum tg_frame_action inspect(void *arg,const struct tg_frame_view *f)
{ return tg_lite_policy_frame(arg,f,1); }
static int send_frame(void *arg,unsigned peer,const struct tg_frame_view *f)
{ (void)arg; CHECK(f->captured_len==f->wire_len); last_peer=peer; ++sends; return 0; }
static void init(bool enforce)
{
    char path[]="/tmp/tg-lite-policy-XXXXXX", error[160];
    int fd=mkstemp(path);
    CHECK(fd>=0);
    FILE *f=fdopen(fd,"w");
    CHECK(f && fputs("object a 198.51.100.2/32\n"
        "limit a syn object pps 1\nlimit a udp object pps 1\n"
        "discard a dns_short\ndiscard a tcp_malformed\n"
        "tcp_session a strict 5 60\n",f)>=0 && !fclose(f));
    CHECK(!tg_def_load(path,&cfg,error,sizeof(error)));
    CHECK(!unlink(path));
    CHECK(!tg_def_worker_init(&worker,&cfg,0,1,42,1));
    policy=(struct tg_lite_policy){.worker=&worker,.enforce=enforce};
    policy.sessions=calloc(1,tg_tcp_table_size());
    CHECK(policy.sessions && !tg_tcp_init(policy.sessions,&cfg,42,1));
}
static void frame(uint8_t *b,unsigned protocol)
{
    memset(b,0,74);
    b[12]=8; b[14]=0x45; b[17]=60; b[22]=64; b[23]=protocol;
    b[26]=192; b[28]=2; b[29]=1;
    b[30]=198; b[31]=51; b[32]=100; b[33]=2;
    b[34]=0x12; b[35]=0x34;
    if(protocol==6){b[37]=80;b[46]=0x50;b[47]=2;}
    else {b[36]=0x12;b[37]=0x35;b[39]=40;}
}
static void exercise(bool enforce)
{
    init(enforce); sends=0;
    uint8_t data[74];
    struct tg_frame_view f={data,sizeof data,sizeof data,1};
    struct tg_frame_pipeline p={.inline_mode=true,.enforce=enforce,.ports={1,2},
        .inspect=inspect,.send=send_frame,.context=&policy};
    frame(data,6);
    CHECK(!tg_frame_process(&p,&f) && last_peer==2);
    data[35]++; /* second connection exceeds same object's SYN budget */
    CHECK(!tg_frame_process(&p,&f));
    frame(data,17);
    CHECK(!tg_frame_process(&p,&f));
    CHECK(!tg_frame_process(&p,&f)); /* second UDP datagram exceeds budget */
    data[36]=0;data[37]=53;data[39]=9; /* short DNS header */
    CHECK(!tg_frame_process(&p,&f));
    frame(data,6); data[47]=3; /* contradictory TCP flags */
    CHECK(!tg_frame_process(&p,&f));
    frame(data,6); data[47]=16; /* orphan ACK */
    CHECK(!tg_frame_process(&p,&f));
    /* Reverse ingress, unrelated UDP destination: must forward to port 1. */
    frame(data,17); data[33]=3; f.ingress=2;
    CHECK(!tg_frame_process(&p,&f) && last_peer==1);
    data[12]=0x86;data[13]=0xdd; /* unsupported IPv6 remains pass-through */
    CHECK(!tg_frame_process(&p,&f) && last_peer==1);
    CHECK(p.received==9 && p.would_drop==5 && p.dropped==(enforce?5:0));
    CHECK(p.forwarded==(enforce?4:9) && sends==p.forwarded);
    CHECK(policy.classified==8 && policy.unclassified==1 && policy.hits==5);
    CHECK(policy.rate_hits==2 && policy.protocol_hits==2 && policy.tcp_hits>=1);
    CHECK(policy.objects[0][L_RX]==7 && policy.objects[0][L_HITS]==5);
    CHECK(policy.objects[0][L_DROPS]==(enforce?5:0));
    f.captured_len--;
    CHECK(tg_frame_process(&p,&f)==-1 && p.rejected==1 && p.forwarded==sends);
    free(policy.sessions);
}
static void quota_telemetry(bool enforce)
{
    init(enforce);
    /* Remove packet limits to exercise stateful admission independently. */
    cfg.object[0].count=0;
    cfg.object[0].tcp.half_open[TG_DEF_OBJECT]=1;
    cfg.object[0].tcp.concurrent[TG_DEF_SRC]=1;
    CHECK(!tg_tcp_init(policy.sessions,&cfg,42,1));
    uint8_t data[74];
    frame(data,6);
    struct tg_frame_view f={data,sizeof data,sizeof data,1};
    CHECK(inspect(&policy,&f)==TG_FRAME_PASS);
    CHECK(inspect(&policy,&f)==TG_FRAME_PASS); /* same SYN is not a new admission */
    data[35]++;
    CHECK(inspect(&policy,&f)==TG_FRAME_DROP);
    struct tg_def_interval sample={0}, merged={0};
    tg_rule_snapshot(&worker,&sample);
    tg_rule_merge(&merged,&sample);
    tg_rule_merge(&merged,&sample);
    CHECK(sample.tcp[0][TG_QUOTA_HALF_OPEN][TG_DEF_OBJECT].matched==2);
    CHECK(sample.tcp[0][TG_QUOTA_HALF_OPEN][TG_DEF_OBJECT].exceeded==1);
    CHECK(merged.tcp[0][TG_QUOTA_CONCURRENT][TG_DEF_SRC].matched==4);
    CHECK(merged.tcp[0][TG_QUOTA_CONCURRENT][TG_DEF_SRC].exceeded==2);
    CHECK(worker.interval.tcp[0][TG_QUOTA_HALF_OPEN][TG_DEF_OBJECT].matched==0);
    CHECK(tg_tcp_snapshot(policy.sessions).half_open==(enforce?1:2));
    free(policy.sessions);
}
int main(void)
{
    exercise(false);
    exercise(true);
    quota_telemetry(false);
    quota_telemetry(true);
    return 0;
}
