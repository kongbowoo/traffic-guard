#include "security/tcp_session.h"
#include "security/tcp_wire.h"

#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define NS UINT64_C(1000000000)
#define CLIENT UINT32_C(0xc6336401)
#define SERVER UINT32_C(0xc0000202)
#define SYN 2u
#define ACK 16u
#define FIN 1u
#define RST 4u

static struct tg_def_config cfg;
static struct tg_tcp_table *table;

static int load(const char *contents)
{
    char path[] = "/tmp/tg-session-XXXXXX", err[192];
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    FILE *f = fdopen(fd, "w");
    CHECK(f && fputs(contents, f) >= 0 && !fclose(f));
    int rc = tg_def_load(path, &cfg, err, sizeof(err));
    CHECK(unlink(path) == 0);
    return rc;
}
static void init(const char *contents)
{
    CHECK(load(contents) == 0);
    CHECK(tg_tcp_init(table, &cfg, 41, 0) == 0);
}
static struct tg_def_packet packet(uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport,
                                   uint8_t flags, uint32_t seq, uint32_t ack)
{
    return (struct tg_def_packet){.src = src, .dst = dst, .src_port = sport, .dst_port = dport,
        .tcp_valid = true, .tcp_flags = flags, .tcp_seq = seq, .tcp_ack = ack};
}
static struct tg_tcp_result process(struct tg_def_packet p, uint64_t now, bool enforce)
{
    return tg_tcp_process(table, &p, now, enforce);
}
static struct tg_def_packet syn(uint32_t src, uint32_t dst, uint16_t port)
{
    return packet(src,dst,port,443,SYN,100,0);
}
static struct tg_def_packet reply(uint16_t port, uint32_t ack)
{
    return packet(SERVER,CLIENT,443,port,SYN|ACK,200,ack);
}

static void handshake_and_expiry(void)
{
    init("object web 192.0.2.2/32\ntcp_session web strict 3 30 5\ntcp_new web object 1\n");
    struct tg_tcp_result r = process(syn(CLIENT,SERVER,1000),0,true);
    CHECK(r.events == TG_TCP_NEW && !r.block);
    r = process(syn(CLIENT,SERVER,1000),NS/2,true);
    CHECK(r.events == TG_TCP_RETRANSMIT && !r.block);
    r = process(syn(CLIENT,SERVER,1001),NS/2,true);
    CHECK(r.block && (r.events & TG_TCP_RATE) && tg_tcp_snapshot(table).active == 1);
    r = process(reply(1000,999),NS,true);
    CHECK(r.events == TG_TCP_INVALID && r.block);
    struct tg_def_packet ack = packet(CLIENT,SERVER,1000,443,ACK,101,201);
    CHECK(process(ack,NS,true).block); /* no valid SYN-ACK yet */
    CHECK(!process(reply(1000,101),NS,true).block);
    CHECK(process(reply(1000,101),NS,true).events == TG_TCP_RETRANSMIT);
    r = process(ack,NS,true);
    CHECK(r.events == TG_TCP_ESTABLISHED && !r.block);
    CHECK(tg_tcp_snapshot(table).established == 1);
    CHECK(!process(ack,NS*2,true).block && tg_tcp_snapshot(table).established == 1);
    ack.src_port = 9999;
    CHECK(process(ack,NS*2,true).events == TG_TCP_ORPHAN &&
          process(ack,NS*2,true).block);
    struct tg_def_packet fin = packet(CLIENT,SERVER,1000,443,ACK|FIN,101,201);
    CHECK(!process(fin,NS*2,true).block);
    fin = packet(SERVER,CLIENT,443,1000,ACK|FIN,201,102);
    CHECK(process(fin,NS*2,true).events == TG_TCP_CLOSING);
    CHECK(tg_tcp_snapshot(table).closing == 1 && tg_tcp_snapshot(table).established == 0);
    tg_tcp_sweep(table,NS*6);
    CHECK(tg_tcp_snapshot(table).active == 1);
    tg_tcp_sweep(table,NS*7);
    CHECK(tg_tcp_snapshot(table).active == 0 && tg_tcp_snapshot(table).expired == 1);

    CHECK(process(syn(CLIENT,SERVER,1002),NS*8,true).events == TG_TCP_NEW);
    CHECK(process(syn(CLIENT,SERVER,1002),NS*10,true).events == TG_TCP_RETRANSMIT);
    tg_tcp_sweep(table,NS*11); /* retransmitted SYN does not extend lifetime */
    CHECK(tg_tcp_snapshot(table).active == 0);
    CHECK(process(reply(1002,101),NS*11,true).block);
    CHECK(process(syn(CLIENT,SERVER,1002),NS*12,true).events == TG_TCP_NEW);
    CHECK(!process(reply(1002,101),NS*12,true).block);
    ack = packet(CLIENT,SERVER,1002,443,ACK,101,201);
    CHECK(process(ack,NS*12,true).events == TG_TCP_ESTABLISHED);
    tg_tcp_sweep(table,NS*42);
    CHECK(tg_tcp_snapshot(table).active == 0);
}

static void quotas(void)
{
    init("object web 192.0.2.0/24\ntcp_session web strict 3 30\n"
         "tcp_concurrent web object 2\ntcp_concurrent web src 1\ntcp_concurrent web dst 1\n");
    CHECK(process(syn(CLIENT,SERVER,1000),0,true).events == TG_TCP_NEW);
    CHECK(process(syn(CLIENT,SERVER+1,1001),0,true).events == TG_TCP_CONCURRENT);
    CHECK(process(syn(CLIENT+1,SERVER,1002),0,true).events == TG_TCP_CONCURRENT);
    CHECK(process(syn(CLIENT+1,SERVER+1,1003),0,true).events == TG_TCP_NEW);
    CHECK(process(syn(CLIENT+2,SERVER+2,1004),0,true).events == TG_TCP_CONCURRENT);
    CHECK(tg_tcp_snapshot(table).active == 2);
    struct tg_tcp_result r = process(syn(CLIENT+2,SERVER+2,1004),0,false);
    CHECK(r.block && (r.events & TG_TCP_CONCURRENT) && (r.events & TG_TCP_NEW));
    CHECK(tg_tcp_snapshot(table).active == 3); /* monitor models admitted traffic */
    tg_tcp_sweep(table,NS*3);
    CHECK(tg_tcp_snapshot(table).active == 0);
    CHECK(process(syn(CLIENT,SERVER,1000),NS*3,true).events == TG_TCP_NEW);
    /* Outbound client sessions are tracked, but do not consume inbound quotas. */
    struct tg_def_packet out = packet(SERVER,CLIENT,52000,443,SYN,400,0);
    CHECK(process(out,NS*3,true).events == TG_TCP_NEW);
    out = packet(CLIENT,SERVER,443,52000,SYN|ACK,500,401);
    CHECK(!process(out,NS*3,true).block);
    out = packet(SERVER,CLIENT,52000,443,ACK,401,501);
    CHECK(process(out,NS*3,true).events == TG_TCP_ESTABLISHED);
    CHECK(process(syn(CLIENT+1,SERVER+1,1001),NS*3,true).events == TG_TCP_NEW);
    CHECK(tg_tcp_snapshot(table).active == 3);

    init("object web 192.0.2.0/24\ntcp_session web loose 3 30\n"
         "tcp_new web src 1\ntcp_new web dst 1\n");
    CHECK(process(syn(CLIENT,SERVER,1000),0,true).events == TG_TCP_NEW);
    CHECK(process(syn(CLIENT,SERVER+1,1001),0,true).events == TG_TCP_RATE);
    CHECK(process(syn(CLIENT+1,SERVER,1002),0,true).events == TG_TCP_RATE);
    CHECK(process(syn(CLIENT+1,SERVER+1,1003),NS,true).events == TG_TCP_NEW);
    struct tg_def_packet ack = packet(CLIENT,SERVER,9999,443,ACK,0,0);
    CHECK(process(ack,NS,true).events == TG_TCP_ORPHAN && !process(ack,NS,true).block);
}

static void half_open_quota(void)
{
    init("object web 192.0.2.2/32\ntcp_session web strict 3 30 5\n"
         "tcp_half_open web object 2\ntcp_half_open web src 1\n");
    CHECK(process(syn(CLIENT,SERVER,1000),0,true).events==TG_TCP_NEW);
    CHECK(process(syn(CLIENT,SERVER,1000),0,true).events==TG_TCP_RETRANSMIT);
    CHECK(process(syn(CLIENT,SERVER,1001),0,true).block);
    CHECK(process(syn(CLIENT+1,SERVER,1002),0,true).events==TG_TCP_NEW);
    CHECK(process(syn(CLIENT+2,SERVER,1003),0,true).block);
    CHECK(!process(reply(1000,101),NS,true).block);
    CHECK(process(packet(CLIENT,SERVER,1000,443,ACK,101,201),NS,true).events==TG_TCP_ESTABLISHED);
    CHECK(process(syn(CLIENT,SERVER,1001),NS,true).events==TG_TCP_NEW); /* released on establishment */
    CHECK(process(syn(CLIENT+2,SERVER,1003),NS,false).block); /* monitor still tracks */
    CHECK(tg_tcp_snapshot(table).active==4 && tg_tcp_snapshot(table).established==1);
    tg_tcp_sweep(table,4*NS);
    CHECK(tg_tcp_snapshot(table).active==1);
    CHECK(process(syn(CLIENT,SERVER,1004),4*NS,true).events==TG_TCP_NEW); /* released on expiry */
    CHECK(process(packet(SERVER,CLIENT,443,1004,RST|ACK,0,101),4*NS,true).events==TG_TCP_CLOSING);
    CHECK(process(syn(CLIENT,SERVER,1005),4*NS,true).events==TG_TCP_NEW); /* released on reset */
    CHECK(load("object web 192.0.2.2/32\nlimit web syn object pps 2\ntcp_half_open web src 1\n")<0);
    CHECK(load("object web 192.0.2.2/32\ntcp_session web strict 3 30\ntcp_half_open web src 0\n")<0);
}

static void wrap_and_rst(void)
{
    init("object web 192.0.2.2/32\ntcp_session web strict 2 30 5\n");
    struct tg_def_packet p = syn(CLIENT,SERVER,1000);
    p.tcp_seq = UINT32_MAX;
    p.tcp_payload = 5;
    CHECK(process(p,0,true).events == TG_TCP_NEW);
    p = reply(1000,2); /* ACK after sequence wrap, partial TFO data */
    CHECK(!process(p,0,true).block);
    p = packet(CLIENT,SERVER,1000,443,ACK,2,201);
    CHECK(process(p,0,true).events == TG_TCP_ESTABLISHED);
    p = packet(SERVER,CLIENT,443,1000,RST,999,0);
    struct tg_tcp_result unverified = process(p,NS,true);
    CHECK(unverified.events == TG_TCP_INVALID && !unverified.block);
    CHECK(tg_tcp_snapshot(table).established == 1);
    p.tcp_seq = 201;
    CHECK(process(p,NS,true).events == TG_TCP_CLOSING);
    tg_tcp_sweep(table,NS*6);
    CHECK(tg_tcp_snapshot(table).active == 0);
}

static pthread_barrier_t barrier;
static void rendezvous(void)
{
    int result = pthread_barrier_wait(&barrier);
    CHECK(result == 0 || result == PTHREAD_BARRIER_SERIAL_THREAD);
}
static void *client(void *unused)
{
    (void)unused;
    CHECK(process(syn(CLIENT,SERVER,1000),0,true).events == TG_TCP_NEW);
    rendezvous();
    rendezvous();
    CHECK(process(packet(CLIENT,SERVER,1000,443,ACK,101,201),1,true).events == TG_TCP_ESTABLISHED);
    return NULL;
}
static void *server(void *unused)
{
    (void)unused;
    rendezvous();
    CHECK(!process(reply(1000,101),1,true).block);
    rendezvous();
    return NULL;
}
struct competitor { unsigned id; bool admitted; };
static void *compete(void *arg)
{
    struct competitor *c = arg;
    struct tg_def_packet p = syn(CLIENT,SERVER,(uint16_t)(2000+c->id));
    rendezvous();
    for (unsigned i=0;i<100000;++i) {
        struct tg_tcp_result r = process(p,0,true);
        if (r.events & TG_TCP_RESOURCE) { sched_yield(); continue; }
        c->admitted = !!(r.events & TG_TCP_NEW);
        CHECK(c->admitted ? !r.block : r.block && (r.events & TG_TCP_CONCURRENT));
        return NULL;
    }
    CHECK(false);
    return NULL;
}
static void cross_worker(void)
{
    init("object web 192.0.2.2/32\ntcp_session web strict 3 30\n");
    pthread_t a,b;
    CHECK(!pthread_barrier_init(&barrier,NULL,2));
    CHECK(!pthread_create(&a,NULL,client,NULL) && !pthread_create(&b,NULL,server,NULL));
    CHECK(!pthread_join(a,NULL) && !pthread_join(b,NULL));
    CHECK(!pthread_barrier_destroy(&barrier));
    CHECK(tg_tcp_snapshot(table).established == 1);

    init("object web 192.0.2.2/32\ntcp_session web strict 3 30\n"
         "tcp_concurrent web object 3\ntcp_concurrent web src 3\n");
    enum { N=16 };
    pthread_t threads[N];
    struct competitor jobs[N];
    CHECK(!pthread_barrier_init(&barrier,NULL,N));
    for (unsigned i=0;i<N;++i) {
        jobs[i]=(struct competitor){.id=i};
        CHECK(!pthread_create(&threads[i],NULL,compete,&jobs[i]));
    }
    unsigned admitted=0;
    for (unsigned i=0;i<N;++i) {
        CHECK(!pthread_join(threads[i],NULL));
        admitted+=jobs[i].admitted;
    }
    CHECK(!pthread_barrier_destroy(&barrier));
    CHECK(admitted == 3 && tg_tcp_snapshot(table).active == 3);
    tg_tcp_sweep(table,3*NS);
    CHECK(tg_tcp_snapshot(table).active == 0);
}

static void exhaustion(void)
{
    init("object web 192.0.2.2/32\ntcp_session web loose 3 30\n");
    CHECK(process(syn(CLIENT,SERVER,1000),0,true).events == TG_TCP_NEW);
    unsigned miss=0;
    for (uint32_t i=0;i<TG_TCP_MAX_FLOWS+1000;++i) {
        struct tg_tcp_result r=process(syn(UINT32_C(0x0a000000)+i,SERVER,1001),0,true);
        if (r.events & TG_TCP_RESOURCE) { ++miss; CHECK(!r.block); }
    }
    CHECK(miss && tg_tcp_snapshot(table).active <= TG_TCP_MAX_FLOWS);
    CHECK(process(syn(CLIENT,SERVER,1000),0,true).events == TG_TCP_RETRANSMIT);
    tg_tcp_sweep(table,3*NS);
    CHECK(tg_tcp_snapshot(table).active == 0);

    init("object web 192.0.2.2/32\ntcp_session web strict 3 30\ntcp_concurrent web src 1\n");
    miss = 0;
    for (uint32_t i=0;i<2000;++i) {
        struct tg_tcp_result r=process(syn(UINT32_C(0x0a000000)+i,SERVER,1001),0,true);
        if (r.events & TG_TCP_RESOURCE) { ++miss; CHECK(r.block); }
    }
    CHECK(miss && tg_tcp_snapshot(table).active <= 1024);
    tg_tcp_sweep(table,3*NS);
    CHECK(tg_tcp_snapshot(table).active == 0);
    CHECK(process(syn(CLIENT,SERVER,1000),3*NS,true).events == TG_TCP_NEW);
}

static void service_handshake(void)
{
    init("object web 192.0.2.2/32 tcp 443 443 100\ntcp_session web strict 5 60\n"
         "object dns 192.0.2.2/32 udp 53 53 100\nlimit dns udp_all object pps 1\n");
    CHECK(!process(syn(CLIENT,SERVER,1000),0,true).block);
    CHECK(!process(reply(1000,101),NS,true).block);
    CHECK(process(packet(CLIENT,SERVER,1000,443,ACK,101,201),NS,true).events==TG_TCP_ESTABLISHED);
    CHECK(!process(packet(CLIENT,SERVER,1001,80,ACK,101,201),NS,true).block);
}

static struct tg_def_packet wire(struct tg_def_packet p)
{
    p.proxy_wire_ok=true; p.l2_len=14; p.ip_header_len=20; p.tcp_header_len=20;
    p.tcp_window=4096; p.ethernet[12]=8; p.ethernet[0]=2; p.ethernet[6]=4;
    return p;
}
static void wire_checks(void)
{
    struct tg_def_packet p=wire(syn(CLIENT,SERVER,1000)),parsed;
    uint8_t frame[TG_TCP_CONTROL_BYTES];
    struct tg_tcp_wire_action a={.mode=TG_TCP_CONTROL,.flags=SYN,.seq=100,.window=4096};
    CHECK(tg_tcp_wire_control(&p,a,false,frame,sizeof(frame))==sizeof(frame));
    CHECK(tg_def_classify(frame,sizeof(frame),sizeof(frame),&parsed));
    CHECK(parsed.src==p.src&&parsed.dst==p.dst&&parsed.tcp_seq==100&&parsed.tcp_flags==SYN);
    CHECK(tg_tcp_wire_prepare(&parsed,frame,sizeof(frame)));
    struct tg_tcp_wire_action rewrite={.mode=TG_TCP_REWRITE,.seq=123,.ack=456};
    CHECK(tg_tcp_wire_rewrite(&parsed,rewrite,frame,sizeof(frame)));
    CHECK(tg_def_classify(frame,sizeof(frame),sizeof(frame),&parsed));
    CHECK(parsed.tcp_seq==123&&parsed.tcp_ack==456&&tg_tcp_wire_prepare(&parsed,frame,sizeof(frame)));
    frame[45]^=1;
    CHECK(!tg_tcp_wire_prepare(&parsed,frame,sizeof(frame)));
    a.flags=SYN|ACK;a.seq=200;a.ack=101;
    CHECK(tg_tcp_wire_control(&p,a,true,frame,sizeof(frame))==sizeof(frame));
    CHECK(tg_def_classify(frame,sizeof(frame),sizeof(frame),&parsed));
    CHECK(parsed.src==p.dst&&parsed.dst==p.src&&parsed.src_port==p.dst_port&&
          parsed.dst_port==p.src_port&&tg_tcp_wire_prepare(&parsed,frame,sizeof(frame)));
}
static unsigned retry_count;
static void retry(void *ctx,uint32_t route,const uint8_t *data,size_t len)
{ (void)ctx;CHECK(route==7 && len>=54 && data[47]==SYN);++retry_count; }
static void proxy(void)
{
    init("object web 192.0.2.2/32 tcp 443 443 100\ntcp_session web strict 10 60\ntcp_proxy web\ntcp_concurrent web object 1\n");
    struct tg_def_packet p=wire(syn(CLIENT,SERVER,1000));
    struct tg_tcp_result r=process(p,NS,true);
    CHECK((r.events&TG_TCP_CHALLENGE) && r.forward.mode==TG_TCP_SUPPRESS && r.reply.mode==TG_TCP_CONTROL && r.reply.flags==(SYN|ACK));
    uint32_t cookie=r.reply.seq;
    CHECK(tg_tcp_snapshot(table).active==0);
    CHECK(process(p,NS,true).reply.seq==cookie);
    p=wire(packet(CLIENT,SERVER,1001,443,ACK,101,cookie+1));
    CHECK(process(p,NS,true).block && tg_tcp_snapshot(table).active==0);
    p=wire(packet(CLIENT,SERVER,1000,443,ACK,101,cookie+1)); p.proxy_route=7;
    r=process(p,NS,true);
    CHECK((r.events&TG_TCP_AUTHENTICATED) && r.forward.mode==TG_TCP_CONTROL && r.forward.flags==SYN && r.forward.seq==100);
    CHECK(tg_tcp_snapshot(table).half_open==1);
    retry_count=0; tg_tcp_sweep_send(table,2*NS,retry,NULL);
    CHECK(retry_count==1);
    r=process(p,2*NS,true);CHECK(r.forward.mode==TG_TCP_SUPPRESS && !r.block);
    p=wire(reply(1000,101));r=process(p,2*NS,true);
    CHECK(r.events&TG_TCP_ESTABLISHED);
    CHECK(r.reply.mode==TG_TCP_CONTROL && r.reply.flags==ACK && r.reply.ack==201);
    CHECK(r.forward.mode==TG_TCP_CONTROL && r.forward.flags==ACK && r.forward.seq==cookie+1);
    CHECK(tg_tcp_snapshot(table).established==1 && tg_tcp_snapshot(table).half_open==0);
    p=wire(packet(CLIENT,SERVER,1000,443,ACK,101,cookie+1));p.tcp_payload=5;
    r=process(p,3*NS,true);CHECK(!r.block && r.forward.mode==TG_TCP_REWRITE && r.forward.ack==201);
    p=wire(packet(SERVER,CLIENT,443,1000,ACK,201,106));p.tcp_payload=5;
    r=process(p,3*NS,true);CHECK(!r.block && r.forward.mode==TG_TCP_REWRITE && r.forward.seq==cookie+1);
    p=wire(reply(1000,101));r=process(p,3*NS,true);
    CHECK(r.reply.mode==TG_TCP_CONTROL && r.forward.mode==TG_TCP_SUPPRESS && !r.block);
    tg_tcp_sweep(table,64*NS);CHECK(tg_tcp_snapshot(table).active==0);
    p=wire(packet(CLIENT,SERVER,1000,443,ACK,101,cookie+1));
    CHECK(process(p,64*NS,true).block);
    p=wire(syn(CLIENT,SERVER,1002));r=process(p,65*NS,false);
    CHECK(!r.block && r.forward.mode==TG_TCP_KEEP && r.reply.mode==TG_TCP_KEEP && !(r.events&TG_TCP_CHALLENGE));
}

static void slow_and_retransmit(void)
{
    init("object web 192.0.2.2/32\ntcp_session web strict 10 60\ntcp_slow web 5\ntcp_retransmit web 1\n");
    struct tg_def_packet p=syn(CLIENT,SERVER,1000);
    CHECK(!process(p,NS,true).block);
    CHECK(!process(p,NS,true).block);
    CHECK(process(p,NS,true).events&TG_TCP_RETRANS_LIMIT);
    CHECK(!process(reply(1000,101),NS,true).block);
    p=packet(CLIENT,SERVER,1000,443,ACK,101,201);
    CHECK(!process(p,NS,true).block);
    CHECK(!process(p,5*NS,true).block);
    CHECK(process(p,6*NS,true).events&TG_TCP_SLOW);
    CHECK(process(p,6*NS,true).block);
}
int main(void)
{
    table=malloc(tg_tcp_table_size());
    CHECK(table);
    CHECK(load("object web 192.0.2.2/32\nlimit web ip object pps 2\ntcp_new web src 2\n") < 0);
    CHECK(load("object web 192.0.2.2/32\ntcp_session web strict 0 30\n") < 0);
    CHECK(load("object web 192.0.2.2/32\ntcp_session web loose 3 30\n"
               "tcp_new web src 3\ntcp_new web src 4\n") < 0);
    CHECK(load("object web 192.0.2.2/32\ntcp_session web strict 3 30\ntcp_concurrent web src 99999\n") < 0);
    CHECK(load("object web 192.0.2.2/32 tcp 443 443 100\ntcp_session web strict 10 60\ntcp_proxy web\n") == 0);
    CHECK(load("object web 192.0.2.2/32\ntcp_session web strict 10 60\ntcp_slow web 10\ntcp_retransmit web 2\n") == 0);
    wire_checks();
    proxy();
    slow_and_retransmit();
    handshake_and_expiry();
    service_handshake();
    quotas();
    half_open_quota();
    wrap_and_rst();
    cross_worker();
    exhaustion();
    printf("TCP sessions: handshake, cross-worker admission, quotas, expiry and exhaustion PASS (%zu bytes)\n",
           tg_tcp_table_size());
    free(table);
    return 0;
}
