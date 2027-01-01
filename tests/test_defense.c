#include "security/defense.h"
#include "security/rule_telemetry.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define CAT(x) (UINT32_C(1) << (x))
static struct tg_def_config cfg;
static struct tg_def_worker w[2];

static int load(const char *contents)
{
    char path[] = "/tmp/tg-defense-XXXXXX", err[192];
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    FILE *f = fdopen(fd, "w");
    CHECK(f != NULL && fputs(contents, f) >= 0 && !fclose(f));
    int rc = tg_def_load(path, &cfg, err, sizeof(err));
    CHECK(unlink(path) == 0);
    return rc;
}
static void frame(uint8_t *b, unsigned proto)
{
    memset(b, 0, 160);
    b[12] = 8; b[14] = 0x45; b[17] = 60; b[22] = 64; b[23] = (uint8_t)proto;
    b[26] = 192; b[28] = 2; b[29] = 1;
    b[30] = 198; b[31] = 51; b[32] = 100; b[33] = 2;
    b[34] = 0x12; b[35] = 0x34;
}
static void classifier(void)
{
    uint8_t b[160];
    struct tg_def_packet p;
    frame(b, 6);
    b[36] = 0x01; b[37] = 0xbb; b[46] = 0x50; b[47] = 2;
    CHECK(tg_def_classify(b, 74, 74, &p));
    CHECK(p.src == 0xc0000201 && p.dst == 0xc6336402 && p.ip_bytes == 60);
    CHECK(p.tcp_valid && p.tcp_flags == 2 && p.src_port == 0x1234 && p.dst_port == 443);
    CHECK(p.tcp_seq == 0 && p.tcp_ack == 0 && p.tcp_payload == 20);
    CHECK(p.categories == (CAT(TG_DEF_IP)|CAT(TG_DEF_TCP)|CAT(TG_DEF_SYN)|CAT(TG_DEF_TLS_PORT)|CAT(TG_DEF_TCP_SYN_PAYLOAD)));
    b[47] = 0x12;
    CHECK(tg_def_classify(b, 74, 74, &p) && (p.categories & CAT(TG_DEF_SYN_ACK)) &&
          !(p.categories & CAT(TG_DEF_SYN)));
    b[47] = 0x10;
    CHECK(tg_def_classify(b, 74, 74, &p) && (p.categories & CAT(TG_DEF_ACK)));
    b[47] = 0x11;
    CHECK(tg_def_classify(b, 74, 74, &p) && (p.categories & CAT(TG_DEF_FIN_RST)));
    b[47] = 3;
    CHECK(tg_def_classify(b, 74, 74, &p) && (p.categories & CAT(TG_DEF_TCP_MALFORMED)));
    b[47] = 2; b[46] = 0x40;
    CHECK(tg_def_classify(b, 74, 74, &p) && (p.categories & CAT(TG_DEF_TCP_MALFORMED)));
    b[20] = 0x20;
    CHECK(tg_def_classify(b, 74, 74, &p) &&
          p.categories == (CAT(TG_DEF_IP)|CAT(TG_DEF_TCP)|CAT(TG_DEF_TCP_FRAG)|CAT(TG_DEF_IP_FRAG)) && !p.tcp_valid);
    b[20] = 0; b[21] = 1;
    CHECK(tg_def_classify(b, 74, 74, &p) && (p.categories & CAT(TG_DEF_TCP_FRAG)));
    CHECK(!tg_def_classify(b, 74, 73, &p));
    CHECK(!tg_def_classify(b, 31, 74, &p));
    b[17] = 100;
    CHECK(!tg_def_classify(b, 74, 74, &p));

    frame(b, 17);
    b[37] = 53; b[39] = 40;
    CHECK(tg_def_classify(b, 54, 74, &p) && (p.categories & CAT(TG_DEF_DNS_QUERY)) &&
          !(p.categories & CAT(TG_DEF_UDP)));
    b[44] = 0x80;
    CHECK(tg_def_classify(b, 54, 74, &p) && (p.categories & CAT(TG_DEF_DNS_REPLY)));
    b[39] = 19;
    CHECK(tg_def_classify(b, 74, 74, &p) && (p.categories & CAT(TG_DEF_DNS_SHORT)));
    b[39] = 40; b[36] = 1; b[37] = 0xbb;
    CHECK(tg_def_classify(b, 74, 74, &p) && (p.categories & CAT(TG_DEF_QUIC_PORT)) &&
          !(p.categories & CAT(TG_DEF_UDP)));
    b[36] = 0x13; b[37] = 0xc4;
    CHECK(tg_def_classify(b, 74, 74, &p) && (p.categories & CAT(TG_DEF_SIP_PORT)));
    b[36] = 0x23; b[37] = 0x45;
    CHECK(tg_def_classify(b, 74, 74, &p) && (p.categories & CAT(TG_DEF_UDP)));
    b[20] = 0x20;
    CHECK(tg_def_classify(b, 74, 74, &p) &&
          p.categories == (CAT(TG_DEF_IP)|CAT(TG_DEF_UDP_ALL)|CAT(TG_DEF_UDP_FRAG)|CAT(TG_DEF_IP_FRAG)));
    frame(b, 1);
    memmove(b + 22, b + 14, 60);
    b[12] = 0x88; b[13] = 0xa8; b[16] = 0x81; b[17] = 0;
    b[20] = 8; b[21] = 0;
    CHECK(tg_def_classify(b, 82, 82, &p) && (p.categories & CAT(TG_DEF_ICMP)));
    b[20] = 0x86; b[21] = 0xdd;
    CHECK(!tg_def_classify(b, 82, 82, &p));
    frame(b, 47);
    CHECK(tg_def_classify(b, 74, 74, &p) && (p.categories & CAT(TG_DEF_OTHER)));
}

static void tcp_specialty_flags(void)
{
    CHECK(load("object svc 198.51.100.2/32\nlimit svc tcp_rst object pps 1\nlimit svc tcp_fin object pps 1\n"
               "limit svc tcp_psh_ack object pps 1\nlimit svc tcp_ack_only object pps 1\n")==0);
    CHECK(tg_def_worker_init(&w[0],&cfg,0,1,7,0)==0);
    uint8_t b[160];struct tg_def_packet p;
    const unsigned flags[]={0x14,0x11,0x18,0x10};
    for (unsigned i=0;i<4;++i) {
        frame(b,6);b[17]=40;b[46]=0x50;b[47]=(uint8_t)flags[i];
        CHECK(tg_def_classify(b,54,54,&p));
        CHECK(!tg_def_evaluate(&w[0],&p,0,NULL,NULL));
        CHECK(tg_def_evaluate(&w[0],&p,0,NULL,NULL));
        CHECK(w[0].stats[i].matched==2 && w[0].stats[i].exceeded==1);
    }
    frame(b,6);b[46]=0x50;b[47]=0x10;
    CHECK(tg_def_classify(b,74,74,&p) && !tg_def_evaluate(&w[0],&p,0,NULL,NULL)); /* ACK with data */
    CHECK(w[0].stats[3].matched==2);
    b[47]=0x05;CHECK(tg_def_classify(b,74,74,&p) && !tg_def_evaluate(&w[0],&p,0,NULL,NULL));
    CHECK(w[0].stats[0].matched==2 && w[0].stats[1].matched==2);
}

static void protocol_discard(void)
{
    uint8_t b[160];
    struct tg_def_packet p;
    frame(b,17);b[37]=53;b[39]=40;b[47]=1; /* standard query, QDCOUNT=1 */
    b[54]=0; /* root name, QTYPE/QCLASS present */
    CHECK(tg_def_classify(b,74,74,&p) && !(p.categories & CAT(TG_DEF_DNS_MALFORMED)));
    b[54]=31; /* label exceeds the declared datagram */
    CHECK(tg_def_classify(b,74,74,&p) && (p.categories & CAT(TG_DEF_DNS_MALFORMED)));
    CHECK(tg_def_classify(b,54,74,&p) && !(p.categories & CAT(TG_DEF_DNS_MALFORMED))); /* prefix unavailable */
    b[54]=0xc0; /* compressed name intentionally not rejected */
    CHECK(tg_def_classify(b,74,74,&p) && !(p.categories & CAT(TG_DEF_DNS_MALFORMED)));
    b[39]=7;
    CHECK(tg_def_classify(b,74,74,&p) &&
          (p.categories & CAT(TG_DEF_UDP_MALFORMED)) && (p.categories & CAT(TG_DEF_DNS_SHORT)));
    CHECK(!load("object a 198.51.100.2/32\ndiscard a udp_malformed\ndiscard a dns_short\n"
                "acl a allow 192.0.2.1/32\nlimit a ip object pps 1\n"));
    CHECK(!tg_def_worker_init(&w[0],&cfg,0,1,7,0));
    CHECK(tg_def_evaluate(&w[0],&p,0,NULL,NULL)); /* allow does not bypass protocol checks */
    CHECK(w[0].discard_matches[0][TG_DEF_UDP_MALFORMED]==1 &&
          w[0].discard_matches[0][TG_DEF_DNS_SHORT]==1 && w[0].stats[0].matched==0);
    b[39]=40;b[54]=0;
    CHECK(tg_def_classify(b,74,74,&p) && !tg_def_evaluate(&w[0],&p,0,NULL,NULL));
    p.dst=0xc6336403;
    CHECK(!tg_def_evaluate(&w[0],&p,0,NULL,NULL)); /* outside object */
    frame(b,1);b[17]=24;
    CHECK(tg_def_classify(b,38,38,&p) && (p.categories & CAT(TG_DEF_ICMP_MALFORMED)));
    b[20]=0x20;
    CHECK(tg_def_classify(b,38,38,&p) && (p.categories & CAT(TG_DEF_IP_FRAG)) &&
          !(p.categories & CAT(TG_DEF_ICMP_MALFORMED)));
    CHECK(load("object a 198.51.100.2/32\ndiscard a ip\n")<0);
    CHECK(load("object a 198.51.100.2/32\ndiscard a ip_frag\ndiscard a ip_frag\n")<0);
    CHECK(!load("object a 198.51.100.2/32\ndiscard a dns_malformed\n"));
}

/* Exercise positive packet-local application hints, incomplete prefixes,
 * options, alternate directions and strict opt-in TCP anomaly rules. */
static size_t tcp_body(uint8_t *b,unsigned port,const uint8_t *body,size_t n)
{
    frame(b,6);
    size_t size=40+n;
    b[16]=(uint8_t)(size>>8);b[17]=(uint8_t)size;
    b[36]=(uint8_t)(port>>8);b[37]=(uint8_t)port;b[46]=0x50;b[47]=0x18;
    memcpy(b+54,body,n);
    return 54+n;
}
static void application_policies(void)
{
    uint8_t b[160];
    struct tg_def_packet p;
    const uint8_t post[]="POST /api HTTP/1.1\r\nHost: x\r\n\r\n";
    const uint8_t fake[]="POST /api HTTP/1.X\r\n";
    size_t n=tcp_body(b,80,post,sizeof(post)-1);
    CHECK(tg_def_classify(b,n,n,&p) && (p.categories & CAT(TG_DEF_HTTP_REQUEST)) &&
          (p.categories & CAT(TG_DEF_HTTP_POST)));
    CHECK(tg_def_classify(b,65,n,&p) && !(p.categories & CAT(TG_DEF_HTTP_REQUEST)));
    n=tcp_body(b,81,post,sizeof(post)-1);
    CHECK(tg_def_classify(b,n,n,&p) && !(p.categories & CAT(TG_DEF_HTTP_REQUEST)));
    n=tcp_body(b,80,fake,sizeof(fake)-1);
    CHECK(tg_def_classify(b,n,n,&p) && !(p.categories & CAT(TG_DEF_HTTP_REQUEST)));
    n=tcp_body(b,80,post,sizeof(post)-1);
    b[17]=40; /* Ethernet padding does not become HTTP payload. */
    CHECK(tg_def_classify(b,n,n,&p) && !(p.categories & CAT(TG_DEF_HTTP_REQUEST)));
    n=tcp_body(b,80,post,sizeof(post)-1);
    memmove(b+58,b+54,n-54);memset(b+54,0,4);b[46]=0x60;b[17]+=4;n+=4;
    CHECK(tg_def_classify(b,n,n,&p) && (p.categories & CAT(TG_DEF_HTTP_POST)));
    b[20]=0x20;CHECK(tg_def_classify(b,n,n,&p) && !(p.categories & CAT(TG_DEF_HTTP_POST)));

    const uint8_t hello[]={22,3,3,0,60,1,0,0,56};
    n=tcp_body(b,443,hello,sizeof(hello));
    CHECK(tg_def_classify(b,n,n,&p) && (p.categories & CAT(TG_DEF_TLS_CLIENT_HELLO)));
    CHECK(tg_def_classify(b,62,n,&p) && !(p.categories & CAT(TG_DEF_TLS_CLIENT_HELLO)));
    b[59]=2;CHECK(tg_def_classify(b,n,n,&p) && !(p.categories & CAT(TG_DEF_TLS_CLIENT_HELLO)));
    b[59]=1;b[57]=255;CHECK(tg_def_classify(b,n,n,&p) && !(p.categories & CAT(TG_DEF_TLS_CLIENT_HELLO)));
    const uint8_t data[]={23,3,3,0,60,0};
    n=tcp_body(b,443,data,sizeof(data));
    CHECK(tg_def_classify(b,n,n,&p) && (p.categories & CAT(TG_DEF_TLS_APP_DATA)));
    b[58]=0;CHECK(tg_def_classify(b,n,n,&p) && !(p.categories & CAT(TG_DEF_TLS_APP_DATA)));

    uint8_t dns[]={0,12,0,1,0,0,0,0,0,0,0,0,0,0};
    n=tcp_body(b,53,dns,sizeof(dns));
    CHECK(tg_def_classify(b,n,n,&p) && (p.categories & CAT(TG_DEF_DNS_TCP_QUERY)) &&
          !(p.categories & CAT(TG_DEF_DNS_QUERY)));
    b[58]=0x80;CHECK(tg_def_classify(b,n,n,&p) && (p.categories & CAT(TG_DEF_DNS_TCP_REPLY)));
    b[55]=13;CHECK(tg_def_classify(b,n,n,&p) && !(p.categories & CAT(TG_DEF_DNS_TCP_REPLY)));
    b[55]=12;CHECK(tg_def_classify(b,n-1,n,&p) && !(p.categories & CAT(TG_DEF_DNS_TCP_REPLY)));

    CHECK(!load("object a 198.51.100.2/32\nlimit a http_request dst pps 1\n"
                "limit a tls_client_hello src pps 1\nlimit a dns_tcp_reply object pps 1\n"
                "discard a tcp_syn_payload\ndiscard a tcp_urgent_pointer\n"));
    CHECK(!tg_def_worker_init(&w[0],&cfg,0,1,7,0));
    n=tcp_body(b,80,post,sizeof(post)-1);
    CHECK(tg_def_classify(b,n,n,&p) && !tg_def_evaluate(&w[0],&p,0,NULL,NULL));
    CHECK(tg_def_evaluate(&w[0],&p,0,NULL,NULL) && w[0].stats[0].exceeded==1);
    n=tcp_body(b,443,hello,sizeof(hello));
    CHECK(tg_def_classify(b,n,n,&p) && !tg_def_evaluate(&w[0],&p,0,NULL,NULL));
    CHECK(tg_def_evaluate(&w[0],&p,0,NULL,NULL) && w[0].stats[1].exceeded==1);
    dns[4]=0x80;n=tcp_body(b,53,dns,sizeof(dns));
    CHECK(tg_def_classify(b,n,n,&p) && !tg_def_evaluate(&w[0],&p,0,NULL,NULL));
    CHECK(tg_def_evaluate(&w[0],&p,0,NULL,NULL) && w[0].stats[2].exceeded==1);
    n=tcp_body(b,80,post,sizeof(post)-1);b[47]=2;
    CHECK(tg_def_classify(b,n,n,&p) && (p.categories & CAT(TG_DEF_TCP_SYN_PAYLOAD)) &&
          tg_def_evaluate(&w[0],&p,0,NULL,NULL));
    b[47]=0x18;b[53]=1;
    CHECK(tg_def_classify(b,n,n,&p) && (p.categories & CAT(TG_DEF_TCP_URGENT_POINTER)) &&
          tg_def_evaluate(&w[0],&p,0,NULL,NULL));
    b[47]|=32;CHECK(tg_def_classify(b,n,n,&p) && !(p.categories & CAT(TG_DEF_TCP_URGENT_POINTER)));
    CHECK(w[0].discard_matches[0][TG_DEF_TCP_URGENT_POINTER]==1 &&
          w[0].discard_matches[0][TG_DEF_TCP_SYN_PAYLOAD]==1);
    CHECK(load("object a 0.0.0.0/0\ndiscard a http_post\n")<0);
}

static void policies(void)
{
    CHECK(load("object public 198.51.100.0/24\nlimit public ip object pps 5\n"
               "object service 198.51.100.2/32\nlimit service syn dst pps 4\n"
               "limit service syn src pps 2\n") == 0);
    CHECK(tg_def_worker_init(&w[0], &cfg, 0, 2, 7, 0) == 0);
    CHECK(tg_def_worker_init(&w[1], &cfg, 1, 2, 19, 0) == 0);
    struct tg_def_packet p = {.src = 1, .dst = 0xc6336403, .ip_bytes = 60,
                              .categories = CAT(TG_DEF_IP)|CAT(TG_DEF_SYN)};
    bool miss = true;
    for (unsigned lane = 0; lane < 2; ++lane) {
        for (unsigned i = 0; i < 5-lane-2; ++i)
            CHECK(!tg_def_evaluate(&w[lane], &p, 0, &miss, NULL) && !miss);
        CHECK(tg_def_evaluate(&w[lane], &p, 0, &miss, NULL) && !miss);
        CHECK(!tg_def_evaluate(&w[lane], &p, 1000000000, &miss, NULL));
    }
    p.dst = 0xc6336402;
    CHECK(!tg_def_evaluate(&w[0], &p, 0, &miss, NULL));
    CHECK(tg_def_evaluate(&w[0], &p, 0, &miss, NULL)); /* source share exhausted */
    p.src = 2;
    CHECK(tg_def_evaluate(&w[0], &p, 0, &miss, NULL)); /* destination share exhausted */
    CHECK(w[0].stats[0].matched == 5); /* longest prefix: child independent */
    CHECK(w[0].stats[1].matched == 3 && w[0].stats[1].exceeded == 1);
    CHECK(w[0].stats[2].matched == 3 && w[0].stats[2].exceeded == 1);
    p.dst = 0xc6336502;
    CHECK(!tg_def_evaluate(&w[0], &p, 0, &miss, NULL));

    CHECK(load("object a 0.0.0.0/0\nlimit a ip object kbps 800\n") == 0);
    CHECK(tg_def_worker_init(&w[0], &cfg, 0, 1, 0, 0) == 0);
    p.ip_bytes = 50000;
    CHECK(!tg_def_evaluate(&w[0], &p, 0, &miss, NULL));
    CHECK(!tg_def_evaluate(&w[0], &p, 0, &miss, NULL));
    CHECK(tg_def_evaluate(&w[0], &p, 0, &miss, NULL));
    CHECK(!tg_def_evaluate(&w[0], &p, 500000000, &miss, NULL));

    CHECK(load("object a 0.0.0.0/0\nlimit a ip src pps 1\nlimit a ip object pps 100\n") == 0);
    CHECK(tg_def_worker_init(&w[0], &cfg, 0, 1, 3, 0) == 0);
    unsigned misses = 0;
    for (uint32_t i = 1; i <= 10000; ++i) {
        p.src = i;
        bool hit = tg_def_evaluate(&w[0], &p, 0, &miss, NULL);
        if (i > 100) CHECK(hit); /* object cap remains active on state exhaustion */
        misses += miss;
    }
    CHECK(misses > 0 && w[0].stats[0].state_miss == misses);
    p.src = 10001;
    CHECK(!tg_def_evaluate(&w[0], &p, TG_DEF_IDLE_NS, &miss, NULL) && !miss);

    CHECK(load("object a 192.0.2.1/24\nlimit a ip src pps 1\n") < 0);
    CHECK(load("object a 0.0.0.0/0\nobject b 0.0.0.0/0\n") < 0);
    CHECK(load("object a 0.0.0.0/0\nlimit a unk object pps 1\n") < 0);
    CHECK(load("object a 0.0.0.0/0\nlimit a ip object pps 1\nlimit a ip object pps 2\n") < 0);
    CHECK(load("object a 0.0.0.0/0\nlimit a ip object pps -1\n") < 0);
    CHECK(load("object a 0.0.0.0/0\nlimit a ip object pps 1\n") == 0);
    CHECK(tg_def_worker_init(&w[0], &cfg, 0, 2, 0, 0) < 0);
}
static void access_lists(void)
{
    /* Order of config entries is deliberately different from priority. All
     * lanes use the same immutable prefix ordering. A white-listed address
     * can still hit the rate rule. The child object never inherits a parent ACL. */
    CHECK(load("object web 192.0.2.0/24\n"
               "acl web allow 198.51.100.7/32\n"
               "acl web deny 198.51.100.0/24\n"
               "acl web deny 0.0.0.0/0\n"
               "acl web allow 203.0.113.0/24\n"
               "limit web ip object pps 2\n"
               "object child 192.0.2.10/32\n"
               "acl child deny 198.51.100.7/32\n") == 0);
    struct tg_def_packet p = {.src = 0xc6336407, .dst = 0xc0000202,
                              .ip_bytes = 60, .categories = CAT(TG_DEF_IP)};
    for (unsigned lane=0; lane<2; ++lane) {
        CHECK(tg_def_worker_init(&w[lane], &cfg, lane, 2, lane+1, 0) == 0);
        enum tg_def_access access;
        bool miss = true;
        p.src = 0xc6336408;
        CHECK(tg_def_evaluate(&w[lane], &p, 0, &miss, &access) &&
              !miss && access == TG_DEF_ACCESS_DENY);
        CHECK(w[lane].stats[0].matched == 0);
        p.src = 0xc6336407;
        CHECK(!tg_def_evaluate(&w[lane], &p, 0, &miss, &access) &&
              !miss && access == TG_DEF_ACCESS_ALLOW);
        CHECK(tg_def_evaluate(&w[lane], &p, 0, &miss, &access) &&
              !miss && access == TG_DEF_ACCESS_ALLOW);
        p.src = 0xcb007101;
        CHECK(!tg_def_evaluate(&w[lane], &p, 1000000000, &miss, &access) &&
              access == TG_DEF_ACCESS_ALLOW);
        p.src = 0x01020304;
        CHECK(tg_def_evaluate(&w[lane], &p, 0, &miss, &access) &&
              access == TG_DEF_ACCESS_DENY);
        p.dst = 0xc000020a;
        CHECK(!tg_def_evaluate(&w[lane], &p, 0, &miss, &access) &&
              access == TG_DEF_ACCESS_NONE);
        p.src = 0xc6336407;
        CHECK(tg_def_evaluate(&w[lane], &p, 0, &miss, &access) &&
              access == TG_DEF_ACCESS_DENY);
        p.dst = 0xc0000302;
        CHECK(!tg_def_evaluate(&w[lane], &p, 0, &miss, &access) &&
              access == TG_DEF_ACCESS_NONE);
        p.dst = 0xc0000202;
        CHECK(w[lane].acl_matches[0] == 2 && w[lane].acl_matches[1] == 1 &&
              w[lane].acl_matches[2] == 1 && w[lane].acl_matches[3] == 1 &&
              w[lane].acl_matches[4] == 1 && w[lane].stats[0].matched == 3);
    }
    CHECK(load("object a 0.0.0.0/0\nacl a deny 192.0.2.0/24\n"
               "acl a allow 192.0.2.0/24\n") < 0);
    CHECK(load("object a 0.0.0.0/0\nacl a deny 192.0.2.1/24\n") < 0);
    CHECK(load("object a 0.0.0.0/0\nacl a unknown 192.0.2.0/24\n") < 0);
    CHECK(load("object a 0.0.0.0/0\nacl b deny 192.0.2.0/24\n") < 0);
    CHECK(load("object a 0.0.0.0/0\nacl a allow 192.0.2.0/24\n") == 0);
    // Capacity is enforced before publishing an immutable config.
    char buffer[4096] = "object a 0.0.0.0/0\n";
    for (unsigned i=0; i<=TG_DEF_ACL_PER_OBJECT; ++i) {
        size_t used = strlen(buffer);
        CHECK(snprintf(buffer+used, sizeof(buffer)-used,
                       "acl a deny 192.0.2.%u/32\n", i) > 0);
    }
    CHECK(load(buffer) < 0);
}

static int generation(const char *text,struct tg_def_config *out,uint64_t *rev)
{
    char path[]="/tmp/tg-gen-XXXXXX",err[192];
    int fd=mkstemp(path);
    CHECK(fd>=0);
    FILE *f=fdopen(fd,"w");
    CHECK(f && fputs(text,f)>=0 && !fclose(f));
    int rc=tg_def_load_generation(path,out,rev,err,sizeof(err));
    CHECK(!unlink(path));
    return rc;
}

static void hot_policy(void)
{
    static struct tg_def_config next;
    uint64_t rev=0;
    CHECK(!load("object a 192.0.2.2/32\nlimit a ip object pps 4\nlimit a ip src pps 4\n"));
    CHECK(!tg_def_worker_init(&w[0],&cfg,0,2,1,0));
    struct tg_def_packet p={.src=0xcb007101,.dst=0xc0000202,.ip_bytes=60,.categories=CAT(TG_DEF_IP)};
    CHECK(!tg_def_evaluate(&w[0],&p,0,NULL,NULL));
    CHECK(!tg_def_evaluate(&w[0],&p,0,NULL,NULL));
    CHECK(tg_def_evaluate(&w[0],&p,0,NULL,NULL));
    CHECK(generation("generation 2\nobject a 192.0.2.2/32\nlimit a ip object pps 8\n",&next,&rev)<0);
    CHECK(generation("generation 2\nobject a 192.0.2.2/32\nlimit a ip object pps 8\nend 3\n",&next,&rev)<0);
    CHECK(!generation("generation 2\nobject a 192.0.2.2/32\nlimit a ip object pps 8\nlimit a ip src pps 8\nacl a deny 203.0.113.9/32\ndiscard a tcp_malformed\nend 2\n",&next,&rev));
    CHECK(rev==2 && tg_def_hot_compatible(&cfg,&next) && !tg_def_validate_lanes(&next,2));
    CHECK(tg_def_validate_lanes(&next,9)<0);
    tg_def_worker_apply(&w[0],&next,0,2,1);
    CHECK(tg_def_evaluate(&w[0],&p,1,NULL,NULL)); /* exhausted tokens not reset */
    CHECK(!tg_def_evaluate(&w[0],&p,1000000000,NULL,NULL));
    p.categories|=CAT(TG_DEF_TCP_MALFORMED);
    CHECK(tg_def_discard_check(&w[0],&p,0));
    p.src=0xcb007109;
    CHECK(tg_def_access_check(&w[0],&p,0)==TG_DEF_ACCESS_DENY);
    tg_def_worker_apply(&w[0],&cfg,0,2,1000000000);
    CHECK(tg_def_access_check(&w[0],&p,0)==TG_DEF_ACCESS_NONE);
    CHECK(!tg_def_discard_check(&w[0],&p,0));
    CHECK(!generation("generation 3\nobject a 192.0.2.3/32\nlimit a ip object pps 8\nend 3\n",&next,&rev));
    CHECK(!tg_def_hot_compatible(&cfg,&next));
    CHECK(!generation("generation 3\nobject a 192.0.2.2/32\ntcp_session a strict 5 60\nend 3\n",&next,&rev));
    CHECK(!tg_def_hot_compatible(&cfg,&next));
}

static void service_objects(void)
{
    CHECK(!load("object base 198.51.100.2/32\nlimit base ip object pps 99\n"
        "object broad 198.51.100.2/32 tcp 400 500 100\nlimit broad tcp object pps 20\n"
        "object https 198.51.100.2/32 tcp 443 443 200\nlimit https tcp object pps 1\n"
        "object dns 198.51.100.2/32 udp 53 53 100\ndiscard dns dns_short\n"
        "object subnet 198.51.100.0/24 tcp 443 443 65535\nlimit subnet tcp object pps 5\n"));
    uint8_t b[160]; struct tg_def_packet p;
    frame(b,6);b[36]=1;b[37]=187;b[46]=0x50;b[47]=2;
    CHECK(tg_def_classify(b,74,74,&p) && tg_def_match_endpoint(&cfg,&p,false)==2);
    CHECK(!tg_def_worker_init(&w[0],&cfg,0,1,22,0));
    CHECK(!tg_def_evaluate(&w[0],&p,0,NULL,NULL));
    CHECK(tg_def_evaluate(&w[0],&p,0,NULL,NULL));
    p.dst_port=444; CHECK(tg_def_match_endpoint(&cfg,&p,false)==1);
    p.dst_port=80; CHECK(tg_def_match_endpoint(&cfg,&p,false)==0);
    p.src=p.dst;p.src_port=443;
    CHECK(tg_def_match_endpoint(&cfg,&p,true)==2);
    frame(b,17);b[37]=53;b[39]=19;
    CHECK(tg_def_classify(b,74,74,&p) && tg_def_match_endpoint(&cfg,&p,false)==3);
    CHECK(tg_def_evaluate(&w[0],&p,0,NULL,NULL));
    b[20]=0x20; CHECK(tg_def_classify(b,74,74,&p) && !p.ports_valid);
    CHECK(tg_def_match_endpoint(&cfg,&p,false)==0);
    char path[]="/tmp/tg-accepted-XXXXXX",err[192]; int fd=mkstemp(path);
    CHECK(fd>=0 && !close(fd));
    CHECK(!tg_def_save_generation(path,&cfg,9));
    static struct tg_def_config restored; uint64_t rev=0;
    CHECK(!tg_def_load_generation(path,&restored,&rev,err,sizeof(err)) && rev==9);
    CHECK(tg_def_hot_compatible(&cfg,&restored));
    CHECK(restored.object[3].discard_mask==cfg.object[3].discard_mask);
    CHECK(restored.object[2].port_first==443 && restored.object[2].priority==200);
    CHECK(!unlink(path));
    CHECK(load("object a 192.0.2.1/32 tcp 1 100 10\nlimit a ip object pps 1\n"
               "object b 192.0.2.1/32 tcp 50 150 10\nlimit b ip object pps 1\n")<0);
    CHECK(load("object a 192.0.2.1/32 udp 53 53 10\ntcp_session a strict 5 60\n")<0);
}

int main(void)
{
    classifier();
    tcp_specialty_flags();
    application_policies();
    protocol_discard();
    policies();
    access_lists();
    hot_policy();
    service_objects();
    static struct tg_def_interval snapshot, sum;
    CHECK(load("object x 192.0.2.2/32\nlimit x syn object pps 1\ndiscard x tcp_malformed\n")==0);
    CHECK(tg_def_worker_init(&w[0],&cfg,0,1,3,0)==0);
    struct tg_def_packet p={.dst=0xc0000202,.categories=CAT(TG_DEF_SYN),.ip_bytes=40};
    CHECK(!tg_def_evaluate(&w[0],&p,0,NULL,NULL));
    CHECK(tg_def_evaluate(&w[0],&p,0,NULL,NULL));
    p.categories=CAT(TG_DEF_TCP_MALFORMED);
    CHECK(tg_def_evaluate(&w[0],&p,0,NULL,NULL));
    tg_rule_snapshot(&w[0],&snapshot);
    CHECK(snapshot.rate[0].matched==2 && snapshot.rate[0].exceeded==1 &&
          snapshot.discard[0][TG_DEF_TCP_MALFORMED]==1);
    tg_rule_merge(&sum,&snapshot);
    CHECK(sum.rate[0].matched==2);
    tg_rule_snapshot(&w[0],&snapshot);
    CHECK(!snapshot.rate[0].matched && !snapshot.discard[0][TG_DEF_TCP_MALFORMED]);
    CHECK(w[0].stats[0].matched==2);
    puts("defense classification, scope, split rate, byte budget, ACL and exhaustion: PASS");
    return 0;
}
