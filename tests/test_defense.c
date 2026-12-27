#include "security/defense.h"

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
    CHECK(p.categories == (CAT(TG_DEF_IP)|CAT(TG_DEF_TCP)|CAT(TG_DEF_SYN)|CAT(TG_DEF_TLS_PORT)));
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
          p.categories == (CAT(TG_DEF_IP)|CAT(TG_DEF_TCP)|CAT(TG_DEF_TCP_FRAG)) && !p.tcp_valid);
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
          p.categories == (CAT(TG_DEF_IP)|CAT(TG_DEF_UDP_ALL)|CAT(TG_DEF_UDP_FRAG)));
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
            CHECK(!tg_def_exceeds(&w[lane], &p, 0, &miss) && !miss);
        CHECK(tg_def_exceeds(&w[lane], &p, 0, &miss) && !miss);
        CHECK(!tg_def_exceeds(&w[lane], &p, 1000000000, &miss));
    }
    p.dst = 0xc6336402;
    CHECK(!tg_def_exceeds(&w[0], &p, 0, &miss));
    CHECK(tg_def_exceeds(&w[0], &p, 0, &miss)); /* source share exhausted */
    p.src = 2;
    CHECK(tg_def_exceeds(&w[0], &p, 0, &miss)); /* destination share exhausted */
    CHECK(w[0].stats[0].matched == 5); /* longest prefix: child independent */
    CHECK(w[0].stats[1].matched == 3 && w[0].stats[1].exceeded == 1);
    CHECK(w[0].stats[2].matched == 3 && w[0].stats[2].exceeded == 1);
    p.dst = 0xc6336502;
    CHECK(!tg_def_exceeds(&w[0], &p, 0, &miss));

    CHECK(load("object a 0.0.0.0/0\nlimit a ip object kbps 800\n") == 0);
    CHECK(tg_def_worker_init(&w[0], &cfg, 0, 1, 0, 0) == 0);
    p.ip_bytes = 50000;
    CHECK(!tg_def_exceeds(&w[0], &p, 0, &miss));
    CHECK(!tg_def_exceeds(&w[0], &p, 0, &miss));
    CHECK(tg_def_exceeds(&w[0], &p, 0, &miss));
    CHECK(!tg_def_exceeds(&w[0], &p, 500000000, &miss));

    CHECK(load("object a 0.0.0.0/0\nlimit a ip src pps 1\nlimit a ip object pps 100\n") == 0);
    CHECK(tg_def_worker_init(&w[0], &cfg, 0, 1, 3, 0) == 0);
    unsigned misses = 0;
    for (uint32_t i = 1; i <= 10000; ++i) {
        p.src = i;
        bool hit = tg_def_exceeds(&w[0], &p, 0, &miss);
        if (i > 100) CHECK(hit); /* object cap remains active on state exhaustion */
        misses += miss;
    }
    CHECK(misses > 0 && w[0].stats[0].state_miss == misses);
    p.src = 10001;
    CHECK(!tg_def_exceeds(&w[0], &p, TG_DEF_IDLE_NS, &miss) && !miss);

    CHECK(load("object a 192.0.2.1/24\nlimit a ip src pps 1\n") < 0);
    CHECK(load("object a 0.0.0.0/0\nobject b 0.0.0.0/0\n") < 0);
    CHECK(load("object a 0.0.0.0/0\nlimit a unk object pps 1\n") < 0);
    CHECK(load("object a 0.0.0.0/0\nlimit a ip object pps 1\nlimit a ip object pps 2\n") < 0);
    CHECK(load("object a 0.0.0.0/0\nlimit a ip object pps -1\n") < 0);
    CHECK(load("object a 0.0.0.0/0\nlimit a ip object pps 1\n") == 0);
    CHECK(tg_def_worker_init(&w[0], &cfg, 0, 2, 0, 0) < 0);
}
int main(void)
{
    classifier();
    policies();
    puts("defense classification, scope, split rate, byte budget and exhaustion: PASS");
    return 0;
}
