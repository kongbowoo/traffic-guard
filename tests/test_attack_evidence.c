#include "security/attack_evidence.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#define CHECK(x) do { if (!(x)) {fprintf(stderr,"line %d: %s\n",__LINE__,#x);exit(1);} }while(0)
#define BIT(c) (UINT64_C(1)<<(c))

int main(void)
{
    struct tg_attack_evidence a={0},b={0},merged={0};
    struct tg_def_packet p={.src=0xc0000201,.ip_bytes=40,.tcp_valid=true,
                            .categories=BIT(TG_DEF_IP)|BIT(TG_DEF_TCP)|BIT(TG_DEF_SYN)};
    for (unsigned i=0;i<1000;++i) tg_attack_record(&a,&p,true,false,17);
    for (unsigned i=0;i<100;++i) tg_attack_record(&b,&p,true,true,29);
    for (unsigned i=0;i<10;++i) tg_attack_observe(&a,&p,false,false,false,17);
    p.src=0xc0000202;p.categories=BIT(TG_DEF_IP)|BIT(TG_DEF_UDP_ALL)|BIT(TG_DEF_DNS_QUERY);
    for (unsigned i=0;i<20;++i) tg_attack_record(&b,&p,false,true,29);
    tg_attack_merge(&merged,&a,7);tg_attack_merge(&merged,&b,7);
    struct tg_source_candidate top[TG_SRC_TOP];
    CHECK(tg_attack_top(&merged,top)==2);
    CHECK(top[0].ip==0xc0000201 && top[0].hits==1100 && top[0].drops==100);
    CHECK(top[1].hits==20 && top[1].bytes==800 && top[1].drops==20);
    CHECK(merged.features[TG_AF_TCP_SYN]==1100 && merged.signals[TG_AF_TCP_SYN]==1100);
    CHECK(merged.features[TG_AF_DNS_QUERY]==20 && merged.signals[TG_AF_DNS_QUERY]==0);
    CHECK(merged.hit_bytes==44800);
    CHECK(merged.traffic[TG_AF_TCP_SYN]==1110 && merged.traffic[TG_AF_DNS_QUERY]==20);
    // Churn all hash sets. Exact counters must survive; candidates never inflate.
    a=(struct tg_attack_evidence){0};
    for (uint32_t ip=1;ip<=10000;++ip) {
        p.src=ip;tg_attack_record(&a,&p,true,false,1);
    }
    CHECK(a.features[TG_AF_DNS_QUERY]==10000);
    unsigned n=tg_attack_top(&a,top);
    CHECK(n==TG_SRC_TOP);
    for (unsigned i=0;i<n;++i) CHECK(top[i].hits==1 && top[i].bytes==40 && top[i].drops==0);
    p.categories=BIT(TG_DEF_TCP)|BIT(TG_DEF_ACK);p.tcp_payload=1;
    CHECK(tg_attack_feature(&p)==TG_AF_TCP_OTHER);
    p.tcp_payload=0;
    p.categories|=BIT(TG_DEF_TCP_PSH_ACK);
    CHECK(tg_attack_feature(&p)==TG_AF_TCP_OTHER);
    p.categories=BIT(TG_DEF_TCP)|BIT(TG_DEF_ACK)|BIT(TG_DEF_TCP_ACK_ONLY);
    CHECK(tg_attack_feature(&p)==TG_AF_TCP_ACK_ONLY);
    p.categories=BIT(TG_DEF_UDP_ALL)|BIT(TG_DEF_UDP_FRAG)|BIT(TG_DEF_QUIC_PORT);
    CHECK(tg_attack_feature(&p)==TG_AF_UDP_FRAG);
    puts("attack evidence exact features, bounded source lower bounds and merge: PASS");
}
