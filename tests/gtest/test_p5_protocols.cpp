#include <gtest/gtest.h>
#include <array>
#include <algorithm>
#include <cstdlib>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <unistd.h>

extern "C" {
#include "security/defense.h"
#include "security/udp_session.h"
#include "security/policy_pipeline.h"
}

namespace {
using Frame = std::array<uint8_t, 128>;
void put16(Frame &b, size_t pos, unsigned n)
{
    b[pos] = static_cast<uint8_t>(n >> 8);
    b[pos + 1] = static_cast<uint8_t>(n);
}
Frame ipv4(unsigned proto, unsigned payload, unsigned frag = 0)
{
    Frame b{};
    b[12] = 8; b[14] = 0x45;
    put16(b, 16, 20 + payload); put16(b, 20, frag);
    b[22] = 64; b[23] = static_cast<uint8_t>(proto);
    b[26] = 192; b[28] = 2; b[29] = 1;
    b[30] = 198; b[31] = 51; b[32] = 100; b[33] = 2;
    return b;
}
bool observes(const tg_def_packet &p, const char *name)
{
    for (unsigned i=0; i<TG_DEF_SELECTORS; ++i)
        if (!strcmp(tg_def_selector_name(static_cast<tg_def_selector>(i)),name))
            return (p.categories & (UINT64_C(1) << i)) != 0;
    return false;
}

TEST(P5Fragment, RejectsInvalidNonfinalLengthButNotValidFragment)
{
    tg_def_packet p{};
    auto b=ipv4(17, 9, 0x2000);
    ASSERT_TRUE(tg_def_classify(b.data(),43,43,&p));
    EXPECT_TRUE(observes(p,"ip_frag_invalid"));
    b=ipv4(17, 16, 0x2000);
    ASSERT_TRUE(tg_def_classify(b.data(),50,50,&p));
    EXPECT_FALSE(observes(p,"ip_frag_invalid"));
    EXPECT_TRUE(observes(p,"udp_frag"));
    EXPECT_FALSE(p.ports_valid);
}
TEST(P5Fragment, RejectsImpossibleReassembledLength)
{
    tg_def_packet p{};
    // Arithmetic only: 8189*8 + 4 + 20 exceeds 65535.
    auto b=ipv4(1,4,8189);
    ASSERT_TRUE(tg_def_classify(b.data(),38,38,&p));
    EXPECT_TRUE(observes(p,"ip_frag_invalid"));
    b=ipv4(1,3,8189);
    ASSERT_TRUE(tg_def_classify(b.data(),37,37,&p));
    EXPECT_FALSE(observes(p,"ip_frag_invalid"));
}
TEST(P5Fragment, ZeroLengthFragmentMarkedButUnfragmentedEmptyIpIsNot)
{
    tg_def_packet p{};
    auto b=ipv4(47,0,1);
    ASSERT_TRUE(tg_def_classify(b.data(),34,34,&p));
    EXPECT_TRUE(observes(p,"ip_frag_invalid"));
    b=ipv4(47,0,0x4000);
    ASSERT_TRUE(tg_def_classify(b.data(),34,34,&p));
    EXPECT_FALSE(observes(p,"ip_frag_invalid"));
}
TEST(P5Icmp, DistinguishesEchoRequestsAndRepliesFromErrors)
{
    tg_def_packet p{};
    auto b=ipv4(1,8);
    b[34]=8;
    ASSERT_TRUE(tg_def_classify(b.data(),42,42,&p));
    EXPECT_TRUE(observes(p,"icmp_echo_request"));
    EXPECT_FALSE(observes(p,"icmp_echo_reply"));
    b[34]=0;
    ASSERT_TRUE(tg_def_classify(b.data(),42,42,&p));
    EXPECT_TRUE(observes(p,"icmp_echo_reply"));
    EXPECT_FALSE(observes(p,"icmp_echo_request"));
    b[34]=3; b[35]=4;
    ASSERT_TRUE(tg_def_classify(b.data(),42,42,&p));
    EXPECT_FALSE(observes(p,"icmp_echo_request"));
    EXPECT_FALSE(observes(p,"icmp_echo_reply"));
}
TEST(P5Icmp, DoesNotInterpretFragmentsInvalidCodesOrUnavailableHeader)
{
    tg_def_packet p{};
    auto b=ipv4(1,8,0x2000);
    b[34]=8;
    ASSERT_TRUE(tg_def_classify(b.data(),42,42,&p));
    EXPECT_FALSE(observes(p,"icmp_echo_request"));
    b=ipv4(1,8); b[34]=8; b[35]=1;
    ASSERT_TRUE(tg_def_classify(b.data(),42,42,&p));
    EXPECT_FALSE(observes(p,"icmp_echo_request"));
    b[35]=0;
    ASSERT_TRUE(tg_def_classify(b.data(),34,42,&p));
    EXPECT_FALSE(observes(p,"icmp_echo_request"));
}
TEST(P5Udp, ResponsePortHintsAreSourceOnlyAndNotFragmentGuesses)
{
    const struct { unsigned port; const char *name; } cases[]={
        {123,"udp_ntp_src"},{1900,"udp_ssdp_src"},{389,"udp_cldap_src"},
        {11211,"udp_memcached_src"},{161,"udp_snmp_src"}
    };
    for(const auto &c:cases) {
        SCOPED_TRACE(c.name);
        tg_def_packet p{};
        auto b=ipv4(17,8);
        put16(b,34,c.port); put16(b,36,40000); put16(b,38,8);
        ASSERT_TRUE(tg_def_classify(b.data(),42,42,&p));
        EXPECT_TRUE(observes(p,c.name));
        put16(b,34,40000); put16(b,36,c.port);
        ASSERT_TRUE(tg_def_classify(b.data(),42,42,&p));
        EXPECT_FALSE(observes(p,c.name));
        put16(b,34,c.port); put16(b,36,40000); put16(b,38,7);
        ASSERT_TRUE(tg_def_classify(b.data(),42,42,&p));
        EXPECT_FALSE(observes(p,c.name));
        put16(b,38,8); put16(b,20,0x2000);
        ASSERT_TRUE(tg_def_classify(b.data(),42,42,&p));
        EXPECT_FALSE(observes(p,c.name));
    }
}
TEST(P5Rules, FragmentDiscardIsOptInAndEchoLimitLeavesOtherIcmpAlone)
{
    char path[]="/tmp/tg-p5-XXXXXX", err[192]{};
    int fd=mkstemp(path);
    ASSERT_GE(fd,0);
    const char rules[]="object p5 198.51.100.2/32\ndiscard p5 ip_frag_invalid\nlimit p5 icmp_echo_request object pps 1\n";
    auto file=fdopen(fd,"w");
    if (!file) { close(fd); unlink(path); FAIL()<<"fdopen"; }
    int written=fputs(rules,file), closed=fclose(file);
    auto cfg=std::make_unique<tg_def_config>();
    int rc=tg_def_load(path,cfg.get(),err,sizeof(err)); unlink(path);
    ASSERT_GE(written,0); ASSERT_EQ(closed,0);
    ASSERT_EQ(rc,0)<<err;
    auto w=std::make_unique<tg_def_worker>();
    ASSERT_EQ(tg_def_worker_init(w.get(),cfg.get(),0,1,7,0),0);
    tg_def_packet p{};
    auto b=ipv4(17,9,0x2000);
    ASSERT_TRUE(tg_def_classify(b.data(),43,43,&p));
    EXPECT_TRUE(tg_def_evaluate(w.get(),&p,0,nullptr,nullptr));
    b=ipv4(17,16,0x2000);
    ASSERT_TRUE(tg_def_classify(b.data(),50,50,&p));
    EXPECT_FALSE(tg_def_evaluate(w.get(),&p,0,nullptr,nullptr));
    b=ipv4(1,8); b[34]=8;
    ASSERT_TRUE(tg_def_classify(b.data(),42,42,&p));
    EXPECT_FALSE(tg_def_evaluate(w.get(),&p,0,nullptr,nullptr));
    EXPECT_TRUE(tg_def_evaluate(w.get(),&p,0,nullptr,nullptr));
    b[34]=0;
    ASSERT_TRUE(tg_def_classify(b.data(),42,42,&p));
    EXPECT_FALSE(tg_def_evaluate(w.get(),&p,0,nullptr,nullptr));
    EXPECT_EQ(w->stats[0].matched,2U);
    EXPECT_EQ(w->stats[0].exceeded,1U);
}
TEST(P5UdpCorrelation, AcceptsOptInRateSelectorButNotStatelessDiscard)
{
    char path[]="/tmp/tg-p52-XXXXXX", err[192]{};
    int fd=mkstemp(path);
    ASSERT_GE(fd,0);
    close(fd);
    auto cfg=std::make_unique<tg_def_config>();
    auto write_policy=[&](const char *rules) {
        FILE *file=fopen(path,"w");
        if(!file) return false;
        int n=fputs(rules,file), rc=fclose(file);
        return n>=0 && rc==0;
    };
    EXPECT_TRUE(write_policy("object p5 198.51.100.2/32\nlimit p5 udp_unmatched_response object pps 10\n"));
    EXPECT_EQ(tg_def_load(path,cfg.get(),err,sizeof(err)),0)<<err;
    EXPECT_TRUE(write_policy("object p5 198.51.100.2/32\ndiscard p5 udp_unmatched_response\n"));
    EXPECT_NE(tg_def_load(path,cfg.get(),err,sizeof(err)),0);
    EXPECT_TRUE(write_policy("object p5 198.51.100.2/32 tcp 443 443 100\nlimit p5 udp_unmatched_response object pps 10\n"));
    EXPECT_NE(tg_def_load(path,cfg.get(),err,sizeof(err)),0);
    unlink(path);
}
// Use finite synthetic frames and explicit monotonic timestamps. No live traffic.
tg_def_packet udp_packet(unsigned service_port,bool reply,unsigned client_port=40000,
                         unsigned dns_id=0x2345,bool dns_reply=false)
{
    auto b=ipv4(17,service_port==53?20:8);
    if(!reply)for(unsigned i=0;i<4;++i)std::swap(b[26+i],b[30+i]);
    put16(b,34,reply?service_port:client_port);
    put16(b,36,reply?client_port:service_port);
    put16(b,38,service_port==53?20:8);
    if(service_port==53){put16(b,42,dns_id);b[44]=dns_reply?0x80:0;}
    tg_def_packet p{};
    const size_t n=service_port==53?54:42;
    EXPECT_TRUE(tg_def_classify(b.data(),n,n,&p));
    return p;
}
TEST(P5UdpCorrelation, ReverseTupleAndDnsTransactionAreRequired)
{
    std::unique_ptr<void,decltype(&free)> memory(calloc(1,tg_udp_table_size()),free);
    ASSERT_TRUE(memory);
    auto t=static_cast<tg_udp_table*>(memory.get());
    ASSERT_EQ(tg_udp_init(t,7,0),0);
    const uint64_t now=TG_UDP_CORRELATION_NS+100;
    auto req=udp_packet(53,false), resp=udp_packet(53,true,40000,0x2345,true);
    ASSERT_TRUE(tg_udp_record(t,&req,0,now));
    EXPECT_EQ(tg_udp_response(t,&resp,0,now),TG_UDP_MATCHED);
    EXPECT_EQ(tg_udp_response(t,&resp,0,now+TG_UDP_CORRELATION_NS),TG_UDP_UNMATCHED);
    auto other=udp_packet(53,true,40000,0x2346,true);
    EXPECT_EQ(tg_udp_response(t,&other,0,now),TG_UDP_UNMATCHED);
    EXPECT_EQ(tg_udp_response(t,&resp,1,now),TG_UDP_UNMATCHED);
    auto query=udp_packet(53,true,40000,0x2345,false);
    EXPECT_EQ(tg_udp_response(t,&query,0,now),TG_UDP_NOT_CANDIDATE);
    auto ntp=udp_packet(123,true);
    EXPECT_EQ(tg_udp_response(t,&ntp,0,1),TG_UDP_UNKNOWN); // warmup
    EXPECT_EQ(tg_udp_response(t,nullptr,0,now),TG_UDP_NOT_CANDIDATE);
    auto ssdp=udp_packet(1900,true);
    EXPECT_EQ(tg_udp_response(t,&ssdp,0,now),TG_UDP_NOT_CANDIDATE);
    ntp.ports_valid=false;
    EXPECT_EQ(tg_udp_response(t,&ntp,0,now),TG_UDP_NOT_CANDIDATE);
}
TEST(P5UdpCorrelation, CapacityMissIsUnknownAndExpiredSlotCanBeReused)
{
    std::unique_ptr<void,decltype(&free)> memory(calloc(1,tg_udp_table_size()),free);
    ASSERT_TRUE(memory);
    auto t=static_cast<tg_udp_table*>(memory.get());
    ASSERT_EQ(tg_udp_init(t,11,0),0);
    const uint64_t now=TG_UDP_CORRELATION_NS+10;
    auto req=udp_packet(123,false), resp=udp_packet(123,true);
    bool found=false;
    for(unsigned i=0;i<TG_UDP_CORRELATION_CAPACITY+1;++i){
        req.src_port=(uint16_t)(20000+i);
        if(!tg_udp_record(t,&req,0,now)){
            resp.dst_port=req.src_port;found=true;break;
        }
    }
    ASSERT_TRUE(found);
    EXPECT_EQ(tg_udp_response(t,&resp,0,now),TG_UDP_UNKNOWN);
    EXPECT_EQ(tg_udp_response(t,&resp,0,now+TG_UDP_CORRELATION_NS),TG_UDP_UNMATCHED);
    EXPECT_TRUE(tg_udp_record(t,&req,0,now+TG_UDP_CORRELATION_NS));
    EXPECT_EQ(tg_udp_response(t,&resp,0,now+TG_UDP_CORRELATION_NS),TG_UDP_MATCHED);
}
TEST(P5UdpCorrelation, SharedAcrossLanesAndOnlyExplicitRateLimitsInEnforce)
{
    char path[]="/tmp/tg-p52-pipe-XXXXXX",err[192]{};
    int fd=mkstemp(path);
    ASSERT_GE(fd,0);
    auto f=fdopen(fd,"w");
    if(!f){close(fd);unlink(path);FAIL()<<"fdopen";}
    int n=fputs("object p5 198.51.100.2/32\nlimit p5 udp_unmatched_response object pps 2\n",f);
    int closed=fclose(f);
    ASSERT_GE(n,0);ASSERT_EQ(closed,0);
    auto cfg=std::make_unique<tg_def_config>();
    int rc=tg_def_load(path,cfg.get(),err,sizeof(err));unlink(path);
    ASSERT_EQ(rc,0)<<err;
    ASSERT_TRUE(tg_udp_needed(cfg.get()));
    auto copy=std::make_unique<tg_def_config>(*cfg);
    copy->object[0].udp_correlation=false;
    EXPECT_FALSE(tg_def_hot_compatible(cfg.get(),copy.get()));
    copy->object[0].udp_correlation=true;copy->rule[0].rate=4;
    EXPECT_TRUE(tg_def_hot_compatible(cfg.get(),copy.get()));
    std::unique_ptr<void,decltype(&free)> memory(calloc(1,tg_udp_table_size()),free);
    ASSERT_TRUE(memory);
    auto t=static_cast<tg_udp_table*>(memory.get());
    ASSERT_EQ(tg_udp_init(t,7,0),0);
    auto a=std::make_unique<tg_def_worker>(), b=std::make_unique<tg_def_worker>();
    ASSERT_EQ(tg_def_worker_init(a.get(),cfg.get(),0,2,1,0),0);
    ASSERT_EQ(tg_def_worker_init(b.get(),cfg.get(),1,2,2,0),0);
    a->udp=t;b->udp=t;
    const uint64_t now=TG_UDP_CORRELATION_NS+1;
    auto req=udp_packet(123,false), resp=udp_packet(123,true);
    EXPECT_FALSE(tg_policy_inspect(a.get(),nullptr,nullptr,&req,now,true).hit);
    EXPECT_FALSE(tg_policy_inspect(b.get(),nullptr,nullptr,&resp,now,true).hit);
    EXPECT_EQ(b->stats[0].matched,0U);
    resp.dst_port++;
    auto d=tg_policy_inspect(b.get(),nullptr,nullptr,&resp,now,true);
    EXPECT_FALSE(d.hit);EXPECT_FALSE(d.drop);
    d=tg_policy_inspect(b.get(),nullptr,nullptr,&resp,now,false);
    EXPECT_TRUE(d.hit);EXPECT_FALSE(d.drop);
    d=tg_policy_inspect(b.get(),nullptr,nullptr,&resp,now,true);
    EXPECT_TRUE(d.rate);EXPECT_TRUE(d.drop);
    EXPECT_EQ(b->stats[0].matched,3U);
    b->udp=nullptr;
    d=tg_policy_inspect(b.get(),nullptr,nullptr,&resp,now,true);
    EXPECT_FALSE(d.drop);EXPECT_TRUE(d.state_miss);
    EXPECT_EQ(b->stats[0].state_miss,1U);
}
} // namespace
