#include <gtest/gtest.h>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <unistd.h>

extern "C" {
#include "security/defense.h"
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
} // namespace
