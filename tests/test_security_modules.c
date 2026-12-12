#include "security/rate_detector.h"
#include "security/policy.h"
#include <stdio.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"line %d failed\n",__LINE__); return 1; } } while(0)
int main(void)
{
    ta_engine e={0}; ta_rate_config c={100,0.8,20};
    ta_window w={.start_ns=1,.end_ns=1000000001,.packets=1000,.initial_syn=900};
    ta_detection out[2]; size_t n;
    CHECK(!ta_register(&e,(ta_detector){1,ta_syn_evaluate,&c}));
    CHECK(!ta_register(&e,(ta_detector){2,ta_udp_evaluate,&c}));
    CHECK(!ta_evaluate_window(&e,&w,out,2,&n) && n==2);
    CHECK(out[0].reason==TA_REASON_SYN_RATE && out[1].risk==TA_NORMAL);
    w.initial_syn=0; w.udp_packets=900;
    CHECK(!ta_evaluate_window(&e,&w,out,2,&n) && out[1].reason==TA_REASON_UDP_RATE);
    w.udp_packets=100;
    CHECK(!ta_evaluate_window(&e,&w,out,2,&n) && out[1].risk==TA_NORMAL);
    w.packets=0; w.udp_packets=0;
    CHECK(!ta_evaluate_window(&e,&w,out,2,&n) && out[0].risk==TA_NORMAL);
    ta_policy_config p={50,100,30,2,3}; ta_policy_state s={100,1,0,0};
    CHECK(ta_policy_step(&s,&p,1,1,1)==0);
    CHECK(ta_policy_step(&s,&p,1,1,1)==1 && s.budget==70);
    CHECK(ta_policy_step(&s,&p,0,1,1)==0 && s.budget==70);
    CHECK(ta_policy_step(&s,&p,1,1,1)==0);
    CHECK(ta_policy_step(&s,&p,1,1,1)==1 && s.budget==50);
    CHECK(ta_policy_step(&s,&p,1,0,0)==0);
    CHECK(ta_policy_step(&s,&p,1,0,0)==0);
    CHECK(ta_policy_step(&s,&p,1,0,0)==1 && s.budget==80 && s.version==4);
    return 0;
}
