#include "security/dns_window.h"
#include <stdio.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"line %d failed\n",__LINE__); return 1; } } while(0)
int main(void)
{
    ta_dns_window w={0};
    CHECK(!ta_dns_add(&w,(const unsigned char*)"WWW",3));
    CHECK(!ta_dns_add(&w,(const unsigned char*)"www",3));
    CHECK(w.queries==2 && w.distinct==1);
    CHECK(ta_dns_risk(&w,2,0.8)==0);
    w=(ta_dns_window){0};
    for(unsigned i=0;i<100;++i) {
        char label[32]; int n=snprintf(label,sizeof label,"test-%u",i);
        CHECK(!ta_dns_add(&w,(const unsigned char*)label,(size_t)n));
    }
    CHECK(ta_dns_risk(&w,100,0.8)==1);
    for(unsigned i=100;i<300;++i) {
        char label[32]; int n=snprintf(label,sizeof label,"test-%u",i);
        CHECK(!ta_dns_add(&w,(const unsigned char*)label,(size_t)n));
    }
    CHECK(w.saturated && ta_dns_risk(&w,100,0.8)==-1);
    return 0;
}
