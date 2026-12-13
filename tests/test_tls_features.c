#include "security/tls_features.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if(!(x)) { fprintf(stderr,"line %d failed\n",__LINE__); return 1; } } while(0)
int main(void)
{
    uint8_t p[128]={1};
    const uint8_t tail[]={0,0,2,0x13,1,1,0,0,24,
        0,10,0,4,0,2,0x11,0xec,
        0,43,0,3,2,3,4,
        0,51,0,5,0,3,0,0,0};
    /* First exercise malformed key share. */
    memcpy(p+38,tail,sizeof tail);
    size_t n=38+sizeof tail;
    p[3]=(uint8_t)(n-4);
    ta_tls_features f;
    CHECK(ta_tls_client_features(p,n,&f)==-1);
    /* Valid group and version extensions, no key share. */
    n-=9; p[3]=(uint8_t)(n-4); p[46]=15;
    CHECK(ta_tls_client_features(p,n,&f)==0);
    CHECK(f.tls13_offered && f.hybrid_group_offered && !f.hybrid_share_present);
    for(size_t i=0;i<n;++i) CHECK(ta_tls_client_features(p,i,&f)==-1);
    return 0;
}
