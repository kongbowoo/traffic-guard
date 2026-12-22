#include "security/tls_features.h"
static unsigned u16(const uint8_t *p) { return ((unsigned)p[0]<<8)|p[1]; }
static int hybrid(unsigned g) { return g==0x11eb || g==0x11ec || g==0x11ed; }
int ta_tls_client_features(const uint8_t *p, size_t n, ta_tls_features *out)
{
    if(!out) return -1;
    *out=(ta_tls_features){0};
    if(!p || n<39 || p[0]!=1 ||
       (((size_t)p[1]<<16)|((size_t)p[2]<<8)|p[3])!=n-4) return -1;
    ta_tls_features f={0};
    size_t i=38, k=p[i++];
    if(k>32 || k>n-i) return -1;
    i+=k;
    if(n-i<2) return -1;
    k=u16(p+i); i+=2;
    if(!k || k%2 || k>n-i) return -1;
    i+=k;
    if(n-i<1) return -1;
    k=p[i++];
    if(!k || k>n-i) return -1;
    i+=k;
    if(i==n) return 0;
    if(n-i<2 || u16(p+i)!=n-i-2) return -1;
    i+=2;
    unsigned seen=0;
    while(i<n) {
        if(n-i<4) return -1;
        unsigned type=u16(p+i); k=u16(p+i+2); i+=4;
        if(k>n-i) return -1;
        const uint8_t *q=p+i;
        unsigned bit=type==10?1:type==51?2:type==43?4:type==0xfe0d?8:0;
        if(seen&bit) return -1;
        seen|=bit;
        if(type==10) {
            if(k<4 || u16(q)!=k-2 || k%2) return -1;
            for(size_t j=2;j<k;j+=2) if(hybrid(u16(q+j))) f.hybrid_group_offered=1;
        } else if(type==51) {
            if(k<2 || u16(q)!=k-2) return -1;
            size_t j=2;
            while(j<k) {
                if(k-j<4) return -1;
                unsigned g=u16(q+j), len=u16(q+j+2); j+=4;
                if(!len || len>k-j) return -1;
                if(hybrid(g)) f.hybrid_share_present=1;
                j+=len;
            }
        } else if(type==43) {
            if(k<3 || q[0]!=k-1 || (k-1)%2) return -1;
            for(size_t j=1;j<k;j+=2) if(u16(q+j)==0x0304) f.tls13_offered=1;
        } else if(type==0xfe0d) f.ech_present=1;
        i+=k;
    }
    *out=f;
    return 0;
}
