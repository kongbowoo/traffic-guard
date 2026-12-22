#include "security/dns_window.h"
#include <math.h>
int ta_dns_add(ta_dns_window *w, const unsigned char *s, size_t n)
{
    if (!w || !s || !n || n>253 || w->queries==UINT64_MAX) return -1;
    uint64_t h=UINT64_C(14695981039346656037);
    for(size_t i=0;i<n;++i) {
        unsigned char c=s[i];
        if(c>='A' && c<='Z') c=(unsigned char)(c+32);
        h=(h^c)*UINT64_C(1099511628211);
    }
    ++w->queries;
    for(unsigned i=0;i<TA_DNS_SLOTS;++i) {
        unsigned j=(unsigned)((h+i)%TA_DNS_SLOTS);
        if(w->used[j] && w->hash[j]==h) return 0;
        if(!w->used[j]) { w->used[j]=1; w->hash[j]=h; ++w->distinct; return 0; }
    }
    w->saturated=1;
    return 0;
}
int ta_dns_risk(const ta_dns_window *w, uint64_t min_queries, double min_unique)
{
    if(!w || !min_queries || !isfinite(min_unique) || min_unique<=0 ||
       min_unique>1 || w->distinct>TA_DNS_SLOTS || w->distinct>w->queries ||
       w->saturated) return -1;
    return w->queries>=min_queries && (double)w->distinct/(double)w->queries>=min_unique;
}
