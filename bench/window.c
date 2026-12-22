#define _POSIX_C_SOURCE 200809L
#include "security/threshold.h"
#include <inttypes.h>
#include <stdio.h>
#include <time.h>
static uint64_t now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec*1000000000ULL + t.tv_nsec;
}
int main(void)
{
    uint32_t metrics[16];
    uint64_t limits[16];
    uint8_t flags[16];
    for (size_t i=0;i<16;i++) {
        metrics[i]=i%4;
        limits[i]=1000;
    }
    tg_interval s={1,2000,128000,500,1500};
    if (tg_compile(17, metrics, limits)) return 1;
    for (size_t n=1;n<=16;n*=4) {
        tg_policy *p=tg_compile(n,metrics,limits);
        if (!p || tg_match(p,&s,flags,n-1)==0 || tg_match(p,&s,flags,n)) return 2;
        for (size_t i=0;i<n;i++) if (flags[i] != (i%4!=TG_TCP)) return 3;
        uint64_t begin=now(), hits=0;
        for (unsigned j=0;j<500000;j++) {
            s.packets=2000+(j&1);
            if (tg_match(p,&s,flags,n)) return 4;
            hits+=flags[j%n];
        }
        printf("{\"rules\":%zu,\"windows\":500000,\"ns_per_window\":%.2f,\"hits\":%" PRIu64 "}\n",
               n,(now()-begin)/500000.,hits);
        tg_release(p);
    }
    return 0;
}
