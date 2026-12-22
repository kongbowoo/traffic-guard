#define _POSIX_C_SOURCE 200809L
#include "app/packet_parser.h"
#include <stdio.h>
#include <time.h>

/* Local buffer parsing only. No NIC, flow table or forwarding costs. */
static uint64_t now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec*1000000000ULL+t.tv_nsec;
}

int main(void)
{
    const unsigned sizes[] = {64,512,1514};
    uint8_t frame[1514] = {
        [12]=8, [14]=0x45, [22]=64, [23]=6, [26]=192, [28]=2, [29]=1,
        [30]=198, [31]=51, [32]=100, [33]=2, [34]=192, [36]=0x1f,
        [37]=0x91, [46]=0x50, [47]=0x10
    };
    for (unsigned j=0; j<sizeof sizes/sizeof *sizes; j++) {
        unsigned len=sizes[j];
        frame[16]=(len-14)>>8;
        frame[17]=(uint8_t)(len-14);
        struct packet_info info;
        uint64_t start=now();
        for (unsigned i=0;i<1000000;i++) {
            frame[35]=(uint8_t)i;
            if (packet_parse_buffer(frame,len,&info) || !info.valid ||
                info.key.dst_port!=8081 || info.ip_protocol!=6) return 1;
        }
        printf("{\"buffer_bytes\":%u,\"iterations\":1000000,\"ns_per_parse\":%.2f}\n",
               len,(now()-start)/1000000.);
    }
    return 0;
}
