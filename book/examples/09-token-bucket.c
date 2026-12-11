#include "core/token_bucket.h"

#include <inttypes.h>
#include <stdio.h>

#define NS_PER_SEC UINT64_C(1000000000)

int
main(void)
{
    struct token_bucket syn_bucket;
    const uint64_t burst = 5;
    const uint64_t rate = 2;
    unsigned int allowed = 0;
    unsigned int dropped = 0;

    if (token_bucket_init(&syn_bucket, burst, rate, 0) != 0) {
        fprintf(stderr, "invalid token bucket configuration\\n");
        return 1;
    }

    /* Synthetic SYN arrival times: 10 packets at the same instant. */
    for (unsigned int i = 0; i < 10; i++) {
        if (token_bucket_allow(&syn_bucket, 0))
            allowed++;
        else
            dropped++;
    }

    printf("same-tick SYNs: allowed=%u rate_limited=%u remaining=%" PRIu64 "\\n",
           allowed, dropped, token_bucket_available(&syn_bucket, 0));

    /* After one second, the bucket has refilled by rate tokens. */
    printf("after 1s: available=%" PRIu64 "\\n",
           token_bucket_available(&syn_bucket, NS_PER_SEC));
    return 0;
}
