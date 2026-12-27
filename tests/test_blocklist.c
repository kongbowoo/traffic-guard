#include "security/blocklist.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define CHECK(x) do {if (!(x)) {fprintf(stderr,"line %d: %s\n",__LINE__,#x);exit(1);}} while(0)
static struct tg_def_config cfg;
static struct tg_blocklist lists[2];

static int load(const char *doc,struct tg_blocklist *list)
{
    char path[]="/tmp/tg-block-XXXXXX";
    int fd=mkstemp(path);
    CHECK(fd>=0);
    FILE *f=fdopen(fd,"w");
    CHECK(f && fputs(doc,f)>=0 && !fclose(f));
    int rc=tg_block_load(path,&cfg,1000,UINT64_C(1000000000),list);
    CHECK(!unlink(path));
    return rc;
}
int main(void)
{
    cfg.objects=1;
    cfg.object[0]=(struct tg_def_object){.name="web",.network=0xc0000200,.prefix=24};
    CHECK(load("TG-BLOCKLIST 1 3\n"
               "web 192.0.2.0/24 203.0.113.10 1010\n"
               "web 192.0.2.0/24 203.0.113.2 1001\n"
               "web 192.0.2.0/24 203.0.113.11 1000\n"
               "web 192.0.3.0/24 203.0.113.12 1010\n",lists)==0);
    CHECK(lists[0].count[0]==2 && lists[0].revision==3);
    CHECK(tg_block_contains(lists,0,0xcb00710a,UINT64_C(10999999999)));
    CHECK(!tg_block_contains(lists,0,0xcb00710a,UINT64_C(11000000000)));
    CHECK(!tg_block_contains(lists,0,0xcb007102,UINT64_C(2000000000)));
    CHECK(!tg_block_contains(lists,0,0xcb00710b,UINT64_C(1000000000)));
    CHECK(!tg_block_contains(lists,0,0xcb00710c,UINT64_C(1000000000)));
    CHECK(load("TG-BLOCKLIST 1 4\nweb 192.0.2.0/24 203.0.113.10 1010\n"
               "web 192.0.2.0/24 203.0.113.10 1011\n",&lists[1])<0);
    CHECK(load("TG-BLOCKLIST 1 4\nweb 192.0.2.1/24 203.0.113.10 1010\n",&lists[1])<0);
    CHECK(load("TG-BLOCKLIST 1 4\nweb 192.0.2.0/24 203.0.113.10 1000000\n",&lists[1])<0);
    CHECK(load("TG-BLOCKLIST 1 4\n",&lists[1])==0);
    CHECK(!tg_block_contains(&lists[1],0,0xcb00710a,UINT64_C(1000000000)));
    CHECK(tg_block_contains(lists,0,0xcb00710a,UINT64_C(1000000000)));
    puts("Timed blocklist validation, object binding, expiry, independent generations: PASS");
    return 0;
}
