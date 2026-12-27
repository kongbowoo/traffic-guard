#include "security/blocklist.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool uint64_value(const char *s, uint64_t *out)
{
    if (!*s) return false;
    for (const char *p=s; *p; ++p) if (*p<'0' || *p>'9') return false;
    errno=0;
    char *end;
    unsigned long long v=strtoull(s,&end,10);
    if (errno || *end) return false;
    *out=v;
    return true;
}

int tg_block_load(const char *path, const struct tg_def_config *cfg,
                  uint64_t now_epoch, uint64_t now_ns, struct tg_blocklist *out)
{
    if (!path || !cfg || !out || !now_epoch || !now_ns) return -1;
    FILE *f=fopen(path,"r");
    if (!f) return -1;
    struct tg_blocklist candidate={0};
    char line[192], *save, *v[5];
    bool header=false;
    unsigned rows=0;
    while (fgets(line,sizeof(line),f)) {
        if (!strchr(line,'\n')) goto bad;
        unsigned n=0;
        for (char *s=strtok_r(line," \t\r\n",&save); s; s=strtok_r(NULL," \t\r\n",&save)) {
            if (n==5) goto bad;
            v[n++]=s;
        }
        if (!header) {
            if (n!=3 || strcmp(v[0],"TG-BLOCKLIST") || strcmp(v[1],"1") ||
                !uint64_value(v[2],&candidate.revision)) goto bad;
            header=true;
            continue;
        }
        uint64_t expires;
        struct in_addr source, network;
        if (n!=4 || ++rows>TG_BLOCK_MAX || inet_pton(AF_INET,v[2],&source)!=1 ||
            !uint64_value(v[3],&expires)) goto bad;
        char *slash=strchr(v[1],'/');
        uint64_t prefix;
        if (!slash || !uint64_value(slash+1,&prefix) || prefix>32) goto bad;
        *slash=0;
        if (inet_pton(AF_INET,v[1],&network)!=1) goto bad;
        uint32_t mask=prefix ? UINT32_MAX << (32-prefix):0;
        uint32_t net=ntohl(network.s_addr);
        if ((net & mask)!=net) goto bad;
        if (expires<=now_epoch) continue;
        uint64_t ttl=expires-now_epoch;
        if (ttl>TG_BLOCK_TTL_MAX || ttl>(UINT64_MAX-now_ns)/1000000000u) goto bad;
        int object=-1;
        for (unsigned i=0;i<cfg->objects;++i)
            if (!strcmp(cfg->object[i].name,v[0]) && cfg->object[i].network==net &&
                cfg->object[i].prefix==prefix) { object=(int)i;break; }
        if (object<0) continue;
        unsigned count=candidate.count[object];
        if (count==TG_BLOCK_PER_OBJECT) goto bad;
        uint32_t src=ntohl(source.s_addr);
        struct tg_block_entry *entries=candidate.entry[object];
        unsigned pos=0;
        while (pos<count && entries[pos].source<src) ++pos;
        if (pos<count && entries[pos].source==src) goto bad;
        memmove(entries+pos+1,entries+pos,(count-pos)*sizeof(*entries));
        entries[pos]=(struct tg_block_entry){src,now_ns+ttl*UINT64_C(1000000000)};
        ++candidate.count[object];
    }
    if (!header || ferror(f)) goto bad;
    fclose(f);
    *out=candidate;
    return 0;
bad:
    fclose(f);
    return -1;
}

bool tg_block_contains(const struct tg_blocklist *list, int object,
                       uint32_t source, uint64_t now_ns)
{
    if (!list || object<0 || object>=TG_DEF_OBJECTS) return false;
    unsigned lo=0,hi=list->count[object];
    const struct tg_block_entry *entries=list->entry[object];
    while (lo<hi) {
        unsigned mid=lo+(hi-lo)/2;
        if (entries[mid].source<source) lo=mid+1;
        else hi=mid;
    }
    return lo<list->count[object] && entries[lo].source==source && now_ns<entries[lo].until_ns;
}
