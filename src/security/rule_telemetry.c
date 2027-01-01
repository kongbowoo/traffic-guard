#include "security/rule_telemetry.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

void tg_rule_snapshot(struct tg_def_worker *w, struct tg_def_interval *out)
{
    *out=w->interval;
    memset(&w->interval,0,sizeof(w->interval));
}
void tg_rule_merge(struct tg_def_interval *a,const struct tg_def_interval *b)
{
    for (unsigned i=0;i<TG_DEF_RULES;++i) {
        a->rate[i].matched+=b->rate[i].matched;
        a->rate[i].exceeded+=b->rate[i].exceeded;
        a->rate[i].state_miss+=b->rate[i].state_miss;
    }
    for (unsigned i=0;i<TG_DEF_OBJECTS;++i)
        for (unsigned j=0;j<TG_DEF_SELECTORS;++j)
            a->discard[i][j]+=b->discard[i][j];
    for(unsigned i=0;i<TG_DEF_OBJECTS;++i)
        for(unsigned k=0;k<TG_TCP_ADV_KINDS;++k){
            struct tg_def_rule_stats *r=&a->advanced[i][k];
            const struct tg_def_rule_stats *v=&b->advanced[i][k];
            r->matched+=v->matched;r->exceeded+=v->exceeded;r->state_miss+=v->state_miss;
        }
    for (unsigned i=0;i<TG_DEF_OBJECTS;++i)
        for (unsigned k=0;k<TG_QUOTA_KINDS;++k)
            for (unsigned j=0;j<TG_DEF_SCOPES;++j) {
                struct tg_def_rule_stats *r=&a->tcp[i][k][j];
                const struct tg_def_rule_stats *v=&b->tcp[i][k][j];
                r->matched+=v->matched; r->exceeded+=v->exceeded; r->state_miss+=v->state_miss;
            }
}
void tg_rule_publish(const char *path,const struct tg_def_config *cfg,uint64_t revision,
                     bool enforce,time_t end,const struct tg_def_interval *sample)
{
    if (!path || !*path || !cfg || !revision || end<=0) return;
    struct sockaddr_un to={.sun_family=AF_UNIX};
    if (strlen(path)>=sizeof(to.sun_path)) return;
    strcpy(to.sun_path,path);
    char buf[65536]; size_t used=0; int n;
#define APPEND(...) do { n=snprintf(buf+used,sizeof(buf)-used,__VA_ARGS__); \
    if (n<0 || (size_t)n>=sizeof(buf)-used) { return; } used+=(size_t)n; } while(0)
    APPEND("TGR1 %jd %" PRIu64 " %s\n",(intmax_t)end,revision,enforce?"enforce":"monitor");
    for (unsigned i=0;i<cfg->rules;++i) {
        const struct tg_def_rule_stats *r=&sample->rate[i];
        if (r->matched) APPEND("r %u %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
                               i,r->matched,r->exceeded,r->state_miss);
    }
    for (unsigned i=0;i<cfg->objects;++i)
        for (unsigned j=0;j<TG_DEF_SELECTORS;++j)
            if (sample->discard[i][j])
                APPEND("d %u %s %" PRIu64 "\n",i,tg_def_selector_name((enum tg_def_selector)j),sample->discard[i][j]);
    static const char *const commands[TG_QUOTA_KINDS]={"tcp_new","tcp_concurrent","tcp_half_open"};
    for (unsigned i=0;i<cfg->objects;++i)
        for (unsigned k=0;k<TG_QUOTA_KINDS;++k)
            for (unsigned j=0;j<TG_DEF_SCOPES;++j) {
                const struct tg_def_rule_stats *r=&sample->tcp[i][k][j];
                static const char *const scopes[TG_DEF_SCOPES]={[TG_DEF_OBJECT]="object",[TG_DEF_DST]="dst",[TG_DEF_SRC]="src"};
                if (r->matched)
                    APPEND("s %u %s %s %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
                           i,commands[k],scopes[j],r->matched,r->exceeded,r->state_miss);
            }
    static const char *const advanced[TG_TCP_ADV_KINDS]={"tcp_proxy","tcp_slow","tcp_retransmit","tcp_session_check"};
    for(unsigned i=0;i<cfg->objects;++i)
        for(unsigned k=0;k<TG_TCP_ADV_KINDS;++k){
            const struct tg_def_rule_stats *r=&sample->advanced[i][k];
            if(r->matched)APPEND("a %u %s %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
                                  i,advanced[k],r->matched,r->exceeded,r->state_miss);
        }
#undef APPEND
    int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if (fd>=0) {
        (void)sendto(fd,buf,used,MSG_DONTWAIT,(struct sockaddr*)&to,sizeof(to));
        close(fd);
    }
}
