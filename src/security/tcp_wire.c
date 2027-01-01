#include "security/tcp_wire.h"
#include <string.h>
#define BIT(x) (UINT64_C(1)<<(x))
static uint16_t get16(const uint8_t *p){return (uint16_t)((uint16_t)p[0]<<8|p[1]);}
static void put16(uint8_t *p,uint16_t x){p[0]=(uint8_t)(x>>8);p[1]=(uint8_t)x;}
static void put32(uint8_t *p,uint32_t x){put16(p,(uint16_t)(x>>16));put16(p+2,(uint16_t)x);}
static uint32_t sum(const uint8_t *p,size_t n,uint32_t s)
{
    for (;n>=2;n-=2,p+=2) s+=get16(p);
    if(n)s+=(uint16_t)p[0]<<8;
    return s;
}
static uint16_t finish(uint32_t s)
{
    while(s>>16)s=(s&0xffffu)+(s>>16);
    return (uint16_t)~s;
}
static uint16_t tcp_checksum(const uint8_t *ip,size_t n)
{
    return finish(sum(ip+20,n,sum(ip+12,8,6u+(uint32_t)n)));
}
int tg_tcp_proxy_target(const struct tg_def_config *cfg,const struct tg_def_packet *p)
{
    if (!cfg || !cfg->proxy_objects || !p || p->transport!=6) return -1;
    if(p->tcp_valid) {
        int dst=tg_def_match_endpoint(cfg,p,false),src=tg_def_match_endpoint(cfg,p,true);
        if(dst>=0 && cfg->object[dst].tcp.proxy)return dst;
        if(src>=0 && cfg->object[src].tcp.proxy)return src;
        return -1;
    }
    /* A fragment may contain another port: never let it bypass a protected
     * service. This deliberately covers every TCP fragment to/from that IP. */
    for(unsigned i=0;i<cfg->objects;++i)
        if(cfg->object[i].tcp.proxy&&(p->dst==cfg->object[i].network||p->src==cfg->object[i].network))
            return (int)i;
    return -1;
}
static bool options(const uint8_t *p,unsigned n,bool syn)
{
    for(unsigned i=0;i<n;) {
        unsigned type=p[i++];
        if(!type) {while(i<n)if(p[i++])return false;return true;}
        if(type==1)continue;
        if(!syn || i>=n)return false;
        unsigned len=p[i++];
        if(len<2||len-2>n-i)return false;
        if(type==2 && len==4 && get16(p+i)>=536){}
        else if(type==3 && len==3 && p[i]<=14){}
        else if(type==4 && len==2){}
        else if(type==8 && len==10){}
        else return false; /* MD5/AO/TFO/unknown options are not proxied */
        i+=len-2;
    }
    return true;
}
bool tg_tcp_wire_prepare(struct tg_def_packet *p,const uint8_t *frame,size_t len)
{
    if(!p)return false;
    p->proxy_wire_ok=false;
    if(!frame||!p->tcp_valid||p->l2_len!=14||p->ip_header_len!=20||p->ip_bytes<40||
       len<14u+p->ip_bytes||p->tcp_header_len<20||p->tcp_header_len>p->ip_bytes-20) return false;
    if((frame[0]&1u)||(frame[6]&1u)||!p->src||p->src==UINT32_MAX||
       (p->src>>28)>=14||p->src==p->dst)return false;
    const uint8_t *ip=frame+14,*tcp=ip+20;
    if((tcp[12]&15u)||finish(sum(ip,20,0))||tcp_checksum(ip,p->ip_bytes-20)||
       !options(tcp+20,p->tcp_header_len-20,!!(p->tcp_flags&2)))return false;
    p->proxy_wire_ok=true;
    return true;
}
size_t tg_tcp_wire_control(const struct tg_def_packet *p,struct tg_tcp_wire_action a,bool reverse,uint8_t *out,size_t cap)
{
    if(!p||!out||cap<TG_TCP_CONTROL_BYTES||p->l2_len!=14||a.mode!=TG_TCP_CONTROL)return 0;
    memset(out,0,TG_TCP_CONTROL_BYTES);
    memcpy(out,p->ethernet,14);
    if(reverse){memcpy(out,p->ethernet+6,6);memcpy(out+6,p->ethernet,6);}
    uint8_t *ip=out+14,*tcp=ip+20;
    ip[0]=0x45;put16(ip+2,40);put16(ip+6,0x4000);ip[8]=64;ip[9]=6;
    put32(ip+12,reverse?p->dst:p->src);put32(ip+16,reverse?p->src:p->dst);
    put16(tcp,reverse?p->dst_port:p->src_port);put16(tcp+2,reverse?p->src_port:p->dst_port);
    put32(tcp+4,a.seq);put32(tcp+8,a.ack);
    tcp[12]=0x50;tcp[13]=a.flags;put16(tcp+14,a.window);
    put16(ip+10,finish(sum(ip,20,0)));
    put16(tcp+16,tcp_checksum(ip,20));
    return TG_TCP_CONTROL_BYTES;
}
bool tg_tcp_wire_rewrite(const struct tg_def_packet *p,struct tg_tcp_wire_action a,uint8_t *frame,size_t len)
{
    if(!p||!p->proxy_wire_ok||a.mode!=TG_TCP_REWRITE||!frame||len<14u+p->ip_bytes)return false;
    uint8_t *ip=frame+14,*tcp=ip+20;
    put32(tcp+4,a.seq);put32(tcp+8,a.ack);
    put16(tcp+16,0);put16(tcp+16,tcp_checksum(ip,p->ip_bytes-20));
    return true;
}
static uint64_t rot(uint64_t x,unsigned n){return (x<<n)|(x>>(64-n));}
#define ROUND do { v0+=v1;v1=rot(v1,13);v1^=v0;v0=rot(v0,32);v2+=v3;v3=rot(v3,16);v3^=v2;v0+=v3;v3=rot(v3,21);v3^=v0;v2+=v1;v1=rot(v1,17);v1^=v2;v2=rot(v2,32); } while(0)
uint32_t tg_tcp_cookie(const uint64_t key[2],const struct tg_def_packet *p,uint32_t isn,uint64_t epoch)
{
    uint64_t v0=UINT64_C(0x736f6d6570736575)^key[0],v1=UINT64_C(0x646f72616e646f6d)^key[1];
    uint64_t v2=UINT64_C(0x6c7967656e657261)^key[0],v3=UINT64_C(0x7465646279746573)^key[1];
    uint64_t words[]={((uint64_t)p->src<<32)|p->dst,((uint64_t)p->src_port<<48)|((uint64_t)p->dst_port<<32)|isn,epoch,UINT64_C(24)<<56};
    for(unsigned i=0;i<4;++i){v3^=words[i];ROUND;ROUND;v0^=words[i];}
    v2^=0xff;ROUND;ROUND;ROUND;ROUND;
    return (uint32_t)(v0^v1^v2^v3);
}
#undef ROUND
