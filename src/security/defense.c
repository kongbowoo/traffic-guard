#include "security/defense.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BIT(x) (UINT32_C(1) << (x))
_Static_assert(TG_DEF_SELECTORS <= 32, "category mask");
static const char *const selectors[] = {
    "ip", "tcp", "syn", "syn_ack", "ack", "fin_rst", "tcp_malformed", "tcp_frag",
    "udp_all", "udp", "udp_frag", "icmp", "other", "dns_query", "dns_reply",
    "dns_short", "http_port", "tls_port", "quic_port", "sip_port",
    "udp_malformed", "icmp_malformed", "ip_frag", "dns_malformed",
    "tcp_syn_payload", "tcp_urgent_pointer", "http_request", "http_post",
    "tls_client_hello", "tls_app_data", "dns_tcp_query", "dns_tcp_reply"
};

const char *tg_def_selector_name(enum tg_def_selector s)
{
    return (unsigned)s < TG_DEF_SELECTORS ? selectors[s] : "unknown";
}

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] << 8 | p[1]);
}
static uint32_t be32(const uint8_t *p)
{
    return (uint32_t)be16(p) << 16 | be16(p + 2);
}
static bool has_port(uint16_t a, uint16_t b, uint16_t p)
{
    return a == p || b == p;
}

static bool discard_supported(unsigned s)
{
    return s == TG_DEF_TCP_MALFORMED || s == TG_DEF_UDP_MALFORMED ||
           s == TG_DEF_ICMP_MALFORMED || s == TG_DEF_DNS_SHORT ||
           s == TG_DEF_DNS_MALFORMED || s == TG_DEF_IP_FRAG ||
           s == TG_DEF_TCP_FRAG || s == TG_DEF_UDP_FRAG ||
           s == TG_DEF_TCP_SYN_PAYLOAD || s == TG_DEF_TCP_URGENT_POINTER;
}

/* Only positively identify a broken uncompressed single question in a
 * standard query. A bounded prefix cannot prove an inaccessible field bad.
 * Compression, other opcodes/section layouts are intentionally not rejected. */
static bool dns_question_malformed(const uint8_t *dns, size_t len, size_t cap)
{
    if (len < 12 || cap < 12 || (dns[2] & 0xf8u) || be16(dns + 4) != 1)
        return false;
    size_t pos = 12, name_bytes = 0;
    while (pos < len && pos < cap) {
        unsigned label = dns[pos++];
        if (label & 0xc0u) return false; /* compression/extended label: unsupported */
        ++name_bytes;
        if (!label) return len - pos < 4 || name_bytes > 255;
        if (label > len - pos || name_bytes + label >= 255) return true;
        if (label > cap - pos) return false;
        name_bytes += label;
        pos += label;
    }
    return pos >= len; /* no terminating root label in the declared UDP payload */
}

/* Positive packet-local HTTP/1 request-line signature. No stream reassembly,
 * no request counting: retransmissions and multiple requests in a segment
 * are deliberately not interpreted as application-level statistics. */
static uint32_t http_start(const uint8_t *p, size_t n)
{
    static const char *const methods[] = {
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "
    };
    for (unsigned i=0; i<sizeof(methods)/sizeof(methods[0]); ++i) {
        size_t k=strlen(methods[i]);
        if (n<=k || memcmp(p,methods[i],k)) continue;
        size_t start=k;
        while (k<n && p[k]>32 && p[k]<127) ++k;
        /* Space followed by HTTP/1.0 or HTTP/1.1 and terminating CRLF. */
        if (k==start || n-k<11 || memcmp(p+k," HTTP/1.",8) ||
            (p[k+8]!='0' && p[k+8]!='1') || p[k+9]!='\r' || p[k+10]!='\n') return 0;
        return BIT(TG_DEF_HTTP_REQUEST) | (i==1 ? BIT(TG_DEF_HTTP_POST) : 0);
    }
    return 0;
}

/* Positive TLS record-start evidence only. Records or handshake messages
 * may span TCP segments; a header is not proof of a complete TLS message.
 * In TLS 1.3 outer ApplicationData can also carry encrypted handshake data. */
static uint32_t tls_start(const uint8_t *p, size_t n, bool inbound_client)
{
    if (n<5 || p[1]!=3 || p[2]>3) return 0;
    unsigned size=be16(p+3);
    if (!size || size>18432) return 0;
    if (p[0]==23 && p[2]>=1) return BIT(TG_DEF_TLS_APP_DATA);
    if (inbound_client && p[0]==22 && size>=4 && size<=16384 && n>=9 && p[5]==1) {
        unsigned hello=((unsigned)p[6]<<16)|((unsigned)p[7]<<8)|p[8];
        if (hello>=41) return BIT(TG_DEF_TLS_CLIENT_HELLO);
    }
    return 0;
}

bool tg_def_classify(const uint8_t *d, size_t cap, size_t frame, struct tg_def_packet *out)
{
    if (!d || !out || cap < 14 || frame < cap) return false;
    uint16_t type = be16(d + 12);
    size_t off = 14;
    for (unsigned i = 0; i < 2 && (type == 0x8100 || type == 0x88a8); ++i) {
        if (cap - off < 4) return false;
        type = be16(d + off + 2);
        off += 4;
    }
    if (type != 0x0800 || cap - off < 20) return false;
    const uint8_t *ip = d + off;
    size_t ihl = (ip[0] & 15u) * 4u, len = be16(ip + 2);
    if ((ip[0] >> 4) != 4 || ihl < 20 || ihl > cap - off ||
        len < ihl || len > frame - off) return false;
    *out = (struct tg_def_packet){.src = be32(ip + 12), .dst = be32(ip + 16),
                                 .ip_bytes = (uint32_t)len, .categories = BIT(TG_DEF_IP)};
    unsigned frag = be16(ip + 6) & 0x3fffu; /* MF or nonzero offset, not DF */
    uint32_t *cat = &out->categories;
    if (frag) *cat |= BIT(TG_DEF_IP_FRAG);
    const uint8_t *l4 = ip + ihl;
    size_t l4len = len - ihl, available = cap - off - ihl;
    switch (ip[9]) {
    case 6:
        *cat |= BIT(TG_DEF_TCP);
        if (frag) { *cat |= BIT(TG_DEF_TCP_FRAG); break; }
        if (l4len < 20) { *cat |= BIT(TG_DEF_TCP_MALFORMED); break; }
        if (available < 20) return false;
        {
            unsigned hlen = (l4[12] >> 4) * 4u, flags = l4[13];
            /* Conservative structural/contradictory flags only. SYN with
             * payload (TCP Fast Open) and ordinary ACKs are not malformed. */
            if (hlen < 20 || hlen > l4len ||
                ((flags & 2u) && (flags & 5u)) || ((flags & 5u) == 5u)) {
                *cat |= BIT(TG_DEF_TCP_MALFORMED);
                break;
            }
            if (flags & 2u)
                *cat |= BIT((flags & 16u) ? TG_DEF_SYN_ACK : TG_DEF_SYN);
            else if (flags & 5u)
                *cat |= BIT(TG_DEF_FIN_RST);
            else if (flags & 16u)
                *cat |= BIT(TG_DEF_ACK);
            uint16_t src = be16(l4), dst = be16(l4 + 2);
            out->tcp_valid = true;
            out->tcp_flags = (uint8_t)flags;
            out->src_port = src;
            out->dst_port = dst;
            out->tcp_seq = be32(l4 + 4);
            out->tcp_ack = be32(l4 + 8);
            out->tcp_payload = (uint16_t)(l4len - hlen);
            if ((flags & 2u) && out->tcp_payload) *cat |= BIT(TG_DEF_TCP_SYN_PAYLOAD);
            if (!(flags & 32u) && be16(l4+18)) *cat |= BIT(TG_DEF_TCP_URGENT_POINTER);
            if (has_port(src, dst, 80)) *cat |= BIT(TG_DEF_HTTP_PORT);
            if (has_port(src, dst, 443)) *cat |= BIT(TG_DEF_TLS_PORT);
            if (has_port(src, dst, 5060)) *cat |= BIT(TG_DEF_SIP_PORT);
            /* Never inspect TCP options, padding past the IP length, or
             * inaccessible prefix bytes as if they were payload. */
            if (hlen < available && out->tcp_payload) {
                size_t payload=out->tcp_payload, captured=available-hlen;
                if (captured>payload) captured=payload;
                const uint8_t *body=l4+hlen;
                if (dst==80) *cat |= http_start(body,captured);
                if (has_port(src,dst,443)) *cat |= tls_start(body,captured,dst==443);
                /* DNS/TCP: exact single length-prefixed message in this
                 * segment, header accessible. No partial/multi-message
                 * classification and no unconditional late-segment drops. */
                if (has_port(src,dst,53) && captured>=14 &&
                    be16(body)>=12 && (size_t)be16(body)==payload-2) {
                    *cat |= BIT((body[4]&0x80u) ? TG_DEF_DNS_TCP_REPLY : TG_DEF_DNS_TCP_QUERY);
                }
            }
        }
        break;
    case 17:
        *cat |= BIT(TG_DEF_UDP_ALL);
        if (frag) { *cat |= BIT(TG_DEF_UDP_FRAG); break; }
        if (l4len < 8) { *cat |= BIT(TG_DEF_UDP_MALFORMED); break; }
        if (available < 8) return false;
        {
            uint16_t src = be16(l4), dst = be16(l4 + 2), udp = be16(l4 + 4);
            if (udp < 8 || udp > l4len) {
                *cat |= BIT(TG_DEF_UDP_MALFORMED);
                if (has_port(src,dst,53)) *cat |= BIT(TG_DEF_DNS_SHORT);
                break;
            }
            if (has_port(src, dst, 53)) {
                /* Only check complete UDP length + DNS fixed header.
                 * QR classifies query vs reply; full DNS grammar is separate. */
                if (udp < 20 || udp > l4len)
                    *cat |= BIT(TG_DEF_DNS_SHORT);
                else if (available >= 20) {
                    *cat |= BIT((l4[10] & 0x80u) ? TG_DEF_DNS_REPLY : TG_DEF_DNS_QUERY);
                    size_t dns_cap=available-8;
                    if (dns_cap>udp-8u) dns_cap=udp-8u;
                    if (dns_question_malformed(l4+8,udp-8u,dns_cap))
                        *cat |= BIT(TG_DEF_DNS_MALFORMED);
                }
                else return false;
            } else if (has_port(src, dst, 443)) {
                *cat |= BIT(TG_DEF_QUIC_PORT);
            } else if (has_port(src, dst, 5060)) {
                *cat |= BIT(TG_DEF_SIP_PORT);
            } else {
                *cat |= BIT(TG_DEF_UDP);
            }
        }
        break;
    case 1:
        *cat |= BIT(TG_DEF_ICMP);
        if (!frag && l4len < 8) *cat |= BIT(TG_DEF_ICMP_MALFORMED);
        break;
    default: *cat |= BIT(TG_DEF_OTHER); break;
    }
    return true;
}

static bool parse_uint(const char *s, uint64_t *n)
{
    if (!*s) return false;
    for (const char *p = s; *p; ++p)
        if (*p < '0' || *p > '9') return false;
    char *end;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno || *end) return false;
    *n = v;
    return true;
}

static bool cidr(char *s, uint32_t *network, uint32_t *mask, unsigned *bits)
{
    char *slash = strchr(s, '/');
    uint64_t prefix;
    struct in_addr ip;
    if (!slash || !parse_uint(slash + 1, &prefix) || prefix > 32) return false;
    *slash = 0;
    if (inet_pton(AF_INET, s, &ip) != 1) return false;
    *bits = (unsigned)prefix;
    *mask = prefix ? UINT32_MAX << (32 - prefix) : 0;
    *network = ntohl(ip.s_addr);
    return (*network & *mask) == *network;
}

static int lookup(const struct tg_def_config *cfg, const char *name)
{
    for (unsigned i = 0; i < cfg->objects; ++i)
        if (!strcmp(name, cfg->object[i].name)) return (int)i;
    return -1;
}
static bool name_ok(const char *name)
{
    size_t len = strlen(name);
    if (!len || len >= TG_DEF_NAME) return false;
    for (size_t i = 0; i < len; ++i)
        if (!isalnum((unsigned char)name[i]) && name[i] != '-' && name[i] != '_') return false;
    return true;
}

static int scope_id(const char *s)
{
    if (!strcmp(s, "object")) return TG_DEF_OBJECT;
    if (!strcmp(s, "dst")) return TG_DEF_DST;
    if (!strcmp(s, "src")) return TG_DEF_SRC;
    return -1;
}

int tg_def_match_object(const struct tg_def_config *cfg, uint32_t ip)
{
    int best = -1;
    for (unsigned i = 0; i < cfg->objects; ++i) {
        const struct tg_def_object *o = &cfg->object[i];
        if ((ip & o->mask) == o->network &&
            (best < 0 || o->prefix > cfg->object[best].prefix)) best = (int)i;
    }
    return best;
}

static int load(const char *path, struct tg_def_config *cfg, uint64_t *revision, char *err, size_t errlen)
{
    if (!path || !cfg) return -1;
    memset(cfg, 0, sizeof(*cfg));
    FILE *f = fopen(path, "r");
    if (!f) {
        if (err && errlen) snprintf(err, errlen, "cannot open policy: %s", strerror(errno));
        return -1;
    }
    char line[512], *v[7];
    const char *why = "invalid directive or field count";
    unsigned lineno = 0;
    bool header = false, footer = false;
    if (revision) *revision = 0;
    while (fgets(line, sizeof(line), f)) {
        ++lineno;
        if (!strchr(line, '\n') && !feof(f)) { why = "line too long"; goto bad; }
        char *comment = strchr(line, '#');
        if (comment) *comment = 0;
        unsigned n = 0;
        char *save = NULL;
        for (char *s = strtok_r(line, " \t\r\n", &save); s; s = strtok_r(NULL, " \t\r\n", &save)) {
            if (n == 7) { why = "too many fields"; goto bad; }
            v[n++] = s;
        }
        if (!n) continue;
        if (revision) {
            uint64_t id;
            if (!header) {
                if (n != 2 || strcmp(v[0],"generation") || !parse_uint(v[1],&id) || !id) {
                    why = "missing generation header"; goto bad;
                }
                *revision = id; header = true; continue;
            }
            if (footer) { why = "content after generation end"; goto bad; }
            if (!strcmp(v[0],"end")) {
                if (n != 2 || !parse_uint(v[1],&id) || id != *revision) {
                    why = "generation end mismatch"; goto bad;
                }
                footer = true; continue;
            }
        }
        if (!strcmp(v[0], "object") && n == 3) {
            if (cfg->objects == TG_DEF_OBJECTS || !name_ok(v[1]) || lookup(cfg, v[1]) >= 0) {
                why = "invalid/duplicate object name or capacity"; goto bad;
            }
            struct tg_def_object *o = &cfg->object[cfg->objects];
            if (!cidr(v[2], &o->network, &o->mask, &o->prefix)) { why = "expected canonical IPv4 CIDR"; goto bad; }
            for (unsigned i = 0; i < cfg->objects; ++i)
                if (o->network == cfg->object[i].network && o->mask == cfg->object[i].mask) {
                    why = "duplicate CIDR"; goto bad;
                }
            strcpy(o->name, v[1]);
            ++cfg->objects;
        } else if (!strcmp(v[0], "acl") && n == 4) {
            int object = lookup(cfg, v[1]);
            enum tg_def_access action = !strcmp(v[2], "allow") ? TG_DEF_ACCESS_ALLOW :
                !strcmp(v[2], "deny") ? TG_DEF_ACCESS_DENY : TG_DEF_ACCESS_NONE;
            uint32_t network, mask;
            unsigned prefix;
            if (object < 0 || !action || cfg->acl_rules == TG_DEF_ACL_RULES ||
                !cidr(v[3], &network, &mask, &prefix)) {
                why = "invalid ACL fields or capacity"; goto bad;
            }
            struct tg_def_object *o = &cfg->object[object];
            if (o->acl_count == TG_DEF_ACL_PER_OBJECT) {
                why = "object ACL capacity"; goto bad;
            }
            for (unsigned i = 0; i < o->acl_count; ++i) {
                const struct tg_def_acl *r = &cfg->acl[o->acl[i]];
                if (r->network == network && r->mask == mask) {
                    why = "duplicate source CIDR"; goto bad;
                }
            }
            /* Sort the small per-object immutable index at startup, so the
             * first match in the dataplane is the longest source prefix. */
            unsigned pos = o->acl_count++;
            while (pos && cfg->acl[o->acl[pos-1]].prefix < prefix) {
                o->acl[pos] = o->acl[pos-1];
                --pos;
            }
            o->acl[pos] = (uint16_t)cfg->acl_rules;
            cfg->acl[cfg->acl_rules++] = (struct tg_def_acl){
                .network = network, .mask = mask, .object = (uint16_t)object,
                .prefix = (uint8_t)prefix, .action = action};
        } else if (!strcmp(v[0], "discard") && n == 3) {
            int object=lookup(cfg,v[1]), selector=-1;
            for (unsigned i=0;i<TG_DEF_SELECTORS;++i)
                if (!strcmp(selectors[i],v[2])) selector=(int)i;
            if (object<0 || selector<0 || !discard_supported((unsigned)selector) ||
                (cfg->object[object].discard_mask & BIT(selector))) {
                why="invalid/duplicate discard selector"; goto bad;
            }
            cfg->object[object].discard_mask |= BIT(selector);
        } else if (!strcmp(v[0], "limit") && n == 6) {
            int object = lookup(cfg, v[1]), selector = -1;
            for (unsigned i = 0; i < TG_DEF_SELECTORS; ++i)
                if (!strcmp(selectors[i], v[2])) selector = (int)i;
            int scope = scope_id(v[3]);
            int unit = !strcmp(v[4], "pps") ? TG_DEF_PPS : !strcmp(v[4], "kbps") ? TG_DEF_KBPS : -1;
            uint64_t rate;
            if (cfg->rules == TG_DEF_RULES || object < 0 || selector < 0 || scope < 0 ||
                unit < 0 || !parse_uint(v[5], &rate) || !rate ||
                rate > UINT64_MAX / 125u) {
                why = "invalid limit fields or capacity"; goto bad;
            }
            struct tg_def_object *o = &cfg->object[object];
            for (unsigned i = 0; i < o->count; ++i) {
                const struct tg_def_rule *r = &cfg->rule[o->rules[i]];
                if ((int)r->selector == selector && (int)r->scope == scope && (int)r->unit == unit) {
                    why = "duplicate limit"; goto bad;
                }
            }
            cfg->rule[cfg->rules] = (struct tg_def_rule){
                .object = (uint16_t)object, .selector = selector, .scope = scope,
                .unit = unit, .rate = rate};
            o->rules[o->count++] = (uint16_t)cfg->rules++;
        } else if (!strcmp(v[0], "tcp_session") && (n == 5 || n == 6)) {
            int object = lookup(cfg, v[1]);
            uint64_t syn, idle, close = 30;
            if (object < 0 || cfg->object[object].tcp.enabled ||
                (strcmp(v[2], "loose") && strcmp(v[2], "strict")) ||
                !parse_uint(v[3], &syn) || syn < 1 || syn > 120 ||
                !parse_uint(v[4], &idle) || idle < 1 || idle > 86400 ||
                (n == 6 && (!parse_uint(v[5], &close) || close < 5 || close > 300))) {
                why = "invalid TCP session settings or duplicate directive"; goto bad;
            }
            struct tg_tcp_policy *t = &cfg->object[object].tcp;
            t->enabled = true;
            t->strict = !strcmp(v[2], "strict");
            t->syn_seconds = (uint32_t)syn;
            t->idle_seconds = (uint32_t)idle;
            t->close_seconds = (uint32_t)close;
        } else if ((!strcmp(v[0], "tcp_new") || !strcmp(v[0], "tcp_concurrent")) && n == 4) {
            int object = lookup(cfg, v[1]), scope = scope_id(v[2]);
            uint64_t value;
            bool rate = !strcmp(v[0], "tcp_new");
            if (object < 0 || scope < 0 || !parse_uint(v[3], &value) || !value ||
                value > (rate ? UINT64_C(1000000000) : TG_TCP_MAX_FLOWS)) {
                why = "invalid TCP admission limit"; goto bad;
            }
            struct tg_tcp_policy *t = &cfg->object[object].tcp;
            if (rate) {
                if (t->new_rate[scope]) { why = "duplicate TCP new limit"; goto bad; }
                t->new_rate[scope] = value;
            } else {
                if (t->concurrent[scope]) { why = "duplicate TCP concurrent limit"; goto bad; }
                t->concurrent[scope] = (uint32_t)value;
            }
        } else {
            why = "invalid directive or field count"; goto bad;
        }
    }
    if (ferror(f) || !cfg->objects || (revision && !footer)) { why = "read error or empty policy"; goto bad; }
    for (unsigned i = 0; i < cfg->objects; ++i) {
        const struct tg_def_object *o = &cfg->object[i];
        if (!o->count && !o->tcp.enabled && !o->acl_count && !o->discard_mask) { why = "object has no rules"; goto bad; }
        for (unsigned j = 0; j < TG_DEF_SCOPES; ++j)
            if (!o->tcp.enabled && (o->tcp.new_rate[j] || o->tcp.concurrent[j])) {
                why = "TCP limits require tcp_session"; goto bad;
            }
    }
    fclose(f);
    return 0;
bad:
    if (err && errlen) snprintf(err, errlen, "line %u: %s", lineno, why);
    fclose(f);
    memset(cfg, 0, sizeof(*cfg));
    return -1;
}

int tg_def_load(const char *path, struct tg_def_config *cfg, char *err, size_t errlen)
{
    return load(path,cfg,NULL,err,errlen);
}

int tg_def_load_generation(const char *path, struct tg_def_config *cfg,
                           uint64_t *revision, char *err, size_t errlen)
{
    return revision ? load(path,cfg,revision,err,errlen) : -1;
}

bool tg_def_hot_compatible(const struct tg_def_config *a,const struct tg_def_config *b)
{
    if (a->objects != b->objects) return false;
    for (unsigned i=0;i<a->objects;++i) {
        const struct tg_def_object *x=&a->object[i], *y=&b->object[i];
        const struct tg_tcp_policy *p=&x->tcp,*q=&y->tcp;
        if (strcmp(x->name,y->name) || x->network!=y->network || x->mask!=y->mask ||
            p->enabled!=q->enabled || p->strict!=q->strict || p->syn_seconds!=q->syn_seconds ||
            p->idle_seconds!=q->idle_seconds || p->close_seconds!=q->close_seconds)
            return false;
        for (unsigned j=0;j<TG_DEF_SCOPES;++j)
            if (p->new_rate[j]!=q->new_rate[j] || p->concurrent[j]!=q->concurrent[j])
                return false;
    }
    return true;
}

int tg_def_validate_lanes(const struct tg_def_config *cfg,unsigned lanes)
{
    if (!lanes || !cfg->objects || cfg->rules>TG_DEF_RULES) return -1;
    for (unsigned i=0;i<cfg->rules;++i) {
        const struct tg_def_rule *r=&cfg->rule[i];
        uint64_t rate=r->rate*(r->unit==TG_DEF_KBPS?125u:1u);
        if (rate<lanes) return -1;
        rate=rate/lanes+(rate%lanes!=0);
        struct token_bucket trial;
        if (token_bucket_init(&trial,rate,rate,0)) return -1;
    }
    return 0;
}

static bool same_rule(const struct tg_def_config *a,const struct tg_def_config *b,unsigned i)
{
    if (i>=a->rules || i>=b->rules) return false;
    const struct tg_def_rule *x=&a->rule[i],*y=&b->rule[i];
    return x->object==y->object && x->selector==y->selector && x->scope==y->scope && x->unit==y->unit;
}

static void update_bucket(struct token_bucket *b,uint64_t cap,uint64_t rate,uint64_t now)
{
    uint64_t balance=token_bucket_available(b,now);
    token_bucket_init(b,cap,rate,now);
    b->tokens=balance>cap?cap:balance;
}

void tg_def_worker_apply(struct tg_def_worker *w,const struct tg_def_config *cfg,
                         unsigned lane,unsigned lanes,uint64_t now)
{
    const struct tg_def_config *old=w->config;
    bool keep[TG_DEF_RULES]={0}, changed[TG_DEF_RULES]={0};
    for (unsigned i=0;i<cfg->rules;++i) {
        const struct tg_def_rule *r=&cfg->rule[i];
        uint64_t total=r->rate*(r->unit==TG_DEF_KBPS?125u:1u);
        uint64_t rate=total/lanes+(lane<total%lanes);
        uint64_t cap=r->unit==TG_DEF_KBPS && rate<65535?65535:rate;
        keep[i]=same_rule(old,cfg,i);
        changed[i]=!keep[i] || rate!=w->lane_rate[i];
        if (!keep[i]) {
            token_bucket_init(&w->object_buckets[i],cap,rate,now);
            w->stats[i]=(struct tg_def_rule_stats){0};
        } else if (changed[i]) update_bucket(&w->object_buckets[i],cap,rate,now);
        w->lane_rate[i]=rate;
    }
    for (unsigned set=0;set<TG_DEF_SETS;++set)
        for (unsigned way=0;way<TG_DEF_WAYS;++way) {
            struct tg_def_entry *e=&w->entries[set][way];
            if (!e->used) continue;
            unsigned i=e->rule;
            if (!keep[i]) e->used=false;
            else if (changed[i])
                update_bucket(&e->bucket,w->object_buckets[i].capacity,w->lane_rate[i],now);
        }
    /* Per-rule ACL counters are generation-local; object totals remain continuous. */
    memset(w->acl_matches,0,sizeof(w->acl_matches));
    memset(w->discard_matches,0,sizeof(w->discard_matches));
    w->config=cfg;
}

int tg_def_worker_init(struct tg_def_worker *w, const struct tg_def_config *cfg,
                       unsigned lane, unsigned lanes, uint32_t seed, uint64_t now)
{
    if (!w || !cfg || !lanes || lane >= lanes || !cfg->objects || cfg->rules > TG_DEF_RULES)
        return -1;
    memset(w, 0, sizeof(*w));
    w->config = cfg;
    w->seed = seed;
    for (unsigned i = 0; i < cfg->rules; ++i) {
        const struct tg_def_rule *r = &cfg->rule[i];
        uint64_t rate = r->rate * (r->unit == TG_DEF_KBPS ? 125u : 1u);
        /* Equal shares across lanes; distribute integer remainder exactly. */
        if (rate < lanes) return -1;
        rate = rate / lanes + (lane < rate % lanes);
        /* Byte buckets admit at least one largest possible IPv4 datagram. */
        uint64_t burst = r->unit == TG_DEF_KBPS && rate < 65535 ? 65535 : rate;
        w->lane_rate[i] = rate;
        if (token_bucket_init(&w->object_buckets[i], burst, rate, now)) return -1;
    }
    return 0;
}

static uint32_t mixed(uint32_t ip, unsigned rule, uint32_t seed)
{
    uint32_t x = ip ^ (rule * UINT32_C(0x9e3779b9)) ^ seed;
    x ^= x >> 16; x *= UINT32_C(0x7feb352d);
    x ^= x >> 15; x *= UINT32_C(0x846ca68b);
    return x ^ (x >> 16);
}

static struct token_bucket *keyed(struct tg_def_worker *w, unsigned id,
                                   uint32_t ip, uint64_t now)
{
    struct tg_def_entry *set = w->entries[mixed(ip, id, w->seed) % TG_DEF_SETS];
    struct tg_def_entry *candidate = NULL;
    for (unsigned i = 0; i < TG_DEF_WAYS; ++i) {
        struct tg_def_entry *e = &set[i];
        if (e->used && e->rule == id && e->ip == ip) {
            e->seen_ns = now;
            return &e->bucket;
        }
        if (!candidate && (!e->used || (now >= e->seen_ns && now - e->seen_ns >= TG_DEF_IDLE_NS)))
            candidate = e;
    }
    if (!candidate) return NULL;
    *candidate = (struct tg_def_entry){.ip = ip, .rule = (uint16_t)id, .used = true, .seen_ns = now};
    if (token_bucket_init(&candidate->bucket, w->object_buckets[id].capacity, w->lane_rate[id], now))
        return NULL;
    return &candidate->bucket;
}

enum tg_def_access tg_def_access_check(struct tg_def_worker *w, const struct tg_def_packet *p, int object)
{
    if (object<0) return TG_DEF_ACCESS_NONE;
    const struct tg_def_object *obj = &w->config->object[object];
    for (unsigned i = 0; i < obj->acl_count; ++i) {
        unsigned id = obj->acl[i];
        const struct tg_def_acl *r = &w->config->acl[id];
        if ((p->src & r->mask) != r->network) continue;
        ++w->acl_matches[id];
        return r->action;
    }
    return TG_DEF_ACCESS_NONE;
}

bool tg_def_discard_check(struct tg_def_worker *w,const struct tg_def_packet *p,int object)
{
    if (object<0) return false;
    uint32_t matched=w->config->object[object].discard_mask & p->categories;
    if (!matched) return false;
    do {
        unsigned bit=(unsigned)__builtin_ctz(matched);
        ++w->discard_matches[object][bit];
        matched &= matched-1;
    } while (matched);
    return true;
}

bool tg_def_rate_check(struct tg_def_worker *w, const struct tg_def_packet *p, int object,
                       uint64_t now, bool *state_miss)
{
    if (state_miss) *state_miss=false;
    if (object<0) return false;
    const struct tg_def_object *obj=&w->config->object[object];
    bool exceeds = false;
    for (unsigned i = 0; i < obj->count; ++i) {
        unsigned id = obj->rules[i];
        const struct tg_def_rule *r = &w->config->rule[id];
        if (!(p->categories & BIT(r->selector))) continue;
        struct tg_def_rule_stats *s = &w->stats[id];
        ++s->matched;
        struct token_bucket *b = r->scope == TG_DEF_OBJECT ? &w->object_buckets[id] :
            keyed(w, id, r->scope == TG_DEF_SRC ? p->src : p->dst, now);
        if (!b) {
            ++s->state_miss;
            if (state_miss) *state_miss = true;
            continue;
        }
        if (!token_bucket_take(b, r->unit == TG_DEF_PPS ? 1 : p->ip_bytes, now)) {
            ++s->exceeded;
            exceeds = true;
        }
    }
    return exceeds;
}

bool tg_def_evaluate(struct tg_def_worker *w, const struct tg_def_packet *p,
                     uint64_t now, bool *state_miss, enum tg_def_access *access)
{
    if (state_miss) *state_miss=false;
    if (access) *access=TG_DEF_ACCESS_NONE;
    if (!w || !p || !w->config) return false;
    int object=tg_def_match_object(w->config,p->dst);
    enum tg_def_access result=tg_def_access_check(w,p,object);
    if (access) *access=result;
    return result==TG_DEF_ACCESS_DENY || tg_def_discard_check(w,p,object) || tg_def_rate_check(w,p,object,now,state_miss);
}
