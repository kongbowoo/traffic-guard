#include "security/defense.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <unistd.h>
#include <time.h>

#define BIT(x) (UINT64_C(1) << (x))
_Static_assert(TG_DEF_SELECTORS <= 64, "category mask");
static const char *const selectors[] = {
    "ip", "tcp", "syn", "syn_ack", "ack", "fin_rst", "tcp_malformed", "tcp_frag",
    "udp_all", "udp", "udp_frag", "icmp", "other", "dns_query", "dns_reply",
    "dns_short", "http_port", "tls_port", "quic_port", "sip_port",
    "udp_malformed", "icmp_malformed", "ip_frag", "dns_malformed",
    "tcp_syn_payload", "tcp_urgent_pointer", "http_request", "http_post",
    "tls_client_hello", "tls_app_data", "dns_tcp_query", "dns_tcp_reply",
    "tcp_rst", "tcp_fin", "tcp_psh_ack", "tcp_ack_only",
    "ip_frag_invalid", "icmp_echo_request", "icmp_echo_reply",
    "udp_ntp_src", "udp_ssdp_src", "udp_cldap_src", "udp_memcached_src", "udp_snmp_src", "udp_unmatched_response"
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
           s == TG_DEF_TCP_FRAG || s == TG_DEF_UDP_FRAG || s == TG_DEF_IP_FRAG_INVALID ||
           s == TG_DEF_TCP_SYN_PAYLOAD || s == TG_DEF_TCP_URGENT_POINTER;
}

/* A port-scoped object cannot see a fragment or ICMP echo, and a TCP
 * object cannot see UDP source-port evidence. Keep legacy rules unchanged. */
static bool selector_compatible(unsigned selector, unsigned transport)
{
    switch (selector) {
    case TG_DEF_IP_FRAG_INVALID:
    case TG_DEF_ICMP_ECHO_REQUEST:
    case TG_DEF_ICMP_ECHO_REPLY: return transport == 0;
    case TG_DEF_UDP_NTP_SRC:
    case TG_DEF_UDP_SSDP_SRC:
    case TG_DEF_UDP_CLDAP_SRC:
    case TG_DEF_UDP_MEMCACHED_SRC:
    case TG_DEF_UDP_UNMATCHED_RESPONSE:
    case TG_DEF_UDP_SNMP_SRC: return transport == 0 || transport == 17;
    default: return true;
    }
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
static uint64_t http_start(const uint8_t *p, size_t n)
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
static uint64_t tls_start(const uint8_t *p, size_t n, bool inbound_client)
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
                                 .ip_bytes = (uint32_t)len, .categories = BIT(TG_DEF_IP), .transport=ip[9]};
    out->l2_len=(uint8_t)off; out->ip_header_len=(uint8_t)ihl;
    memcpy(out->ethernet,d,14);
    unsigned frag = be16(ip + 6) & 0x3fffu; /* MF or nonzero offset, not DF */
    uint64_t *cat = &out->categories;
    const uint8_t *l4 = ip + ihl;
    size_t l4len = len - ihl, available = cap - off - ihl;
    if (frag) {
        *cat |= BIT(TG_DEF_IP_FRAG);
        /* Stateless invariants only: nonfinal data must be aligned to the
         * offset unit; every fragment needs data; even a minimum 20-byte
         * original header must fit with the indicated end. No reassembly
         * or overlap claim, and no guesses from inaccessible payload. */
        size_t end = (size_t)(frag & 0x1fffu) * 8u + l4len;
        if (!l4len || ((frag & 0x2000u) && l4len % 8u) || end > 65535u - 20u)
            *cat |= BIT(TG_DEF_IP_FRAG_INVALID);
    }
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
            out->ports_valid = true;
            out->tcp_flags = (uint8_t)flags;
            out->src_port = src;
            out->dst_port = dst;
            out->tcp_seq = be32(l4 + 4);
            out->tcp_ack = be32(l4 + 8);
            out->tcp_payload = (uint16_t)(l4len - hlen);
            out->tcp_header_len=(uint8_t)hlen; out->tcp_window=be16(l4+14);
            /* Exact new classes preserve all legacy selector IDs and semantics.
             * Pure ACK means no payload and no other classic control flag;
             * ECN bits do not turn it into a different class. */
            if (flags & 4u) *cat |= BIT(TG_DEF_TCP_RST);
            else if (flags & 1u) *cat |= BIT(TG_DEF_TCP_FIN);
            else if (!(flags & 2u) && (flags & 0x18u)==0x18u) *cat |= BIT(TG_DEF_TCP_PSH_ACK);
            else if ((flags & 0x3fu)==0x10u && !out->tcp_payload) *cat |= BIT(TG_DEF_TCP_ACK_ONLY);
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
            out->ports_valid=true; out->src_port=src; out->dst_port=dst;
            /* Response-side service-port hints, not protocol validation
             * or proof of reflection. Preserve all existing UDP classes. */
            switch (src) {
            case 123:   *cat |= BIT(TG_DEF_UDP_NTP_SRC); break;
            case 1900:  *cat |= BIT(TG_DEF_UDP_SSDP_SRC); break;
            case 389:   *cat |= BIT(TG_DEF_UDP_CLDAP_SRC); break;
            case 11211: *cat |= BIT(TG_DEF_UDP_MEMCACHED_SRC); break;
            case 161:   *cat |= BIT(TG_DEF_UDP_SNMP_SRC); break;
            default: break;
            }
            if (has_port(src, dst, 53)) {
                /* Only check complete UDP length + DNS fixed header.
                 * QR classifies query vs reply; full DNS grammar is separate. */
                if (udp < 20 || udp > l4len)
                    *cat |= BIT(TG_DEF_DNS_SHORT);
                else if (available >= 20) {
                    out->dns_id=be16(l4+8);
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
        else if (!frag && available >= 8 && l4[1] == 0) {
            if (l4[0] == 8) *cat |= BIT(TG_DEF_ICMP_ECHO_REQUEST);
            else if (l4[0] == 0) *cat |= BIT(TG_DEF_ICMP_ECHO_REPLY);
        }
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

static int match_endpoint(const struct tg_def_config *cfg,uint32_t ip,unsigned transport,
                          unsigned port,bool ports_valid)
{
    int best=-1;
    for (unsigned i=0;i<cfg->objects;++i) {
        const struct tg_def_object *o=&cfg->object[i];
        if ((ip&o->mask)!=o->network) continue;
        if (o->transport && (!ports_valid || o->transport!=transport ||
            port<o->port_first || port>o->port_last)) continue;
        const struct tg_def_object *b=best<0?NULL:&cfg->object[best];
        if (!b || o->prefix>b->prefix || (o->prefix==b->prefix &&
            ((o->transport && !b->transport) ||
             (!!o->transport==!!b->transport && o->priority>b->priority))))
            best=(int)i;
    }
    return best;
}
int tg_def_match_object(const struct tg_def_config *cfg,uint32_t ip)
{
    return match_endpoint(cfg,ip,0,0,false);
}
int tg_def_match_endpoint(const struct tg_def_config *cfg,const struct tg_def_packet *p,bool source)
{
    return match_endpoint(cfg,source?p->src:p->dst,p->tcp_valid?6:p->transport,
                          source?p->src_port:p->dst_port,p->ports_valid||p->tcp_valid);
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
        if (!strcmp(v[0], "object") && (n == 3 || n == 7)) {
            if (cfg->objects == TG_DEF_OBJECTS || !name_ok(v[1]) || lookup(cfg, v[1]) >= 0) {
                why = "invalid/duplicate object name or capacity"; goto bad;
            }
            struct tg_def_object *o = &cfg->object[cfg->objects];
            if (!cidr(v[2], &o->network, &o->mask, &o->prefix)) { why = "expected canonical IPv4 CIDR"; goto bad; }
            o->priority=100;
            if (n==7) {
                uint64_t first,last,priority;
                int proto=!strcmp(v[3],"any")?0:!strcmp(v[3],"tcp")?6:!strcmp(v[3],"udp")?17:-1;
                if (proto<0 || !parse_uint(v[4],&first) || !parse_uint(v[5],&last) ||
                    !parse_uint(v[6],&priority) || priority>65535 || last>65535 || first>last ||
                    (proto ? !first : (first||last))) {
                    why="invalid service scope or priority"; goto bad;
                }
                o->transport=(uint8_t)proto; o->port_first=(uint16_t)first;
                o->port_last=(uint16_t)last; o->priority=(uint16_t)priority;
            }
            for (unsigned i=0;i<cfg->objects;++i) {
                const struct tg_def_object *b=&cfg->object[i];
                if (o->network!=b->network || o->mask!=b->mask || o->transport!=b->transport) continue;
                bool identical=o->port_first==b->port_first && o->port_last==b->port_last;
                bool overlap=o->port_first<=b->port_last && b->port_first<=o->port_last;
                if (identical || (overlap && o->priority==b->priority)) {
                    why="duplicate or ambiguous object service scope"; goto bad;
                }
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
                !selector_compatible((unsigned)selector,cfg->object[object].transport) ||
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
            if (!selector_compatible((unsigned)selector,o->transport)) {
                why = "limit selector incompatible with object transport"; goto bad;
            }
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
            if (selector==TG_DEF_UDP_UNMATCHED_RESPONSE) o->udp_correlation=true;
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
        } else if (!strcmp(v[0],"tcp_session_check") && n==2) {
            int object=lookup(cfg,v[1]);
            if(object<0||cfg->object[object].tcp.session_check){why="invalid/duplicate TCP session check";goto bad;}
            cfg->object[object].tcp.session_check=true;
        } else if (!strcmp(v[0],"tcp_proxy") && n==2) {
            int object=lookup(cfg,v[1]);
            if (object<0 || cfg->object[object].tcp.proxy) { why="invalid/duplicate TCP proxy"; goto bad; }
            cfg->object[object].tcp.proxy=true;
            ++cfg->proxy_objects;
        } else if ((!strcmp(v[0],"tcp_slow") || !strcmp(v[0],"tcp_retransmit")) && n==3) {
            int object=lookup(cfg,v[1]); uint64_t value;
            bool slow=!strcmp(v[0],"tcp_slow");
            if (object<0 || !parse_uint(v[2],&value) || !value || value>(slow?86400:1000000)) {
                why="invalid TCP advanced threshold"; goto bad;
            }
            struct tg_tcp_policy *t=&cfg->object[object].tcp;
            uint32_t *field=slow?&t->slow_seconds:&t->retransmit_pps;
            if (*field) { why="duplicate TCP advanced threshold"; goto bad; }
            *field=(uint32_t)value;
        } else if ((!strcmp(v[0], "tcp_new") || !strcmp(v[0], "tcp_concurrent") || !strcmp(v[0], "tcp_half_open")) && n == 4) {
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
                uint32_t *limit=!strcmp(v[0],"tcp_half_open")?t->half_open:t->concurrent;
                if (limit[scope]) { why = "duplicate TCP connection quota"; goto bad; }
                limit[scope] = (uint32_t)value;
            }
        } else {
            why = "invalid directive or field count"; goto bad;
        }
    }
    if (ferror(f) || !cfg->objects || (revision && !footer)) { why = "read error or empty policy"; goto bad; }
    for (unsigned i = 0; i < cfg->objects; ++i) {
        const struct tg_def_object *o = &cfg->object[i];
        if (o->transport==17 && o->tcp.enabled) { why="UDP object cannot use TCP sessions"; goto bad; }
        if ((o->tcp.proxy || o->tcp.session_check || o->tcp.slow_seconds || o->tcp.retransmit_pps) && !o->tcp.enabled) { why="TCP advanced methods require tcp_session"; goto bad; }
        if(o->tcp.session_check&&!o->tcp.strict){why="TCP session check requires strict";goto bad;}
        if (o->tcp.proxy && (!o->tcp.strict || o->transport!=6 || o->prefix!=32 || o->port_first!=o->port_last || o->tcp.syn_seconds<5)) {
            why="TCP proxy requires strict /32 single TCP port and SYN timeout >= 5"; goto bad;
        }
        if (o->tcp.slow_seconds && o->tcp.slow_seconds>=o->tcp.idle_seconds) { why="TCP slow threshold must be below idle timeout"; goto bad; }
        if (!o->count && !o->tcp.enabled && !o->acl_count && !o->discard_mask) { why = "object has no rules"; goto bad; }
        for (unsigned j = 0; j < TG_DEF_SCOPES; ++j)
            if (!o->tcp.enabled && (o->tcp.new_rate[j] || o->tcp.concurrent[j] || o->tcp.half_open[j])) {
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
            x->transport!=y->transport || x->port_first!=y->port_first ||
            x->port_last!=y->port_last || x->priority!=y->priority ||
            x->udp_correlation!=y->udp_correlation ||
            p->enabled!=q->enabled || p->strict!=q->strict || p->proxy!=q->proxy || p->session_check!=q->session_check || p->slow_seconds!=q->slow_seconds || p->retransmit_pps!=q->retransmit_pps || p->syn_seconds!=q->syn_seconds ||
            p->idle_seconds!=q->idle_seconds || p->close_seconds!=q->close_seconds)
            return false;
        for (unsigned j=0;j<TG_DEF_SCOPES;++j)
            if (p->new_rate[j]!=q->new_rate[j] || p->concurrent[j]!=q->concurrent[j] || p->half_open[j]!=q->half_open[j])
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
    memset(&w->interval,0,sizeof(w->interval));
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
    uint64_t matched=w->config->object[object].discard_mask & p->categories;
    if (!matched) return false;
    do {
        unsigned bit=(unsigned)__builtin_ctzll(matched);
        ++w->discard_matches[object][bit];
        ++w->interval.discard[object][bit];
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
        ++w->interval.rate[id].matched;
        struct token_bucket *b = r->scope == TG_DEF_OBJECT ? &w->object_buckets[id] :
            keyed(w, id, r->scope == TG_DEF_SRC ? p->src : p->dst, now);
        if (!b) {
            ++s->state_miss;
            ++w->interval.rate[id].state_miss;
            if (state_miss) *state_miss = true;
            continue;
        }
        if (!token_bucket_take(b, r->unit == TG_DEF_PPS ? 1 : p->ip_bytes, now)) {
            ++s->exceeded;
            ++w->interval.rate[id].exceeded;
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
    int object=tg_def_match_endpoint(w->config,p,false);
    enum tg_def_access result=tg_def_access_check(w,p,object);
    if (access) *access=result;
    return result==TG_DEF_ACCESS_DENY || tg_def_discard_check(w,p,object) || tg_def_rate_check(w,p,object,now,state_miss);
}

int tg_def_write_status(const char *path,uint64_t active,uint64_t requested,unsigned count,const char *state)
{
    if (!path) return -1;
    char tmp[4096];
    int n=snprintf(tmp,sizeof(tmp),"%s.XXXXXX",path);
    if (n<0 || (size_t)n>=sizeof(tmp)) return -1;
    int fd=mkstemp(tmp);
    if (fd<0) return -1;
    FILE *f=fdopen(fd,"w");
    if (!f) { close(fd);unlink(tmp);return -1; }
    int ok=fprintf(f,"TG-DEFENSE-STATUS 1 %jd %" PRIu64 " %" PRIu64 " %u %s\n",
                   (intmax_t)time(NULL),active,requested,count,state);
    if (fclose(f) || ok<0 || rename(tmp,path)) { unlink(tmp); return -1; }
    return 0;
}


int tg_def_save_generation(const char *path,const struct tg_def_config *c,uint64_t rev)
{
    char tmp[4096];
    int n=snprintf(tmp,sizeof(tmp),"%s.XXXXXX",path);
    if (n<0 || (size_t)n>=sizeof(tmp)) return -1;
    int fd=mkstemp(tmp);
    if (fd<0) return -1;
    FILE *f=fdopen(fd,"w");
    if (!f) { close(fd);unlink(tmp);return -1; }
    fprintf(f,"generation %" PRIu64 "\n",rev);
    const char *scopes[]={"object","dst","src"};
    for (unsigned i=0;i<c->objects;++i) {
        const struct tg_def_object *o=&c->object[i];
        char addr[INET_ADDRSTRLEN];struct in_addr ip={.s_addr=htonl(o->network)};
        inet_ntop(AF_INET,&ip,addr,sizeof(addr));
        fprintf(f,"object %s %s/%u",o->name,addr,o->prefix);
        if (o->transport || o->priority!=100)
            fprintf(f," %s %u %u %u",o->transport==6?"tcp":o->transport==17?"udp":"any",
                    o->port_first,o->port_last,o->priority);
        fputc('\n',f);
        for (unsigned j=0;j<TG_DEF_SELECTORS;++j)
            if (o->discard_mask & BIT(j))
                fprintf(f,"discard %s %s\n",o->name,tg_def_selector_name(j));
    }
    for (unsigned i=0;i<c->acl_rules;++i) {
        const struct tg_def_acl *a=&c->acl[i];
        char addr[INET_ADDRSTRLEN];struct in_addr ip={.s_addr=htonl(a->network)};
        inet_ntop(AF_INET,&ip,addr,sizeof(addr));
        fprintf(f,"acl %s %s %s/%u\n",c->object[a->object].name,
                a->action==TG_DEF_ACCESS_ALLOW?"allow":"deny",addr,a->prefix);
    }
    for (unsigned i=0;i<c->rules;++i) {
        const struct tg_def_rule *r=&c->rule[i];
        fprintf(f,"limit %s %s %s %s %" PRIu64 "\n",c->object[r->object].name,
                tg_def_selector_name(r->selector),scopes[r->scope],
                r->unit==TG_DEF_PPS?"pps":"kbps",r->rate);
    }
    for (unsigned i=0;i<c->objects;++i) {
        const struct tg_def_object *o=&c->object[i];
        const struct tg_tcp_policy *t=&o->tcp;
        if (!t->enabled) continue;
        fprintf(f,"tcp_session %s %s %u %u %u\n",o->name,t->strict?"strict":"loose",
                t->syn_seconds,t->idle_seconds,t->close_seconds);
        if(t->session_check)fprintf(f,"tcp_session_check %s\n",o->name);
        if (t->proxy) fprintf(f,"tcp_proxy %s\n",o->name);
        if (t->slow_seconds) fprintf(f,"tcp_slow %s %u\n",o->name,t->slow_seconds);
        if (t->retransmit_pps) fprintf(f,"tcp_retransmit %s %u\n",o->name,t->retransmit_pps);
        for (unsigned j=0;j<TG_DEF_SCOPES;++j) {
            if (t->new_rate[j]) fprintf(f,"tcp_new %s %s %" PRIu64 "\n",o->name,scopes[j],t->new_rate[j]);
            if (t->concurrent[j]) fprintf(f,"tcp_concurrent %s %s %u\n",o->name,scopes[j],t->concurrent[j]);
            if (t->half_open[j]) fprintf(f,"tcp_half_open %s %s %u\n",o->name,scopes[j],t->half_open[j]);
        }
    }
    fprintf(f,"end %" PRIu64 "\n",rev);
    int err=ferror(f) || fflush(f) || fsync(fd);
    if (fclose(f)) err=1;
    if (err || rename(tmp,path)) { unlink(tmp);return -1; }
    return 0;
}


/* Management preflight uses exactly the same loader and lane validation. */
int tg_def_validate_file(const char *path,unsigned lanes,char *err,size_t len)
{
    struct tg_def_config cfg;
    if (tg_def_load(path,&cfg,err,len)) return -1;
    if (tg_def_validate_lanes(&cfg,lanes)) {
        if (err && len) snprintf(err,len,"invalid rate for configured RX lanes");
        return -1;
    }
    return 0;
}
