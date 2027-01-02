#ifndef TG_DEFENSE_H
#define TG_DEFENSE_H

#include "core/token_bucket.h"
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define TG_DEF_OBJECTS 32
#define TG_DEF_RULES 128
#define TG_DEF_NAME 32
#define TG_DEF_ACL_RULES 512
#define TG_DEF_ACL_PER_OBJECT 64
#define TG_DEF_PREFIX_BYTES 160
#define TG_DEF_SETS 1024
#define TG_DEF_WAYS 4
#define TG_TCP_MAX_FLOWS 32768u
#define TG_DEF_IDLE_NS UINT64_C(60000000000)

/* A packet may belong to several categories (e.g. IP, TCP, SYN).
 * Service-port classifications are hints, not application-layer validation. */
enum tg_def_selector {
    TG_DEF_IP, TG_DEF_TCP, TG_DEF_SYN, TG_DEF_SYN_ACK, TG_DEF_ACK,
    TG_DEF_FIN_RST, TG_DEF_TCP_MALFORMED, TG_DEF_TCP_FRAG,
    TG_DEF_UDP_ALL, TG_DEF_UDP, TG_DEF_UDP_FRAG, TG_DEF_ICMP, TG_DEF_OTHER,
    TG_DEF_DNS_QUERY, TG_DEF_DNS_REPLY, TG_DEF_DNS_SHORT,
    TG_DEF_HTTP_PORT, TG_DEF_TLS_PORT, TG_DEF_QUIC_PORT, TG_DEF_SIP_PORT,
    TG_DEF_UDP_MALFORMED, TG_DEF_ICMP_MALFORMED, TG_DEF_IP_FRAG, TG_DEF_DNS_MALFORMED,
    TG_DEF_TCP_SYN_PAYLOAD, TG_DEF_TCP_URGENT_POINTER, TG_DEF_HTTP_REQUEST, TG_DEF_HTTP_POST,
    TG_DEF_TLS_CLIENT_HELLO, TG_DEF_TLS_APP_DATA, TG_DEF_DNS_TCP_QUERY, TG_DEF_DNS_TCP_REPLY,
    TG_DEF_TCP_RST, TG_DEF_TCP_FIN, TG_DEF_TCP_PSH_ACK, TG_DEF_TCP_ACK_ONLY,
    TG_DEF_IP_FRAG_INVALID, TG_DEF_ICMP_ECHO_REQUEST, TG_DEF_ICMP_ECHO_REPLY,
    TG_DEF_UDP_NTP_SRC, TG_DEF_UDP_SSDP_SRC, TG_DEF_UDP_CLDAP_SRC,
    TG_DEF_UDP_MEMCACHED_SRC, TG_DEF_UDP_SNMP_SRC,
    TG_DEF_UDP_UNMATCHED_RESPONSE,
    TG_DEF_SELECTORS
};
enum tg_def_scope { TG_DEF_OBJECT, TG_DEF_DST, TG_DEF_SRC, TG_DEF_SCOPES };
enum tg_def_unit { TG_DEF_PPS, TG_DEF_KBPS };
enum tg_def_access { TG_DEF_ACCESS_NONE, TG_DEF_ACCESS_ALLOW, TG_DEF_ACCESS_DENY };

struct tg_def_acl {
    uint32_t network, mask;
    uint16_t object;
    uint8_t prefix;
    enum tg_def_access action;
};

struct tg_def_packet {
    uint32_t src, dst; /* host order */
    uint32_t ip_bytes;
    uint64_t categories;
    bool ports_valid; /* complete validated TCP/UDP header; never fragment guesses */
    uint8_t transport; /* IPv4 protocol number */
    bool tcp_valid; /* complete, unfragmented and structurally valid TCP header */
    uint8_t tcp_flags;
    uint16_t src_port, dst_port, tcp_payload, tcp_window, dns_id;
    uint8_t l2_len, ip_header_len, tcp_header_len;
    bool proxy_wire_ok;
    uint8_t ethernet[14]; /* active proxy currently untagged only */
    uint32_t proxy_route;
    uint32_t tcp_seq, tcp_ack;
};
struct tg_def_rule {
    uint16_t object;
    enum tg_def_selector selector;
    enum tg_def_scope scope;
    enum tg_def_unit unit;
    uint64_t rate; /* pps or decimal kbps */
};
struct tg_tcp_policy {
    bool enabled, strict, proxy, session_check;
    uint32_t syn_seconds, idle_seconds, close_seconds, slow_seconds, retransmit_pps;
    uint64_t new_rate[TG_DEF_SCOPES];
    uint32_t concurrent[TG_DEF_SCOPES], half_open[TG_DEF_SCOPES];
};
struct tg_def_object {
    char name[TG_DEF_NAME];
    uint32_t network, mask;
    unsigned prefix, count;
    uint8_t transport; /* 0=any, 6=TCP, 17=UDP */
    uint16_t port_first, port_last, priority;
    uint16_t rules[TG_DEF_RULES];
    struct tg_tcp_policy tcp;
    bool udp_correlation; /* enabled by an explicit unmatched-response rate rule */
    uint64_t discard_mask; /* opt-in, stateless category rejection */
    unsigned acl_count;
    uint16_t acl[TG_DEF_ACL_PER_OBJECT];
};
struct tg_def_config {
    unsigned objects, rules, acl_rules, proxy_objects;
    struct tg_def_object object[TG_DEF_OBJECTS];
    struct tg_def_rule rule[TG_DEF_RULES];
    struct tg_def_acl acl[TG_DEF_ACL_RULES];
};
struct tg_def_rule_stats {
    uint64_t matched, exceeded, state_miss;
};
/* Per-generation interval counters, written only by the owning RX lane. */
enum tg_tcp_quota_kind { TG_QUOTA_NEW, TG_QUOTA_CONCURRENT, TG_QUOTA_HALF_OPEN, TG_QUOTA_KINDS };
enum tg_tcp_advanced_kind { TG_TCP_ADV_PROXY, TG_TCP_ADV_SLOW, TG_TCP_ADV_RETRANS, TG_TCP_ADV_SESSION, TG_TCP_ADV_KINDS };
struct tg_def_interval {
    struct tg_def_rule_stats rate[TG_DEF_RULES];
    uint64_t discard[TG_DEF_OBJECTS][TG_DEF_SELECTORS];
    struct tg_def_rule_stats tcp[TG_DEF_OBJECTS][TG_QUOTA_KINDS][TG_DEF_SCOPES];
    struct tg_def_rule_stats advanced[TG_DEF_OBJECTS][TG_TCP_ADV_KINDS];
};
struct tg_def_entry {
    uint32_t ip;
    uint16_t rule;
    bool used;
    uint64_t seen_ns;
    struct token_bucket bucket;
};
struct tg_udp_table;
struct tg_def_worker {
    struct token_bucket object_buckets[TG_DEF_RULES];
    uint64_t lane_rate[TG_DEF_RULES];
    struct tg_def_rule_stats stats[TG_DEF_RULES];
    struct tg_def_interval interval;
    uint64_t acl_matches[TG_DEF_ACL_RULES];
    uint64_t discard_matches[TG_DEF_OBJECTS][TG_DEF_SELECTORS];
    struct tg_def_entry entries[TG_DEF_SETS][TG_DEF_WAYS];
    const struct tg_def_config *config;
    struct tg_udp_table *udp; /* externally owned, shared across all RX lanes */
    uint32_t seed;
};

/* Parse complete IPv4 datagram length from frame_len; only the first
 * min(frame_len,TG_DEF_PREFIX_BYTES) bytes need to be accessible.
 * False = unclassified (including unsupported EtherTypes and truncated IP).
 * L4 fragments are classified separately and never interpreted as DNS/TCP. */
bool tg_def_classify(const uint8_t *data, size_t prefix_len, size_t frame_len,
                     struct tg_def_packet *out);
/* Strict config loader. Error includes line number if applicable. */
int tg_def_load(const char *path, struct tg_def_config *cfg, char *err, size_t errlen);
int tg_def_validate_file(const char *, unsigned, char *, size_t);
/* A live file has a mandatory generation/end pair of matching nonzero IDs.
 * Compatibility keeps object indices/CIDRs and TCP state immutable. */
int tg_def_load_generation(const char *, struct tg_def_config *, uint64_t *, char *, size_t);
int tg_def_save_generation(const char *, const struct tg_def_config *, uint64_t);
int tg_def_write_status(const char *, uint64_t active, uint64_t requested, unsigned lanes, const char *state);
bool tg_def_hot_compatible(const struct tg_def_config *, const struct tg_def_config *);
int tg_def_validate_lanes(const struct tg_def_config *, unsigned lanes);
/* Called by the owning worker at a burst boundary, after validation. */
void tg_def_worker_apply(struct tg_def_worker *, const struct tg_def_config *,
                         unsigned lane, unsigned lanes, uint64_t now_ns);
/* Split every configured rate across all RX lanes, conserving its budget.
 * Reject unsupported rates before admitting any traffic. */
int tg_def_worker_init(struct tg_def_worker *w, const struct tg_def_config *cfg,
                       unsigned lane, unsigned lanes, uint32_t seed, uint64_t now_ns);
/* Evaluate source access, opt-in protocol discard, then matching rate rules. A deny stops
 * evaluation; an allow never bypasses rate or TCP checks. Return true on deny
 * or if at least one matching rate rule exceeds its budget.
 * State-table saturation is fail-open for the affected rule and separately
 * counted; object-level rules remain active. A frame is charged once per rule. */
bool tg_def_evaluate(struct tg_def_worker *w, const struct tg_def_packet *p,
                     uint64_t now_ns, bool *state_miss, enum tg_def_access *access);
/* Split evaluation allows a timed source deny before protocol and rate checks. */
enum tg_def_access tg_def_access_check(struct tg_def_worker *, const struct tg_def_packet *, int object);
bool tg_def_discard_check(struct tg_def_worker *, const struct tg_def_packet *, int object);
bool tg_def_rate_check(struct tg_def_worker *, const struct tg_def_packet *, int object,
                       uint64_t now_ns, bool *state_miss);
/* Match protected endpoint: longest IP prefix, then service-specific before
 * address-wide, then highest priority. Equal-priority service overlaps rejected. */
int tg_def_match_endpoint(const struct tg_def_config *, const struct tg_def_packet *, bool source);
/* Legacy IP-only lookup (address-wide objects only). */

int tg_def_match_object(const struct tg_def_config *cfg, uint32_t ip);
const char *tg_def_selector_name(enum tg_def_selector selector);

#endif
