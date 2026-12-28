#ifndef TG_ATTACK_EVIDENCE_H
#define TG_ATTACK_EVIDENCE_H
#include "security/defense.h"

/* Disjoint packet features, not application or attacker identity proofs.
 * Wire order is stable (TG3/TG4). */
enum tg_attack_feature {
    TG_AF_TCP_SYN, TG_AF_TCP_SYN_ACK, TG_AF_TCP_ACK_ONLY, TG_AF_TCP_OTHER,
    TG_AF_TCP_MALFORMED, TG_AF_TCP_FRAG, TG_AF_DNS_QUERY, TG_AF_DNS_REPLY,
    TG_AF_DNS_SHORT, TG_AF_UDP_443, TG_AF_UDP_FRAG, TG_AF_UDP_OTHER,
    TG_AF_ICMP, TG_AF_OTHER, TG_AF_COUNT
};
#define TG_SRC_SETS 8
#define TG_SRC_WAYS 4
#define TG_SRC_TOP 10
struct tg_source_candidate {
    uint64_t score, hits, bytes, drops;
    uint32_t ip;
};
struct tg_attack_evidence {
    uint64_t hit_bytes;
    uint64_t features[TG_AF_COUNT], signals[TG_AF_COUNT], traffic[TG_AF_COUNT];
    struct tg_source_candidate sets[TG_SRC_SETS][TG_SRC_WAYS];
};
enum tg_attack_feature tg_attack_feature(const struct tg_def_packet *p);
/* Worker-owned fixed-size heavy-hitter candidates. Counts are lower bounds:
 * an evicted key's past traffic is NOT charged to its replacement. */
/* Count all classified object traffic, plus hit evidence if applicable. */
void tg_attack_observe(struct tg_attack_evidence *, const struct tg_def_packet *,
                       bool hit, bool diagnostic_hit, bool dropped, uint32_t seed);
void tg_attack_record(struct tg_attack_evidence *, const struct tg_def_packet *,
                      bool diagnostic_hit, bool dropped, uint32_t seed);
void tg_attack_merge(struct tg_attack_evidence *, const struct tg_attack_evidence *, uint32_t seed);
unsigned tg_attack_top(const struct tg_attack_evidence *, struct tg_source_candidate out[TG_SRC_TOP]);
#endif
