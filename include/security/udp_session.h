#ifndef TG_UDP_SESSION_H
#define TG_UDP_SESSION_H
#include "security/defense.h"
#ifdef __cplusplus
extern "C" {
#endif
#define TG_UDP_CORRELATION_NS UINT64_C(15000000000)
#define TG_UDP_CORRELATION_CAPACITY 4096u
/* Strictly a bounded association hint; no payload authentication.
 * Only IPv4, complete unfragmented UDP and selected unicast services. */
enum tg_udp_association { TG_UDP_NOT_CANDIDATE, TG_UDP_MATCHED, TG_UDP_UNMATCHED, TG_UDP_UNKNOWN };
bool tg_udp_needed(const struct tg_def_config *);
size_t tg_udp_table_size(void);
int tg_udp_init(struct tg_udp_table *, uint32_t seed, uint64_t now_ns);
/* Called ONLY after the request was admitted, or in observe mode. False
 * means a candidate could not be remembered (capacity/lock contention). */
bool tg_udp_record(struct tg_udp_table *, const struct tg_def_packet *, unsigned object, uint64_t now_ns);
enum tg_udp_association tg_udp_response(struct tg_udp_table *, const struct tg_def_packet *,
                                      unsigned object, uint64_t now_ns);
#ifdef __cplusplus
}
#endif
#endif
