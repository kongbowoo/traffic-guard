#ifndef TA_DNS_WINDOW_H
#define TA_DNS_WINDOW_H
#include <stdint.h>
#include <stddef.h>
/* One accumulator per protected DNS zone/window. Caller supplies canonical
 * relative labels after bounded DNS parsing and zone matching. */
#define TA_DNS_SLOTS 256
typedef struct { uint64_t hash[TA_DNS_SLOTS]; unsigned char used[TA_DNS_SLOTS]; uint64_t queries; unsigned distinct; int saturated; } ta_dns_window;
int ta_dns_add(ta_dns_window *, const unsigned char *, size_t);
/* Returns 1 suspicious, 0 below threshold, -1 invalid/insufficient capacity. */
int ta_dns_risk(const ta_dns_window *, uint64_t min_queries, double min_unique);
#endif
