#ifndef TG_RULE_TELEMETRY_H
#define TG_RULE_TELEMETRY_H
#include "security/defense.h"
#include <time.h>
/* Best-effort generation-tagged observations; no allocations or I/O on RX. */
void tg_rule_snapshot(struct tg_def_worker *, struct tg_def_interval *);
void tg_rule_merge(struct tg_def_interval *, const struct tg_def_interval *);
void tg_rule_publish(const char *, const struct tg_def_config *, uint64_t revision,
                     bool enforce, time_t end, const struct tg_def_interval *);
#endif
