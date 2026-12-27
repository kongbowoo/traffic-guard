#ifndef TG_BLOCKLIST_H
#define TG_BLOCKLIST_H
#include "security/defense.h"

#define TG_BLOCK_MAX 512
#define TG_BLOCK_PER_OBJECT 64
#define TG_BLOCK_TTL_MAX 86400
struct tg_block_entry {
    uint32_t source;
    uint64_t until_ns;
};
struct tg_blocklist {
    uint64_t revision;
    unsigned count[TG_DEF_OBJECTS];
    struct tg_block_entry entry[TG_DEF_OBJECTS][TG_BLOCK_PER_OBJECT];
};
/* Parse into an unpublished candidate. Unknown object IDs/CIDRs are ignored
 * (management catalog can be ahead of the startup dataplane configuration).
 * Entries bind to BOTH the stable object ID and its current protected CIDR. */
int tg_block_load(const char *path, const struct tg_def_config *cfg,
                  uint64_t now_epoch, uint64_t now_ns, struct tg_blocklist *out);
bool tg_block_contains(const struct tg_blocklist *list, int object,
                       uint32_t source, uint64_t now_ns);
#endif
