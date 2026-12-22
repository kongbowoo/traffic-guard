#ifndef TA_EVENT_H
#define TA_EVENT_H
#include "security/detection.h"
typedef enum { TA_OBSERVE, TA_PROPOSE_LIMIT } ta_action;
typedef struct {
    uint64_t sequence, sensor_id, policy_version;
    ta_detection detection;
    ta_action action;
} ta_event;
/* Caller owns sequence allocation and persistence. No payload is retained.
 * Output is deterministic JSON, not a signed or tamper-proof record. */
int ta_event_json(const ta_event *, char *, size_t);
#endif
