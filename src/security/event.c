#include "security/event.h"
#include <inttypes.h>
#include <stdio.h>
int ta_event_json(const ta_event *e, char *out, size_t cap)
{
    if (!out || !cap) return -1;
    out[0]=0;
    if (!e || !e->sequence || !e->sensor_id || !e->policy_version ||
        !e->detection.detector_id || e->detection.end_ns<=e->detection.start_ns ||
        (e->detection.risk!=TA_NORMAL && e->detection.risk!=TA_SUSPICIOUS) ||
        (e->action!=TA_OBSERVE && e->action!=TA_PROPOSE_LIMIT) ||
        (e->action==TA_PROPOSE_LIMIT && e->detection.risk!=TA_SUSPICIOUS)) return -1;
    int n=snprintf(out,cap,
        "{\"schema\":1,\"sequence\":%" PRIu64 ",\"sensor\":%" PRIu64
        ",\"policy_version\":%" PRIu64 ",\"service\":%" PRIu64
        ",\"start_ns\":%" PRIu64 ",\"end_ns\":%" PRIu64
        ",\"detector\":%" PRIu32 ",\"reason\":%" PRIu32
        ",\"risk\":%u,\"proposed_action\":%u}",
        e->sequence,e->sensor_id,e->policy_version,e->detection.service_id,
        e->detection.start_ns,e->detection.end_ns,e->detection.detector_id,
        e->detection.reason,(unsigned)e->detection.risk,(unsigned)e->action);
    if(n<0 || (size_t)n>=cap) { out[0]=0; return -1; }
    return n;
}
