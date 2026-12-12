#include "security/event.h"
#include <string.h>
#include <stdio.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"line %d failed\n",__LINE__); return 1; } } while(0)
int main(void)
{
    ta_event e={.sequence=1,.sensor_id=2,.policy_version=3,
        .detection={.detector_id=1,.reason=101,.service_id=42,.start_ns=1,.end_ns=2,.risk=TA_SUSPICIOUS},
        .action=TA_PROPOSE_LIMIT};
    char a[512],b[512];
    CHECK(ta_event_json(&e,a,sizeof a)>0);
    CHECK(strstr(a,"\"policy_version\":3")!=NULL);
    CHECK(ta_event_json(&e,b,sizeof b)>0 && !strcmp(a,b));
    CHECK(ta_event_json(&e,b,8)==-1 && b[0]==0);
    e.detection.risk=TA_NORMAL;
    CHECK(ta_event_json(&e,b,sizeof b)==-1);
    e.action=TA_OBSERVE;
    CHECK(ta_event_json(&e,b,sizeof b)>0);
    e.sequence=0;
    CHECK(ta_event_json(&e,b,sizeof b)==-1);
    return 0;
}
