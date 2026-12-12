#include "security/policy.h"
int ta_policy_step(ta_policy_state *s, const ta_policy_config *c,
                   int valid, int suspicious, int overloaded)
{
    if (!s || !c || !c->step || !c->enter_windows || !c->exit_windows ||
        c->minimum > c->maximum || s->budget < c->minimum ||
        s->budget > c->maximum) return -1;
    if (!valid) { s->hot=0; s->healthy=0; return 0; }
    uint64_t next=s->budget;
    if (suspicious && overloaded) {
        s->healthy=0;
        if (s->hot < c->enter_windows) ++s->hot;
        if (s->hot >= c->enter_windows) {
            uint64_t room=s->budget-c->minimum;
            next=s->budget-(room<c->step?room:c->step);
            s->hot=0;
        }
    } else if (!suspicious && !overloaded) {
        s->hot=0;
        if (s->healthy < c->exit_windows) ++s->healthy;
        if (s->healthy >= c->exit_windows) {
            uint64_t room=c->maximum-s->budget;
            next=s->budget+(room<c->step?room:c->step);
            s->healthy=0;
        }
    } else { s->hot=0; s->healthy=0; }
    if (next != s->budget) {
        if (s->version == UINT64_MAX) return -1;
        s->budget=next; ++s->version; return 1;
    }
    return 0;
}
