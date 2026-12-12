#ifndef TA_POLICY_H
#define TA_POLICY_H
#include <stdint.h>
typedef struct {
    uint64_t minimum, maximum, step;
    unsigned enter_windows, exit_windows;
} ta_policy_config;
typedef struct {
    uint64_t budget, version;
    unsigned hot, healthy;
} ta_policy_state;
/* One call per completed window. Missing metrics freeze budget and reset streaks.
 * Output is a simulated proposal, not an applied data-plane rule. */
int ta_policy_step(ta_policy_state *, const ta_policy_config *,
                   int metrics_valid, int suspicious, int overloaded);
#endif
