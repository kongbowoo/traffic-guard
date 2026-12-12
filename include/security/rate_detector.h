#ifndef TA_RATE_DETECTOR_H
#define TA_RATE_DETECTOR_H
#include "security/detection.h"
typedef struct {
    double min_pps;
    double min_fraction;
    uint64_t min_samples;
} ta_rate_config;
enum { TA_REASON_SYN_RATE=101, TA_REASON_UDP_RATE=102 };
int ta_syn_evaluate(const ta_window *, const void *, ta_detection *);
int ta_udp_evaluate(const ta_window *, const void *, ta_detection *);
#endif
