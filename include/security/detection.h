#ifndef TA_DETECTION_H
#define TA_DETECTION_H
#include <stddef.h>
#include <stdint.h>

#define TA_DETECTOR_CAPACITY 16
/* Caller supplies completed, non-overlapping windows for one service.
 * Counters are normalized by the caller; no packet ownership is transferred. */
typedef struct {
    uint64_t service_id, start_ns, end_ns;
    uint64_t packets, initial_syn, udp_packets;
    uint64_t bytes, tcp_packets;
} ta_window;
typedef enum { TA_NORMAL, TA_SUSPICIOUS } ta_risk;
typedef struct {
    uint32_t detector_id, reason;
    uint64_t service_id, start_ns, end_ns;
    ta_risk risk;
} ta_detection;
typedef int (*ta_evaluate)(const ta_window *, const void *, ta_detection *);
typedef struct {
    uint32_t id;
    ta_evaluate evaluate;
    const void *config;
} ta_detector;
typedef struct {
    ta_detector modules[TA_DETECTOR_CAPACITY];
    size_t count;
} ta_engine;
/* Zero initialize before registration. Config lifetime is caller-owned.
 * Single-owner engine; no concurrent registration/evaluation. */
int ta_register(ta_engine *, ta_detector);
/* Returns 0 on success, -1 on invalid input, -2 on callback failure.
 * On failure written is zero; output buffer contents are unspecified. */
int ta_evaluate_window(const ta_engine *, const ta_window *,
                       ta_detection *, size_t capacity, size_t *written);
#endif
