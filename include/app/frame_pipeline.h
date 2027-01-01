#ifndef TG_FRAME_PIPELINE_H
#define TG_FRAME_PIPELINE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
/* Borrowed frame: valid only during the callback. Backends retain ownership.
 * Ingress/egress are backend-local logical port IDs. */
struct tg_frame_view {
    const uint8_t *data;
    size_t captured_len, wire_len;
    unsigned ingress;
};
enum tg_frame_action { TG_FRAME_PASS, TG_FRAME_DROP, TG_FRAME_OBSERVE };
typedef enum tg_frame_action (*tg_frame_inspect_fn)(void *, const struct tg_frame_view *);
typedef int (*tg_frame_send_fn)(void *, unsigned, const struct tg_frame_view *);
/* 0: ordinary forwarding; 1: consumed; -1: transmit failed. */
typedef int (*tg_frame_transform_fn)(void *,unsigned,const struct tg_frame_view *);
struct tg_frame_pipeline {
    bool inline_mode, enforce;
    unsigned ports[2];
    tg_frame_inspect_fn inspect;
    tg_frame_send_fn send;
    tg_frame_transform_fn transform;
    void *context;
    uint64_t received, rejected, forwarded, observed, would_drop, dropped, tx_errors, transformed;
};
/* Return 0 on handled frame, -1 on invalid input or transmit failure.
 * No implicit forwarding of truncated frames or unknown ingress ports. */
int tg_frame_process(struct tg_frame_pipeline *, const struct tg_frame_view *);
#endif
