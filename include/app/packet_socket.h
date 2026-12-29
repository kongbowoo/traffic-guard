#ifndef TG_PACKET_SOCKET_H
#define TG_PACKET_SOCKET_H
#include "app/frame_pipeline.h"
/* Linux backend. Caller owns descriptors and receive buffer.
 * Open only explicitly selected interfaces in an isolated test namespace.
 * No persistent interface flags, routes or bridge configuration are modified. */
struct tg_packet_socket { int fd; unsigned ifindex; };
int tg_packet_socket_open(struct tg_packet_socket *, const char *);
/* Socket-scoped promiscuous membership is released on close. */
int tg_packet_socket_promisc(struct tg_packet_socket *);
void tg_packet_socket_close(struct tg_packet_socket *);
/* 1: frame, 0: no incoming frame, -1: error. Truncation is represented
 * by captured_len < wire_len. Outgoing frames are ignored. */
int tg_packet_socket_receive(struct tg_packet_socket *, uint8_t *, size_t,
                             struct tg_frame_view *);
/* Synchronous send; caller retains buffer ownership. Reject truncated frames. */
int tg_packet_socket_send(struct tg_packet_socket *, const struct tg_frame_view *);
#endif
