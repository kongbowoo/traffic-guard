#ifndef TG_TCP_WIRE_H
#define TG_TCP_WIRE_H
#include "security/tcp_session.h"
#define TG_TCP_CONTROL_BYTES 60u
/* Returns the immutable protected object or -1. For fragmented/malformed
 * TCP, conservatively matches protected addresses without relying on ports. */
int tg_tcp_proxy_target(const struct tg_def_config *,const struct tg_def_packet *);
/* Active proxy only: untagged IPv4, no IP options, checksums verified,
 * known handshake options, no post-handshake sequence-bearing options. */
bool tg_tcp_wire_prepare(struct tg_def_packet *, const uint8_t *,size_t);
size_t tg_tcp_wire_control(const struct tg_def_packet *,struct tg_tcp_wire_action,bool reverse,uint8_t *,size_t);
bool tg_tcp_wire_rewrite(const struct tg_def_packet *,struct tg_tcp_wire_action,uint8_t *,size_t);
/* SipHash-2-4, 128-bit secret, fixed-length tuple and monotonic epoch. */
uint32_t tg_tcp_cookie(const uint64_t key[2],const struct tg_def_packet *,uint32_t isn,uint64_t epoch);
#endif
