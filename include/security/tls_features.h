#ifndef TA_TLS_FEATURES_H
#define TA_TLS_FEATURES_H
#include <stddef.h>
#include <stdint.h>
typedef struct {
    unsigned tls13_offered, hybrid_group_offered, hybrid_share_present, ech_present;
} ta_tls_features;
/* Complete ClientHello handshake message, including 4-byte handshake header.
 * No record or TCP reassembly. 0 = parsed, -1 = malformed/incomplete.
 * Features are advertisements, not proof of cryptographic capability. */
int ta_tls_client_features(const uint8_t *, size_t, ta_tls_features *);
#endif
