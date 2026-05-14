#ifndef SAMESBOND_PROTO_H
#define SAMESBOND_PROTO_H

#include "common.h"

/* Stream-level frame header (10 bytes). `seq` is the *per-link* monotonic
 * sequence number of this frame on the link it was sent on; SSH-over-TCP
 * preserves order on a single link, so this is just a sanity counter at
 * the receive side. Cross-link ordering for a logical conn is provided
 * by the per-conn mux_seq inside the mux header (see below). */
typedef struct {
    uint16_t magic;
    uint8_t  version;
    uint8_t  flags;     /* per-frame-type flags; e.g. SB_CLOSE_FLAG_* for CLOSE */
    uint32_t seq;       /* per-link tx seq (informational/diagnostic) */
    uint16_t len;
} sb_hdr_t;

int sb_hdr_pack(uint8_t *buf, size_t buf_len, const sb_hdr_t *hdr,
                const void *payload, size_t payload_len);

int sb_hdr_unpack(const uint8_t *buf, size_t buf_len, sb_hdr_t *hdr,
                  const uint8_t **payload_out, size_t *payload_len_out);

int sb_hdr_unpack_header_only(const uint8_t *buf, size_t buf_len, sb_hdr_t *hdr);

static inline int32_t sb_seq_diff(uint32_t a, uint32_t b) {
    return (int32_t)(a - b);
}

#endif
