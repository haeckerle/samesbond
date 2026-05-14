#define _GNU_SOURCE
#include "proto.h"

#include <arpa/inet.h>

int sb_hdr_pack(uint8_t *buf, size_t buf_len, const sb_hdr_t *hdr,
                const void *payload, size_t payload_len) {
    if (buf_len < SB_HDR_SIZE + payload_len) return -1;

    uint16_t magic = htons(hdr->magic);
    memcpy(buf + 0, &magic, 2);
    buf[2] = hdr->version;
    buf[3] = hdr->flags;
    uint32_t seq = htonl(hdr->seq);
    memcpy(buf + 4, &seq, 4);
    uint16_t len = htons((uint16_t)payload_len);
    memcpy(buf + 8, &len, 2);

    if (payload_len > 0 && payload != NULL) {
        memcpy(buf + SB_HDR_SIZE, payload, payload_len);
    }
    return (int)(SB_HDR_SIZE + payload_len);
}

int sb_hdr_unpack_header_only(const uint8_t *buf, size_t buf_len, sb_hdr_t *hdr) {
    if (buf_len < SB_HDR_SIZE) return -1;

    uint16_t magic;
    memcpy(&magic, buf + 0, 2);
    hdr->magic = ntohs(magic);
    if (hdr->magic != SB_MAGIC) return -1;

    hdr->version = buf[2];
    if (hdr->version != SB_VERSION) return -1;
    hdr->flags = buf[3];

    uint32_t seq;
    memcpy(&seq, buf + 4, 4);
    hdr->seq = ntohl(seq);

    uint16_t len;
    memcpy(&len, buf + 8, 2);
    hdr->len = ntohs(len);
    return 0;
}

int sb_hdr_unpack(const uint8_t *buf, size_t buf_len, sb_hdr_t *hdr,
                  const uint8_t **payload_out, size_t *payload_len_out) {
    if (sb_hdr_unpack_header_only(buf, buf_len, hdr) < 0) return -1;

    if ((size_t)hdr->len > buf_len - SB_HDR_SIZE) return -1;

    if (payload_out) *payload_out = buf + SB_HDR_SIZE;
    if (payload_len_out) *payload_len_out = hdr->len;
    return 0;
}
