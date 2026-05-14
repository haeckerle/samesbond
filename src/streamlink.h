#ifndef SAMESBOND_STREAMLINK_H
#define SAMESBOND_STREAMLINK_H

#include <pthread.h>

#include "common.h"
#include "proto.h"

typedef struct {
    int             fd_in;
    int             fd_out;
    pthread_mutex_t write_mu;
} sb_stream_t;

void sb_stream_init(sb_stream_t *s, int fd_in, int fd_out);
void sb_stream_destroy(sb_stream_t *s);

int sb_read_full(int fd, void *buf, size_t n);
int sb_write_full(int fd, const void *buf, size_t n);

int sb_stream_read_frame(sb_stream_t *s, sb_hdr_t *hdr,
                         uint8_t *payload, size_t payload_cap,
                         size_t *payload_len_out);

int sb_stream_write_frame(sb_stream_t *s, const sb_hdr_t *hdr,
                          const void *payload, size_t payload_len);

#endif
