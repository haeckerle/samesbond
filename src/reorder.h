#ifndef SAMESBOND_REORDER_H
#define SAMESBOND_REORDER_H

#include <pthread.h>

#include "common.h"

typedef struct {
    uint8_t *frame;
    size_t   len;
    bool     filled;
} sb_slot_t;

/*
 * sb_reorder_t is a small in-order ring used per-conn-per-direction to
 * reassemble a single logical stream's frames whose order on the wire
 * may have been jumbled because the sender striped them across N SSH
 * links. SSH-over-TCP is reliable, so frames cannot be lost - only
 * delayed by being on a slower link. The ring therefore never skips:
 * `pop_ready` blocks until the head is filled, and `insert` blocks if
 * the ring is full (propagating backpressure to the slow link's rx
 * thread, then to its TCP stream, then to the sender).
 */
typedef struct {
    sb_slot_t      *ring;
    size_t          win_size;
    uint32_t        base_seq;
    pthread_mutex_t mu;
    pthread_cond_t  cv_filled;     /* head may be filled / stop signaled */
    pthread_cond_t  cv_drained;    /* a slot drained / stop signaled */
    bool            stopped;
    uint64_t        pkts_delivered;
    uint64_t        pkts_dropped;   /* arrived with seq < base_seq (duplicates) */
    uint64_t        bytes_buffered;
} sb_reorder_t;

int  sb_reorder_init(sb_reorder_t *r, size_t win_size, uint32_t initial_seq);
void sb_reorder_destroy(sb_reorder_t *r);

/* Insert a frame at seq into the ring. Takes a copy of payload. Blocks
 * if the ring is full (which provides backpressure to the slow link's
 * rx thread). Returns 0 on success, -1 if the ring was stopped or the
 * seq has already been delivered. */
int  sb_reorder_insert(sb_reorder_t *r, uint32_t seq,
                       const uint8_t *payload, size_t payload_len);

/* Pop the next deliverable frame (the head). Blocks until the head is
 * filled or sb_reorder_stop() is called. Ownership of *frame_out is
 * transferred to the caller; the caller must free() it. Returns 0 on
 * success, -1 on stop. */
int  sb_reorder_pop_ready(sb_reorder_t *r,
                          uint8_t **frame_out, size_t *len_out);

/* Signal stop. After this, in-progress insert and pop calls return -1
 * and future calls return -1 immediately. */
void sb_reorder_stop(sb_reorder_t *r);

#endif
