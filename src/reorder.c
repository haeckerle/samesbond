#define _GNU_SOURCE
#include "reorder.h"

#include <errno.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

#include "proto.h"

uint64_t sb_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int sb_reorder_init(sb_reorder_t *r, size_t win_size, uint32_t initial_seq) {
    memset(r, 0, sizeof(*r));
    if (win_size == 0) return -1;
    r->win_size = win_size;
    r->base_seq = initial_seq;

    r->ring = (sb_slot_t *)calloc(win_size, sizeof(sb_slot_t));
    if (!r->ring) {
        sb_err("calloc reorder ring: out of memory");
        return -1;
    }
    pthread_mutex_init(&r->mu, NULL);

    pthread_condattr_t cattr;
    pthread_condattr_init(&cattr);
    pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
    pthread_cond_init(&r->cv_filled, &cattr);
    pthread_cond_init(&r->cv_drained, &cattr);
    pthread_condattr_destroy(&cattr);
    return 0;
}

static void clear_slot(sb_slot_t *s) {
    if (s->frame) {
        free(s->frame);
        s->frame = NULL;
    }
    s->len = 0;
    s->filled = false;
}

void sb_reorder_destroy(sb_reorder_t *r) {
    if (r->ring) {
        for (size_t i = 0; i < r->win_size; i++) clear_slot(&r->ring[i]);
        free(r->ring);
        r->ring = NULL;
    }
    pthread_mutex_destroy(&r->mu);
    pthread_cond_destroy(&r->cv_filled);
    pthread_cond_destroy(&r->cv_drained);
}

void sb_reorder_stop(sb_reorder_t *r) {
    pthread_mutex_lock(&r->mu);
    r->stopped = true;
    pthread_cond_broadcast(&r->cv_filled);
    pthread_cond_broadcast(&r->cv_drained);
    pthread_mutex_unlock(&r->mu);
}

int sb_reorder_insert(sb_reorder_t *r, uint32_t seq,
                      const uint8_t *payload, size_t payload_len) {
    pthread_mutex_lock(&r->mu);

    while (!r->stopped) {
        int32_t diff = sb_seq_diff(seq, r->base_seq);
        if (diff < 0) {
            /* Duplicate / already delivered. SSH is reliable so this should
             * not happen on a healthy link; treat as "ok, discard". */
            r->pkts_dropped++;
            pthread_mutex_unlock(&r->mu);
            return -1;
        }
        if ((size_t)diff >= r->win_size) {
            /* Ring is full ahead of base_seq. Wait for the consumer to
             * drain at least one head slot. This is the backpressure
             * point that throttles a fast link when another link's
             * frame at base_seq hasn't arrived yet. */
            pthread_cond_wait(&r->cv_drained, &r->mu);
            continue;
        }

        size_t idx = (r->base_seq + (uint32_t)diff) % r->win_size;
        sb_slot_t *slot = &r->ring[idx];
        if (slot->filled) {
            /* Duplicate at a slot we already have - shouldn't happen with
             * a reliable underlay, but ignore safely. */
            r->pkts_dropped++;
            pthread_mutex_unlock(&r->mu);
            return -1;
        }

        slot->frame = (uint8_t *)malloc(payload_len);
        if (!slot->frame) {
            pthread_mutex_unlock(&r->mu);
            return -1;
        }
        if (payload_len > 0) memcpy(slot->frame, payload, payload_len);
        slot->len = payload_len;
        slot->filled = true;
        r->bytes_buffered += payload_len;

        if ((size_t)diff == 0) {
            /* Head is now filled; wake any pop_ready waiter. */
            pthread_cond_signal(&r->cv_filled);
        }
        pthread_mutex_unlock(&r->mu);
        return 0;
    }

    pthread_mutex_unlock(&r->mu);
    return -1;
}

int sb_reorder_pop_ready(sb_reorder_t *r,
                         uint8_t **frame_out, size_t *len_out) {
    pthread_mutex_lock(&r->mu);
    for (;;) {
        if (r->stopped) {
            pthread_mutex_unlock(&r->mu);
            return -1;
        }
        size_t idx = r->base_seq % r->win_size;
        sb_slot_t *slot = &r->ring[idx];
        if (slot->filled) {
            *frame_out = slot->frame;
            *len_out   = slot->len;
            slot->frame = NULL;
            r->bytes_buffered -= slot->len;
            clear_slot(slot);
            r->base_seq++;
            r->pkts_delivered++;
            /* Free up the just-drained slot for any insert waiter. */
            pthread_cond_broadcast(&r->cv_drained);
            pthread_mutex_unlock(&r->mu);
            return 0;
        }
        pthread_cond_wait(&r->cv_filled, &r->mu);
    }
}
