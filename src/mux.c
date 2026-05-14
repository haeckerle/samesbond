#define _GNU_SOURCE
#include "mux.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "common.h"
#include "proto.h"
#include "reorder.h"
#include "streamlink.h"

#define SB_MUX_BUCKETS 64

/* SOCKS5 reply codes used in CONNECT_FAIL and in the SOCKS5 reply we write
 * onto cfd. Kept here so we don't depend on socks.c's internal defines. */
#define SB_REP_OK              0x00
#define SB_REP_GENERAL         0x01
#define SB_REP_NETUNREACH      0x03
#define SB_REP_HOSTUNREACH     0x04
#define SB_REP_CONNREFUSED     0x05
#define SB_REP_TTL             0x06
#define SB_REP_ATYPNOTSUP      0x08

typedef enum {
    SB_CONN_PENDING = 0,
    SB_CONN_OPEN    = 1,
    SB_CONN_DEAD    = 2,
} sb_conn_state_t;

typedef struct sb_conn sb_conn_t;

struct sb_conn {
    uint32_t            conn_id;
    int                 fd;
    sb_mux_t           *mux;
    sb_conn_state_t     state;

    /* CONNECT bookkeeping (client side waits on this; server side ignores). */
    bool                open_replied;
    uint8_t             open_rep;

    /* TX (frames I send to peer). mux_seq is bumped for each DATA or CLOSE
     * frame I emit on this conn; CONNECT, CONNECT_OK, CONNECT_FAIL and PING
     * are out-of-band and not counted in mux_seq. */
    uint32_t            tx_mux_seq;

    /* RX (peer's frames addressed to this conn). The peer's mux_seq starts
     * at 0 for the first DATA on the conn. CLOSE arrives last. */
    sb_reorder_t        rx_window;
    bool                rx_window_inited;

    /* Half-close bookkeeping. `peer_write_done` is set when we receive
     * SB_MUX_CLOSE with SB_CLOSE_FLAG_WR (or RDWR) from the peer's writer
     * end. `my_write_done` is set when our pump has finished reading from
     * the local fd and emitted CLOSE(WR). When both are true (and we are
     * not abruptly torn), the conn is finished and is unregistered. */
    bool                peer_write_done;
    bool                my_write_done;
    bool                fully_torn;     /* peer sent CLOSE(RDWR) or transport died */

    int                 refcount;   /* protected by mux->table_mu */

    pthread_mutex_t     mu;
    pthread_cond_t      cv;

    /* Per-conn writer thread: pops from rx_window and writes to fd. */
    pthread_t           writer_tid;
    bool                writer_started;

    struct sb_conn     *next;  /* hash bucket chain */
};

/* ------------------------------------------------------------------------- */
/* Per-link TX queue                                                         */
/* ------------------------------------------------------------------------- */

typedef struct sb_tx_item {
    struct sb_tx_item *next;
    size_t             len;   /* full packed frame length (hdr + mux_hdr + body) */
    uint8_t            data[];
} sb_tx_item_t;

typedef struct sb_link_tx {
    pthread_mutex_t   mu;
    pthread_cond_t    cv_has_item;
    pthread_cond_t    cv_has_space;

    sb_tx_item_t     *head;
    sb_tx_item_t     *tail;
    size_t            bytes_pending;     /* sum of item->len in queue */

    atomic_uint_least64_t bytes_tx_total;
    atomic_uint_least64_t bytes_rx_total;
    atomic_uint_least64_t last_tx_ns;
    atomic_uint_least64_t last_rx_ns;
    atomic_uint_least32_t link_tx_seq;   /* per-link tx seq for diagnostics */

    pthread_t         tid;
    bool              started;
    bool              fatal;
} sb_link_tx_t;

struct sb_mux {
    sb_mux_role_t      role;
    sb_stream_t      **streams;
    int                n_links;

    size_t             conn_win;
    size_t             link_tx_max_bytes;

    sb_link_tx_t       tx[SB_MAX_LINKS];

    atomic_uint        next_conn_id;

    pthread_mutex_t    table_mu;
    sb_conn_t         *buckets[SB_MUX_BUCKETS];

    pthread_t          rx_tids[SB_MAX_LINKS];
    bool               rx_started[SB_MAX_LINKS];

    pthread_t          hb_tid;
    bool               hb_started;

    pthread_t          stats_tid;
    bool               stats_started;

    /* Shared "stop" condvar: any sleep-loop thread (heartbeat, stats) can
     * wait on this with a timeout to wake up immediately when stopping
     * is set instead of having to sit out the full sleep tick. */
    pthread_mutex_t    stop_mu;
    pthread_cond_t     stop_cv;

    /* Count of detached worker threads (per-conn pumps + per-conn writers)
     * that still hold references to mux fields. sb_mux_stop waits for
     * this to reach 0 before returning, so that sb_mux_destroy can
     * safely tear down mux->table_mu without racing a pending
     * mux_conn_release() in a still-exiting detached thread. */
    pthread_mutex_t    detached_mu;
    pthread_cond_t     detached_cv;
    int                detached_n;

    /* Aggregate counters (for stats output). */
    atomic_uint_least64_t bytes_tx_total;
    atomic_uint_least64_t bytes_rx_total;
    atomic_uint_least64_t conns_opened;
    atomic_uint_least64_t conns_closed_half;
    atomic_uint_least64_t conns_closed_full;

    atomic_int         stopping;
};

/* ------------------------------------------------------------------------- */
/* Time helper                                                               */
/* ------------------------------------------------------------------------- */

static void ts_from_ns(struct timespec *ts, uint64_t ns) {
    ts->tv_sec  = (time_t)(ns / 1000000000ULL);
    ts->tv_nsec = (long)(ns % 1000000000ULL);
}

/* Forward decl: defined below; declared up here so heartbeat / stats
 * threads (which are defined before sb_mux_destroy) can call it. */
struct sb_mux;
static bool mux_stop_wait(struct sb_mux *mux, uint64_t ns);

/* Track detached worker threads so sb_mux_stop can wait for them to
 * finish before returning and letting sb_mux_destroy run. */
static void detached_inc(struct sb_mux *mux);
static void detached_dec(struct sb_mux *mux);

/* ------------------------------------------------------------------------- */
/* Conn table + refcounting                                                  */
/* ------------------------------------------------------------------------- */

static size_t bucket_for(uint32_t conn_id) {
    return (size_t)(conn_id % SB_MUX_BUCKETS);
}

static sb_conn_t *table_lookup_locked(sb_mux_t *mux, uint32_t conn_id) {
    for (sb_conn_t *c = mux->buckets[bucket_for(conn_id)]; c; c = c->next) {
        if (c->conn_id == conn_id) return c;
    }
    return NULL;
}

static void table_insert_locked(sb_mux_t *mux, sb_conn_t *conn) {
    size_t b = bucket_for(conn->conn_id);
    conn->next = mux->buckets[b];
    mux->buckets[b] = conn;
}

static void table_remove_locked(sb_mux_t *mux, sb_conn_t *conn) {
    size_t b = bucket_for(conn->conn_id);
    sb_conn_t **pp = &mux->buckets[b];
    while (*pp) {
        if (*pp == conn) { *pp = conn->next; conn->next = NULL; return; }
        pp = &(*pp)->next;
    }
}

static sb_conn_t *mux_conn_new(sb_mux_t *mux, uint32_t conn_id) {
    sb_conn_t *c = (sb_conn_t *)calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->conn_id = conn_id;
    c->fd = -1;
    c->state = SB_CONN_PENDING;
    c->mux = mux;
    c->refcount = 1;  /* table's reference */
    pthread_mutex_init(&c->mu, NULL);

    pthread_condattr_t cattr;
    pthread_condattr_init(&cattr);
    pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
    pthread_cond_init(&c->cv, &cattr);
    pthread_condattr_destroy(&cattr);

    if (sb_reorder_init(&c->rx_window, mux->conn_win, 0) < 0) {
        pthread_mutex_destroy(&c->mu);
        pthread_cond_destroy(&c->cv);
        free(c);
        return NULL;
    }
    c->rx_window_inited = true;
    return c;
}

static void mux_conn_free(sb_conn_t *c) {
    if (c->fd >= 0) close(c->fd);
    if (c->rx_window_inited) sb_reorder_destroy(&c->rx_window);
    pthread_mutex_destroy(&c->mu);
    pthread_cond_destroy(&c->cv);
    free(c);
}

static sb_conn_t *mux_conn_acquire(sb_mux_t *mux, uint32_t conn_id) {
    pthread_mutex_lock(&mux->table_mu);
    sb_conn_t *c = table_lookup_locked(mux, conn_id);
    if (c) c->refcount++;
    pthread_mutex_unlock(&mux->table_mu);
    return c;
}

static void mux_conn_release(sb_mux_t *mux, sb_conn_t *conn) {
    pthread_mutex_lock(&mux->table_mu);
    bool destroy = (--conn->refcount == 0);
    pthread_mutex_unlock(&mux->table_mu);
    if (destroy) mux_conn_free(conn);
}

/* Remove from the table; releases the table's owning reference. Safe to
 * call multiple times: the second call is a no-op. */
static void mux_conn_unregister(sb_mux_t *mux, sb_conn_t *conn) {
    pthread_mutex_lock(&mux->table_mu);
    sb_conn_t *cur = table_lookup_locked(mux, conn->conn_id);
    if (cur != conn) {
        pthread_mutex_unlock(&mux->table_mu);
        return;
    }
    table_remove_locked(mux, conn);
    bool destroy = (--conn->refcount == 0);
    pthread_mutex_unlock(&mux->table_mu);
    /* Wake any threads that are still waiting on this conn (writer, pump,
     * CONNECT-waiter). */
    pthread_mutex_lock(&conn->mu);
    pthread_cond_broadcast(&conn->cv);
    pthread_mutex_unlock(&conn->mu);
    sb_reorder_stop(&conn->rx_window);
    if (destroy) mux_conn_free(conn);
}

/* ------------------------------------------------------------------------- */
/* Per-link TX worker                                                        */
/* ------------------------------------------------------------------------- */

static void *link_tx_thread(void *argp) {
    struct {
        sb_mux_t *mux;
        int       which;
    } *arg = argp;
    sb_mux_t *mux = arg->mux;
    int which = arg->which;
    free(arg);

    sb_link_tx_t *q = &mux->tx[which];
    sb_stream_t  *s = mux->streams[which];

    for (;;) {
        pthread_mutex_lock(&q->mu);
        while (!q->head && !atomic_load(&mux->stopping)) {
            pthread_cond_wait(&q->cv_has_item, &q->mu);
        }
        if (atomic_load(&mux->stopping) && !q->head) {
            pthread_mutex_unlock(&q->mu);
            break;
        }
        sb_tx_item_t *item = q->head;
        q->head = item->next;
        if (!q->head) q->tail = NULL;
        q->bytes_pending -= item->len;
        pthread_cond_broadcast(&q->cv_has_space);
        pthread_mutex_unlock(&q->mu);

        /* sb_write_full handles partial writes, EINTR. The write_mu on
         * the stream guards against any other writer (there shouldn't
         * be any in this design, but cheap to keep). */
        pthread_mutex_lock(&s->write_mu);
        int rc = sb_write_full(s->fd_out, item->data, item->len);
        pthread_mutex_unlock(&s->write_mu);

        if (rc < 0) {
            sb_err("link %d tx write failed: %s", which, strerror(errno));
            pthread_mutex_lock(&q->mu);
            q->fatal = true;
            pthread_mutex_unlock(&q->mu);
            free(item);
            sb_running = 0;
            atomic_store(&mux->stopping, 1);
            break;
        }
        atomic_fetch_add(&q->bytes_tx_total, item->len);
        atomic_fetch_add(&mux->bytes_tx_total, item->len);
        atomic_store(&q->last_tx_ns, sb_now_ns());
        free(item);
    }

    /* Drain remaining items without writing (we're shutting down). */
    pthread_mutex_lock(&q->mu);
    while (q->head) {
        sb_tx_item_t *it = q->head;
        q->head = it->next;
        q->bytes_pending -= it->len;
        free(it);
    }
    q->tail = NULL;
    pthread_cond_broadcast(&q->cv_has_space);
    pthread_mutex_unlock(&q->mu);
    return NULL;
}

/* Pick a link with at most `cap` bytes pending; if none, returns -1. The
 * caller will wait and retry. We pick the link with the *least* bytes
 * pending to spread load and to avoid making a slow link slower. */
static int pick_link(sb_mux_t *mux) {
    int best = -1;
    size_t best_bytes = (size_t)-1;
    for (int i = 0; i < mux->n_links; i++) {
        sb_link_tx_t *q = &mux->tx[i];
        pthread_mutex_lock(&q->mu);
        bool fatal = q->fatal;
        size_t b = q->bytes_pending;
        pthread_mutex_unlock(&q->mu);
        if (fatal) continue;
        if (b < mux->link_tx_max_bytes && b < best_bytes) {
            best = i;
            best_bytes = b;
        }
    }
    return best;
}

/* Enqueue a packed frame on the given link's tx queue. Blocks if the
 * link's queue is over `cap` bytes (backpressure). Takes ownership of
 * `item` on success (frees it after the write). On stop, frees the item
 * and returns -1. */
static int link_tx_enqueue(sb_mux_t *mux, int link, sb_tx_item_t *item) {
    sb_link_tx_t *q = &mux->tx[link];
    pthread_mutex_lock(&q->mu);
    while (!q->fatal &&
           !atomic_load(&mux->stopping) &&
           q->bytes_pending + item->len > mux->link_tx_max_bytes &&
           q->bytes_pending > 0) {
        pthread_cond_wait(&q->cv_has_space, &q->mu);
    }
    if (q->fatal || atomic_load(&mux->stopping)) {
        pthread_mutex_unlock(&q->mu);
        free(item);
        return -1;
    }
    item->next = NULL;
    if (q->tail) q->tail->next = item;
    else q->head = item;
    q->tail = item;
    q->bytes_pending += item->len;
    pthread_cond_signal(&q->cv_has_item);
    pthread_mutex_unlock(&q->mu);
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Frame pack                                                                */
/* ------------------------------------------------------------------------- */

/* Build a packed frame ready for writing onto a stream. The mux header is
 * 9 bytes:  type(1) | conn_id_be(4) | mux_seq_be(4) and is the FIRST part
 * of the sb_hdr_t payload, followed by the type-specific body.
 *
 * NOTE: sb_hdr_pack uses its `payload_len` argument as the wire LEN field
 * (ignoring hdr->len). We therefore MUST build the full payload (mux
 * header + body) in a single buffer and hand it to sb_hdr_pack with the
 * combined length, otherwise the wire LEN would be 0 and the receiver
 * would re-parse our mux header as the next frame's stream header,
 * permanently losing sync. */
static sb_tx_item_t *make_frame(uint8_t flags,
                                uint32_t link_seq,
                                uint8_t type,
                                uint32_t conn_id,
                                uint32_t mux_seq,
                                const uint8_t *body,
                                size_t body_len) {
    if (body_len > SB_MAX_MUX_DATA) return NULL;
    size_t payload_len = SB_MUX_HDR_SIZE + body_len;
    size_t total = SB_HDR_SIZE + payload_len;
    sb_tx_item_t *it = (sb_tx_item_t *)malloc(sizeof(*it) + total);
    if (!it) return NULL;
    it->next = NULL;
    it->len  = total;

    /* Compose the payload (mux header + body) directly in it->data after
     * the stream header slot, then call sb_hdr_pack with the right
     * payload_len so the wire LEN is correct. */
    uint8_t *m = it->data + SB_HDR_SIZE;
    m[0] = type;
    uint32_t cid_be = htonl(conn_id);
    memcpy(m + 1, &cid_be, 4);
    uint32_t msq_be = htonl(mux_seq);
    memcpy(m + 5, &msq_be, 4);
    if (body_len > 0 && body) {
        memcpy(m + SB_MUX_HDR_SIZE, body, body_len);
    }

    sb_hdr_t h = {
        .magic   = SB_MAGIC,
        .version = SB_VERSION,
        .flags   = flags,
        .seq     = link_seq,
        .len     = (uint16_t)payload_len,
    };
    /* Pack writes the stream header into it->data[0..SB_HDR_SIZE) and
     * (if we passed a non-NULL payload pointer) would overwrite the
     * payload too - but since we've already laid out the payload at the
     * correct offset, we pass NULL for the payload and let pack just
     * fill in the LEN field from payload_len. */
    if (sb_hdr_pack(it->data, total, &h, NULL, payload_len) < 0) {
        free(it);
        return NULL;
    }
    return it;
}

/* Send a frame on a specific link. Blocks if that link's tx queue is over
 * capacity. Returns 0 on success, -1 on stop/fatal. */
static int mux_emit_on_link(sb_mux_t *mux, int link, uint8_t flags,
                            uint8_t type, uint32_t conn_id, uint32_t mux_seq,
                            const uint8_t *body, size_t body_len) {
    if (atomic_load(&mux->stopping)) return -1;
    if (link < 0 || link >= mux->n_links) return -1;
    pthread_mutex_lock(&mux->tx[link].mu);
    bool fatal = mux->tx[link].fatal;
    pthread_mutex_unlock(&mux->tx[link].mu);
    if (fatal) return -1;
    uint32_t link_seq = atomic_fetch_add(&mux->tx[link].link_tx_seq, 1);
    sb_tx_item_t *it = make_frame(flags, link_seq, type, conn_id, mux_seq,
                                  body, body_len);
    if (!it) return -1;
    return link_tx_enqueue(mux, link, it);
}

/* Send a frame, picking the least-loaded healthy link. Blocks if all
 * links are at capacity. Returns 0 on success, -1 on stop / all-fatal. */
static int mux_emit(sb_mux_t *mux, uint8_t flags, uint8_t type,
                    uint32_t conn_id, uint32_t mux_seq,
                    const uint8_t *body, size_t body_len) {
    for (;;) {
        if (atomic_load(&mux->stopping)) return -1;
        int link = pick_link(mux);
        if (link < 0) {
            /* All links saturated or fatal. If any is non-fatal, wait on
             * its cv_has_space; otherwise fail. */
            int any_alive = -1;
            for (int i = 0; i < mux->n_links; i++) {
                pthread_mutex_lock(&mux->tx[i].mu);
                if (!mux->tx[i].fatal) any_alive = i;
                pthread_mutex_unlock(&mux->tx[i].mu);
                if (any_alive >= 0) break;
            }
            if (any_alive < 0) return -1;
            /* Wait briefly for any link to drain. */
            sb_link_tx_t *q = &mux->tx[any_alive];
            pthread_mutex_lock(&q->mu);
            struct timespec ts;
            ts_from_ns(&ts, sb_now_ns() + 50000000ULL);  /* 50 ms */
            pthread_cond_timedwait(&q->cv_has_space, &q->mu, &ts);
            pthread_mutex_unlock(&q->mu);
            continue;
        }
        if (mux_emit_on_link(mux, link, flags, type, conn_id, mux_seq,
                             body, body_len) == 0) {
            return 0;
        }
    }
}

/* Convenience: per-conn send. Bumps the conn's tx_mux_seq for ordered
 * frame types (DATA, CLOSE). */
static int conn_emit(sb_conn_t *c, uint8_t flags, uint8_t type,
                     const uint8_t *body, size_t body_len) {
    uint32_t seq;
    bool ordered = (type == SB_MUX_DATA || type == SB_MUX_CLOSE);
    pthread_mutex_lock(&c->mu);
    if (ordered) {
        seq = c->tx_mux_seq++;
    } else {
        seq = 0;  /* unused for control frames; receiver ignores. */
    }
    pthread_mutex_unlock(&c->mu);
    return mux_emit(c->mux, flags, type, c->conn_id, seq, body, body_len);
}

/* ------------------------------------------------------------------------- */
/* SOCKS5 reply (written on cfd from the client side)                        */
/* ------------------------------------------------------------------------- */

static void socks5_reply(int cfd, uint8_t rep) {
    uint8_t r[10] = {
        0x05, rep, 0x00, 0x01,
        0, 0, 0, 0,
        0, 0,
    };
    sb_write_full(cfd, r, sizeof(r));
}

static uint8_t errno_to_rep(int e) {
    switch (e) {
        case ECONNREFUSED: return SB_REP_CONNREFUSED;
        case ENETUNREACH:  return SB_REP_NETUNREACH;
        case EHOSTUNREACH: return SB_REP_HOSTUNREACH;
        case ETIMEDOUT:    return SB_REP_TTL;
        default:           return SB_REP_GENERAL;
    }
}

/* ------------------------------------------------------------------------- */
/* Per-conn writer: drains rx_window in mux_seq order, writes to fd         */
/* ------------------------------------------------------------------------- */

/* Each frame popped is a self-describing payload: type(1) | body(N).
 * The mux header (conn_id, mux_seq) was already consumed at enqueue
 * time and is not in the slot. */
static void *conn_writer_thread(void *argp) {
    sb_conn_t *c = (sb_conn_t *)argp;
    sb_mux_t  *mux = c->mux;
    /* detached_inc was done by the caller (start_conn_writer) before
     * pthread_create. */

    for (;;) {
        uint8_t *frame = NULL;
        size_t   len   = 0;
        if (sb_reorder_pop_ready(&c->rx_window, &frame, &len) < 0) break;
        if (len < 1) { free(frame); continue; }

        uint8_t type = frame[0];
        const uint8_t *body = frame + 1;
        size_t body_len = len - 1;

        if (type == SB_MUX_DATA) {
            pthread_mutex_lock(&c->mu);
            int fd = c->fd;
            bool dead = c->fully_torn || c->state == SB_CONN_DEAD;
            pthread_mutex_unlock(&c->mu);
            if (!dead && fd >= 0 && body_len > 0) {
                if (sb_write_full(fd, body, body_len) < 0) {
                    /* Local fd write failed - peer closed, etc. Mark
                     * fully torn so the pump exits, and break delivery. */
                    pthread_mutex_lock(&c->mu);
                    c->fully_torn = true;
                    /* Also shut down the local fd so the pump's blocking
                     * read() returns immediately. */
                    if (c->fd >= 0) shutdown(c->fd, SHUT_RDWR);
                    pthread_cond_broadcast(&c->cv);
                    pthread_mutex_unlock(&c->mu);
                    free(frame);
                    /* Tell the peer to stop sending data: emergency teardown. */
                    uint8_t cb[1] = { SB_CLOSE_FLAG_RDWR };
                    conn_emit(c, 0, SB_MUX_CLOSE, cb, 1);
                    break;
                }
                atomic_fetch_add(&mux->bytes_rx_total, body_len);
            }
        } else if (type == SB_MUX_CLOSE) {
            uint8_t close_flags = body_len > 0 ? body[0] : SB_CLOSE_FLAG_WR;
            pthread_mutex_lock(&c->mu);
            c->peer_write_done = true;
            int fd = c->fd;
            if (close_flags & SB_CLOSE_FLAG_RDWR) {
                c->fully_torn = true;
                if (fd >= 0) shutdown(fd, SHUT_RDWR);
            } else {
                /* Half-close: peer is done writing. Signal EOF on the
                 * local fd's read side from the *application's*
                 * perspective by shutting down our write side - the
                 * application's read() will return 0. */
                if (fd >= 0) shutdown(fd, SHUT_WR);
            }
            pthread_cond_broadcast(&c->cv);
            pthread_mutex_unlock(&c->mu);
            free(frame);
            break;  /* No more frames will ever come; the peer is done. */
        }
        free(frame);
    }

    /* Writer is exiting: signal the pump in case it's waiting on
     * peer_write_done. */
    pthread_mutex_lock(&c->mu);
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
    mux_conn_release(mux, c);
    detached_dec(mux);
    return NULL;
}

static int start_conn_writer(sb_conn_t *c) {
    pthread_mutex_lock(&c->mux->table_mu);
    c->refcount++;  /* writer's reference */
    pthread_mutex_unlock(&c->mux->table_mu);
    detached_inc(c->mux);

    pthread_attr_t pa;
    pthread_attr_init(&pa);
    pthread_attr_setdetachstate(&pa, PTHREAD_CREATE_DETACHED);
    int rc = pthread_create(&c->writer_tid, &pa, conn_writer_thread, c);
    pthread_attr_destroy(&pa);
    if (rc != 0) {
        detached_dec(c->mux);
        /* Undo refcount bump. */
        mux_conn_release(c->mux, c);
        return -1;
    }
    c->writer_started = true;
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Pump: read local fd, send DATA frames upstream                            */
/* ------------------------------------------------------------------------- */

/* Once the local fd's read returns 0 / error or stopping is signaled, we
 * send a single CLOSE(WR), mark my_write_done, and wait until
 * peer_write_done is also set (or fully_torn / stopping). Then unregister
 * the conn from the table and release the pump's reference. */
static void mux_pump_local_to_mux(sb_mux_t *mux, sb_conn_t *conn) {
    uint8_t buf[SB_MAX_MUX_DATA];

    int fd;
    pthread_mutex_lock(&conn->mu);
    fd = conn->fd;
    pthread_mutex_unlock(&conn->mu);

    bool peer_aborted = false;

    if (fd >= 0) {
        while (sb_running && !atomic_load(&mux->stopping)) {
            pthread_mutex_lock(&conn->mu);
            bool fully_torn = conn->fully_torn;
            pthread_mutex_unlock(&conn->mu);
            if (fully_torn) { peer_aborted = true; break; }

            ssize_t r = read(fd, buf, sizeof(buf));
            if (r < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (r == 0) break;  /* Local EOF: app closed its write side. */
            if (conn_emit(conn, 0, SB_MUX_DATA, buf, (size_t)r) < 0) {
                break;
            }
        }
    }

    /* Send half-close (or full-close if peer was already torn). The flag
     * byte travels in the frame body; sb_hdr_t.flags is reserved. */
    uint8_t close_flags = peer_aborted ? SB_CLOSE_FLAG_RDWR : SB_CLOSE_FLAG_WR;
    uint8_t close_body[1] = { close_flags };
    conn_emit(conn, 0, SB_MUX_CLOSE, close_body, 1);

    pthread_mutex_lock(&conn->mu);
    conn->my_write_done = true;
    pthread_cond_broadcast(&conn->cv);
    while (!conn->peer_write_done &&
           !conn->fully_torn &&
           sb_running && !atomic_load(&mux->stopping)) {
        /* Wait up to 60 s after we've stopped writing for the peer's
         * CLOSE; if it never comes (link wedged), give up. */
        struct timespec ts;
        ts_from_ns(&ts, sb_now_ns() + 60ULL * 1000000000ULL);
        if (pthread_cond_timedwait(&conn->cv, &conn->mu, &ts) == ETIMEDOUT) {
            break;
        }
    }
    pthread_mutex_unlock(&conn->mu);

    mux_conn_unregister(mux, conn);
    mux_conn_release(mux, conn);  /* pump's own ref */
}

/* ------------------------------------------------------------------------- */
/* Server-side: connector thread (runs DNS+connect, then becomes pump)       */
/* ------------------------------------------------------------------------- */

typedef struct {
    sb_mux_t  *mux;
    sb_conn_t *conn;
    uint8_t    atyp;
    char       host[256];
    uint16_t   port_be;
} sb_connector_arg_t;

static void apply_socket_buffers(int fd) {
    int sz = 1 << 20;  /* 1 MiB */
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
}

static void *server_connector_thread(void *argp) {
    sb_connector_arg_t *arg = (sb_connector_arg_t *)argp;
    sb_mux_t *mux = arg->mux;
    sb_conn_t *conn = arg->conn;
    /* detached_inc was done by the caller before pthread_create, so the
     * count is correct from the moment the thread is in flight. */

    struct addrinfo hints = {0};
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(arg->host, NULL, &hints, &res) != 0 || !res) {
        uint8_t rep = SB_REP_HOSTUNREACH;
        mux_emit(mux, 0, SB_MUX_CONNECT_FAIL, conn->conn_id, 0, &rep, 1);
        mux_conn_unregister(mux, conn);
        mux_conn_release(mux, conn);
        free(arg);
        detached_dec(mux);
        return NULL;
    }

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr   = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
    dst.sin_port   = arg->port_be;
    freeaddrinfo(res);

    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) {
        uint8_t rep = errno_to_rep(errno);
        mux_emit(mux, 0, SB_MUX_CONNECT_FAIL, conn->conn_id, 0, &rep, 1);
        mux_conn_unregister(mux, conn);
        mux_conn_release(mux, conn);
        free(arg);
        detached_dec(mux);
        return NULL;
    }
    apply_socket_buffers(s);
    if (connect(s, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        uint8_t rep = errno_to_rep(errno);
        close(s);
        mux_emit(mux, 0, SB_MUX_CONNECT_FAIL, conn->conn_id, 0, &rep, 1);
        mux_conn_unregister(mux, conn);
        mux_conn_release(mux, conn);
        free(arg);
        detached_dec(mux);
        return NULL;
    }

    free(arg);

    bool peer_already_done;
    pthread_mutex_lock(&conn->mu);
    conn->fd = s;
    conn->state = SB_CONN_OPEN;
    peer_already_done = conn->peer_write_done;
    pthread_cond_broadcast(&conn->cv);
    pthread_mutex_unlock(&conn->mu);

    /* Start writer (which begins draining rx_window into the upstream fd). */
    if (start_conn_writer(conn) < 0) {
        uint8_t rep = SB_REP_GENERAL;
        mux_emit(mux, 0, SB_MUX_CONNECT_FAIL, conn->conn_id, 0, &rep, 1);
        mux_conn_unregister(mux, conn);
        mux_conn_release(mux, conn);
        detached_dec(mux);
        return NULL;
    }

    mux_emit(mux, 0, SB_MUX_CONNECT_OK, conn->conn_id, 0, NULL, 0);
    atomic_fetch_add(&mux->conns_opened, 1);

    if (peer_already_done) {
        /* If the peer half-closed during connect, our pump will still run
         * for the upstream->client direction (if upstream has anything to
         * say). But we'll never read from the local fd since the peer
         * already EOF'd us. Use shutdown to gate that. */
        shutdown(s, SHUT_RD);
    }

    mux_pump_local_to_mux(mux, conn);
    detached_dec(mux);
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Dispatcher: called by rx thread with in-arrival-order frames              */
/* ------------------------------------------------------------------------- */

static void mux_handle_connect(sb_mux_t *mux, uint32_t conn_id,
                               const uint8_t *body, size_t body_len) {
    if (body_len < 3) return;
    uint8_t atyp = body[0];

    sb_connector_arg_t *arg = (sb_connector_arg_t *)calloc(1, sizeof(*arg));
    if (!arg) return;
    arg->mux  = mux;
    arg->atyp = atyp;

    if (atyp == SB_MUX_ATYP_IPV4) {
        if (body_len < 1 + 4 + 2) { free(arg); return; }
        struct in_addr a;
        memcpy(&a, body + 1, 4);
        if (!inet_ntop(AF_INET, &a, arg->host, sizeof(arg->host))) {
            free(arg); return;
        }
        memcpy(&arg->port_be, body + 5, 2);
    } else if (atyp == SB_MUX_ATYP_DOMAIN) {
        if (body_len < 2) { free(arg); return; }
        uint8_t dl = body[1];
        if (dl == 0 || (size_t)body_len < (size_t)(2u + dl + 2)) {
            free(arg); return;
        }
        memcpy(arg->host, body + 2, dl);
        arg->host[dl] = '\0';
        memcpy(&arg->port_be, body + 2 + dl, 2);
    } else {
        uint8_t rep = SB_REP_ATYPNOTSUP;
        mux_emit(mux, 0, SB_MUX_CONNECT_FAIL, conn_id, 0, &rep, 1);
        free(arg);
        return;
    }

    pthread_mutex_lock(&mux->table_mu);
    if (table_lookup_locked(mux, conn_id)) {
        pthread_mutex_unlock(&mux->table_mu);
        free(arg);
        return;
    }
    sb_conn_t *conn = mux_conn_new(mux, conn_id);
    if (!conn) {
        pthread_mutex_unlock(&mux->table_mu);
        free(arg);
        uint8_t rep = SB_REP_GENERAL;
        mux_emit(mux, 0, SB_MUX_CONNECT_FAIL, conn_id, 0, &rep, 1);
        return;
    }
    table_insert_locked(mux, conn);
    conn->refcount++;  /* connector's reference */
    pthread_mutex_unlock(&mux->table_mu);
    arg->conn = conn;

    detached_inc(mux);

    pthread_t tid;
    pthread_attr_t pa;
    pthread_attr_init(&pa);
    pthread_attr_setdetachstate(&pa, PTHREAD_CREATE_DETACHED);
    int rc = pthread_create(&tid, &pa, server_connector_thread, arg);
    pthread_attr_destroy(&pa);
    if (rc != 0) {
        detached_dec(mux);
        free(arg);
        uint8_t rep = SB_REP_GENERAL;
        mux_emit(mux, 0, SB_MUX_CONNECT_FAIL, conn_id, 0, &rep, 1);
        mux_conn_unregister(mux, conn);
        mux_conn_release(mux, conn);
    }
}

static void mux_handle_connect_reply(sb_mux_t *mux, uint32_t conn_id,
                                     bool ok, uint8_t rep) {
    sb_conn_t *conn = mux_conn_acquire(mux, conn_id);
    if (!conn) return;

    pthread_mutex_lock(&conn->mu);
    conn->open_replied = true;
    conn->open_rep = ok ? SB_REP_OK : rep;
    if (!ok) conn->state = SB_CONN_DEAD;
    pthread_cond_broadcast(&conn->cv);
    pthread_mutex_unlock(&conn->mu);

    mux_conn_release(mux, conn);
}

/* Enqueue an ordered frame (DATA or CLOSE) into the conn's rx_window.
 * The slot's payload is `type(1) | body(N)`. */
static void mux_enqueue_ordered(sb_mux_t *mux, uint32_t conn_id,
                                uint32_t mux_seq, uint8_t type,
                                const uint8_t *body, size_t body_len) {
    sb_conn_t *conn = mux_conn_acquire(mux, conn_id);
    if (!conn) return;

    /* Build a small composite payload: [type][body...]. */
    size_t plen = 1 + body_len;
    uint8_t *p = (uint8_t *)malloc(plen);
    if (!p) { mux_conn_release(mux, conn); return; }
    p[0] = type;
    if (body_len > 0) memcpy(p + 1, body, body_len);

    /* Insert into the per-conn reorder window. This blocks if the window
     * is full (backpressure to the link rx thread). */
    sb_reorder_insert(&conn->rx_window, mux_seq, p, plen);
    free(p);
    mux_conn_release(mux, conn);
}

static void mux_deliver_frame(sb_mux_t *mux, int link, const uint8_t *buf, size_t len) {
    if (len < SB_MUX_HDR_SIZE) return;

    uint8_t  type = buf[0];
    uint32_t conn_id_be, mux_seq_be;
    memcpy(&conn_id_be, buf + 1, 4);
    memcpy(&mux_seq_be, buf + 5, 4);
    uint32_t conn_id = ntohl(conn_id_be);
    uint32_t mux_seq = ntohl(mux_seq_be);

    const uint8_t *body     = buf + SB_MUX_HDR_SIZE;
    size_t         body_len = len - SB_MUX_HDR_SIZE;

    (void)link;  /* link is informational; per-link last_rx_ns is already
                  * updated by the caller. */

    switch (type) {
        case SB_MUX_CONNECT:
            if (mux->role == SB_MUX_ROLE_SERVER) {
                mux_handle_connect(mux, conn_id, body, body_len);
            }
            break;
        case SB_MUX_CONNECT_OK:
            if (mux->role == SB_MUX_ROLE_CLIENT) {
                mux_handle_connect_reply(mux, conn_id, true, SB_REP_OK);
            }
            break;
        case SB_MUX_CONNECT_FAIL:
            if (mux->role == SB_MUX_ROLE_CLIENT) {
                uint8_t rep = (body_len > 0) ? body[0] : SB_REP_GENERAL;
                mux_handle_connect_reply(mux, conn_id, false, rep);
            }
            break;
        case SB_MUX_DATA:
        case SB_MUX_CLOSE:
            mux_enqueue_ordered(mux, conn_id, mux_seq, type, body, body_len);
            break;
        case SB_MUX_PING:
            /* Liveness only - last_rx_ns has already been bumped. */
            break;
        default:
            break;
    }
}

/* ------------------------------------------------------------------------- */
/* RX threads (one per SSH stream): read frames, dispatch                    */
/* ------------------------------------------------------------------------- */

typedef struct {
    sb_mux_t *mux;
    int       which;
} sb_mux_rx_arg_t;

static void *mux_rx_thread(void *argp) {
    sb_mux_rx_arg_t *arg = (sb_mux_rx_arg_t *)argp;
    sb_mux_t *mux = arg->mux;
    int which = arg->which;
    free(arg);

    sb_stream_t *s = mux->streams[which];
    uint8_t payload[SB_MAX_PAYLOAD];
    while (sb_running && !atomic_load(&mux->stopping)) {
        sb_hdr_t h;
        size_t plen = 0;
        if (sb_stream_read_frame(s, &h, payload, sizeof(payload), &plen) < 0) {
            if (sb_running && !atomic_load(&mux->stopping)) {
                sb_err("mux rx stream %d closed", which);
                sb_running = 0;
                atomic_store(&mux->stopping, 1);
            }
            break;
        }
        atomic_store(&mux->tx[which].last_rx_ns, sb_now_ns());
        atomic_fetch_add(&mux->tx[which].bytes_rx_total, plen + SB_HDR_SIZE);
        if (plen == 0) continue;
        mux_deliver_frame(mux, which, payload, plen);
    }
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Heartbeat thread: emits PINGs on idle links, declares dead on silence     */
/* ------------------------------------------------------------------------- */

static void *mux_heartbeat_thread(void *argp) {
    sb_mux_t *mux = (sb_mux_t *)argp;
    /* Seed last_rx_ns to "now" so the silence check has a baseline. */
    uint64_t start = sb_now_ns();
    for (int i = 0; i < mux->n_links; i++) {
        atomic_store(&mux->tx[i].last_rx_ns, start);
        atomic_store(&mux->tx[i].last_tx_ns, start);
    }
    while (sb_running && !atomic_load(&mux->stopping)) {
        uint64_t now = sb_now_ns();
        for (int i = 0; i < mux->n_links; i++) {
            uint64_t last_tx = atomic_load(&mux->tx[i].last_tx_ns);
            uint64_t last_rx = atomic_load(&mux->tx[i].last_rx_ns);
            /* PING is sent on the specific link so we can verify the
             * peer is reading from it. Going through the load balancer
             * would let a wedged link stay un-pinged for a long time. */
            if (now - last_tx > (uint64_t)SB_PING_INTERVAL_MS * 1000000ULL) {
                (void)mux_emit_on_link(mux, i, 0, SB_MUX_PING, 0, 0, NULL, 0);
            }
            if (now - last_rx > (uint64_t)SB_LINK_SILENT_MS * 1000000ULL) {
                sb_err("link %d silent for >%d ms, tearing down bond",
                       i, SB_LINK_SILENT_MS);
                sb_running = 0;
                atomic_store(&mux->stopping, 1);
                break;
            }
        }
        /* Sleep ~ ping_interval / 2 but wake immediately on stop. */
        if (mux_stop_wait(mux, (uint64_t)SB_PING_INTERVAL_MS * 1000000ULL / 2))
            break;
    }
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Periodic stats thread                                                     */
/* ------------------------------------------------------------------------- */

static void *mux_stats_thread(void *argp) {
    sb_mux_t *mux = (sb_mux_t *)argp;
    uint64_t prev_tx = 0, prev_rx = 0;
    while (sb_running && !atomic_load(&mux->stopping)) {
        if (mux_stop_wait(mux, (uint64_t)SB_STATS_INTERVAL_MS * 1000000ULL))
            break;

        uint64_t tx = atomic_load(&mux->bytes_tx_total);
        uint64_t rx = atomic_load(&mux->bytes_rx_total);
        uint64_t dtx = tx - prev_tx;
        uint64_t drx = rx - prev_rx;
        prev_tx = tx;
        prev_rx = rx;

        /* Report only if anything happened or if any link has pending bytes
         * (so we can see backlog buildup). */
        size_t any_pending = 0;
        for (int i = 0; i < mux->n_links; i++) {
            pthread_mutex_lock(&mux->tx[i].mu);
            any_pending += mux->tx[i].bytes_pending;
            pthread_mutex_unlock(&mux->tx[i].mu);
        }
        if (dtx || drx || any_pending) {
            sb_log("stats: tx=%llu B (+%llu) rx=%llu B (+%llu) link_pending=%zu B",
                   (unsigned long long)tx, (unsigned long long)dtx,
                   (unsigned long long)rx, (unsigned long long)drx,
                   any_pending);
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Stats dump (SIGUSR1)                                                      */
/* ------------------------------------------------------------------------- */

static void detached_inc(sb_mux_t *mux) {
    pthread_mutex_lock(&mux->detached_mu);
    mux->detached_n++;
    pthread_mutex_unlock(&mux->detached_mu);
}

static void detached_dec(sb_mux_t *mux) {
    pthread_mutex_lock(&mux->detached_mu);
    mux->detached_n--;
    if (mux->detached_n == 0) pthread_cond_broadcast(&mux->detached_cv);
    pthread_mutex_unlock(&mux->detached_mu);
}

/* Wait up to `ns` nanoseconds or until the mux is stopping, whichever
 * comes first. Returns true if the wait was woken by stop. */
static bool mux_stop_wait(sb_mux_t *mux, uint64_t ns) {
    pthread_mutex_lock(&mux->stop_mu);
    if (atomic_load(&mux->stopping) || !sb_running) {
        pthread_mutex_unlock(&mux->stop_mu);
        return true;
    }
    struct timespec ts;
    ts_from_ns(&ts, sb_now_ns() + ns);
    pthread_cond_timedwait(&mux->stop_cv, &mux->stop_mu, &ts);
    bool stopping = atomic_load(&mux->stopping) || !sb_running;
    pthread_mutex_unlock(&mux->stop_mu);
    return stopping;
}

void sb_mux_dump_stats(sb_mux_t *mux) {
    if (!mux) return;
    sb_log("=== samesbond stats dump ===");
    sb_log("aggregate: tx=%llu B  rx=%llu B  conns_opened=%llu",
           (unsigned long long)atomic_load(&mux->bytes_tx_total),
           (unsigned long long)atomic_load(&mux->bytes_rx_total),
           (unsigned long long)atomic_load(&mux->conns_opened));
    uint64_t now = sb_now_ns();
    for (int i = 0; i < mux->n_links; i++) {
        sb_link_tx_t *q = &mux->tx[i];
        pthread_mutex_lock(&q->mu);
        size_t pending = q->bytes_pending;
        bool fatal = q->fatal;
        pthread_mutex_unlock(&q->mu);
        uint64_t last_rx = atomic_load(&q->last_rx_ns);
        uint64_t last_tx = atomic_load(&q->last_tx_ns);
        sb_log("link %d: tx=%llu B  rx=%llu B  pending=%zu B  "
               "last_tx=%llums ago  last_rx=%llums ago%s",
               i,
               (unsigned long long)atomic_load(&q->bytes_tx_total),
               (unsigned long long)atomic_load(&q->bytes_rx_total),
               pending,
               (unsigned long long)((now - last_tx) / 1000000ULL),
               (unsigned long long)((now - last_rx) / 1000000ULL),
               fatal ? " [FATAL]" : "");
    }
    /* Conn count. */
    size_t nconns = 0;
    pthread_mutex_lock(&mux->table_mu);
    for (size_t b = 0; b < SB_MUX_BUCKETS; b++) {
        for (sb_conn_t *c = mux->buckets[b]; c; c = c->next) nconns++;
    }
    pthread_mutex_unlock(&mux->table_mu);
    sb_log("active conns: %zu", nconns);
    sb_log("============================");
}

/* ------------------------------------------------------------------------- */
/* Public API                                                                */
/* ------------------------------------------------------------------------- */

int sb_mux_init(sb_mux_t **out, sb_mux_role_t role,
                sb_stream_t **streams, int n_links,
                size_t conn_win, uint64_t timeout_ns) {
    (void)timeout_ns;  /* Strict (never-skip) reorder; timeout unused. */
    if (!out || !streams || n_links < 1 || n_links > SB_MAX_LINKS) {
        return -1;
    }
    sb_mux_t *mux = (sb_mux_t *)calloc(1, sizeof(*mux));
    if (!mux) return -1;
    mux->role     = role;
    mux->streams  = streams;
    mux->n_links  = n_links;
    mux->conn_win = conn_win ? conn_win : SB_DEFAULT_CONN_WIN;
    mux->link_tx_max_bytes = SB_DEFAULT_LINK_TX_BYTES;
    atomic_init(&mux->next_conn_id, 1);
    atomic_init(&mux->stopping, 0);
    atomic_init(&mux->bytes_tx_total, 0);
    atomic_init(&mux->bytes_rx_total, 0);
    atomic_init(&mux->conns_opened, 0);
    atomic_init(&mux->conns_closed_half, 0);
    atomic_init(&mux->conns_closed_full, 0);
    pthread_mutex_init(&mux->table_mu, NULL);
    pthread_mutex_init(&mux->stop_mu, NULL);
    pthread_mutex_init(&mux->detached_mu, NULL);
    pthread_cond_init(&mux->detached_cv, NULL);
    mux->detached_n = 0;

    pthread_condattr_t cattr;
    pthread_condattr_init(&cattr);
    pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
    pthread_cond_init(&mux->stop_cv, &cattr);
    pthread_condattr_destroy(&cattr);

    for (int i = 0; i < n_links; i++) {
        pthread_mutex_init(&mux->tx[i].mu, NULL);
        pthread_cond_init(&mux->tx[i].cv_has_item, NULL);
        pthread_cond_init(&mux->tx[i].cv_has_space, NULL);
        atomic_init(&mux->tx[i].bytes_tx_total, 0);
        atomic_init(&mux->tx[i].bytes_rx_total, 0);
        atomic_init(&mux->tx[i].last_tx_ns, 0);
        atomic_init(&mux->tx[i].last_rx_ns, 0);
        atomic_init(&mux->tx[i].link_tx_seq, 0);
    }

    *out = mux;
    return 0;
}

int sb_mux_start(sb_mux_t *mux) {
    if (!mux) return -1;

    /* Per-link TX workers. */
    for (int i = 0; i < mux->n_links; i++) {
        struct {
            sb_mux_t *mux;
            int       which;
        } *arg = calloc(1, sizeof(*arg));
        if (!arg) goto fail;
        arg->mux = mux;
        arg->which = i;
        if (pthread_create(&mux->tx[i].tid, NULL, link_tx_thread, arg) != 0) {
            free(arg);
            goto fail;
        }
        mux->tx[i].started = true;
    }

    /* Per-link RX threads. */
    for (int i = 0; i < mux->n_links; i++) {
        sb_mux_rx_arg_t *arg = (sb_mux_rx_arg_t *)calloc(1, sizeof(*arg));
        if (!arg) goto fail;
        arg->mux = mux;
        arg->which = i;
        if (pthread_create(&mux->rx_tids[i], NULL, mux_rx_thread, arg) != 0) {
            free(arg);
            goto fail;
        }
        mux->rx_started[i] = true;
    }

    /* Heartbeat. */
    if (pthread_create(&mux->hb_tid, NULL, mux_heartbeat_thread, mux) != 0) {
        goto fail;
    }
    mux->hb_started = true;

    /* Stats. */
    if (pthread_create(&mux->stats_tid, NULL, mux_stats_thread, mux) != 0) {
        goto fail;
    }
    mux->stats_started = true;

    return 0;

fail:
    sb_mux_stop(mux);
    return -1;
}

void sb_mux_stop(sb_mux_t *mux) {
    if (!mux) return;
    atomic_store(&mux->stopping, 1);

    /* Wake heartbeat / stats threads that may be sleeping. */
    pthread_mutex_lock(&mux->stop_mu);
    pthread_cond_broadcast(&mux->stop_cv);
    pthread_mutex_unlock(&mux->stop_mu);

    /* Wake all conns: stop their rx_windows, signal cv, shutdown fds. */
    pthread_mutex_lock(&mux->table_mu);
    for (size_t b = 0; b < SB_MUX_BUCKETS; b++) {
        for (sb_conn_t *c = mux->buckets[b]; c; c = c->next) {
            pthread_mutex_lock(&c->mu);
            c->fully_torn = true;
            c->peer_write_done = true;
            if (c->fd >= 0) shutdown(c->fd, SHUT_RDWR);
            pthread_cond_broadcast(&c->cv);
            pthread_mutex_unlock(&c->mu);
            sb_reorder_stop(&c->rx_window);
        }
    }
    pthread_mutex_unlock(&mux->table_mu);

    /* Wake all link tx workers (they check stopping and drain). */
    for (int i = 0; i < mux->n_links; i++) {
        pthread_mutex_lock(&mux->tx[i].mu);
        pthread_cond_broadcast(&mux->tx[i].cv_has_item);
        pthread_cond_broadcast(&mux->tx[i].cv_has_space);
        pthread_mutex_unlock(&mux->tx[i].mu);
    }

    /* Send SIGUSR2 to every rx and tx worker so any thread currently
     * blocked in a pipe read()/write() returns EINTR. sb_read_full /
     * sb_write_full notice sb_running == 0 on EINTR and bail. Without
     * this, the link-0 rx thread on the server (reading STDIN from
     * sshd) would never wake when shutdown was triggered programmatically
     * - sshd holds the write end of the pipe and only it can close it
     * to deliver EOF - leaving samesbond-server hung in pthread_join
     * and never exiting on the remote. */
    for (int i = 0; i < mux->n_links; i++) {
        if (mux->rx_started[i])  pthread_kill(mux->rx_tids[i], SIGUSR2);
        if (mux->tx[i].started)  pthread_kill(mux->tx[i].tid,  SIGUSR2);
    }

    for (int i = 0; i < mux->n_links; i++) {
        if (mux->rx_started[i]) {
            pthread_join(mux->rx_tids[i], NULL);
            mux->rx_started[i] = false;
        }
    }
    for (int i = 0; i < mux->n_links; i++) {
        if (mux->tx[i].started) {
            pthread_join(mux->tx[i].tid, NULL);
            mux->tx[i].started = false;
        }
    }
    if (mux->hb_started) {
        pthread_join(mux->hb_tid, NULL);
        mux->hb_started = false;
    }
    if (mux->stats_started) {
        pthread_join(mux->stats_tid, NULL);
        mux->stats_started = false;
    }

    /* Wait for all detached pump / writer / connector threads to finish
     * touching mux fields. Without this, sb_mux_destroy could tear down
     * mux->table_mu while a still-exiting detached thread is racing to
     * release its conn refcount, causing a use-after-free of the mutex. */
    pthread_mutex_lock(&mux->detached_mu);
    while (mux->detached_n > 0) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += 5;
        int rc = pthread_cond_timedwait(&mux->detached_cv, &mux->detached_mu, &ts);
        if (rc == ETIMEDOUT && mux->detached_n > 0) {
            sb_err("shutdown: still waiting for %d detached worker(s)",
                   mux->detached_n);
        }
    }
    pthread_mutex_unlock(&mux->detached_mu);
}

void sb_mux_destroy(sb_mux_t *mux) {
    if (!mux) return;
    pthread_mutex_lock(&mux->table_mu);
    for (size_t b = 0; b < SB_MUX_BUCKETS; b++) {
        sb_conn_t *c = mux->buckets[b];
        mux->buckets[b] = NULL;
        while (c) {
            sb_conn_t *n = c->next;
            mux_conn_free(c);
            c = n;
        }
    }
    pthread_mutex_unlock(&mux->table_mu);
    for (int i = 0; i < mux->n_links; i++) {
        pthread_mutex_destroy(&mux->tx[i].mu);
        pthread_cond_destroy(&mux->tx[i].cv_has_item);
        pthread_cond_destroy(&mux->tx[i].cv_has_space);
    }
    pthread_mutex_destroy(&mux->table_mu);
    pthread_mutex_destroy(&mux->stop_mu);
    pthread_cond_destroy(&mux->stop_cv);
    pthread_mutex_destroy(&mux->detached_mu);
    pthread_cond_destroy(&mux->detached_cv);
    free(mux);
}

/* ------------------------------------------------------------------------- */
/* Client open + run                                                         */
/* ------------------------------------------------------------------------- */

int sb_mux_client_run(sb_mux_t *mux,
                      uint8_t atyp,
                      const uint8_t *addr, size_t addr_len,
                      uint16_t port_be,
                      int cfd,
                      uint8_t *out_rep) {
    if (!mux || mux->role != SB_MUX_ROLE_CLIENT) {
        if (out_rep) *out_rep = SB_REP_GENERAL;
        socks5_reply(cfd, SB_REP_GENERAL);
        close(cfd);
        return -1;
    }
    if (atyp != SB_MUX_ATYP_IPV4 && atyp != SB_MUX_ATYP_DOMAIN) {
        if (out_rep) *out_rep = SB_REP_ATYPNOTSUP;
        socks5_reply(cfd, SB_REP_ATYPNOTSUP);
        close(cfd);
        return -1;
    }
    if (atyp == SB_MUX_ATYP_IPV4 && addr_len != 4) {
        if (out_rep) *out_rep = SB_REP_GENERAL;
        socks5_reply(cfd, SB_REP_GENERAL);
        close(cfd);
        return -1;
    }
    if (atyp == SB_MUX_ATYP_DOMAIN && (addr_len == 0 || addr_len > 255)) {
        if (out_rep) *out_rep = SB_REP_GENERAL;
        socks5_reply(cfd, SB_REP_GENERAL);
        close(cfd);
        return -1;
    }

    apply_socket_buffers(cfd);

    uint8_t body[1 + 1 + 255 + 2];
    size_t  body_len = 0;
    body[body_len++] = atyp;
    if (atyp == SB_MUX_ATYP_IPV4) {
        memcpy(body + body_len, addr, 4);
        body_len += 4;
    } else {
        body[body_len++] = (uint8_t)addr_len;
        memcpy(body + body_len, addr, addr_len);
        body_len += addr_len;
    }
    memcpy(body + body_len, &port_be, 2);
    body_len += 2;

    uint32_t conn_id = atomic_fetch_add(&mux->next_conn_id, 1);
    if (conn_id == 0) conn_id = atomic_fetch_add(&mux->next_conn_id, 1);

    sb_conn_t *conn = mux_conn_new(mux, conn_id);
    if (!conn) {
        if (out_rep) *out_rep = SB_REP_GENERAL;
        socks5_reply(cfd, SB_REP_GENERAL);
        close(cfd);
        return -1;
    }
    conn->fd = cfd;

    pthread_mutex_lock(&mux->table_mu);
    if (table_lookup_locked(mux, conn_id)) {
        pthread_mutex_unlock(&mux->table_mu);
        conn->fd = -1;
        mux_conn_free(conn);
        if (out_rep) *out_rep = SB_REP_GENERAL;
        socks5_reply(cfd, SB_REP_GENERAL);
        close(cfd);
        return -1;
    }
    table_insert_locked(mux, conn);
    pthread_mutex_unlock(&mux->table_mu);

    if (mux_emit(mux, 0, SB_MUX_CONNECT, conn_id, 0, body, body_len) < 0) {
        if (out_rep) *out_rep = SB_REP_GENERAL;
        socks5_reply(cfd, SB_REP_GENERAL);
        conn->fd = -1;
        mux_conn_unregister(mux, conn);
        return -1;
    }

    /* Wait (bounded) for the peer's CONNECT_OK / CONNECT_FAIL. */
    pthread_mutex_lock(&conn->mu);
    uint64_t deadline = sb_now_ns() + (uint64_t)SB_CONNECT_TIMEOUT_MS * 1000000ULL;
    while (!conn->open_replied &&
           sb_running && !atomic_load(&mux->stopping)) {
        struct timespec ts;
        ts_from_ns(&ts, deadline);
        int rc = pthread_cond_timedwait(&conn->cv, &conn->mu, &ts);
        if (rc == ETIMEDOUT) break;
    }
    bool replied = conn->open_replied;
    uint8_t rep = conn->open_rep;
    pthread_mutex_unlock(&conn->mu);

    if (!replied) {
        sb_err("CONNECT timeout after %d ms (conn_id=%u)",
               SB_CONNECT_TIMEOUT_MS, conn_id);
        if (out_rep) *out_rep = SB_REP_TTL;
        socks5_reply(cfd, SB_REP_TTL);
        /* Send a CLOSE so the peer cleans up if CONNECT_OK is still en
         * route. We mark the conn dead first to prevent the writer from
         * doing any work. */
        pthread_mutex_lock(&conn->mu);
        conn->state = SB_CONN_DEAD;
        conn->fully_torn = true;
        pthread_mutex_unlock(&conn->mu);
        uint8_t cb[1] = { SB_CLOSE_FLAG_RDWR };
        conn_emit(conn, 0, SB_MUX_CLOSE, cb, 1);
        mux_conn_unregister(mux, conn);
        return -1;
    }
    if (out_rep) *out_rep = rep;

    socks5_reply(cfd, rep);

    if (rep != SB_REP_OK) {
        mux_conn_unregister(mux, conn);
        return -1;
    }

    pthread_mutex_lock(&conn->mu);
    conn->state = SB_CONN_OPEN;
    pthread_mutex_unlock(&conn->mu);

    /* Start writer (drains rx_window into cfd). */
    if (start_conn_writer(conn) < 0) {
        if (out_rep) *out_rep = SB_REP_GENERAL;
        mux_conn_unregister(mux, conn);
        return -1;
    }
    atomic_fetch_add(&mux->conns_opened, 1);

    /* Take the pump's reference and become the local->mux pump. */
    pthread_mutex_lock(&mux->table_mu);
    conn->refcount++;
    pthread_mutex_unlock(&mux->table_mu);

    mux_pump_local_to_mux(mux, conn);
    return 0;
}
