#define _GNU_SOURCE
#include "streamlink.h"

#include <errno.h>
#include <signal.h>
#include <sys/uio.h>
#include <unistd.h>

#include "common.h"

void sb_stream_init(sb_stream_t *s, int fd_in, int fd_out) {
    s->fd_in  = fd_in;
    s->fd_out = fd_out;
    pthread_mutex_init(&s->write_mu, NULL);
}

void sb_stream_destroy(sb_stream_t *s) {
    pthread_mutex_destroy(&s->write_mu);
}

int sb_read_full(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    size_t   left = n;
    while (left > 0) {
        ssize_t r = read(fd, p, left);
        if (r < 0) {
            /* Bail on shutdown so a wake-up signal (SIGUSR2 from
             * sb_mux_stop, or SIGINT/SIGTERM/SIGHUP that already cleared
             * sb_running) actually terminates this thread instead of
             * re-blocking in another read() on a pipe whose other end
             * may never close. */
            if (errno == EINTR) {
                if (!sb_running) return -1;
                continue;
            }
            return -1;
        }
        if (r == 0) return -1;
        p    += r;
        left -= (size_t)r;
    }
    return 0;
}

int sb_write_full(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t left = n;
    while (left > 0) {
        ssize_t w = write(fd, p, left);
        if (w < 0) {
            if (errno == EINTR) {
                if (!sb_running) return -1;
                continue;
            }
            return -1;
        }
        p    += w;
        left -= (size_t)w;
    }
    return 0;
}

static int sb_stream_resync(int fd, sb_hdr_t *hdr) {
    uint8_t hdrbuf[SB_HDR_SIZE];
    if (sb_read_full(fd, hdrbuf, SB_HDR_SIZE) < 0) return -1;

    int shifts = 0;
    while (shifts < (1 << 20)) {
        if (sb_hdr_unpack_header_only(hdrbuf, SB_HDR_SIZE, hdr) == 0) {
            return 0;
        }
        memmove(hdrbuf, hdrbuf + 1, SB_HDR_SIZE - 1);
        if (sb_read_full(fd, hdrbuf + SB_HDR_SIZE - 1, 1) < 0) return -1;
        shifts++;
    }
    return -1;
}

int sb_stream_read_frame(sb_stream_t *s, sb_hdr_t *hdr,
                         uint8_t *payload, size_t payload_cap,
                         size_t *payload_len_out) {
    uint8_t hdrbuf[SB_HDR_SIZE];
    if (sb_read_full(s->fd_in, hdrbuf, SB_HDR_SIZE) < 0) return -1;

    if (sb_hdr_unpack_header_only(hdrbuf, SB_HDR_SIZE, hdr) < 0) {
        sb_err("stream: lost frame sync, attempting resync");
        if (sb_stream_resync(s->fd_in, hdr) < 0) return -1;
    }

    if ((size_t)hdr->len > payload_cap) {
        sb_err("stream: payload %u larger than buffer %zu",
               (unsigned)hdr->len, payload_cap);
        return -1;
    }
    if (hdr->len > 0) {
        if (sb_read_full(s->fd_in, payload, hdr->len) < 0) return -1;
    }
    if (payload_len_out) *payload_len_out = hdr->len;
    return 0;
}

int sb_stream_write_frame(sb_stream_t *s, const sb_hdr_t *hdr,
                          const void *payload, size_t payload_len) {
    uint8_t framebuf[SB_MAX_FRAME];
    int plen = sb_hdr_pack(framebuf, sizeof(framebuf), hdr, payload, payload_len);
    if (plen < 0) return -1;

    pthread_mutex_lock(&s->write_mu);
    int rc = sb_write_full(s->fd_out, framebuf, (size_t)plen);
    pthread_mutex_unlock(&s->write_mu);
    return rc;
}
