#ifndef SAMESBOND_COMMON_H
#define SAMESBOND_COMMON_H

#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SB_MAGIC     0x5B5BU
#define SB_VERSION   3

#define SB_HDR_SIZE      10
#define SB_MUX_HDR_SIZE  9
#define SB_MAX_FRAME     2048
#define SB_MAX_PAYLOAD   (SB_MAX_FRAME - SB_HDR_SIZE)
#define SB_MAX_MUX_DATA  (SB_MAX_PAYLOAD - SB_MUX_HDR_SIZE)

#define SB_DEFAULT_WIN_SIZE     8192
#define SB_DEFAULT_TIMEOUT_MS   250

/* Per-conn reorder window slot count (small: gaps within a conn are at most
 * N_LINKS frames in the load-aware striping design). */
#define SB_DEFAULT_CONN_WIN     256

#define SB_MIN_LINKS 2
#define SB_MAX_LINKS 8

#define SB_DEFAULT_SOCKS_BIND "127.0.0.1"
#define SB_DEFAULT_SOCKS_PORT 8080

#define SB_DEFAULT_REORDER_TIMEOUT_NS ((uint64_t)SB_DEFAULT_TIMEOUT_MS * 1000000ULL)

/* Liveness / heartbeat. */
#define SB_PING_INTERVAL_MS     5000
#define SB_LINK_SILENT_MS       30000
#define SB_CONNECT_TIMEOUT_MS   30000
#define SB_STATS_INTERVAL_MS    5000

/* Per-link tx queue depth, in bytes; mux_send picks the link with the
 * least bytes pending. A slow link saturates its queue and the load
 * balancer naturally avoids it. */
#define SB_DEFAULT_LINK_TX_BYTES (4 * 1024 * 1024)

#define SB_MUX_CONNECT       0x01
#define SB_MUX_CONNECT_OK    0x02
#define SB_MUX_CONNECT_FAIL  0x03
#define SB_MUX_DATA          0x04
#define SB_MUX_CLOSE         0x05
#define SB_MUX_PING          0x06

#define SB_MUX_ATYP_IPV4     0x01
#define SB_MUX_ATYP_DOMAIN   0x03

/* sb_hdr_t.flags interpretation for SB_MUX_CLOSE frames. */
#define SB_CLOSE_FLAG_WR     0x01  /* sender's write side is done (half-close) */
#define SB_CLOSE_FLAG_RDWR   0x02  /* abrupt: peer should drop the conn fully */

#define sb_log(fmt, ...) fprintf(stderr, "[samesbond] " fmt "\n", ##__VA_ARGS__)
#define sb_err(fmt, ...) fprintf(stderr, "[samesbond] ERROR: " fmt "\n", ##__VA_ARGS__)

extern volatile sig_atomic_t sb_running;

uint64_t sb_now_ns(void);

#endif
