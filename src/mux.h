#ifndef SAMESBOND_MUX_H
#define SAMESBOND_MUX_H

#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#include "common.h"
#include "reorder.h"
#include "streamlink.h"

typedef enum {
    SB_MUX_ROLE_CLIENT = 0,
    SB_MUX_ROLE_SERVER = 1,
} sb_mux_role_t;

typedef struct sb_mux sb_mux_t;

/* Initialize a mux. `conn_win` is the per-conn reorder window size (in
 * frames). The `timeout_ns` argument is accepted for API compatibility
 * but is ignored: the per-conn reorder is strict (never skip) because
 * SSH-over-TCP is reliable. Out-of-order delivery is bounded by `conn_win`
 * which provides backpressure to the slow link's rx thread. */
int  sb_mux_init(sb_mux_t **out, sb_mux_role_t role,
                 sb_stream_t **streams, int n_links,
                 size_t conn_win, uint64_t timeout_ns);
int  sb_mux_start(sb_mux_t *mux);
void sb_mux_stop(sb_mux_t *mux);
void sb_mux_destroy(sb_mux_t *mux);

/* Dump current per-link / mux-level stats to stderr. Safe to call from
 * a signal handler context only if you call it via a serializing flag
 * (we do that from main.c via SIGUSR1 → sets a flag → main loop calls
 * this). */
void sb_mux_dump_stats(sb_mux_t *mux);

/*
 * Client side: open a TCP conn through the mux and pump cfd <-> peer until
 * the conn is closed.
 *
 *   atyp:    SB_MUX_ATYP_IPV4 or SB_MUX_ATYP_DOMAIN
 *   addr:    for IPv4, 4 bytes of network-order address;
 *            for DOMAIN, the ASCII hostname (no NUL needed)
 *   addr_len: 4 for IPv4; 1..255 for DOMAIN
 *   port_be:  port in network byte order
 *   cfd:     the SOCKS client's accepted TCP socket; the mux takes ownership
 *            of cfd: it will write the SOCKS5 reply on it and close it on return
 *
 * Returns:
 *   0 on CONNECT_OK and run-to-completion (peer closed or local EOF).
 *  -1 on CONNECT_FAIL or transport error.
 * In both cases the mux writes the SOCKS5 reply onto cfd (using *out_rep)
 * before returning, and closes cfd before returning.
 */
int sb_mux_client_run(sb_mux_t *mux,
                      uint8_t atyp,
                      const uint8_t *addr, size_t addr_len,
                      uint16_t port_be,
                      int cfd,
                      uint8_t *out_rep);

#endif
