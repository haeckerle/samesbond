#ifndef SAMESBOND_SOCKS_H
#define SAMESBOND_SOCKS_H

#include "common.h"
#include "mux.h"

typedef struct sb_socks sb_socks_t;

/*
 * Start a local SOCKS5 listener. Each accepted SOCKS5 CONNECT is handed to
 * the supplied mux (which transports the connection over the bonded SSH
 * links to the server). The mux must outlive the listener.
 */
int  sb_socks_start(sb_socks_t **out,
                    const char *listen_addr,
                    uint16_t    listen_port,
                    sb_mux_t   *mux);

void sb_socks_stop(sb_socks_t *s);

#endif
