#ifndef SAMESBOND_COORD_H
#define SAMESBOND_COORD_H

#include "common.h"

typedef enum {
    SB_ROLE_PRIMARY,
    SB_ROLE_SECONDARY,
} sb_role_t;

int sb_coord_sock_path(const char *bond_id, char out[128]);

int sb_coord_claim_or_join(const char *bond_id,
                           int *listen_fd_out,
                           int *connect_fd_out);

int sb_coord_accept(int listen_fd, int timeout_sec);

int sb_coord_accept_n(int listen_fd, int n, int timeout_sec, int out_fds[]);

#endif
