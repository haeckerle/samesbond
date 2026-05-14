#define _GNU_SOURCE
#include "coord.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

int sb_coord_sock_path(const char *bond_id, char out[128]) {
    if (snprintf(out, 128, "/tmp/samesbond.%s.sock", bond_id) >= 128) return -1;
    return 0;
}

static int try_listen(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    size_t plen = strlen(path);
    if (plen >= sizeof(sa.sun_path)) { close(fd); errno = ENAMETOOLONG; return -1; }
    memcpy(sa.sun_path, path, plen + 1);

    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    if (chmod(path, 0600) < 0) {
        int e = errno;
        unlink(path);
        close(fd);
        errno = e;
        return -1;
    }
    if (listen(fd, SB_MAX_LINKS - 1) < 0) {
        int e = errno;
        unlink(path);
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

static int try_connect(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    size_t plen = strlen(path);
    if (plen >= sizeof(sa.sun_path)) { close(fd); errno = ENAMETOOLONG; return -1; }
    memcpy(sa.sun_path, path, plen + 1);

    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

int sb_coord_claim_or_join(const char *bond_id,
                           int *listen_fd_out,
                           int *connect_fd_out) {
    char path[128];
    if (sb_coord_sock_path(bond_id, path) < 0) return -1;

    int listen_fd = try_listen(path);
    if (listen_fd >= 0) {
        *listen_fd_out = listen_fd;
        *connect_fd_out = -1;
        return SB_ROLE_PRIMARY;
    }
    if (errno != EADDRINUSE) {
        sb_err("coord bind %s: %s", path, strerror(errno));
        return -1;
    }

    int connect_fd = -1;
    for (int retry = 0; retry < 300; retry++) {
        connect_fd = try_connect(path);
        if (connect_fd >= 0) break;
        if (errno == ECONNREFUSED) {
            if (unlink(path) == 0) {
                listen_fd = try_listen(path);
                if (listen_fd >= 0) {
                    *listen_fd_out = listen_fd;
                    *connect_fd_out = -1;
                    return SB_ROLE_PRIMARY;
                }
            }
        }
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 100 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    if (connect_fd < 0) {
        sb_err("coord connect %s: %s", path, strerror(errno));
        return -1;
    }
    *listen_fd_out = -1;
    *connect_fd_out = connect_fd;
    return SB_ROLE_SECONDARY;
}

int sb_coord_accept(int listen_fd, int timeout_sec) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(listen_fd, &rfds);
    struct timeval tv = {.tv_sec = timeout_sec, .tv_usec = 0};
    int rc = select(listen_fd + 1, &rfds, NULL, NULL, timeout_sec > 0 ? &tv : NULL);
    if (rc <= 0) return -1;
    int fd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
    if (fd < 0) {
        sb_err("coord accept: %s", strerror(errno));
        return -1;
    }
    return fd;
}

int sb_coord_accept_n(int listen_fd, int n, int timeout_sec, int out_fds[]) {
    for (int i = 0; i < n; i++) out_fds[i] = -1;
    for (int i = 0; i < n; i++) {
        int fd = sb_coord_accept(listen_fd, timeout_sec);
        if (fd < 0) {
            for (int j = 0; j < i; j++) {
                if (out_fds[j] >= 0) {
                    close(out_fds[j]);
                    out_fds[j] = -1;
                }
            }
            return -1;
        }
        out_fds[i] = fd;
    }
    return 0;
}
