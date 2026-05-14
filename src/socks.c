#define _GNU_SOURCE
#include "socks.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define SB_SOCKS_POLL_MS    200

#define SB_SOCKS_VER        0x05
#define SB_SOCKS_AUTH_NONE  0x00
#define SB_SOCKS_AUTH_NOACC 0xFF

#define SB_SOCKS_CMD_CONNECT 0x01
#define SB_SOCKS_CMD_BIND    0x02
#define SB_SOCKS_CMD_UDP     0x03

#define SB_SOCKS_ATYP_IPV4   0x01
#define SB_SOCKS_ATYP_DOMAIN 0x03
#define SB_SOCKS_ATYP_IPV6   0x04

#define SB_SOCKS_REP_OK              0x00
#define SB_SOCKS_REP_GENERAL         0x01
#define SB_SOCKS_REP_CMDNOTSUP       0x07
#define SB_SOCKS_REP_ATYPNOTSUP      0x08

struct sb_socks_worker_node {
    pthread_t                    tid;
    struct sb_socks_worker_node *next;
};

struct sb_socks {
    char            listen_addr[64];
    uint16_t        listen_port;
    sb_mux_t       *mux;
    int             listen_fd;
    pthread_t       listen_tid;
    bool            listen_started;
    atomic_int      stop;
    pthread_mutex_t workers_mu;
    struct sb_socks_worker_node *workers;
};

typedef struct {
    sb_socks_t *srv;
    int         cfd;
} sb_socks_conn_arg_t;

static int set_cloexec(int fd) {
    int fl = fcntl(fd, F_GETFD);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
}

static int read_n(int fd, void *buf, size_t n, atomic_int *stop) {
    uint8_t *p = (uint8_t *)buf;
    size_t   left = n;
    while (left > 0) {
        if (stop && atomic_load(stop)) return -1;
        struct pollfd pfd = {.fd = fd, .events = POLLIN};
        int pr = poll(&pfd, 1, SB_SOCKS_POLL_MS);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (pr == 0) continue;
        ssize_t r = read(fd, p, left);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        p    += (size_t)r;
        left -= (size_t)r;
    }
    return 0;
}

static int write_n(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t left = n;
    while (left > 0) {
        ssize_t w = write(fd, p, left);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p    += (size_t)w;
        left -= (size_t)w;
    }
    return 0;
}

static int send_reply_v4(int cfd, uint8_t rep) {
    uint8_t r[10] = {
        SB_SOCKS_VER, rep, 0x00, SB_SOCKS_ATYP_IPV4,
        0, 0, 0, 0,
        0, 0,
    };
    return write_n(cfd, r, sizeof(r));
}

static void *worker_thread(void *arg) {
    sb_socks_conn_arg_t *ca = (sb_socks_conn_arg_t *)arg;
    sb_socks_t *srv = ca->srv;
    int cfd = ca->cfd;
    free(ca);

    uint8_t hdr[2];
    if (read_n(cfd, hdr, 2, &srv->stop) < 0) { close(cfd); return NULL; }
    if (hdr[0] != SB_SOCKS_VER) { close(cfd); return NULL; }
    uint8_t nmethods = hdr[1];
    if (nmethods == 0) { close(cfd); return NULL; }
    uint8_t methods[256];
    if (read_n(cfd, methods, nmethods, &srv->stop) < 0) { close(cfd); return NULL; }

    bool has_noauth = false;
    for (int i = 0; i < nmethods; i++) {
        if (methods[i] == SB_SOCKS_AUTH_NONE) { has_noauth = true; break; }
    }
    uint8_t mreply[2] = { SB_SOCKS_VER,
                          has_noauth ? SB_SOCKS_AUTH_NONE : SB_SOCKS_AUTH_NOACC };
    if (write_n(cfd, mreply, 2) < 0) { close(cfd); return NULL; }
    if (!has_noauth) { close(cfd); return NULL; }

    uint8_t req[4];
    if (read_n(cfd, req, 4, &srv->stop) < 0) { close(cfd); return NULL; }
    if (req[0] != SB_SOCKS_VER) { close(cfd); return NULL; }
    uint8_t cmd  = req[1];
    uint8_t atyp = req[3];

    if (cmd != SB_SOCKS_CMD_CONNECT) {
        send_reply_v4(cfd, SB_SOCKS_REP_CMDNOTSUP);
        close(cfd);
        return NULL;
    }
    if (atyp == SB_SOCKS_ATYP_IPV6 ||
        (atyp != SB_SOCKS_ATYP_IPV4 && atyp != SB_SOCKS_ATYP_DOMAIN)) {
        send_reply_v4(cfd, SB_SOCKS_REP_ATYPNOTSUP);
        close(cfd);
        return NULL;
    }

    uint8_t  addr_buf[256];
    size_t   addr_len = 0;
    uint16_t port_be  = 0;

    if (atyp == SB_SOCKS_ATYP_IPV4) {
        uint8_t b[6];
        if (read_n(cfd, b, 6, &srv->stop) < 0) { close(cfd); return NULL; }
        memcpy(addr_buf, b, 4);
        addr_len = 4;
        memcpy(&port_be, b + 4, 2);
    } else {
        uint8_t dl;
        if (read_n(cfd, &dl, 1, &srv->stop) < 0) { close(cfd); return NULL; }
        if (dl == 0) { close(cfd); return NULL; }
        if (read_n(cfd, addr_buf, dl, &srv->stop) < 0) { close(cfd); return NULL; }
        addr_len = dl;
        if (read_n(cfd, &port_be, 2, &srv->stop) < 0) { close(cfd); return NULL; }
    }

    /* Hand off cfd to the mux; sb_mux_client_run writes the SOCKS5 reply
     * onto cfd and closes cfd before returning. */
    uint8_t rep = 0;
    (void)sb_mux_client_run(srv->mux,
                            atyp == SB_SOCKS_ATYP_IPV4
                                ? SB_MUX_ATYP_IPV4
                                : SB_MUX_ATYP_DOMAIN,
                            addr_buf, addr_len, port_be, cfd, &rep);
    return NULL;
}

static void *listen_thread(void *arg) {
    sb_socks_t *srv = (sb_socks_t *)arg;
    while (!atomic_load(&srv->stop) && sb_running) {
        struct pollfd pfd = {.fd = srv->listen_fd, .events = POLLIN};
        int pr = poll(&pfd, 1, SB_SOCKS_POLL_MS);
        if (pr < 0) { if (errno == EINTR) continue; break; }
        if (pr == 0) continue;
        struct sockaddr_in ca;
        socklen_t cl = sizeof(ca);
        int cfd = accept4(srv->listen_fd, (struct sockaddr *)&ca, &cl,
                          SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            if (atomic_load(&srv->stop)) break;
            sb_err("socks: accept: %s", strerror(errno));
            break;
        }

        sb_socks_conn_arg_t *ca_arg = (sb_socks_conn_arg_t *)malloc(sizeof(*ca_arg));
        if (!ca_arg) { close(cfd); continue; }
        ca_arg->srv = srv;
        ca_arg->cfd = cfd;

        struct sb_socks_worker_node *node =
            (struct sb_socks_worker_node *)calloc(1, sizeof(*node));
        if (!node) { close(cfd); free(ca_arg); continue; }

        pthread_attr_t attr;
        pthread_attr_init(&attr);
        if (pthread_create(&node->tid, &attr, worker_thread, ca_arg) != 0) {
            sb_err("socks: pthread_create worker: %s", strerror(errno));
            pthread_attr_destroy(&attr);
            close(cfd);
            free(ca_arg);
            free(node);
            continue;
        }
        pthread_attr_destroy(&attr);

        pthread_mutex_lock(&srv->workers_mu);
        node->next = srv->workers;
        srv->workers = node;
        pthread_mutex_unlock(&srv->workers_mu);
    }
    return NULL;
}

int sb_socks_start(sb_socks_t **out,
                   const char *listen_addr,
                   uint16_t    listen_port,
                   sb_mux_t   *mux) {
    if (!out || !listen_addr || !mux || listen_port == 0) {
        errno = EINVAL;
        return -1;
    }

    sb_socks_t *s = (sb_socks_t *)calloc(1, sizeof(*s));
    if (!s) return -1;
    strncpy(s->listen_addr, listen_addr, sizeof(s->listen_addr) - 1);
    s->listen_port = listen_port;
    s->mux         = mux;
    s->listen_fd   = -1;
    atomic_store(&s->stop, 0);
    pthread_mutex_init(&s->workers_mu, NULL);

    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) { goto fail; }
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port   = htons(listen_port);
    if (inet_pton(AF_INET, listen_addr, &sa.sin_addr) != 1) {
        sb_err("socks: invalid listen addr %s", listen_addr);
        close(lfd);
        goto fail;
    }
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        sb_err("socks: bind %s:%u: %s", listen_addr, listen_port, strerror(errno));
        close(lfd);
        goto fail;
    }
    if (listen(lfd, 64) < 0) {
        sb_err("socks: listen: %s", strerror(errno));
        close(lfd);
        goto fail;
    }
    set_cloexec(lfd);
    s->listen_fd = lfd;

    if (pthread_create(&s->listen_tid, NULL, listen_thread, s) != 0) {
        sb_err("socks: pthread_create listener: %s", strerror(errno));
        close(lfd);
        s->listen_fd = -1;
        goto fail;
    }
    s->listen_started = true;

    *out = s;
    return 0;

fail:
    pthread_mutex_destroy(&s->workers_mu);
    free(s);
    return -1;
}

void sb_socks_stop(sb_socks_t *s) {
    if (!s) return;
    atomic_store(&s->stop, 1);
    if (s->listen_fd >= 0) {
        shutdown(s->listen_fd, SHUT_RDWR);
        close(s->listen_fd);
        s->listen_fd = -1;
    }
    if (s->listen_started) {
        pthread_join(s->listen_tid, NULL);
        s->listen_started = false;
    }

    pthread_mutex_lock(&s->workers_mu);
    struct sb_socks_worker_node *head = s->workers;
    s->workers = NULL;
    pthread_mutex_unlock(&s->workers_mu);

    while (head) {
        struct sb_socks_worker_node *n = head->next;
        pthread_join(head->tid, NULL);
        free(head);
        head = n;
    }

    pthread_mutex_destroy(&s->workers_mu);
    free(s);
}
