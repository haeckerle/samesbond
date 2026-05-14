#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "common.h"
#include "coord.h"
#include "mux.h"
#include "streamlink.h"

volatile sig_atomic_t sb_running = 1;
static volatile sig_atomic_t g_dump_stats = 0;
static sb_mux_t *g_mux_for_stats = NULL;

static char g_coord_sock_path[128] = "";

static void on_signal(int sig) {
    (void)sig;
    sb_running = 0;
}

static void on_usr1(int sig) {
    (void)sig;
    g_dump_stats = 1;
}

/* Empty handler whose only purpose is to interrupt blocked syscalls with
 * EINTR. We send SIGUSR2 with pthread_kill() from sb_mux_stop /
 * run_secondary's shutdown so that rx / relay threads parked in read()
 * on pipes whose write side may never close (sshd holds it; close() on
 * the read side does NOT unblock a sibling thread's pending read on
 * Linux) actually wake up and notice sb_running == 0. */
static void on_wake(int sig) {
    (void)sig;
}

static void install_signal_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP,  &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    struct sigaction sb;
    memset(&sb, 0, sizeof(sb));
    sb.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sb, NULL);

    struct sigaction sw;
    memset(&sw, 0, sizeof(sw));
    sw.sa_handler = on_wake;
    /* No SA_RESTART so that read()/write() actually return EINTR. */
    sigaction(SIGUSR2, &sw, NULL);
}

typedef struct { int from; int to; } sb_relay_arg_t;

static void *relay_thread(void *arg) {
    sb_relay_arg_t *r = (sb_relay_arg_t *)arg;
    uint8_t buf[32 * 1024];
    while (sb_running) {
        ssize_t n = read(r->from, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(r->to, buf + off, n - off);
            if (w < 0) {
                if (errno == EINTR) {
                    if (!sb_running) goto done;
                    continue;
                }
                goto done;
            }
            off += w;
        }
    }
done:
    sb_running = 0;
    shutdown(r->to, SHUT_WR);
    return NULL;
}

static int run_primary(int listen_fd, int n_links) {
    int n_secondaries = n_links - 1;
    int coord_fds[SB_MAX_LINKS];
    for (int i = 0; i < SB_MAX_LINKS; i++) coord_fds[i] = -1;

    sb_log("server primary waiting for %d secondary connection(s) on %s",
           n_secondaries, g_coord_sock_path);
    if (n_secondaries > 0) {
        if (sb_coord_accept_n(listen_fd, n_secondaries, 30, coord_fds) < 0) {
            sb_err("did not receive %d secondary connection(s) within 30s each",
                   n_secondaries);
            close(listen_fd);
            unlink(g_coord_sock_path);
            return 1;
        }
    }
    sb_log("%d secondary(ies) connected", n_secondaries);
    close(listen_fd);
    unlink(g_coord_sock_path);
    g_coord_sock_path[0] = '\0';

    sb_stream_t  streams[SB_MAX_LINKS];
    sb_stream_t *stream_ptrs[SB_MAX_LINKS];
    sb_stream_init(&streams[0], STDIN_FILENO, STDOUT_FILENO);
    stream_ptrs[0] = &streams[0];
    for (int i = 0; i < n_secondaries; i++) {
        sb_stream_init(&streams[i + 1], coord_fds[i], coord_fds[i]);
        stream_ptrs[i + 1] = &streams[i + 1];
    }

    sb_mux_t *mux = NULL;
    if (sb_mux_init(&mux, SB_MUX_ROLE_SERVER, stream_ptrs, n_links,
                    SB_DEFAULT_CONN_WIN,
                    SB_DEFAULT_REORDER_TIMEOUT_NS) < 0) {
        for (int i = 0; i < n_links; i++) sb_stream_destroy(&streams[i]);
        for (int i = 0; i < n_secondaries; i++)
            if (coord_fds[i] >= 0) close(coord_fds[i]);
        return 1;
    }
    if (sb_mux_start(mux) < 0) {
        sb_mux_destroy(mux);
        for (int i = 0; i < n_links; i++) sb_stream_destroy(&streams[i]);
        for (int i = 0; i < n_secondaries; i++)
            if (coord_fds[i] >= 0) close(coord_fds[i]);
        return 1;
    }

    sb_log("server primary running: n_links=%d", n_links);
    g_mux_for_stats = mux;

    while (sb_running) {
        struct timespec ts = { .tv_sec = 1, .tv_nsec = 0 };
        nanosleep(&ts, NULL);
        if (g_dump_stats) {
            g_dump_stats = 0;
            sb_mux_dump_stats(mux);
        }
    }
    g_mux_for_stats = NULL;

    /* For coord_fds (AF_UNIX) shutdown(SHUT_RDWR) is enough to wake any
     * blocked read. The link 0 rx thread is parked on STDIN, a pipe
     * whose write side is held by sshd; we can't wake it by closing or
     * shutting down our side. sb_mux_stop handles that by pthread_kill
     * (SIGUSR2) to the rx threads, which makes their read return EINTR
     * and (with sb_running == 0) bail out of sb_read_full. */
    for (int i = 0; i < n_secondaries; i++) {
        if (coord_fds[i] >= 0) shutdown(coord_fds[i], SHUT_RDWR);
    }

    sb_mux_stop(mux);
    sb_mux_destroy(mux);

    for (int i = 0; i < n_links; i++) sb_stream_destroy(&streams[i]);
    for (int i = 0; i < n_secondaries; i++)
        if (coord_fds[i] >= 0) close(coord_fds[i]);
    return 0;
}

static int run_secondary(int coord_fd) {
    sb_relay_arg_t a = {STDIN_FILENO, coord_fd};
    sb_relay_arg_t b = {coord_fd, STDOUT_FILENO};
    pthread_t ta, tb;
    bool ta_started = false, tb_started = false;
    if (pthread_create(&ta, NULL, relay_thread, &a) == 0) ta_started = true;
    if (pthread_create(&tb, NULL, relay_thread, &b) == 0) tb_started = true;

    sb_log("server secondary relaying");

    /* nanosleep (not pause()) so that sb_running being cleared by a relay
     * thread - e.g. when stdin EOF'd because sshd closed its end of the
     * pipe - is noticed promptly without needing an asynchronous signal. */
    while (sb_running) {
        struct timespec ts = { .tv_sec = 1, .tv_nsec = 0 };
        nanosleep(&ts, NULL);
    }

    /* Wake both relay threads:
     *   ta:  STDIN_FILENO -> coord_fd     (read() on stdin pipe)
     *   tb:  coord_fd     -> STDOUT_FILENO (read() on coord AF_UNIX socket)
     * For the AF_UNIX socket, shutdown(SHUT_RDWR) makes the read return 0.
     * For the stdin pipe, the write side is held by sshd and we can't
     * close that; pthread_kill(SIGUSR2) interrupts the read with EINTR
     * and the loop terminates because sb_running is already 0. */
    shutdown(coord_fd, SHUT_RDWR);
    if (ta_started) pthread_kill(ta, SIGUSR2);
    if (tb_started) pthread_kill(tb, SIGUSR2);

    if (ta_started) pthread_join(ta, NULL);
    if (tb_started) pthread_join(tb, NULL);
    close(coord_fd);
    return 0;
}

static void cleanup_atexit(void) {
    if (g_coord_sock_path[0]) unlink(g_coord_sock_path);
}

static void usage(const char *argv0) {
    fprintf(stderr,
        "Usage: %s --bond-id <hex> --n-links N\n",
        argv0);
}

int main(int argc, char **argv) {
    const char *bond_id = NULL;
    int         n_links = SB_MIN_LINKS;

    static struct option longopts[] = {
        {"bond-id", required_argument, 0, 'i'},
        {"n-links", required_argument, 0, 'L'},
        {"help",    no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };
    int c;
    while ((c = getopt_long(argc, argv, "i:L:h", longopts, NULL)) != -1) {
        switch (c) {
            case 'i': bond_id = optarg; break;
            case 'L': n_links = atoi(optarg); break;
            case 'h': usage(argv[0]); return 0;
            default:  usage(argv[0]); return 1;
        }
    }
    if (!bond_id) {
        usage(argv[0]);
        return 1;
    }
    if (strlen(bond_id) > 32) {
        sb_err("bond-id too long");
        return 1;
    }
    if (n_links < SB_MIN_LINKS || n_links > SB_MAX_LINKS) {
        sb_err("--n-links %d out of range [%d, %d]",
               n_links, SB_MIN_LINKS, SB_MAX_LINKS);
        return 1;
    }

    install_signal_handlers();
    atexit(cleanup_atexit);

    int listen_fd = -1, connect_fd = -1;
    int role = sb_coord_claim_or_join(bond_id, &listen_fd, &connect_fd);
    if (role < 0) return 1;

    if (role == SB_ROLE_PRIMARY) {
        sb_coord_sock_path(bond_id, g_coord_sock_path);
        sb_log("server primary (bond-id=%s, n_links=%d)", bond_id, n_links);
        return run_primary(listen_fd, n_links);
    } else {
        sb_log("server secondary (bond-id=%s)", bond_id);
        return run_secondary(connect_fd);
    }
}
