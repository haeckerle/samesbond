#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "common.h"
#include "iface.h"
#include "mux.h"
#include "socks.h"
#include "sshproc.h"
#include "streamlink.h"
#include "upload.h"

volatile sig_atomic_t sb_running = 1;
static volatile sig_atomic_t g_dump_stats = 0;

typedef struct {
    char dst_ip[16];
    char src_ip[16];
    char ifname[16];
    char gw[16];
    int table_id;
    int rule_pref;
    bool added;
} sb_host_route_t;

static sb_host_route_t g_host_routes[SB_MAX_LINKS];

static void cleanup_host_routes(void) {
  for (int i = 0; i < SB_MAX_LINKS; i++) {
    if (!g_host_routes[i].added)
      continue;
    sb_iface_del_source_policy_host_route(
        g_host_routes[i].dst_ip, g_host_routes[i].src_ip,
        g_host_routes[i].ifname, g_host_routes[i].gw, g_host_routes[i].table_id,
        g_host_routes[i].rule_pref);
    g_host_routes[i].added = false;
  }
}

static void on_signal(int sig) {
    (void)sig;
    sb_running = 0;
}

static void on_usr1(int sig) {
    (void)sig;
    g_dump_stats = 1;
}

/* See server_main.c on_wake() - empty handler used to make pthread_kill()
 * interrupt syscalls in worker threads during shutdown. */
static void on_wake(int sig) {
    (void)sig;
}

static void install_signal_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    struct sigaction sb;
    memset(&sb, 0, sizeof(sb));
    sb.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sb, NULL);

    struct sigaction sw;
    memset(&sw, 0, sizeof(sw));
    sw.sa_handler = on_wake;
    sigaction(SIGUSR2, &sw, NULL);
}

static void parse_ssh_target(const char *target, char user_host[128], char port_out[8]) {
    strncpy(user_host, target, 127);
    user_host[127] = '\0';
    port_out[0] = '\0';
    char *colon = strrchr(user_host, ':');
    if (colon && !strchr(user_host, ']')) {
        *colon = '\0';
        strncpy(port_out, colon + 1, 7);
        port_out[7] = '\0';
    }
}

static int make_bond_id(char out[17]) {
    uint8_t r[8];
    if (getrandom(r, sizeof(r), 0) != (ssize_t)sizeof(r)) return -1;
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        out[i*2]   = hex[r[i] >> 4];
        out[i*2+1] = hex[r[i] & 0xf];
    }
    out[16] = '\0';
    return 0;
}

/* Parse a comma-separated list of ifaces into ifaces[]. Returns count or -1. */
static int parse_ifaces(const char *spec, const char *ifaces[SB_MAX_LINKS]) {
    static char buf[256];
    strncpy(buf, spec, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    int n = 0;
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",", &save); tok;
         tok = strtok_r(NULL, ",", &save)) {
        while (*tok == ' ' || *tok == '\t') tok++;
        size_t l = strlen(tok);
        while (l > 0 && (tok[l-1] == ' ' || tok[l-1] == '\t')) tok[--l] = '\0';
        if (l == 0) continue;
        if (n >= SB_MAX_LINKS) return -1;
        ifaces[n++] = tok;
    }
    return n;
}

/* Parse "ADDR:PORT" or "ADDR" (uses default port). Returns 0 on success. */
static int parse_listen(const char *spec, char addr_out[64], uint16_t *port_out) {
    char buf[64];
    size_t l = strlen(spec);
    if (l >= sizeof(buf)) return -1;
    memcpy(buf, spec, l);
    buf[l] = '\0';
    char *colon = strrchr(buf, ':');
    if (colon && !strchr(buf, ']')) {
        *colon = '\0';
        int p = atoi(colon + 1);
        if (p <= 0 || p > 65535) return -1;
        *port_out = (uint16_t)p;
    } else {
        *port_out = SB_DEFAULT_SOCKS_PORT;
    }
    size_t al = strlen(buf);
    if (al >= 64) return -1;
    memcpy(addr_out, buf, al);
    addr_out[al] = '\0';
    return 0;
}

static void usage(const char *argv0) {
    fprintf(stderr,
        "Usage: %s --ifaces <iface1>,<iface2>[,...,iface%d] --ssh <user@host[:port]> [options]\n"
        "  --ifaces LIST            %d to %d comma-separated physical interfaces\n"
        "  --ssh TARGET             SSH target user@host or user@host:port\n"
        "  --listen ADDR[:PORT]     SOCKS5 listen address (default %s:%d)\n"
        "  --ssh-opt \"<opt>\"        extra option passed to ssh (repeatable)\n"
        "  --win N                  per-conn reorder window in slots (default %d)\n"
        "  --timeout-ms N           accepted for compat; ignored (strict never-skip reorder)\n"
        "  --no-pin-routes          do not pin <server-ip>/32 host routes via each iface\n"
        "  -h, --help               this help\n"
        "\n"
        "  Send SIGUSR1 to dump live stats. Bond is torn down if any SSH link\n"
        "  goes silent for >%d ms.\n",
        argv0, SB_MAX_LINKS, SB_MIN_LINKS, SB_MAX_LINKS,
        SB_DEFAULT_SOCKS_BIND, SB_DEFAULT_SOCKS_PORT,
        SB_DEFAULT_CONN_WIN, SB_LINK_SILENT_MS);
}

int main(int argc, char **argv) {
    const char *ifaces_spec = NULL;
    const char *ssh_target  = NULL;
    const char *listen_spec = NULL;
    int         win_size    = SB_DEFAULT_CONN_WIN;
    int         timeout_ms  = SB_DEFAULT_TIMEOUT_MS;
    bool        pin_routes  = true;

    const char *ssh_extra[16];
    size_t      ssh_extra_n = 0;

    static struct option longopts[] = {
        {"ifaces",         required_argument, 0, 'I'},
        {"ssh",            required_argument, 0, 's'},
        {"listen",         required_argument, 0, 'L'},
        {"ssh-opt",        required_argument, 0, 'O'},
        {"win",            required_argument, 0, 'w'},
        {"timeout-ms",     required_argument, 0, 't'},
        {"no-pin-routes",  no_argument,       0, 'N'},
        {"help",           no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    int c;
    while ((c = getopt_long(argc, argv, "I:s:L:O:w:t:Nh", longopts, NULL)) != -1) {
        switch (c) {
            case 'I': ifaces_spec = optarg; break;
            case 's': ssh_target  = optarg; break;
            case 'L': listen_spec = optarg; break;
            case 'O':
                if (ssh_extra_n < sizeof(ssh_extra) / sizeof(ssh_extra[0]))
                    ssh_extra[ssh_extra_n++] = optarg;
                break;
            case 'w': win_size   = atoi(optarg); break;
            case 't': timeout_ms = atoi(optarg); break;
            case 'N': pin_routes = false; break;
            case 'h': usage(argv[0]); return 0;
            default:  usage(argv[0]); return 1;
        }
    }

    if (!ifaces_spec || !ssh_target) {
        usage(argv[0]);
        return 1;
    }
    if (win_size <= 0 || win_size > (1 << 20) || timeout_ms <= 0) {
        sb_err("invalid window or timeout");
        return 1;
    }

    const char *ifaces[SB_MAX_LINKS];
    int n_links = parse_ifaces(ifaces_spec, ifaces);
    if (n_links < SB_MIN_LINKS || n_links > SB_MAX_LINKS) {
        sb_err("need %d to %d interfaces in --ifaces", SB_MIN_LINKS, SB_MAX_LINKS);
        return 1;
    }

    char socks_bind[64] = SB_DEFAULT_SOCKS_BIND;
    uint16_t socks_port = SB_DEFAULT_SOCKS_PORT;
    if (listen_spec) {
        if (parse_listen(listen_spec, socks_bind, &socks_port) < 0) {
            sb_err("invalid --listen %s", listen_spec);
            return 1;
        }
    }

    install_signal_handlers();

    char user_host[128], port[8];
    parse_ssh_target(ssh_target, user_host, port);

    char host_only[128];
    const char *at = strrchr(user_host, '@');
    strncpy(host_only, at ? at + 1 : user_host, sizeof(host_only) - 1);
    host_only[sizeof(host_only) - 1] = '\0';

    char server_public_ip[16];
    if (sb_iface_resolve_host(host_only, server_public_ip) < 0) {
        sb_err("could not resolve SSH host %s", host_only);
        return 1;
    }

    char iface_ips[SB_MAX_LINKS][16];
    for (int i = 0; i < n_links; i++) {
        if (sb_iface_ipv4_str(ifaces[i], iface_ips[i]) < 0) {
            sb_err("%s has no IPv4 address", ifaces[i]);
            return 1;
        }
    }

    char local_server_bin[512];
    if (sb_locate_server_binary(local_server_bin) < 0) return 1;

    char remote_server_path[256];
    if (sb_upload_ensure(user_host, port[0] ? port : NULL,
                         local_server_bin, remote_server_path) < 0) {
        return 1;
    }

    char bond_id[17];
    if (make_bond_id(bond_id) < 0) {
        sb_err("getrandom failed");
        return 1;
    }

    char remote_cmd[512];
    snprintf(remote_cmd, sizeof(remote_cmd),
             "%s --bond-id %s --n-links %d",
             remote_server_path, bond_id, n_links);

    if (pin_routes) {
      int table_base = 10000 + ((int)getpid() % 1000) * SB_MAX_LINKS;
      int pref_base = 20000 + ((int)getpid() % 1000) * SB_MAX_LINKS;
      for (int i = 0; i < n_links; i++) {
        char iface_gw[16] = {0};
        if (sb_iface_default_route_for_iface(ifaces[i], iface_gw) < 0) {
          sb_log("note: no default route on %s; skipping pinned host route "
                 "for this link (rely on source-policy routing if configured)",
                 ifaces[i]);
          continue;
        }

        snprintf(g_host_routes[i].dst_ip, 16, "%s", server_public_ip);
        snprintf(g_host_routes[i].src_ip, 16, "%s", iface_ips[i]);
        snprintf(g_host_routes[i].ifname, 16, "%s", ifaces[i]);
        snprintf(g_host_routes[i].gw, 16, "%s", iface_gw);
        g_host_routes[i].table_id = table_base + i;
        g_host_routes[i].rule_pref = pref_base + i;

        if (sb_iface_add_source_policy_host_route(
                g_host_routes[i].dst_ip, g_host_routes[i].src_ip,
                g_host_routes[i].ifname, g_host_routes[i].gw,
                g_host_routes[i].table_id, g_host_routes[i].rule_pref) == 0) {
          g_host_routes[i].added = true;
        } else {
          sb_err("failed to install source-policy route for %s (%s). "
                 "Run with sudo/CAP_NET_ADMIN or use --no-pin-routes",
                 ifaces[i], iface_ips[i]);
          cleanup_host_routes();
          return 1;
        }
      }
    }

    sb_sshproc_t procs[SB_MAX_LINKS];
    memset(procs, 0, sizeof(procs));
    for (int i = 0; i < SB_MAX_LINKS; i++) {
        procs[i].pid       = -1;
        procs[i].stdin_fd  = -1;
        procs[i].stdout_fd = -1;
        procs[i].stderr_fd = -1;
    }

    for (int i = 0; i < n_links; i++) {
        sb_sshproc_opts_t o = {0};
        o.ssh_target     = user_host;
        o.port           = port[0] ? port : NULL;
        o.bind_addr      = iface_ips[i];
        o.remote_cmd     = remote_cmd;
        o.extra_opts     = ssh_extra;
        o.extra_opts_n   = ssh_extra_n;
        o.capture_stderr = false;
        if (sb_sshproc_spawn(&procs[i], &o) < 0) {
            sb_err("failed to spawn ssh for link %d", i);
            for (int j = 0; j < i; j++) sb_sshproc_close(&procs[j]);
            goto cleanup_routes;
        }
        sb_log("link %d ssh spawned (pid=%d, bind=%s)",
               i, (int)procs[i].pid, iface_ips[i]);
    }

    sb_stream_t  streams[SB_MAX_LINKS];
    sb_stream_t *stream_ptrs[SB_MAX_LINKS];
    for (int i = 0; i < n_links; i++) {
        sb_stream_init(&streams[i], procs[i].stdout_fd, procs[i].stdin_fd);
        stream_ptrs[i] = &streams[i];
    }

    sb_mux_t *mux = NULL;
    if (sb_mux_init(&mux, SB_MUX_ROLE_CLIENT, stream_ptrs, n_links,
                    (size_t)win_size,
                    (uint64_t)timeout_ms * 1000000ULL) < 0) {
        sb_err("sb_mux_init failed");
        for (int i = 0; i < n_links; i++) sb_stream_destroy(&streams[i]);
        for (int i = 0; i < n_links; i++) sb_sshproc_close(&procs[i]);
        goto cleanup_routes;
    }
    if (sb_mux_start(mux) < 0) {
        sb_err("sb_mux_start failed");
        sb_mux_destroy(mux);
        for (int i = 0; i < n_links; i++) sb_stream_destroy(&streams[i]);
        for (int i = 0; i < n_links; i++) sb_sshproc_close(&procs[i]);
        goto cleanup_routes;
    }

    sb_socks_t *socks = NULL;
    if (sb_socks_start(&socks, socks_bind, socks_port, mux) < 0) {
        sb_err("failed to start SOCKS5 on %s:%u", socks_bind, socks_port);
        sb_mux_stop(mux);
        sb_mux_destroy(mux);
        for (int i = 0; i < n_links; i++) sb_stream_destroy(&streams[i]);
        for (int i = 0; i < n_links; i++) sb_sshproc_close(&procs[i]);
        goto cleanup_routes;
    }

    char ifaces_joined[128] = "";
    {
        size_t off = 0;
        for (int i = 0; i < n_links; i++) {
            int w = snprintf(ifaces_joined + off, sizeof(ifaces_joined) - off,
                             "%s%s", (i == 0) ? "" : "+", ifaces[i]);
            if (w < 0 || (size_t)w >= sizeof(ifaces_joined) - off) break;
            off += (size_t)w;
        }
    }
    sb_log("samesbond up: SOCKS5 %s:%u -> %s via %s (n_links=%d, conn_win=%d, bond-id=%s)",
           socks_bind, socks_port, ssh_target, ifaces_joined,
           n_links, win_size, bond_id);
    (void)timeout_ms;

    while (sb_running) {
        struct timespec ts = { .tv_sec = 1, .tv_nsec = 0 };
        nanosleep(&ts, NULL);
        if (g_dump_stats) {
            g_dump_stats = 0;
            sb_mux_dump_stats(mux);
        }
    }

    sb_log("shutting down");
    /* Shutdown order matters - get it wrong and we hang in pthread_join.
     *
     * 1. Kill SSH children first. Their stdio pipes close, which unblocks
     *    the mux rx/tx threads that are blocked in read/write on those
     *    pipes. Without this, sb_mux_stop's pthread_join on rx threads
     *    would block forever when shutdown is triggered programmatically
     *    (no SIGINT to propagate to the children).
     * 2. sb_mux_stop next. It sets the stopping flag, shuts down every
     *    open conn fd with SHUT_RDWR (which unblocks any SOCKS worker
     *    that is parked inside mux_pump_local_to_mux's read(cfd)), and
     *    joins its own rx/tx/heartbeat/stats threads.
     * 3. sb_socks_stop last. Its workers have either already exited
     *    (their pump's read returned and sb_mux_client_run returned) or
     *    are about to; the pthread_joins inside complete quickly.
     *
     * Doing sb_socks_stop before sb_mux_stop deadlocks: the SOCKS workers
     * holding live conns are blocked in pump read() until the conn fd is
     * shut down by sb_mux_stop, but we can't get there from inside
     * sb_socks_stop's join loop. */
    for (int i = 0; i < n_links; i++) {
        if (procs[i].pid > 0) kill(procs[i].pid, SIGTERM);
    }
    sb_mux_stop(mux);
    sb_socks_stop(socks);
    sb_mux_destroy(mux);
    for (int i = 0; i < n_links; i++) sb_stream_destroy(&streams[i]);
    for (int i = 0; i < n_links; i++) sb_sshproc_close(&procs[i]);

cleanup_routes:
  cleanup_host_routes();
  return 0;
}
