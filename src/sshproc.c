#define _GNU_SOURCE
#include "sshproc.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static void build_argv(const sb_sshproc_opts_t *opts, char **argv, int *argc_out) {
    int i = 0;
    argv[i++] = (char *)"ssh";
    argv[i++] = (char *)"-T";
    argv[i++] = (char *)"-o";
    argv[i++] = (char *)"BatchMode=yes";
    argv[i++] = (char *)"-o";
    argv[i++] = (char *)"ServerAliveInterval=5";
    argv[i++] = (char *)"-o";
    argv[i++] = (char *)"ServerAliveCountMax=3";
    argv[i++] = (char *)"-o";
    argv[i++] = (char *)"ExitOnForwardFailure=yes";
    argv[i++] = (char *)"-o";
    argv[i++] = (char *)"ControlMaster=no";
    argv[i++] = (char *)"-o";
    argv[i++] = (char *)"ControlPath=none";
    argv[i++] = (char *)"-o";
    argv[i++] = (char *)"LogLevel=ERROR";
    /* Compression on the SSH channel adds latency variance which hurts the
     * load balancer; the bond's payloads are typically already compressed
     * (TLS, HTTPS, etc.) so SSH compression yields little benefit. */
    argv[i++] = (char *)"-o";
    argv[i++] = (char *)"Compression=no";
    /* Prefer throughput QoS on the underlying TCP socket to avoid the
     * interactive (low-delay) class which can deprioritize bulk bytes. */
    argv[i++] = (char *)"-o";
    argv[i++] = (char *)"IPQoS=throughput throughput";
    /* Larger TCP send/receive buffers reduce the chance that a single
     * bursty link blocks our tx queue. (No-op on systems that don't
     * support the option; harmless.) */
    argv[i++] = (char *)"-o";
    argv[i++] = (char *)"TCPKeepAlive=yes";

    if (opts->bind_addr && opts->bind_addr[0]) {
        argv[i++] = (char *)"-b";
        argv[i++] = (char *)opts->bind_addr;
    }
    if (opts->port && opts->port[0]) {
        argv[i++] = (char *)"-p";
        argv[i++] = (char *)opts->port;
    }
    for (size_t k = 0; k < opts->extra_opts_n; k++) {
        argv[i++] = (char *)opts->extra_opts[k];
    }
    argv[i++] = (char *)opts->ssh_target;
    argv[i++] = (char *)opts->remote_cmd;
    argv[i]   = NULL;
    if (argc_out) *argc_out = i;
}

int sb_sshproc_spawn(sb_sshproc_t *proc, const sb_sshproc_opts_t *opts) {
    int in_pipe[2]  = {-1, -1};
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};

    if (pipe(in_pipe) < 0 || pipe(out_pipe) < 0) {
        sb_err("pipe: %s", strerror(errno));
        goto fail;
    }
    if (opts->capture_stderr && pipe(err_pipe) < 0) {
        sb_err("pipe: %s", strerror(errno));
        goto fail;
    }

    pid_t pid = fork();
    if (pid < 0) {
        sb_err("fork: %s", strerror(errno));
        goto fail;
    }
    if (pid == 0) {
        dup2(in_pipe[0],  STDIN_FILENO);
        dup2(out_pipe[1], STDOUT_FILENO);
        if (opts->capture_stderr) {
            dup2(err_pipe[1], STDERR_FILENO);
        }
        close(in_pipe[0]); close(in_pipe[1]);
        close(out_pipe[0]); close(out_pipe[1]);
        if (opts->capture_stderr) {
            close(err_pipe[0]); close(err_pipe[1]);
        }

        char *argv[64];
        build_argv(opts, argv, NULL);
        execvp("ssh", argv);
        _exit(127);
    }

    close(in_pipe[0]);
    close(out_pipe[1]);
    if (opts->capture_stderr) close(err_pipe[1]);

    proc->pid       = pid;
    proc->stdin_fd  = in_pipe[1];
    proc->stdout_fd = out_pipe[0];
    proc->stderr_fd = opts->capture_stderr ? err_pipe[0] : -1;
    return 0;

fail:
    if (in_pipe[0]  >= 0) close(in_pipe[0]);
    if (in_pipe[1]  >= 0) close(in_pipe[1]);
    if (out_pipe[0] >= 0) close(out_pipe[0]);
    if (out_pipe[1] >= 0) close(out_pipe[1]);
    if (err_pipe[0] >= 0) close(err_pipe[0]);
    if (err_pipe[1] >= 0) close(err_pipe[1]);
    return -1;
}

void sb_sshproc_close(sb_sshproc_t *proc) {
    if (proc->stdin_fd  >= 0) { close(proc->stdin_fd);  proc->stdin_fd  = -1; }
    if (proc->stdout_fd >= 0) { close(proc->stdout_fd); proc->stdout_fd = -1; }
    if (proc->stderr_fd >= 0) { close(proc->stderr_fd); proc->stderr_fd = -1; }
    if (proc->pid > 0) {
        kill(proc->pid, SIGTERM);
        int status = 0;
        waitpid(proc->pid, &status, 0);
        proc->pid = -1;
    }
}

int sb_sshproc_run_capture(const sb_sshproc_opts_t *opts,
                           char *out, size_t out_len) {
    sb_sshproc_t p = {.pid = -1, .stdin_fd = -1, .stdout_fd = -1, .stderr_fd = -1};
    sb_sshproc_opts_t o = *opts;
    o.capture_stderr = false;
    if (sb_sshproc_spawn(&p, &o) < 0) return -1;
    close(p.stdin_fd); p.stdin_fd = -1;

    size_t total = 0;
    if (out && out_len > 0) {
        while (total + 1 < out_len) {
            ssize_t n = read(p.stdout_fd, out + total, out_len - 1 - total);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            total += (size_t)n;
        }
        out[total] = '\0';
    } else {
        char buf[256];
        while (read(p.stdout_fd, buf, sizeof(buf)) > 0) {}
    }

    close(p.stdout_fd); p.stdout_fd = -1;
    int status = 0;
    waitpid(p.pid, &status, 0);
    p.pid = -1;
    if (!WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}

int sb_sshproc_pipe_in(const sb_sshproc_opts_t *opts, int payload_fd) {
    sb_sshproc_t p = {.pid = -1, .stdin_fd = -1, .stdout_fd = -1, .stderr_fd = -1};
    if (sb_sshproc_spawn(&p, opts) < 0) return -1;

    uint8_t buf[64 * 1024];
    while (1) {
        ssize_t r = read(payload_fd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR) continue;
            sb_err("read upload payload: %s", strerror(errno));
            close(p.stdin_fd); p.stdin_fd = -1;
            close(p.stdout_fd); p.stdout_fd = -1;
            waitpid(p.pid, NULL, 0);
            return -1;
        }
        if (r == 0) break;
        uint8_t *q = buf;
        ssize_t  left = r;
        while (left > 0) {
            ssize_t w = write(p.stdin_fd, q, left);
            if (w < 0) {
                if (errno == EINTR) continue;
                sb_err("ssh write: %s", strerror(errno));
                close(p.stdin_fd); p.stdin_fd = -1;
                close(p.stdout_fd); p.stdout_fd = -1;
                waitpid(p.pid, NULL, 0);
                return -1;
            }
            q    += w;
            left -= w;
        }
    }
    close(p.stdin_fd); p.stdin_fd = -1;

    char drain[256];
    while (read(p.stdout_fd, drain, sizeof(drain)) > 0) {}
    close(p.stdout_fd); p.stdout_fd = -1;

    int status = 0;
    waitpid(p.pid, &status, 0);
    p.pid = -1;
    if (!WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}
