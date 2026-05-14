#ifndef SAMESBOND_SSHPROC_H
#define SAMESBOND_SSHPROC_H

#include <sys/types.h>

#include "common.h"

typedef struct {
    pid_t pid;
    int   stdin_fd;
    int   stdout_fd;
    int   stderr_fd;
} sb_sshproc_t;

typedef struct {
    const char  *ssh_target;
    const char  *port;
    const char  *bind_addr;
    const char  *remote_cmd;
    const char **extra_opts;
    size_t       extra_opts_n;
    bool         capture_stderr;
} sb_sshproc_opts_t;

int  sb_sshproc_spawn(sb_sshproc_t *proc, const sb_sshproc_opts_t *opts);
void sb_sshproc_close(sb_sshproc_t *proc);
int  sb_sshproc_run_capture(const sb_sshproc_opts_t *opts,
                            char *out, size_t out_len);
int  sb_sshproc_pipe_in(const sb_sshproc_opts_t *opts,
                        int payload_fd);

#endif
