#define _GNU_SOURCE
#include "upload.h"

#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <limits.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sshproc.h"

typedef struct {
    uint32_t state[8];
    uint64_t count;
    uint8_t  buf[64];
} sb_sha256_t;

static const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
};

static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha256_compress(sb_sha256_t *s, const uint8_t b[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)b[i*4] << 24) | ((uint32_t)b[i*4+1] << 16) |
               ((uint32_t)b[i*4+2] << 8) | (uint32_t)b[i*4+3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr(w[i-15], 7)  ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr(w[i-2], 17)  ^ rotr(w[i-2], 19)  ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=s->state[0], b2=s->state[1], c=s->state[2], d=s->state[3];
    uint32_t e=s->state[4], f=s->state[5], g=s->state[6], h=s->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
        uint32_t mj = (a & b2) ^ (a & c) ^ (b2 & c);
        uint32_t t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b2; b2 = a; a = t1 + t2;
    }
    s->state[0]+=a; s->state[1]+=b2; s->state[2]+=c; s->state[3]+=d;
    s->state[4]+=e; s->state[5]+=f;  s->state[6]+=g; s->state[7]+=h;
}

static void sha256_init(sb_sha256_t *s) {
    s->state[0]=0x6a09e667; s->state[1]=0xbb67ae85;
    s->state[2]=0x3c6ef372; s->state[3]=0xa54ff53a;
    s->state[4]=0x510e527f; s->state[5]=0x9b05688c;
    s->state[6]=0x1f83d9ab; s->state[7]=0x5be0cd19;
    s->count = 0;
}

static void sha256_update(sb_sha256_t *s, const uint8_t *data, size_t len) {
    size_t off = s->count % 64;
    s->count += len;
    while (len > 0) {
        size_t take = 64 - off;
        if (take > len) take = len;
        memcpy(s->buf + off, data, take);
        off  = (off + take) % 64;
        data += take;
        len  -= take;
        if (off == 0) sha256_compress(s, s->buf);
    }
}

static void sha256_final(sb_sha256_t *s, uint8_t out[32]) {
    uint64_t bits = s->count * 8;
    size_t off = s->count % 64;
    s->buf[off++] = 0x80;
    if (off > 56) {
        while (off < 64) s->buf[off++] = 0;
        sha256_compress(s, s->buf);
        off = 0;
    }
    while (off < 56) s->buf[off++] = 0;
    for (int i = 7; i >= 0; i--) s->buf[off++] = (uint8_t)(bits >> (i*8));
    sha256_compress(s, s->buf);
    for (int i = 0; i < 8; i++) {
        out[i*4]   = (uint8_t)(s->state[i] >> 24);
        out[i*4+1] = (uint8_t)(s->state[i] >> 16);
        out[i*4+2] = (uint8_t)(s->state[i] >> 8);
        out[i*4+3] = (uint8_t)(s->state[i]);
    }
}

int sb_sha256_file(const char *path, char hex_out[65]) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        sb_err("open %s: %s", path, strerror(errno));
        return -1;
    }
    sb_sha256_t s;
    sha256_init(&s);
    uint8_t buf[64 * 1024];
    while (1) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        sha256_update(&s, buf, (size_t)n);
    }
    close(fd);
    uint8_t digest[32];
    sha256_final(&s, digest);
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        hex_out[i*2]   = hex[digest[i] >> 4];
        hex_out[i*2+1] = hex[digest[i] & 0xf];
    }
    hex_out[64] = '\0';
    return 0;
}

int sb_locate_server_binary(char path_out[512]) {
    char self[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n < 0) {
        sb_err("readlink /proc/self/exe: %s", strerror(errno));
        return -1;
    }
    self[n] = '\0';

    char self_copy[PATH_MAX];
    strncpy(self_copy, self, sizeof(self_copy) - 1);
    self_copy[sizeof(self_copy) - 1] = '\0';
    char *dir = dirname(self_copy);

    const char *candidates[] = {
        "samesbond-server",
        NULL,
    };

    for (int i = 0; candidates[i]; i++) {
        snprintf(path_out, 512, "%s/%s", dir, candidates[i]);
        if (access(path_out, R_OK | X_OK) == 0) return 0;
    }

    static const char *abs[] = {
        "/usr/local/bin/samesbond-server",
        "/usr/bin/samesbond-server",
        NULL,
    };
    for (int i = 0; abs[i]; i++) {
        if (access(abs[i], R_OK | X_OK) == 0) {
            strncpy(path_out, abs[i], 511);
            path_out[511] = '\0';
            return 0;
        }
    }

    sb_err("could not locate samesbond-server binary near %s or in PATH", dir);
    return -1;
}

int sb_upload_ensure(const char *ssh_target, const char *port,
                     const char *local_path, char remote_path_out[256]) {
    char hex[65];
    if (sb_sha256_file(local_path, hex) < 0) return -1;

    snprintf(remote_path_out, 256, "/tmp/samesbond-server.%s", hex);

    char probe[512];
    snprintf(probe, sizeof(probe), "test -x %s", remote_path_out);

    sb_sshproc_opts_t opts = {0};
    opts.ssh_target = ssh_target;
    opts.port = port;
    opts.remote_cmd = probe;

    int rc = sb_sshproc_run_capture(&opts, NULL, 0);
    if (rc == 0) {
        sb_log("server binary already present on remote: %s", remote_path_out);
        return 0;
    }

    sb_log("uploading server binary to %s", remote_path_out);

    char upload_cmd[1024];
    snprintf(upload_cmd, sizeof(upload_cmd),
             "umask 077 && cat > %s.tmp.$$ && chmod 0755 %s.tmp.$$ && mv %s.tmp.$$ %s",
             remote_path_out, remote_path_out, remote_path_out, remote_path_out);

    sb_sshproc_opts_t up_opts = opts;
    up_opts.remote_cmd = upload_cmd;

    int fd = open(local_path, O_RDONLY);
    if (fd < 0) {
        sb_err("open %s: %s", local_path, strerror(errno));
        return -1;
    }
    rc = sb_sshproc_pipe_in(&up_opts, fd);
    close(fd);
    if (rc != 0) {
        sb_err("ssh upload exited with status %d", rc);
        return -1;
    }
    sb_log("uploaded server binary to %s", remote_path_out);
    return 0;
}
