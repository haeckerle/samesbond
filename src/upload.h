#ifndef SAMESBOND_UPLOAD_H
#define SAMESBOND_UPLOAD_H

#include "common.h"

int sb_sha256_file(const char *path, char hex_out[65]);

int sb_upload_ensure(const char *ssh_target, const char *port,
                     const char *local_path, char remote_path_out[256]);

int sb_locate_server_binary(char path_out[512]);

#endif
