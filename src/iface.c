#define _GNU_SOURCE
#include "iface.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <linux/if.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

int sb_iface_ipv4_str(const char *ifname, char out[16]) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    ifr.ifr_addr.sa_family = AF_INET;

    if (ioctl(s, SIOCGIFADDR, &ifr) < 0) {
        close(s);
        return -1;
    }
    close(s);

    struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
    if (!inet_ntop(AF_INET, &sin->sin_addr, out, 16)) return -1;
    return 0;
}

int sb_iface_resolve_host(const char *host, char out[16]) {
    struct addrinfo hints = {0};
    struct addrinfo *res = NULL;

    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) {
        return -1;
    }

    struct sockaddr_in *sin = (struct sockaddr_in *)res->ai_addr;
    int rc = inet_ntop(AF_INET, &sin->sin_addr, out, 16) ? 0 : -1;
    freeaddrinfo(res);
    return rc;
}

int sb_iface_default_route_for_iface(const char *ifname, char gw_out[16]) {
  FILE *fp = fopen("/proc/net/route", "r");
  if (!fp)
    return -1;

  char line[512];
  if (!fgets(line, sizeof(line), fp)) {
    fclose(fp);
    return -1;
  }

  int found = -1;
  while (fgets(line, sizeof(line), fp)) {
    char iface[32];
    unsigned long dest, gw, flags, mask;
    unsigned int refcnt, use, metric, mtu, win, irtt;
    int n =
        sscanf(line, "%31s %lx %lx %lx %u %u %u %lx %u %u %u", iface, &dest,
               &gw, &flags, &refcnt, &use, &metric, &mask, &mtu, &win, &irtt);
    if (n < 8)
      continue;
    if (dest != 0)
      continue;
    if (ifname && ifname[0] && strcmp(ifname, iface) != 0)
      continue;

    struct in_addr a;
    a.s_addr = (in_addr_t)gw;
    if (!inet_ntop(AF_INET, &a, gw_out, 16)) {
      fclose(fp);
      return -1;
    }
    found = 0;
    break;
  }
  fclose(fp);
  return found;
}

int sb_iface_default_route(char ifname_out[16], char gw_out[16]) {
    FILE *fp = fopen("/proc/net/route", "r");
    if (!fp) return -1;

    char line[512];
    if (!fgets(line, sizeof(line), fp)) {
        fclose(fp);
        return -1;
    }

    int found = -1;
    while (fgets(line, sizeof(line), fp)) {
        char iface[32];
        unsigned long dest, gw, flags, mask;
        unsigned int  refcnt, use, metric, mtu, win, irtt;
        int n = sscanf(line, "%31s %lx %lx %lx %u %u %u %lx %u %u %u",
                       iface, &dest, &gw, &flags, &refcnt, &use,
                       &metric, &mask, &mtu, &win, &irtt);
        if (n < 8) continue;
        if (dest != 0) continue;

        strncpy(ifname_out, iface, 15);
        ifname_out[15] = '\0';

        struct in_addr a;
        a.s_addr = (in_addr_t)gw;
        if (!inet_ntop(AF_INET, &a, gw_out, 16)) {
            fclose(fp);
            return -1;
        }
        found = 0;
        break;
    }
    fclose(fp);
    return found;
}

static int sb_run(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    if (!WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}

int sb_iface_add_host_route(const char *dst_ip, const char *via_ifname,
                            const char *via_gw) {
    char *argv[16];
    int i = 0;
    argv[i++] = (char *)"ip";
    argv[i++] = (char *)"route";
    argv[i++] = (char *)"add";
    argv[i++] = (char *)dst_ip;
    if (via_gw && via_gw[0] && strcmp(via_gw, "0.0.0.0") != 0) {
        argv[i++] = (char *)"via";
        argv[i++] = (char *)via_gw;
    }
    argv[i++] = (char *)"dev";
    argv[i++] = (char *)via_ifname;
    argv[i] = NULL;
    int rc = sb_run(argv);
    if (rc == 2) {
      sb_log("note: host route already present or conflicts: %s via %s dev %s",
             dst_ip, via_gw ? via_gw : "(direct)", via_ifname);
    } else if (rc != 0) {
      sb_err("ip route add %s via %s dev %s -> %d", dst_ip,
             via_gw ? via_gw : "(direct)", via_ifname, rc);
    }
    return rc;
}

int sb_iface_del_host_route(const char *dst_ip, const char *via_ifname,
                            const char *via_gw) {
    char *argv[16];
    int i = 0;
    argv[i++] = (char *)"ip";
    argv[i++] = (char *)"route";
    argv[i++] = (char *)"del";
    argv[i++] = (char *)dst_ip;
    if (via_gw && via_gw[0] && strcmp(via_gw, "0.0.0.0") != 0) {
        argv[i++] = (char *)"via";
        argv[i++] = (char *)via_gw;
    }
    argv[i++] = (char *)"dev";
    argv[i++] = (char *)via_ifname;
    argv[i] = NULL;
    return sb_run(argv);
}

int sb_iface_add_source_policy_host_route(const char *dst_ip,
                                          const char *src_ip,
                                          const char *via_ifname,
                                          const char *via_gw, int table_id,
                                          int rule_pref) {
  char table_buf[16], pref_buf[16];
  char src_cidr[20], dst_cidr[20];
  snprintf(table_buf, sizeof(table_buf), "%d", table_id);
  snprintf(pref_buf, sizeof(pref_buf), "%d", rule_pref);
  snprintf(src_cidr, sizeof(src_cidr), "%s/32", src_ip);
  snprintf(dst_cidr, sizeof(dst_cidr), "%s/32", dst_ip);

  char *route_argv[20];
  int i = 0;
  route_argv[i++] = (char *)"ip";
  route_argv[i++] = (char *)"route";
  route_argv[i++] = (char *)"replace";
  route_argv[i++] = (char *)dst_ip;
  if (via_gw && via_gw[0] && strcmp(via_gw, "0.0.0.0") != 0) {
    route_argv[i++] = (char *)"via";
    route_argv[i++] = (char *)via_gw;
  }
  route_argv[i++] = (char *)"dev";
  route_argv[i++] = (char *)via_ifname;
  route_argv[i++] = (char *)"table";
  route_argv[i++] = table_buf;
  route_argv[i] = NULL;
  int rc = sb_run(route_argv);
  if (rc != 0) {
    sb_err("ip route replace table %d %s via %s dev %s -> %d", table_id, dst_ip,
           via_gw ? via_gw : "(direct)", via_ifname, rc);
    return rc;
  }

  char *rule_del_argv[] = {(char *)"ip",     (char *)"rule", (char *)"del",
                           (char *)"pref",   pref_buf,       (char *)"from",
                           src_cidr,         (char *)"to",   dst_cidr,
                           (char *)"lookup", table_buf,      NULL};
  (void)sb_run(rule_del_argv);

  char *rule_add_argv[] = {(char *)"ip",     (char *)"rule", (char *)"add",
                           (char *)"pref",   pref_buf,       (char *)"from",
                           src_cidr,         (char *)"to",   dst_cidr,
                           (char *)"lookup", table_buf,      NULL};
  rc = sb_run(rule_add_argv);
  if (rc != 0) {
    sb_err("ip rule add pref %d from %s to %s lookup %d -> %d", rule_pref,
           src_cidr, dst_cidr, table_id, rc);
    return rc;
  }
  return 0;
}

int sb_iface_del_source_policy_host_route(const char *dst_ip,
                                          const char *src_ip,
                                          const char *via_ifname,
                                          const char *via_gw, int table_id,
                                          int rule_pref) {
  char table_buf[16], pref_buf[16];
  char src_cidr[20], dst_cidr[20];
  snprintf(table_buf, sizeof(table_buf), "%d", table_id);
  snprintf(pref_buf, sizeof(pref_buf), "%d", rule_pref);
  snprintf(src_cidr, sizeof(src_cidr), "%s/32", src_ip);
  snprintf(dst_cidr, sizeof(dst_cidr), "%s/32", dst_ip);

  char *rule_del_argv[] = {(char *)"ip",     (char *)"rule", (char *)"del",
                           (char *)"pref",   pref_buf,       (char *)"from",
                           src_cidr,         (char *)"to",   dst_cidr,
                           (char *)"lookup", table_buf,      NULL};
  (void)sb_run(rule_del_argv);

  char *route_del_argv[20];
  int i = 0;
  route_del_argv[i++] = (char *)"ip";
  route_del_argv[i++] = (char *)"route";
  route_del_argv[i++] = (char *)"del";
  route_del_argv[i++] = (char *)dst_ip;
  if (via_gw && via_gw[0] && strcmp(via_gw, "0.0.0.0") != 0) {
    route_del_argv[i++] = (char *)"via";
    route_del_argv[i++] = (char *)via_gw;
  }
  route_del_argv[i++] = (char *)"dev";
  route_del_argv[i++] = (char *)via_ifname;
  route_del_argv[i++] = (char *)"table";
  route_del_argv[i++] = table_buf;
  route_del_argv[i] = NULL;
  (void)sb_run(route_del_argv);
  return 0;
}
