#ifndef SAMESBOND_IFACE_H
#define SAMESBOND_IFACE_H

#include "common.h"

int sb_iface_ipv4_str(const char *ifname, char out[16]);

int sb_iface_resolve_host(const char *host, char out[16]);

int sb_iface_default_route(char ifname_out[16], char gw_out[16]);
int sb_iface_default_route_for_iface(const char *ifname, char gw_out[16]);

int sb_iface_add_host_route(const char *dst_ip, const char *via_ifname,
                            const char *via_gw);
int sb_iface_del_host_route(const char *dst_ip, const char *via_ifname,
                            const char *via_gw);

int sb_iface_add_source_policy_host_route(const char *dst_ip,
                                          const char *src_ip,
                                          const char *via_ifname,
                                          const char *via_gw, int table_id,
                                          int rule_pref);
int sb_iface_del_source_policy_host_route(const char *dst_ip,
                                          const char *src_ip,
                                          const char *via_ifname,
                                          const char *via_gw, int table_id,
                                          int rule_pref);

#endif
