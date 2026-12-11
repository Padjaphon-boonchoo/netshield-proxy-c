#ifndef NETSHIELD_PROXY_H
#define NETSHIELD_PROXY_H

#include <stdint.h>

#include "blocklist.h"

typedef struct {
    int listen_fd;
    uint16_t bound_port;
    DomainTable blocklist;
    DomainTable traffic;
    uint64_t total_allowed;
    uint64_t total_blocked;
    volatile int running;
} NetShieldProxy;

int proxy_init(NetShieldProxy *proxy, uint16_t port, const char *blocklist_path);
void proxy_free(NetShieldProxy *proxy);
void proxy_stop(NetShieldProxy *proxy);
int proxy_run_loop(NetShieldProxy *proxy);

#endif
