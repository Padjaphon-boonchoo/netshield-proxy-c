#ifndef NETSHIELD_PROXY_H
#define NETSHIELD_PROXY_H

#include <stdint.h>

#include "blocklist.h"

struct addrinfo;

/* Name resolver with getaddrinfo() semantics. It runs on a resolver worker
 * thread, must be thread-safe, and the list it returns is released with
 * freeaddrinfo(). NULL means getaddrinfo(). Tests use it to simulate slow DNS. */
typedef int (*ProxyResolveFn)(const char *node, const char *service, const struct addrinfo *hints,
                              struct addrinfo **res);

#define PROXY_DEFAULT_HEADER_TIMEOUT_MS 15000
#define PROXY_DEFAULT_IDLE_TIMEOUT_MS 300000
#define PROXY_DEFAULT_CONNECT_TIMEOUT_MS 10000

typedef struct {
    int listen_fd;
    uint16_t bound_port;
    DomainTable blocklist;
    DomainTable traffic;
    uint64_t total_allowed;
    uint64_t total_blocked;
    _Atomic int running; /* written by proxy_stop()/signal handler, read by the poll loop */

    /* Settings; change them after proxy_init() and before proxy_run_loop().
     * A timeout <= 0 disables it. */
    int header_timeout_ms;  /* whole request header must arrive within this */
    int idle_timeout_ms;    /* close tunnels/connections with no traffic for this long */
    int connect_timeout_ms; /* DNS lookup, and each upstream connect attempt */
    ProxyResolveFn resolve;
} NetShieldProxy;

int proxy_init(NetShieldProxy *proxy, uint16_t port, const char *blocklist_path);
void proxy_free(NetShieldProxy *proxy);
void proxy_stop(NetShieldProxy *proxy);
int proxy_run_loop(NetShieldProxy *proxy);

#endif
