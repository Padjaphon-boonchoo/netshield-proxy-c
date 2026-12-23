#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "proxy.h"

static NetShieldProxy g_proxy;

static void handle_sig(int sig) {
    (void)sig;
    proxy_stop(&g_proxy);
}

int main(int argc, char **argv) {
    uint16_t port = 8888;
    const char *blocklist = "data/trackers.txt";

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = (uint16_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--blocklist") == 0 && i + 1 < argc) {
            blocklist = argv[++i];
        }
    }

    if (proxy_init(&g_proxy, port, blocklist) != 0) {
        fprintf(stderr, "Failed to start NetShield proxy on port %u\n", (unsigned)port);
        return 1;
    }

    signal(SIGPIPE, SIG_IGN); /* a peer closing mid-write must not kill the proxy */
    signal(SIGINT, handle_sig);
    signal(SIGTERM, handle_sig);
    printf("NetShield HTTP/CONNECT proxy listening on 127.0.0.1:%u (stats: http://netshield.local/stats)\n",
           (unsigned)g_proxy.bound_port);
    fflush(stdout);

    proxy_run_loop(&g_proxy);
    proxy_free(&g_proxy);
    return 0;
}
