#include <errno.h>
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

/* Parses a timeout in whole seconds (0 disables it). Returns -1 if invalid. */
static int parse_timeout_ms(const char *s) {
    char *end;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < 0 || v > 86400) return -1;
    return (int)v * 1000;
}

int main(int argc, char **argv) {
    uint16_t port = 8888;
    const char *blocklist = "data/trackers.txt";
    int header_timeout_ms = PROXY_DEFAULT_HEADER_TIMEOUT_MS;
    int idle_timeout_ms = PROXY_DEFAULT_IDLE_TIMEOUT_MS;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = (uint16_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--blocklist") == 0 && i + 1 < argc) {
            blocklist = argv[++i];
        } else if (strcmp(argv[i], "--header-timeout") == 0 && i + 1 < argc) {
            header_timeout_ms = parse_timeout_ms(argv[++i]);
            if (header_timeout_ms < 0) {
                fprintf(stderr, "--header-timeout expects seconds (0-86400, 0 disables)\n");
                return 1;
            }
        } else if (strcmp(argv[i], "--idle-timeout") == 0 && i + 1 < argc) {
            idle_timeout_ms = parse_timeout_ms(argv[++i]);
            if (idle_timeout_ms < 0) {
                fprintf(stderr, "--idle-timeout expects seconds (0-86400, 0 disables)\n");
                return 1;
            }
        }
    }

    if (proxy_init(&g_proxy, port, blocklist) != 0) {
        fprintf(stderr, "Failed to start NetShield proxy on port %u\n", (unsigned)port);
        return 1;
    }
    g_proxy.header_timeout_ms = header_timeout_ms;
    g_proxy.idle_timeout_ms = idle_timeout_ms;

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
