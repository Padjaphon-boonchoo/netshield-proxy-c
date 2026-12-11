#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "blocklist.h"
#include "http_parser.h"
#include "proxy.h"

static void test_blocklist_o1_and_subdomains(void) {
    DomainTable tbl;
    assert(domain_table_init(&tbl, 16) == 0);
    assert(domain_table_insert(&tbl, "doubleclick.net") == 0);
    assert(domain_table_insert(&tbl, "google-analytics.com") == 0);

    assert(domain_table_is_blocked(&tbl, "doubleclick.net") == 1);
    assert(domain_table_is_blocked(&tbl, "stats.g.doubleclick.net") == 1);
    assert(domain_table_is_blocked(&tbl, "SUB.GOOGLE-ANALYTICS.COM") == 1);
    assert(domain_table_is_blocked(&tbl, "example.com") == 0);

    domain_table_free(&tbl);
}

static void test_http_and_connect_parser(void) {
    ParsedHttpRequest r1;
    const char *connect_req = "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n";
    assert(parse_http_proxy_request(connect_req, strlen(connect_req), &r1) == 0);
    assert(r1.is_connect == 1);
    assert(strcmp(r1.host, "api.github.com") == 0);
    assert(r1.port == 443);

    ParsedHttpRequest r2;
    const char *get_req = "GET http://127.0.0.1:9090/hello?x=1 HTTP/1.1\r\nHost: 127.0.0.1:9090\r\n\r\n";
    assert(parse_http_proxy_request(get_req, strlen(get_req), &r2) == 0);
    assert(r2.is_connect == 0);
    assert(strcmp(r2.host, "127.0.0.1") == 0);
    assert(r2.port == 9090);
    assert(strcmp(r2.path, "/hello?x=1") == 0);
}

static void *proxy_thread_fn(void *arg) {
    NetShieldProxy *p = (NetShieldProxy *)arg;
    proxy_run_loop(p);
    return NULL;
}

typedef struct {
    int listen_fd;
    uint16_t port;
} MockUpstream;

static void *mock_upstream_fn(void *arg) {
    MockUpstream *u = (MockUpstream *)arg;
    int cfd = accept(u->listen_fd, NULL, NULL);
    if (cfd >= 0) {
        char buf[1024];
        ssize_t n = recv(cfd, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            const char *resp = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 12\r\n\r\nHello Origin";
            send(cfd, resp, strlen(resp), 0);
        }
        close(cfd);
    }
    return NULL;
}

static int connect_local(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    addr.sin_port = htons(port);
    assert(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    return fd;
}

static void test_live_proxy_blocking_relay_and_stats(void) {
    /* 1. Start local mock origin server */
    MockUpstream up = {.listen_fd = socket(AF_INET, SOCK_STREAM, 0), .port = 0};
    assert(up.listen_fd >= 0);
    int yes = 1;
    setsockopt(up.listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in uaddr;
    memset(&uaddr, 0, sizeof(uaddr));
    uaddr.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &uaddr.sin_addr);
    uaddr.sin_port = 0;
    assert(bind(up.listen_fd, (struct sockaddr *)&uaddr, sizeof(uaddr)) == 0);
    assert(listen(up.listen_fd, 4) == 0);
    socklen_t ulen = sizeof(uaddr);
    assert(getsockname(up.listen_fd, (struct sockaddr *)&uaddr, &ulen) == 0);
    up.port = ntohs(uaddr.sin_port);

    pthread_t up_tid;
    assert(pthread_create(&up_tid, NULL, mock_upstream_fn, &up) == 0);

    /* 2. Start NetShield proxy on ephemeral port */
    NetShieldProxy proxy;
    assert(proxy_init(&proxy, 0, "data/trackers.txt") == 0);
    pthread_t proxy_tid;
    assert(pthread_create(&proxy_tid, NULL, proxy_thread_fn, &proxy) == 0);

    /* 3. Verify tracker domain gets 403 Forbidden */
    int c1 = connect_local(proxy.bound_port);
    const char *atk = "CONNECT ads.doubleclick.net:443 HTTP/1.1\r\nHost: ads.doubleclick.net:443\r\n\r\n";
    assert(send(c1, atk, strlen(atk), 0) > 0);
    char rbuf[2048];
    ssize_t rn = recv(c1, rbuf, sizeof(rbuf) - 1, 0);
    assert(rn > 0);
    rbuf[rn] = '\0';
    assert(strstr(rbuf, "403 Forbidden") != NULL);
    close(c1);

    /* 4. Verify allowed HTTP forward request reaches mock origin and returns 200 OK */
    int c2 = connect_local(proxy.bound_port);
    char ok_req[256];
    snprintf(ok_req, sizeof(ok_req), "GET http://127.0.0.1:%u/ping HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n",
             (unsigned)up.port, (unsigned)up.port);
    assert(send(c2, ok_req, strlen(ok_req), 0) > 0);
    size_t total = 0;
    while ((rn = recv(c2, rbuf + total, sizeof(rbuf) - 1 - total, 0)) > 0) {
        total += (size_t)rn;
    }
    rbuf[total] = '\0';
    assert(strstr(rbuf, "200 OK") != NULL);
    assert(strstr(rbuf, "Hello Origin") != NULL);
    close(c2);

    /* 5. Verify internal /stats JSON telemetry */
    int c3 = connect_local(proxy.bound_port);
    const char *stats_req = "GET http://netshield.local/stats HTTP/1.1\r\nHost: netshield.local\r\n\r\n";
    assert(send(c3, stats_req, strlen(stats_req), 0) > 0);
    total = 0;
    while ((rn = recv(c3, rbuf + total, sizeof(rbuf) - 1 - total, 0)) > 0) {
        total += (size_t)rn;
    }
    rbuf[total] = '\0';
    assert(strstr(rbuf, "\"allowed_requests\":1") != NULL);
    assert(strstr(rbuf, "\"blocked_requests\":1") != NULL);
    close(c3);

    proxy_stop(&proxy);
    pthread_join(proxy_tid, NULL);
    pthread_join(up_tid, NULL);
    close(up.listen_fd);
    proxy_free(&proxy);
}

int main(void) {
    test_blocklist_o1_and_subdomains();
    test_http_and_connect_parser();
    test_live_proxy_blocking_relay_and_stats();
    printf("All netshield-proxy-c tests passed!\n");
    return 0;
}
