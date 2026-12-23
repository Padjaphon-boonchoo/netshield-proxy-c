#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <assert.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <time.h>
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

/* Regression: bracketed IPv6 literals, strict ports, no silent truncation. */
static void test_parser_ipv6_and_limits(void) {
    ParsedHttpRequest r;
    const char *c6 = "CONNECT [::1]:8443 HTTP/1.1\r\n\r\n";
    assert(parse_http_proxy_request(c6, strlen(c6), &r) == 0);
    assert(strcmp(r.host, "::1") == 0 && r.port == 8443);

    const char *g6 = "GET http://[2001:db8::1]/x HTTP/1.1\r\n\r\n";
    assert(parse_http_proxy_request(g6, strlen(g6), &r) == 0);
    assert(strcmp(r.host, "2001:db8::1") == 0 && r.port == 80 && strcmp(r.path, "/x") == 0);

    const char *h6 = "GET /y HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n";
    assert(parse_http_proxy_request(h6, strlen(h6), &r) == 0);
    assert(strcmp(r.host, "::1") == 0 && r.port == 8080);

    const char *bad[] = {
        "CONNECT [::1 HTTP/1.1\r\n\r\n",
        "CONNECT ::1:443 HTTP/1.1\r\n\r\n",
        "CONNECT example.com:0 HTTP/1.1\r\n\r\n",
        "CONNECT example.com:99999 HTTP/1.1\r\n\r\n",
        "CONNECT example.com:44x HTTP/1.1\r\n\r\n",
        "GET http://ev\"il.com/ HTTP/1.1\r\n\r\n",
        "GET /nohost HTTP/1.1\r\n\r\n",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        assert(parse_http_proxy_request(bad[i], strlen(bad[i]), &r) == -1);
    }

    /* A path longer than the path buffer is an error, not a truncated path. */
    char longreq[1400];
    char longpath[1100];
    memset(longpath, 'a', sizeof(longpath) - 1);
    longpath[0] = '/';
    longpath[sizeof(longpath) - 1] = '\0';
    int n = snprintf(longreq, sizeof(longreq), "GET http://example.com%s HTTP/1.1\r\n\r\n", longpath);
    assert(n > 0 && (size_t)n < sizeof(longreq));
    assert(parse_http_proxy_request(longreq, (size_t)n, &r) == -1);
}

/* Regression: upstream request head forces Connection: close and drops hop-by-hop headers. */
static void test_upstream_head_rewrite(void) {
    const char *req =
        "POST http://example.com:8080/submit HTTP/1.1\r\n"
        "Proxy-Connection: keep-alive\r\n"
        "Connection: keep-alive\r\n"
        "Keep-Alive: timeout=5\r\n"
        "Content-Length: 4\r\n"
        "\r\nbody";
    ParsedHttpRequest r;
    assert(parse_http_proxy_request(req, strlen(req), &r) == 0);
    assert(r.has_content_length && r.content_length == 4 && !r.chunked);
    char out[512];
    size_t n = http_build_upstream_head(req, &r, out, sizeof(out) - 1);
    assert(n > 0);
    out[n] = '\0';
    assert(strncmp(out, "POST /submit HTTP/1.1\r\n", 23) == 0);
    assert(strstr(out, "keep-alive") == NULL && strstr(out, "Keep-Alive") == NULL);
    assert(strstr(out, "Host: example.com:8080\r\n") != NULL);
    assert(strstr(out, "Connection: close\r\n\r\n") != NULL);
    assert(strstr(out, "Content-Length: 4\r\n") != NULL);
    assert(http_build_upstream_head(req, &r, out, 20) == 0);
}

/* Regression: per-host traffic table is bounded. */
static void test_traffic_table_capped(void) {
    DomainTable t;
    assert(domain_table_init(&t, 16) == 0);
    for (int i = 0; i < TRAFFIC_MAX_DOMAINS + 500; ++i) {
        char host[64];
        int n = snprintf(host, sizeof(host), "h%d.example.com", i);
        assert(n > 0 && (size_t)n < sizeof(host));
        traffic_record_domain_bytes(&t, host, 1);
    }
    assert(t.count == TRAFFIC_MAX_DOMAINS);
    traffic_record_domain_bytes(&t, "h1.example.com", 5); /* existing hosts still update */
    traffic_record_blocked_hit(&t, "h2.example.com");

    char *json = malloc(1 << 20);
    assert(json != NULL);
    size_t jl = traffic_format_json(&t, 0, 0, json, 1 << 20);
    assert(jl > 0 && strstr(json, "\"domain\":\"h1.example.com\",\"blocked_hits\":0,\"allowed_bytes\":6") != NULL);
    assert(strstr(json, "\"domain\":\"h2.example.com\",\"blocked_hits\":1") != NULL);
    /* Small buffer: output is cut short but stays valid JSON. */
    jl = traffic_format_json(&t, 0, 0, json, 200);
    assert(jl > 0 && jl < 200 && strstr(json, "\"truncated\":true}") != NULL);
    free(json);
    domain_table_free(&t);
}


static void *proxy_thread_fn(void *arg) {
    NetShieldProxy *p = (NetShieldProxy *)arg;
    proxy_run_loop(p);
    return NULL;
}

typedef enum {
    MOCK_HTTP = 0, /* read one request head, capture extra bytes briefly, reply, close */
    MOCK_ECHO,     /* echo everything until EOF */
    MOCK_SINK      /* sleep, read until EOF, reply "GOT <n> <sum>" */
} MockMode;

typedef struct {
    int listen_fd;
    uint16_t port;
    MockMode mode;
    char captured[8192];
    size_t captured_len;
} MockUpstream;

static void set_rcv_timeout(int fd, int ms) {
    struct timeval tv = {.tv_sec = ms / 1000, .tv_usec = (ms % 1000) * 1000};
    assert(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);
}

static void send_all(int fd, const void *data, size_t len) {
    const char *p = data;
    while (len > 0) {
        ssize_t n = send(fd, p, len, 0);
        assert(n > 0);
        p += n;
        len -= (size_t)n;
    }
}

static void *mock_upstream_fn(void *arg) {
    MockUpstream *u = (MockUpstream *)arg;
    int cfd = accept(u->listen_fd, NULL, NULL);
    if (cfd < 0) return NULL;
    set_rcv_timeout(cfd, 5000);
    if (u->mode == MOCK_HTTP) {
        ssize_t n;
        while (u->captured_len < sizeof(u->captured) - 1 &&
               (n = recv(cfd, u->captured + u->captured_len, sizeof(u->captured) - 1 - u->captured_len, 0)) > 0) {
            u->captured_len += (size_t)n;
            u->captured[u->captured_len] = '\0';
            if (strstr(u->captured, "\r\n\r\n")) break;
        }
        /* Anything else the proxy forwards within 300 ms is captured too. */
        set_rcv_timeout(cfd, 300);
        while (u->captured_len < sizeof(u->captured) - 1 &&
               (n = recv(cfd, u->captured + u->captured_len, sizeof(u->captured) - 1 - u->captured_len, 0)) > 0) {
            u->captured_len += (size_t)n;
        }
        u->captured[u->captured_len] = '\0';
        const char *resp = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 12\r\n\r\nHello Origin";
        send_all(cfd, resp, strlen(resp));
    } else if (u->mode == MOCK_ECHO) {
        char buf[4096];
        ssize_t n;
        while ((n = recv(cfd, buf, sizeof(buf), 0)) > 0) send_all(cfd, buf, (size_t)n);
    } else {
        struct timespec ts = {0, 500 * 1000 * 1000}; /* longer than any "brief" retry: forces backpressure */
        nanosleep(&ts, NULL);
        char buf[4096];
        ssize_t n;
        unsigned long long total = 0, sum = 0;
        while ((n = recv(cfd, buf, sizeof(buf), 0)) > 0) {
            total += (unsigned long long)n;
            for (ssize_t i = 0; i < n; ++i) sum += (unsigned char)buf[i];
        }
        char reply[96];
        int rl = snprintf(reply, sizeof(reply), "GOT %llu %llu", total, sum);
        assert(rl > 0 && (size_t)rl < sizeof(reply));
        send_all(cfd, reply, (size_t)rl);
    }
    close(cfd);
    return NULL;
}

static void mock_start(MockUpstream *u, MockMode mode, pthread_t *tid) {
    memset(u, 0, sizeof(*u));
    u->mode = mode;
    u->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(u->listen_fd >= 0);
    int yes = 1;
    setsockopt(u->listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    assert(bind(u->listen_fd, (struct sockaddr *)&a, sizeof(a)) == 0);
    assert(listen(u->listen_fd, 4) == 0);
    socklen_t al = sizeof(a);
    assert(getsockname(u->listen_fd, (struct sockaddr *)&a, &al) == 0);
    u->port = ntohs(a.sin_port);
    assert(pthread_create(tid, NULL, mock_upstream_fn, u) == 0);
}

static void mock_finish(MockUpstream *u, pthread_t tid) {
    pthread_join(tid, NULL);
    close(u->listen_fd);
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
    set_rcv_timeout(fd, 5000); /* never hang CI */
    return fd;
}

/* Read until EOF (or timeout) into buf; returns length. */
static size_t recv_all(int fd, char *buf, size_t cap) {
    size_t total = 0;
    ssize_t rn;
    while (total < cap - 1 && (rn = recv(fd, buf + total, cap - 1 - total, 0)) > 0) total += (size_t)rn;
    buf[total] = '\0';
    return total;
}

/* Read until the buffer contains needle (or EOF/timeout). */
static size_t recv_until(int fd, char *buf, size_t cap, const char *needle) {
    size_t total = 0;
    ssize_t rn;
    buf[0] = '\0';
    while (strstr(buf, needle) == NULL && total < cap - 1 &&
           (rn = recv(fd, buf + total, cap - 1 - total, 0)) > 0) {
        total += (size_t)rn;
        buf[total] = '\0';
    }
    return total;
}

/* Settings such as timeouts can be changed between init_proxy and launch_proxy. */
static void init_proxy(NetShieldProxy *proxy, const char *blocklist) {
    assert(proxy_init(proxy, 0, blocklist) == 0);
}

static void launch_proxy(NetShieldProxy *proxy, pthread_t *tid) {
    assert(pthread_create(tid, NULL, proxy_thread_fn, proxy) == 0);
}

static void start_proxy(NetShieldProxy *proxy, pthread_t *tid, const char *blocklist) {
    init_proxy(proxy, blocklist);
    launch_proxy(proxy, tid);
}

static void stop_proxy(NetShieldProxy *proxy, pthread_t tid) {
    proxy_stop(proxy);
    pthread_join(tid, NULL);
    proxy_free(proxy);
}

static void test_live_proxy_blocking_relay_and_stats(void) {
    MockUpstream up;
    pthread_t up_tid, proxy_tid;
    mock_start(&up, MOCK_HTTP, &up_tid);
    NetShieldProxy proxy;
    start_proxy(&proxy, &proxy_tid, "data/trackers.txt");

    /* 1. Tracker domain gets 403 Forbidden */
    int c1 = connect_local(proxy.bound_port);
    const char *atk = "CONNECT ads.doubleclick.net:443 HTTP/1.1\r\nHost: ads.doubleclick.net:443\r\n\r\n";
    send_all(c1, atk, strlen(atk));
    char rbuf[4096];
    recv_all(c1, rbuf, sizeof(rbuf));
    assert(strstr(rbuf, "403 Forbidden") != NULL);
    close(c1);

    /* 2. Keep-alive client pipelines a second request for a blocked host on the same
     *    connection: only the first request may reach the origin, with Connection: close. */
    int c2 = connect_local(proxy.bound_port);
    char ok_req[512];
    int n = snprintf(ok_req, sizeof(ok_req),
                     "GET http://127.0.0.1:%u/ping HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: keep-alive\r\n\r\n"
                     "GET http://ads.doubleclick.net/track HTTP/1.1\r\nHost: ads.doubleclick.net\r\n\r\n",
                     (unsigned)up.port, (unsigned)up.port);
    assert(n > 0 && (size_t)n < sizeof(ok_req));
    send_all(c2, ok_req, (size_t)n);
    recv_all(c2, rbuf, sizeof(rbuf));
    assert(strstr(rbuf, "200 OK") != NULL);
    assert(strstr(rbuf, "Hello Origin") != NULL);
    close(c2);
    mock_finish(&up, up_tid);
    assert(strncmp(up.captured, "GET /ping HTTP/1.1\r\n", 20) == 0);
    assert(strstr(up.captured, "Connection: close\r\n") != NULL);
    assert(strstr(up.captured, "keep-alive") == NULL);
    assert(strstr(up.captured, "doubleclick") == NULL);

    /* 3. /stats reports totals and per-domain blocked hits */
    int c3 = connect_local(proxy.bound_port);
    const char *stats_req = "GET http://netshield.local/stats HTTP/1.1\r\nHost: netshield.local\r\n\r\n";
    send_all(c3, stats_req, strlen(stats_req));
    recv_all(c3, rbuf, sizeof(rbuf));
    assert(strstr(rbuf, "\"allowed_requests\":1") != NULL);
    assert(strstr(rbuf, "\"blocked_requests\":1") != NULL);
    assert(strstr(rbuf, "{\"domain\":\"ads.doubleclick.net\",\"blocked_hits\":1,") != NULL);
    close(c3);

    stop_proxy(&proxy, proxy_tid);
}

/* Regression: bytes sent together with the CONNECT header are forwarded. */
static void test_connect_early_data_forwarded(void) {
    MockUpstream up;
    pthread_t up_tid, proxy_tid;
    mock_start(&up, MOCK_ECHO, &up_tid);
    NetShieldProxy proxy;
    start_proxy(&proxy, &proxy_tid, NULL);

    int c = connect_local(proxy.bound_port);
    char req[256];
    int n = snprintf(req, sizeof(req), "CONNECT 127.0.0.1:%u HTTP/1.1\r\n\r\nHELLO-EARLY", (unsigned)up.port);
    assert(n > 0 && (size_t)n < sizeof(req));
    send_all(c, req, (size_t)n);
    char rbuf[1024];
    recv_until(c, rbuf, sizeof(rbuf), "HELLO-EARLY");
    assert(strstr(rbuf, "200 Connection Established\r\n\r\nHELLO-EARLY") != NULL);
    close(c);
    mock_finish(&up, up_tid);
    stop_proxy(&proxy, proxy_tid);
}

/* Regression: a slow upstream must not cause tunnel bytes to be dropped, and a
 * client half-close must be propagated so the upstream sees EOF. */
static void test_tunnel_backpressure_and_half_close(void) {
    MockUpstream up;
    pthread_t up_tid, proxy_tid;
    mock_start(&up, MOCK_SINK, &up_tid);
    NetShieldProxy proxy;
    start_proxy(&proxy, &proxy_tid, NULL);

    int c = connect_local(proxy.bound_port);
    char req[256];
    int n = snprintf(req, sizeof(req), "CONNECT 127.0.0.1:%u HTTP/1.1\r\n\r\n", (unsigned)up.port);
    assert(n > 0 && (size_t)n < sizeof(req));
    send_all(c, req, (size_t)n);
    char rbuf[1024];
    recv_until(c, rbuf, sizeof(rbuf), "\r\n\r\n");
    assert(strstr(rbuf, "200 Connection Established") != NULL);

    size_t len = 4u * 1024u * 1024u;
    unsigned char *data = malloc(len);
    assert(data != NULL);
    unsigned long long sum = 0;
    for (size_t i = 0; i < len; ++i) {
        data[i] = (unsigned char)(i * 31u + 7u);
        sum += data[i];
    }
    send_all(c, data, len);
    assert(shutdown(c, SHUT_WR) == 0);
    recv_all(c, rbuf, sizeof(rbuf));
    char expect[96];
    n = snprintf(expect, sizeof(expect), "GOT %zu %llu", len, sum);
    assert(n > 0 && (size_t)n < sizeof(expect));
    assert(strcmp(rbuf, expect) == 0);
    free(data);
    close(c);
    mock_finish(&up, up_tid);
    stop_proxy(&proxy, proxy_tid);
}

/* Non-blocking connect failure is reported as 502. */
static void test_connect_refused_is_502(void) {
    int tmp = socket(AF_INET, SOCK_STREAM, 0);
    assert(tmp >= 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    assert(bind(tmp, (struct sockaddr *)&a, sizeof(a)) == 0);
    socklen_t al = sizeof(a);
    assert(getsockname(tmp, (struct sockaddr *)&a, &al) == 0);
    uint16_t dead_port = ntohs(a.sin_port);
    close(tmp); /* nothing listens there now */

    NetShieldProxy proxy;
    pthread_t proxy_tid;
    start_proxy(&proxy, &proxy_tid, NULL);
    int c = connect_local(proxy.bound_port);
    char req[256];
    int n = snprintf(req, sizeof(req), "CONNECT 127.0.0.1:%u HTTP/1.1\r\n\r\n", (unsigned)dead_port);
    assert(n > 0 && (size_t)n < sizeof(req));
    send_all(c, req, (size_t)n);
    char rbuf[1024];
    recv_all(c, rbuf, sizeof(rbuf));
    assert(strstr(rbuf, "502 Bad Gateway") != NULL);
    close(c);
    stop_proxy(&proxy, proxy_tid);
}

static long long mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void sleep_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

#define SLOW_HOST "slow.netshield.test"
#define SLOW_DNS_MS 1500

/* Resolver hook: SLOW_HOST takes SLOW_DNS_MS and then fails; anything else is
 * resolved normally. Runs on the proxy's resolver threads. */
static int slow_test_resolver(const char *node, const char *service, const struct addrinfo *hints,
                              struct addrinfo **res) {
    if (strcmp(node, SLOW_HOST) == 0) {
        sleep_ms(SLOW_DNS_MS);
        return EAI_NONAME;
    }
    return getaddrinfo(node, service, hints, res);
}

static void connect_tunnel(int fd, uint16_t port) {
    char req[256];
    int n = snprintf(req, sizeof(req), "CONNECT 127.0.0.1:%u HTTP/1.1\r\n\r\n", (unsigned)port);
    assert(n > 0 && (size_t)n < sizeof(req));
    send_all(fd, req, (size_t)n);
    char rbuf[256];
    recv_until(fd, rbuf, sizeof(rbuf), "\r\n\r\n");
    assert(strstr(rbuf, "200 Connection Established\r\n\r\n") != NULL);
}

static void echo_roundtrip(int fd, const char *msg) {
    send_all(fd, msg, strlen(msg));
    char rbuf[256];
    recv_until(fd, rbuf, sizeof(rbuf), msg);
    assert(strcmp(rbuf, msg) == 0);
}

/* A slow DNS lookup must not stall other connections, a client that hangs up
 * mid-lookup must be handled, and a late result for a slot that was reused
 * by another client must not touch that client. */
static void test_slow_dns_does_not_block_others(void) {
    MockUpstream up;
    pthread_t up_tid, proxy_tid;
    mock_start(&up, MOCK_ECHO, &up_tid);
    NetShieldProxy proxy;
    init_proxy(&proxy, NULL);
    proxy.resolve = slow_test_resolver;
    launch_proxy(&proxy, &proxy_tid);

    const char *slow_req = "CONNECT " SLOW_HOST ":443 HTTP/1.1\r\n\r\n";
    long long t0 = mono_ms();
    int a = connect_local(proxy.bound_port); /* waits for the slow lookup */
    send_all(a, slow_req, strlen(slow_req));
    sleep_ms(50);
    int gone = connect_local(proxy.bound_port); /* leaves during its lookup */
    send_all(gone, slow_req, strlen(slow_req));
    sleep_ms(50);
    close(gone);
    sleep_ms(100); /* let the proxy notice, so b likely reuses gone's slot */

    long long tb = mono_ms();
    int b = connect_local(proxy.bound_port);
    connect_tunnel(b, up.port);
    echo_roundtrip(b, "ping");
    assert(mono_ms() - tb < SLOW_DNS_MS / 2);

    char rbuf[1024];
    recv_all(a, rbuf, sizeof(rbuf));
    assert(strstr(rbuf, "502 Bad Gateway") != NULL);
    assert(mono_ms() - t0 >= SLOW_DNS_MS - 100);
    close(a);

    /* Both slow results have arrived by now; b's tunnel is unaffected. */
    sleep_ms(200);
    echo_roundtrip(b, "pong");
    close(b);
    mock_finish(&up, up_tid);
    stop_proxy(&proxy, proxy_tid);
}

/* Slowloris: a client trickling header lines is cut off once the header
 * timeout passes, however active it is. */
static void test_header_timeout_closes_slowloris(void) {
    NetShieldProxy proxy;
    pthread_t proxy_tid;
    init_proxy(&proxy, NULL);
    proxy.header_timeout_ms = 300;
    launch_proxy(&proxy, &proxy_tid);

    int c = connect_local(proxy.bound_port);
    long long t0 = mono_ms();
    const char *first = "GET http://127.0.0.1/ HTTP/1.1\r\n";
    send_all(c, first, strlen(first));
    for (int i = 0; i < 30; ++i) {
        struct pollfd pfd = {.fd = c, .events = POLLIN, .revents = 0};
        if (poll(&pfd, 1, 100) > 0) break;
        const char *line = "X-Slow: 1\r\n";
        (void)send(c, line, strlen(line), 0);
    }
    char rbuf[1024];
    recv_all(c, rbuf, sizeof(rbuf));
    long long elapsed = mono_ms() - t0;
    assert(strstr(rbuf, "408 Request Timeout") != NULL);
    assert(elapsed >= 250 && elapsed < 2000);
    close(c);
    stop_proxy(&proxy, proxy_tid);
}

/* An established tunnel stays open while traffic flows and is closed once it
 * has been idle for the idle timeout. */
static void test_idle_tunnel_closed(void) {
    MockUpstream up;
    pthread_t up_tid, proxy_tid;
    mock_start(&up, MOCK_ECHO, &up_tid);
    NetShieldProxy proxy;
    init_proxy(&proxy, NULL);
    proxy.idle_timeout_ms = 400;
    launch_proxy(&proxy, &proxy_tid);

    int c = connect_local(proxy.bound_port);
    connect_tunnel(c, up.port);
    for (int i = 0; i < 4; ++i) { /* 800 ms in total, but never idle for 400 ms */
        sleep_ms(200);
        echo_roundtrip(c, "beat");
    }
    long long t0 = mono_ms();
    char b;
    assert(recv(c, &b, 1, 0) == 0); /* proxy closes the idle tunnel */
    long long elapsed = mono_ms() - t0;
    assert(elapsed >= 300 && elapsed < 2000);
    close(c);
    mock_finish(&up, up_tid); /* upstream side was closed too */
    stop_proxy(&proxy, proxy_tid);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    test_blocklist_o1_and_subdomains();
    test_http_and_connect_parser();
    test_parser_ipv6_and_limits();
    test_upstream_head_rewrite();
    test_traffic_table_capped();
    test_live_proxy_blocking_relay_and_stats();
    test_connect_early_data_forwarded();
    test_tunnel_backpressure_and_half_close();
    test_connect_refused_is_502();
    test_slow_dns_does_not_block_others();
    test_header_timeout_closes_slowloris();
    test_idle_tunnel_closed();
    printf("All netshield-proxy-c tests passed!\n");
    return 0;
}
