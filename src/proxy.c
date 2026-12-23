#define _POSIX_C_SOURCE 200809L
#include "proxy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "http_parser.h"

#define MAX_CONNS 64
#define IO_BUF_SIZE 8192
#define REQ_BUF_SIZE 8192
#define DRAIN_TIMEOUT_MS 2000
#define POLL_MAX_MS 100 /* upper bound so proxy_stop() is noticed promptly */
#define RESOLVER_THREADS 4
#define NO_DEADLINE LLONG_MAX
#define STATS_JSON_CAP 65536

#ifdef MSG_NOSIGNAL
#define SEND_FLAGS MSG_NOSIGNAL
#else
#define SEND_FLAGS 0
#endif

typedef enum {
    CONN_READING_REQ = 0, /* waiting for a complete request header */
    CONN_RESOLVING,       /* upstream name lookup queued on the resolver pool */
    CONN_CONNECTING,      /* non-blocking connect to upstream in progress */
    CONN_TUNNELING,       /* CONNECT: opaque bidirectional relay */
    CONN_FORWARDING,      /* plain HTTP: one request, relay response, then close */
    CONN_CLOSING,         /* flush a locally generated response, then drain */
    CONN_DRAINING         /* response sent, write side shut: discard client input until EOF/timeout */
} ConnState;

/* ---- Resolver pool ----------------------------------------------------
 * getaddrinfo() blocks, so lookups run on a few worker threads. The poll
 * thread queues a job and goes on; a worker resolves it, moves it to the done
 * list and writes a byte to a pipe that the poll loop watches. Jobs never
 * point at a connection: they carry its slot index and generation, and a
 * result whose slot has since been closed or reused is simply freed. */
typedef struct ResolveJob {
    struct ResolveJob *next;
    int slot;
    unsigned gen;
    char host[256];
    char port[8];
    int rc;
    struct addrinfo *res;
} ResolveJob;

typedef struct ResolverPool {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    ResolveJob *queue_head;
    ResolveJob *queue_tail;
    ResolveJob *done;
    int stopping;
    int wake_rd;
    int wake_wr;
    pthread_t threads[RESOLVER_THREADS];
    int nthreads;
    ProxyResolveFn fn;
} ResolverPool;

/* Bytes received from one side and not yet written to the other. */
typedef struct {
    char *data;
    size_t len;
    size_t off;
    size_t cap;
} Pending;

typedef struct {
    int slot;            /* index in the connection table; kept across reuse */
    unsigned gen;        /* bumped on every reset: identifies one client */
    ResolverPool *pool;  /* kept across reuse */
    int in_use;
    int client_fd;
    int upstream_fd;
    ConnState state;
    char host[256];
    char req_buf[REQ_BUF_SIZE];
    size_t req_len;
    int is_connect;

    Pending to_upstream;
    Pending to_client;

    int client_eof;        /* client finished sending */
    int upstream_eof;      /* upstream finished sending */
    int upstream_wr_shut;  /* we have half-closed upstream */
    int client_wr_shut;    /* we have half-closed the client */

    /* Plain HTTP request body still to forward; further client bytes are never
     * forwarded (they would be a second request bypassing the blocklist). */
    uint64_t body_remaining;
    int body_until_close;  /* Transfer-Encoding: relay until upstream closes */

    struct addrinfo *addrs;
    struct addrinfo *next_addr;
    long long deadline_ms;    /* header, DNS, connect or drain timeout */
    long long last_active_ms; /* idle timeout base once relaying or flushing */
    int client_has_input;     /* RESOLVING: client sent more bytes, stop watching it */
} ProxyConn;

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Deadline timeout_ms from now; a timeout <= 0 means none. */
static long long timeout_after(long long now, int timeout_ms) {
    return timeout_ms > 0 ? now + timeout_ms : NO_DEADLINE;
}

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static void free_jobs(ResolveJob *j) {
    while (j) {
        ResolveJob *next = j->next;
        if (j->res) freeaddrinfo(j->res);
        free(j);
        j = next;
    }
}

static void *resolver_worker(void *arg) {
    ResolverPool *pool = arg;
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    pthread_mutex_lock(&pool->mu);
    for (;;) {
        while (!pool->stopping && !pool->queue_head) pthread_cond_wait(&pool->cv, &pool->mu);
        if (pool->stopping) break;
        ResolveJob *job = pool->queue_head;
        pool->queue_head = job->next;
        if (!pool->queue_head) pool->queue_tail = NULL;
        pthread_mutex_unlock(&pool->mu);

        job->res = NULL;
        job->rc = pool->fn(job->host, job->port, &hints, &job->res);
        if (job->rc != 0) job->res = NULL;

        pthread_mutex_lock(&pool->mu);
        job->next = pool->done;
        pool->done = job;
        /* A full pipe already holds a pending wake-up, so a failed write is fine. */
        ssize_t w = write(pool->wake_wr, "r", 1);
        (void)w;
    }
    pthread_mutex_unlock(&pool->mu);
    return NULL;
}

static int resolve_with_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints,
                                    struct addrinfo **res) {
    return getaddrinfo(node, service, hints, res);
}

static void resolver_destroy(ResolverPool *pool) {
    pthread_mutex_lock(&pool->mu);
    pool->stopping = 1;
    pthread_cond_broadcast(&pool->cv);
    pthread_mutex_unlock(&pool->mu);
    /* Waits for lookups already in progress; getaddrinfo() cannot be interrupted. */
    for (int i = 0; i < pool->nthreads; ++i) pthread_join(pool->threads[i], NULL);
    free_jobs(pool->queue_head);
    free_jobs(pool->done);
    close(pool->wake_rd);
    close(pool->wake_wr);
    pthread_cond_destroy(&pool->cv);
    pthread_mutex_destroy(&pool->mu);
}

static int resolver_init(ResolverPool *pool, ProxyResolveFn fn) {
    memset(pool, 0, sizeof(*pool));
    pool->fn = fn ? fn : resolve_with_getaddrinfo;
    int fds[2];
    if (pipe(fds) != 0) return -1;
    pool->wake_rd = fds[0];
    pool->wake_wr = fds[1];
    if (set_nonblocking(fds[0]) != 0 || set_nonblocking(fds[1]) != 0 || pthread_mutex_init(&pool->mu, NULL) != 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    if (pthread_cond_init(&pool->cv, NULL) != 0) {
        pthread_mutex_destroy(&pool->mu);
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    /* Workers block all signals so SIGINT/SIGTERM reach the poll thread. */
    sigset_t all, old;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, &old);
    for (int i = 0; i < RESOLVER_THREADS; ++i) {
        if (pthread_create(&pool->threads[i], NULL, resolver_worker, pool) != 0) break;
        pool->nthreads++;
    }
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    if (pool->nthreads == 0) {
        resolver_destroy(pool);
        return -1;
    }
    return 0;
}

static int resolver_submit(ResolverPool *pool, int slot, unsigned gen, const char *host, const char *port) {
    ResolveJob *job = calloc(1, sizeof(*job));
    if (!job) return -1;
    job->slot = slot;
    job->gen = gen;
    snprintf(job->host, sizeof(job->host), "%s", host);
    snprintf(job->port, sizeof(job->port), "%s", port);
    pthread_mutex_lock(&pool->mu);
    if (pool->queue_tail) pool->queue_tail->next = job;
    else pool->queue_head = job;
    pool->queue_tail = job;
    pthread_cond_signal(&pool->cv);
    pthread_mutex_unlock(&pool->mu);
    return 0;
}

/* Drop a lookup that has not started yet. One already running finishes, and
 * its result is discarded because the slot's generation or state moved on. */
static void resolver_cancel(ResolverPool *pool, int slot, unsigned gen) {
    pthread_mutex_lock(&pool->mu);
    ResolveJob *prev = NULL;
    for (ResolveJob *j = pool->queue_head; j; prev = j, j = j->next) {
        if (j->slot != slot || j->gen != gen) continue;
        if (prev) prev->next = j->next;
        else pool->queue_head = j->next;
        if (pool->queue_tail == j) pool->queue_tail = prev;
        free(j);
        break;
    }
    pthread_mutex_unlock(&pool->mu);
}

/* Take every finished job; the caller owns the list. */
static ResolveJob *resolver_take_done(ResolverPool *pool) {
    char sink[64];
    while (read(pool->wake_rd, sink, sizeof(sink)) > 0) {
    }
    pthread_mutex_lock(&pool->mu);
    ResolveJob *done = pool->done;
    pool->done = NULL;
    pthread_mutex_unlock(&pool->mu);
    return done;
}

static void no_sigpipe(int fd) {
#ifdef SO_NOSIGPIPE
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));
#else
    (void)fd;
#endif
}

static int would_block(void) {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

static int pending_empty(const Pending *p) {
    return p->off == p->len;
}

static int pending_append(Pending *p, const char *data, size_t n) {
    if (pending_empty(p)) p->off = p->len = 0;
    if (n > p->cap - p->len) {
        if (p->off > 0) {
            memmove(p->data, p->data + p->off, p->len - p->off);
            p->len -= p->off;
            p->off = 0;
        }
        if (n > p->cap - p->len) {
            size_t ncap = p->cap ? p->cap : IO_BUF_SIZE;
            while (ncap - p->len < n) ncap *= 2;
            char *grown = realloc(p->data, ncap);
            if (!grown) return -1;
            p->data = grown;
            p->cap = ncap;
        }
    }
    memcpy(p->data + p->len, data, n);
    p->len += n;
    return 0;
}

/* Write as much pending data as the socket accepts. Returns -1 on a hard error. */
static int pending_flush(int fd, Pending *p) {
    while (!pending_empty(p)) {
        ssize_t n = send(fd, p->data + p->off, p->len - p->off, SEND_FLAGS);
        if (n > 0) {
            p->off += (size_t)n;
        } else if (n < 0 && would_block()) {
            return 0;
        } else {
            return -1;
        }
    }
    p->off = p->len = 0;
    return 0;
}

static void pending_free(Pending *p) {
    free(p->data);
    memset(p, 0, sizeof(*p));
}

static void reset_conn(ProxyConn *c) {
    int slot = c->slot;
    unsigned gen = c->gen + 1;
    ResolverPool *pool = c->pool;
    memset(c, 0, sizeof(*c));
    c->slot = slot;
    c->gen = gen;
    c->pool = pool;
    c->client_fd = -1;
    c->upstream_fd = -1;
}

static void close_conn(ProxyConn *c) {
    if (!c->in_use) return;
    if (c->state == CONN_RESOLVING) resolver_cancel(c->pool, c->slot, c->gen);
    if (c->client_fd >= 0) close(c->client_fd);
    if (c->upstream_fd >= 0) close(c->upstream_fd);
    if (c->addrs) freeaddrinfo(c->addrs);
    pending_free(&c->to_upstream);
    pending_free(&c->to_client);
    reset_conn(c);
}

/* Queue a locally generated response; the connection closes once it is sent. */
static int respond_and_close(ProxyConn *c, const char *resp, size_t len) {
    if (c->upstream_fd >= 0) {
        close(c->upstream_fd);
        c->upstream_fd = -1;
    }
    c->state = CONN_CLOSING;
    c->last_active_ms = now_ms();
    return pending_append(&c->to_client, resp, len);
}

static int respond_str(ProxyConn *c, const char *resp) {
    return respond_and_close(c, resp, strlen(resp));
}

static const char RESP_400[] = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 11\r\n\r\nBad Request";
static const char RESP_431[] =
    "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
static const char RESP_403[] =
    "HTTP/1.1 403 Forbidden\r\nX-NetShield-Blocked: 1\r\n"
    "Connection: close\r\nContent-Length: 27\r\n\r\nBlocked by NetShield Proxy\n";
static const char RESP_502[] = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 11\r\n\r\nBad Gateway";
static const char RESP_408[] =
    "HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
static const char RESP_504[] =
    "HTTP/1.1 504 Gateway Timeout\r\nConnection: close\r\nContent-Length: 15\r\n\r\nGateway Timeout";

int proxy_init(NetShieldProxy *proxy, uint16_t port, const char *blocklist_path) {
    memset(proxy, 0, sizeof(*proxy));
    proxy->listen_fd = -1;
    proxy->header_timeout_ms = PROXY_DEFAULT_HEADER_TIMEOUT_MS;
    proxy->idle_timeout_ms = PROXY_DEFAULT_IDLE_TIMEOUT_MS;
    proxy->connect_timeout_ms = PROXY_DEFAULT_CONNECT_TIMEOUT_MS;
    if (domain_table_init(&proxy->blocklist, 64) != 0) return -1;
    if (domain_table_init(&proxy->traffic, 64) != 0) {
        domain_table_free(&proxy->blocklist);
        return -1;
    }
    if (blocklist_path && domain_table_load_file(&proxy->blocklist, blocklist_path) != 0) {
        domain_table_free(&proxy->blocklist);
        domain_table_free(&proxy->traffic);
        return -1;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        domain_table_free(&proxy->blocklist);
        domain_table_free(&proxy->traffic);
        return -1;
    }
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    addr.sin_port = htons(port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 64) != 0) {
        close(fd);
        domain_table_free(&proxy->blocklist);
        domain_table_free(&proxy->traffic);
        return -1;
    }

    socklen_t alen = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &alen) == 0) {
        proxy->bound_port = ntohs(addr.sin_port);
    }
    set_nonblocking(fd);
    proxy->listen_fd = fd;
    proxy->running = 1;
    return 0;
}

void proxy_stop(NetShieldProxy *proxy) {
    proxy->running = 0;
}

void proxy_free(NetShieldProxy *proxy) {
    if (proxy->listen_fd >= 0) {
        close(proxy->listen_fd);
        proxy->listen_fd = -1;
    }
    domain_table_free(&proxy->blocklist);
    domain_table_free(&proxy->traffic);
}

/* Start a non-blocking connect to the next candidate address.
 * Returns 0 if a connect is in progress or done, -1 if no address is left. */
static int start_next_connect(ProxyConn *c, int timeout_ms) {
    if (c->upstream_fd >= 0) {
        close(c->upstream_fd);
        c->upstream_fd = -1;
    }
    while (c->next_addr) {
        struct addrinfo *a = c->next_addr;
        c->next_addr = a->ai_next;
        int fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd < 0) continue;
        if (set_nonblocking(fd) != 0) {
            close(fd);
            continue;
        }
        no_sigpipe(fd);
        if (connect(fd, a->ai_addr, a->ai_addrlen) == 0 || errno == EINPROGRESS || errno == EINTR) {
            c->upstream_fd = fd;
            c->deadline_ms = timeout_after(now_ms(), timeout_ms);
            return 0;
        }
        close(fd);
    }
    return -1;
}

static void on_upstream_connected(NetShieldProxy *proxy, ProxyConn *c) {
    freeaddrinfo(c->addrs);
    c->addrs = c->next_addr = NULL;
    proxy->total_allowed++;
    c->last_active_ms = now_ms();
    if (c->is_connect) {
        static const char ok[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
        if (pending_append(&c->to_client, ok, sizeof(ok) - 1) != 0) {
            close_conn(c);
            return;
        }
        c->state = CONN_TUNNELING;
    } else {
        c->state = CONN_FORWARDING;
    }
}

static void handle_client_request(NetShieldProxy *proxy, ProxyConn *c) {
    ParsedHttpRequest req;
    int rc = parse_http_proxy_request(c->req_buf, c->req_len, &req);
    if (rc == 1) {
        /* Wait for more header bytes, unless the buffer is already full. */
        if (c->req_len >= sizeof(c->req_buf) - 1 && respond_str(c, RESP_431) != 0) close_conn(c);
        return;
    }
    if (rc < 0) {
        if (respond_str(c, RESP_400) != 0) close_conn(c);
        return;
    }

    /* Built-in live telemetry endpoint: http://netshield.local/stats */
    if (!req.is_connect && strcmp(req.host, "netshield.local") == 0 && strcmp(req.path, "/stats") == 0) {
        char *json = malloc(STATS_JSON_CAP);
        if (!json) {
            close_conn(c);
            return;
        }
        size_t jlen = traffic_format_json(&proxy->traffic, proxy->total_allowed, proxy->total_blocked, json,
                                          STATS_JSON_CAP);
        char hdr[256];
        int hlen = snprintf(hdr, sizeof(hdr),
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                            "Content-Length: %zu\r\n\r\n",
                            jlen);
        int bad = hlen < 0 || (size_t)hlen >= sizeof(hdr) || respond_and_close(c, hdr, (size_t)hlen) != 0 ||
                  pending_append(&c->to_client, json, jlen) != 0;
        free(json);
        if (bad) close_conn(c);
        return;
    }

    if (domain_table_is_blocked(&proxy->blocklist, req.host)) {
        proxy->total_blocked++;
        traffic_record_blocked_hit(&proxy->traffic, req.host);
        if (respond_str(c, RESP_403) != 0) close_conn(c);
        return;
    }

    memcpy(c->host, req.host, sizeof(c->host));
    c->is_connect = req.is_connect;
    const char *extra = c->req_buf + req.header_end_offset;
    size_t extra_len = c->req_len - req.header_end_offset;

    if (req.is_connect) {
        /* Bytes the client sent right after the CONNECT header belong to the tunnel. */
        if (extra_len > 0 && pending_append(&c->to_upstream, extra, extra_len) != 0) {
            close_conn(c);
            return;
        }
    } else {
        char head[REQ_BUF_SIZE + 2048];
        size_t hlen = http_build_upstream_head(c->req_buf, &req, head, sizeof(head));
        if (hlen == 0) {
            if (respond_str(c, RESP_431) != 0) close_conn(c);
            return;
        }
        c->body_until_close = req.chunked;
        c->body_remaining = req.has_content_length ? req.content_length : 0;
        size_t body_now = extra_len;
        if (!c->body_until_close && body_now > c->body_remaining) body_now = (size_t)c->body_remaining;
        if (!c->body_until_close) c->body_remaining -= body_now;
        if (pending_append(&c->to_upstream, head, hlen) != 0 ||
            pending_append(&c->to_upstream, extra, body_now) != 0) {
            close_conn(c);
            return;
        }
        traffic_record_domain_bytes(&proxy->traffic, c->host, (uint64_t)(hlen + body_now));
    }
    c->req_len = 0;

    /* Resolve off the poll thread; on_resolved() continues from here. */
    char port_str[8];
    int pn = snprintf(port_str, sizeof(port_str), "%u", (unsigned)req.port);
    if (pn < 0 || (size_t)pn >= sizeof(port_str) || resolver_submit(c->pool, c->slot, c->gen, req.host, port_str) != 0) {
        if (respond_str(c, RESP_502) != 0) close_conn(c);
        return;
    }
    c->state = CONN_RESOLVING;
    c->deadline_ms = timeout_after(now_ms(), proxy->connect_timeout_ms);
}

/* A lookup finished. Takes ownership of job->res. */
static void on_resolved(NetShieldProxy *proxy, ProxyConn *conns, ResolveJob *job) {
    ProxyConn *c = &conns[job->slot];
    if (!c->in_use || c->gen != job->gen || c->state != CONN_RESOLVING) {
        /* The client left, timed out, or the slot now belongs to someone else. */
        if (job->res) freeaddrinfo(job->res);
        job->res = NULL;
        return;
    }
    c->addrs = c->next_addr = job->res;
    job->res = NULL;
    c->state = CONN_CONNECTING;
    if (!c->addrs || start_next_connect(c, proxy->connect_timeout_ms) != 0) {
        if (respond_str(c, RESP_502) != 0) close_conn(c);
    }
}

/* Called when the upstream socket of a CONNECTING conn is writable/errored, or on timeout. */
static void check_connect(NetShieldProxy *proxy, ProxyConn *c, int timed_out) {
    int err = 0;
    socklen_t elen = sizeof(err);
    if (!timed_out && getsockopt(c->upstream_fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) {
        on_upstream_connected(proxy, c);
        return;
    }
    if (start_next_connect(c, proxy->connect_timeout_ms) == 0) return;
    if (respond_str(c, timed_out ? RESP_504 : RESP_502) != 0) close_conn(c);
}

/* Finish a connection gracefully: closing a socket that still has unread input
 * makes the kernel send RST, which can destroy the response we just sent. So
 * shut our write side and discard whatever the client still sends. */
static void begin_drain(ProxyConn *c) {
    if (c->upstream_fd >= 0) {
        close(c->upstream_fd);
        c->upstream_fd = -1;
    }
    shutdown(c->client_fd, SHUT_WR);
    c->state = CONN_DRAINING;
    c->deadline_ms = now_ms() + DRAIN_TIMEOUT_MS;
}

static int client_wants_read(const ProxyConn *c) {
    if (c->state == CONN_READING_REQ || c->state == CONN_DRAINING) return 1;
    if (c->client_eof || !pending_empty(&c->to_upstream)) return 0;
    if (c->state == CONN_TUNNELING) return 1;
    if (c->state == CONN_FORWARDING) return c->body_until_close || c->body_remaining > 0;
    return 0;
}

static int upstream_wants_read(const ProxyConn *c) {
    if (c->state != CONN_TUNNELING && c->state != CONN_FORWARDING) return 0;
    return !c->upstream_eof && pending_empty(&c->to_client);
}

/* Returns -1 if the connection was closed. */
static int read_client(NetShieldProxy *proxy, ProxyConn *c) {
    if (c->state == CONN_READING_REQ) {
        size_t room = sizeof(c->req_buf) - 1 - c->req_len;
        ssize_t n = recv(c->client_fd, c->req_buf + c->req_len, room, 0);
        if (n < 0 && would_block()) return 0;
        if (n <= 0) {
            close_conn(c);
            return -1;
        }
        c->req_len += (size_t)n;
        c->req_buf[c->req_len] = '\0';
        handle_client_request(proxy, c);
        return c->in_use ? 0 : -1;
    }

    char buf[IO_BUF_SIZE];
    if (c->state == CONN_DRAINING) {
        ssize_t n = recv(c->client_fd, buf, sizeof(buf), 0);
        if (n < 0 && would_block()) return 0;
        if (n <= 0) {
            close_conn(c);
            return -1;
        }
        return 0; /* discarded */
    }

    size_t want = sizeof(buf);
    if (c->state == CONN_FORWARDING && !c->body_until_close && c->body_remaining < want) {
        want = (size_t)c->body_remaining;
    }
    ssize_t n = recv(c->client_fd, buf, want, 0);
    if (n < 0 && would_block()) return 0;
    if (n < 0) {
        close_conn(c);
        return -1;
    }
    if (n == 0) {
        c->client_eof = 1;
        return 0;
    }
    if (c->state == CONN_FORWARDING && !c->body_until_close) c->body_remaining -= (uint64_t)n;
    if (pending_append(&c->to_upstream, buf, (size_t)n) != 0) {
        close_conn(c);
        return -1;
    }
    traffic_record_domain_bytes(&proxy->traffic, c->host, (uint64_t)n);
    return 0;
}

static int read_upstream(NetShieldProxy *proxy, ProxyConn *c) {
    char buf[IO_BUF_SIZE];
    ssize_t n = recv(c->upstream_fd, buf, sizeof(buf), 0);
    if (n < 0 && would_block()) return 0;
    if (n < 0) {
        close_conn(c);
        return -1;
    }
    if (n == 0) {
        c->upstream_eof = 1;
        return 0;
    }
    if (pending_append(&c->to_client, buf, (size_t)n) != 0) {
        close_conn(c);
        return -1;
    }
    traffic_record_domain_bytes(&proxy->traffic, c->host, (uint64_t)n);
    return 0;
}

/* Propagate half-closes and decide when a connection is finished. */
static void settle_conn(ProxyConn *c) {
    if (!c->in_use) return;
    if (c->state == CONN_CLOSING) {
        if (pending_empty(&c->to_client)) begin_drain(c);
        return;
    }
    if (c->state == CONN_FORWARDING) {
        /* Response ends when upstream closes (we sent Connection: close). */
        if (c->upstream_eof && pending_empty(&c->to_client)) begin_drain(c);
        return;
    }
    if (c->state != CONN_TUNNELING) return;
    if (c->client_eof && pending_empty(&c->to_upstream) && !c->upstream_wr_shut) {
        shutdown(c->upstream_fd, SHUT_WR);
        c->upstream_wr_shut = 1;
    }
    if (c->upstream_eof && pending_empty(&c->to_client) && !c->client_wr_shut) {
        shutdown(c->client_fd, SHUT_WR);
        c->client_wr_shut = 1;
    }
    if (c->upstream_wr_shut && c->client_wr_shut) close_conn(c);
}

/* While a lookup runs nothing is read from the client, but its socket is
 * watched so a disconnect cancels the lookup. Once the client has sent more
 * bytes (kept in the kernel for later) it is no longer watched, to avoid
 * spinning; the DNS deadline still bounds the wait. */
static void service_resolving(ProxyConn *c, short crev) {
    if (!(crev & (POLLIN | POLLHUP | POLLERR))) return;
    char b;
    ssize_t n = recv(c->client_fd, &b, 1, MSG_PEEK);
    if (n > 0) c->client_has_input = 1;
    else if (n == 0 || !would_block()) close_conn(c);
}

static void service_conn(NetShieldProxy *proxy, ProxyConn *c, short crev, short urev) {
    if (crev != 0 || urev != 0) c->last_active_ms = now_ms();
    if (c->state == CONN_RESOLVING) {
        service_resolving(c, crev);
        return;
    }
    if (c->state == CONN_CONNECTING) {
        if (urev != 0) check_connect(proxy, c, 0);
        if (!c->in_use) return;
    }
    if ((crev & POLLOUT) && pending_flush(c->client_fd, &c->to_client) != 0) {
        close_conn(c);
        return;
    }
    if ((urev & POLLOUT) && c->state != CONN_CONNECTING && c->upstream_fd >= 0 &&
        pending_flush(c->upstream_fd, &c->to_upstream) != 0) {
        close_conn(c);
        return;
    }
    if ((crev & (POLLIN | POLLHUP | POLLERR)) && client_wants_read(c) && read_client(proxy, c) != 0) return;
    if ((urev & (POLLIN | POLLHUP | POLLERR)) && upstream_wants_read(c) && read_upstream(proxy, c) != 0) return;
    /* Opportunistic flush of data just queued, so we do not wait a poll round. */
    if (c->state != CONN_CONNECTING && c->upstream_fd >= 0 && pending_flush(c->upstream_fd, &c->to_upstream) != 0) {
        close_conn(c);
        return;
    }
    if (pending_flush(c->client_fd, &c->to_client) != 0) {
        close_conn(c);
        return;
    }
    settle_conn(c);
}

/* When this connection's current timeout expires. */
static long long conn_deadline(const NetShieldProxy *proxy, const ProxyConn *c) {
    switch (c->state) {
    case CONN_READING_REQ:
    case CONN_RESOLVING:
    case CONN_CONNECTING:
    case CONN_DRAINING:
        return c->deadline_ms;
    case CONN_TUNNELING:
    case CONN_FORWARDING:
    case CONN_CLOSING:
        return timeout_after(c->last_active_ms, proxy->idle_timeout_ms);
    }
    return NO_DEADLINE;
}

static void expire_conn(NetShieldProxy *proxy, ProxyConn *c) {
    switch (c->state) {
    case CONN_READING_REQ: /* slow or stalled header (slowloris) */
        if (respond_str(c, RESP_408) != 0) close_conn(c);
        break;
    case CONN_RESOLVING:
        resolver_cancel(c->pool, c->slot, c->gen);
        if (respond_str(c, RESP_504) != 0) close_conn(c);
        break;
    case CONN_CONNECTING:
        check_connect(proxy, c, 1);
        break;
    default: /* idle relay, stuck flush, or drain finished */
        close_conn(c);
        return;
    }
    if (c->in_use) service_conn(proxy, c, 0, 0);
}

int proxy_run_loop(NetShieldProxy *proxy) {
    ProxyConn *conns = calloc(MAX_CONNS, sizeof(ProxyConn));
    if (!conns) return -1;
    ResolverPool pool;
    if (resolver_init(&pool, proxy->resolve) != 0) {
        free(conns);
        return -1;
    }
    for (int i = 0; i < MAX_CONNS; ++i) {
        conns[i].slot = i;
        conns[i].pool = &pool;
        reset_conn(&conns[i]);
    }

    struct pollfd pfds[2 + MAX_CONNS * 2];
    int cli_idx[MAX_CONNS], up_idx[MAX_CONNS];

    while (proxy->running) {
        long long now = now_ms();
        long long next_deadline = now + POLL_MAX_MS;
        nfds_t nfds = 0;
        pfds[nfds++] = (struct pollfd){.fd = proxy->listen_fd, .events = POLLIN, .revents = 0};
        pfds[nfds++] = (struct pollfd){.fd = pool.wake_rd, .events = POLLIN, .revents = 0};

        for (int i = 0; i < MAX_CONNS; ++i) {
            ProxyConn *c = &conns[i];
            cli_idx[i] = up_idx[i] = -1;
            if (!c->in_use) continue;

            long long d = conn_deadline(proxy, c);
            if (d < next_deadline) next_deadline = d;

            short cev = 0, uev = 0;
            if (client_wants_read(c)) cev |= POLLIN;
            if (c->state == CONN_RESOLVING && !c->client_has_input) cev |= POLLIN;
            if (!pending_empty(&c->to_client)) cev |= POLLOUT;
            if (c->upstream_fd >= 0) {
                if (c->state == CONN_CONNECTING) uev |= POLLOUT;
                else {
                    if (upstream_wants_read(c)) uev |= POLLIN;
                    if (!pending_empty(&c->to_upstream)) uev |= POLLOUT;
                }
            }
            /* fd -1 makes poll ignore an idle side instead of spinning on POLLHUP. */
            cli_idx[i] = (int)nfds;
            pfds[nfds++] = (struct pollfd){.fd = cev ? c->client_fd : -1, .events = cev, .revents = 0};
            up_idx[i] = (int)nfds;
            pfds[nfds++] = (struct pollfd){.fd = uev ? c->upstream_fd : -1, .events = uev, .revents = 0};
        }

        int timeout = next_deadline <= now ? 0 : (int)(next_deadline - now);
        int ready = poll(pfds, nfds, timeout);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }

        if (pfds[0].revents & POLLIN) {
            int cfd = accept(proxy->listen_fd, NULL, NULL);
            if (cfd >= 0) {
                int placed = 0;
                for (int i = 0; set_nonblocking(cfd) == 0 && i < MAX_CONNS; ++i) {
                    if (!conns[i].in_use) {
                        no_sigpipe(cfd);
                        reset_conn(&conns[i]);
                        conns[i].in_use = 1;
                        conns[i].client_fd = cfd;
                        conns[i].state = CONN_READING_REQ;
                        conns[i].deadline_ms = timeout_after(now_ms(), proxy->header_timeout_ms);
                        placed = 1;
                        break;
                    }
                }
                if (!placed) close(cfd);
            }
        }

        if (pfds[1].revents & POLLIN) {
            ResolveJob *done = resolver_take_done(&pool);
            for (ResolveJob *j = done; j; j = j->next) on_resolved(proxy, conns, j);
            free_jobs(done);
        }

        now = now_ms();
        for (int i = 0; i < MAX_CONNS; ++i) {
            ProxyConn *c = &conns[i];
            if (!c->in_use || cli_idx[i] < 0) continue;
            short crev = pfds[cli_idx[i]].revents;
            short urev = pfds[up_idx[i]].revents;
            if (crev != 0 || urev != 0) service_conn(proxy, c, crev, urev);
            if (c->in_use && now >= conn_deadline(proxy, c)) expire_conn(proxy, c);
        }
    }

    for (int i = 0; i < MAX_CONNS; ++i) close_conn(&conns[i]);
    resolver_destroy(&pool);
    free(conns);
    return 0;
}
