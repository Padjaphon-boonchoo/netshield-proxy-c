#define _POSIX_C_SOURCE 200809L
#include "proxy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "http_parser.h"

#define MAX_CONNS 64
#define IO_BUF_SIZE 8192

typedef enum {
    CONN_READING_REQ = 0,
    CONN_TUNNELING = 1
} ConnState;

typedef struct {
    int in_use;
    int client_fd;
    int upstream_fd;
    ConnState state;
    char host[256];
    char req_buf[8192];
    size_t req_len;
} ProxyConn;

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int connect_upstream(const char *host, uint16_t port) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *p = res; p != NULL; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) {
            set_nonblocking(fd);
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static void send_all_blocking_brief(int fd, const char *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, data + sent, len - sent, 0);
        if (n > 0) {
            sent += (size_t)n;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd = {.fd = fd, .events = POLLOUT};
            if (poll(&pfd, 1, 200) <= 0) break;
        } else {
            break;
        }
    }
}

static void close_conn(ProxyConn *c) {
    if (!c->in_use) return;
    if (c->client_fd >= 0) close(c->client_fd);
    if (c->upstream_fd >= 0) close(c->upstream_fd);
    c->in_use = 0;
    c->client_fd = -1;
    c->upstream_fd = -1;
    c->req_len = 0;
}

int proxy_init(NetShieldProxy *proxy, uint16_t port, const char *blocklist_path) {
    memset(proxy, 0, sizeof(*proxy));
    proxy->listen_fd = -1;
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
    if (fd < 0) return -1;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    addr.sin_port = htons(port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 64) != 0) {
        close(fd);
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

static void handle_client_request(NetShieldProxy *proxy, ProxyConn *c) {
    ParsedHttpRequest req;
    int rc = parse_http_proxy_request(c->req_buf, c->req_len, &req);
    if (rc == 1) return; /* Wait for more header bytes */
    if (rc < 0) {
        const char *bad = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 11\r\n\r\nBad Request";
        send_all_blocking_brief(c->client_fd, bad, strlen(bad));
        close_conn(c);
        return;
    }

    /* Built-in live telemetry endpoint: http://netshield.local/stats */
    if (!req.is_connect && strcmp(req.host, "netshield.local") == 0 && strcmp(req.path, "/stats") == 0) {
        char json[4096];
        size_t jlen = traffic_format_json(&proxy->traffic, proxy->total_allowed, proxy->total_blocked, json, sizeof(json));
        char hdr[256];
        int hlen = snprintf(
            hdr, sizeof(hdr),
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: %zu\r\n\r\n",
            jlen
        );
        send_all_blocking_brief(c->client_fd, hdr, (size_t)hlen);
        send_all_blocking_brief(c->client_fd, json, jlen);
        close_conn(c);
        return;
    }

    if (domain_table_is_blocked(&proxy->blocklist, req.host)) {
        proxy->total_blocked++;
        /* Mirror hit count into traffic table for stats visibility */
        traffic_record_domain_bytes(&proxy->traffic, req.host, 0);
        const char *blocked =
            "HTTP/1.1 403 Forbidden\r\nX-NetShield-Blocked: 1\r\n"
            "Connection: close\r\nContent-Length: 27\r\n\r\nBlocked by NetShield Proxy\n";
        send_all_blocking_brief(c->client_fd, blocked, strlen(blocked));
        close_conn(c);
        return;
    }

    int up_fd = connect_upstream(req.host, req.port);
    if (up_fd < 0) {
        const char *err = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 11\r\n\r\nBad Gateway";
        send_all_blocking_brief(c->client_fd, err, strlen(err));
        close_conn(c);
        return;
    }

    proxy->total_allowed++;
    snprintf(c->host, sizeof(c->host), "%s", req.host);
    c->upstream_fd = up_fd;
    c->state = CONN_TUNNELING;

    if (req.is_connect) {
        const char *ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
        send_all_blocking_brief(c->client_fd, ok, strlen(ok));
    } else {
        /* Rewrite proxy-style absolute URI to origin-form request line and forward remaining headers/body */
        char forward_hdr[2048];
        const char *first_crlf = strstr(c->req_buf, "\r\n");
        size_t rest_offset = first_crlf ? (size_t)(first_crlf + 2 - c->req_buf) : c->req_len;
        int flen = snprintf(forward_hdr, sizeof(forward_hdr), "%s %s HTTP/1.1\r\n", req.method, req.path);
        send_all_blocking_brief(up_fd, forward_hdr, (size_t)flen);
        if (rest_offset < c->req_len) {
            send_all_blocking_brief(up_fd, c->req_buf + rest_offset, c->req_len - rest_offset);
            traffic_record_domain_bytes(&proxy->traffic, c->host, (uint64_t)(c->req_len - rest_offset));
        }
    }
    c->req_len = 0;
}

int proxy_run_loop(NetShieldProxy *proxy) {
    ProxyConn *conns = calloc(MAX_CONNS, sizeof(ProxyConn));
    if (!conns) return -1;
    for (int i = 0; i < MAX_CONNS; ++i) {
        conns[i].client_fd = -1;
        conns[i].upstream_fd = -1;
    }

    while (proxy->running) {
        struct pollfd pfds[1 + MAX_CONNS * 2];
        int map_idx[1 + MAX_CONNS * 2];
        int map_is_up[1 + MAX_CONNS * 2];
        nfds_t nfds = 0;

        pfds[nfds] = (struct pollfd){.fd = proxy->listen_fd, .events = POLLIN, .revents = 0};
        map_idx[nfds] = -1;
        map_is_up[nfds] = 0;
        nfds++;

        for (int i = 0; i < MAX_CONNS; ++i) {
            if (!conns[i].in_use) continue;
            pfds[nfds] = (struct pollfd){.fd = conns[i].client_fd, .events = POLLIN, .revents = 0};
            map_idx[nfds] = i;
            map_is_up[nfds] = 0;
            nfds++;
            if (conns[i].upstream_fd >= 0) {
                pfds[nfds] = (struct pollfd){.fd = conns[i].upstream_fd, .events = POLLIN, .revents = 0};
                map_idx[nfds] = i;
                map_is_up[nfds] = 1;
                nfds++;
            }
        }

        int ready = poll(pfds, nfds, 50);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (ready == 0) continue;

        if (pfds[0].revents & POLLIN) {
            int cfd = accept(proxy->listen_fd, NULL, NULL);
            if (cfd >= 0) {
                int placed = 0;
                for (int i = 0; i < MAX_CONNS; ++i) {
                    if (!conns[i].in_use) {
                        set_nonblocking(cfd);
                        conns[i].in_use = 1;
                        conns[i].client_fd = cfd;
                        conns[i].upstream_fd = -1;
                        conns[i].state = CONN_READING_REQ;
                        conns[i].req_len = 0;
                        placed = 1;
                        break;
                    }
                }
                if (!placed) close(cfd);
            }
        }

        for (nfds_t p = 1; p < nfds; ++p) {
            if (pfds[p].revents == 0) continue;
            int idx = map_idx[p];
            if (!conns[idx].in_use) continue;

            if (!map_is_up[p] && conns[idx].state == CONN_READING_REQ) {
                ssize_t n = recv(
                    conns[idx].client_fd,
                    conns[idx].req_buf + conns[idx].req_len,
                    sizeof(conns[idx].req_buf) - conns[idx].req_len - 1,
                    0
                );
                if (n <= 0) {
                    close_conn(&conns[idx]);
                    continue;
                }
                conns[idx].req_len += (size_t)n;
                conns[idx].req_buf[conns[idx].req_len] = '\0';
                handle_client_request(proxy, &conns[idx]);
            } else {
                int src_fd = map_is_up[p] ? conns[idx].upstream_fd : conns[idx].client_fd;
                int dst_fd = map_is_up[p] ? conns[idx].client_fd : conns[idx].upstream_fd;
                char buf[IO_BUF_SIZE];
                ssize_t n = recv(src_fd, buf, sizeof(buf), 0);
                if (n <= 0) {
                    close_conn(&conns[idx]);
                    continue;
                }
                send_all_blocking_brief(dst_fd, buf, (size_t)n);
                traffic_record_domain_bytes(&proxy->traffic, conns[idx].host, (uint64_t)n);
            }
        }
    }

    for (int i = 0; i < MAX_CONNS; ++i) close_conn(&conns[i]);
    free(conns);
    return 0;
}
