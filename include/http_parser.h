#ifndef NETSHIELD_HTTP_PARSER_H
#define NETSHIELD_HTTP_PARSER_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    int is_connect;
    char method[16];
    char host[256];          /* IPv6 literals are stored without brackets */
    uint16_t port;
    char path[1024];
    size_t header_end_offset;
    /* Request body framing (plain HTTP only) */
    int has_content_length;
    uint64_t content_length;
    int chunked;             /* any Transfer-Encoding header present */
} ParsedHttpRequest;

/* Returns 0 on success, 1 if the header is incomplete, -1 if malformed or
 * a field would not fit (never silently truncates). */
int parse_http_proxy_request(const char *buf, size_t len, ParsedHttpRequest *out);

/* Builds the request head sent upstream for a plain-HTTP proxy request:
 * origin-form request line, client headers minus Connection / Proxy-Connection /
 * Keep-Alive, a Host header if the client omitted one, and "Connection: close".
 * buf must hold the full header (req->header_end_offset bytes).
 * Returns the number of bytes written, or 0 if it does not fit in cap. */
size_t http_build_upstream_head(const char *buf, const ParsedHttpRequest *req, char *out, size_t cap);

#endif
