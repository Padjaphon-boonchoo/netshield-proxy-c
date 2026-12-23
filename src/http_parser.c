#define _POSIX_C_SOURCE 200809L
#include "http_parser.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Copy n bytes of src plus a terminator; -1 if it does not fit. */
static int copy_n(char *dst, size_t cap, const char *src, size_t n) {
    if (n >= cap) return -1;
    memcpy(dst, src, n);
    dst[n] = '\0';
    return 0;
}

static int parse_port(const char *s, uint16_t *out) {
    if (*s == '\0') return -1;
    unsigned long v = 0;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9') return -1;
        v = v * 10 + (unsigned long)(*s - '0');
        if (v > 65535) return -1;
    }
    if (v == 0) return -1;
    *out = (uint16_t)v;
    return 0;
}

static int is_hostname_char(char c) {
    return isalnum((unsigned char)c) || c == '.' || c == '-' || c == '_';
}

/* Accepts "host", "host:port", "[v6]" and "[v6]:port". The host is restricted
 * to a conservative character set so it is safe to log and embed in JSON. */
static int split_host_port(const char *authority, char *out_host, size_t host_cap, uint16_t *out_port, uint16_t def_port) {
    if (authority[0] == '[') {
        const char *close = strchr(authority, ']');
        if (!close) return -1;
        size_t hlen = (size_t)(close - authority - 1);
        if (hlen == 0) return -1;
        int has_colon = 0;
        for (const char *p = authority + 1; p < close; ++p) {
            if (*p == ':') has_colon = 1;
            else if (!isxdigit((unsigned char)*p) && *p != '.') return -1;
        }
        if (!has_colon) return -1;
        if (copy_n(out_host, host_cap, authority + 1, hlen) != 0) return -1;
        if (close[1] == '\0') {
            *out_port = def_port;
            return 0;
        }
        if (close[1] != ':') return -1;
        return parse_port(close + 2, out_port);
    }

    const char *colon = strchr(authority, ':');
    if (colon && strchr(colon + 1, ':') != NULL) return -1; /* unbracketed IPv6 is ambiguous */
    size_t hlen = colon ? (size_t)(colon - authority) : strlen(authority);
    if (hlen == 0) return -1;
    for (size_t i = 0; i < hlen; ++i) {
        if (!is_hostname_char(authority[i])) return -1;
    }
    if (copy_n(out_host, host_cap, authority, hlen) != 0) return -1;
    if (!colon) {
        *out_port = def_port;
        return 0;
    }
    return parse_port(colon + 1, out_port);
}

/* Case-insensitive header-name match for a line "Name: value". */
static int header_is(const char *line, size_t line_len, const char *name) {
    size_t n = strlen(name);
    if (line_len <= n || line[n] != ':') return 0;
    for (size_t i = 0; i < n; ++i) {
        if (tolower((unsigned char)line[i]) != tolower((unsigned char)name[i])) return 0;
    }
    return 1;
}

static const char *header_value(const char *line, const char *line_end) {
    const char *v = strchr(line, ':') + 1;
    while (v < line_end && (*v == ' ' || *v == '\t')) v++;
    return v;
}

int parse_http_proxy_request(const char *buf, size_t len, ParsedHttpRequest *out) {
    memset(out, 0, sizeof(*out));
    /* Locate end of HTTP headers (\r\n\r\n) */
    const char *end = NULL;
    for (size_t i = 0; i + 3 < len; ++i) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            end = buf + i + 4;
            break;
        }
    }
    if (!end) return 1; /* Incomplete headers */
    out->header_end_offset = (size_t)(end - buf);

    const char *line_end = strstr(buf, "\r\n");
    if (!line_end || (size_t)(line_end - buf) >= 1400) return -1;

    char req_line[1400];
    size_t rl_len = (size_t)(line_end - buf);
    memcpy(req_line, buf, rl_len);
    req_line[rl_len] = '\0';

    char target[1200], version[32];
    if (sscanf(req_line, "%15s %1199s %31s", out->method, target, version) != 3) {
        return -1;
    }
    if (strncmp(version, "HTTP/", 5) != 0) return -1;

    if (strcmp(out->method, "CONNECT") == 0) {
        out->is_connect = 1;
        if (split_host_port(target, out->host, sizeof(out->host), &out->port, 443) != 0) return -1;
        return copy_n(out->path, sizeof(out->path), "/", 1);
    }
    out->is_connect = 0;

    /* Scan headers: Host (fallback authority), Content-Length, Transfer-Encoding. */
    const char *host_val = NULL;
    size_t host_len = 0;
    for (const char *hdr = line_end + 2; hdr < end - 2;) {
        const char *next = strstr(hdr, "\r\n");
        if (!next || next > end - 2) break;
        size_t hl = (size_t)(next - hdr);
        if (header_is(hdr, hl, "Host")) {
            host_val = header_value(hdr, next);
            host_len = (size_t)(next - host_val);
        } else if (header_is(hdr, hl, "Content-Length")) {
            const char *v = header_value(hdr, next);
            if (v == next) return -1;
            uint64_t cl = 0;
            for (; v < next && *v != ' ' && *v != '\t'; ++v) {
                if (*v < '0' || *v > '9') return -1;
                if (cl > (UINT64_MAX - 9) / 10) return -1;
                cl = cl * 10 + (uint64_t)(*v - '0');
            }
            if (out->has_content_length && out->content_length != cl) return -1;
            out->has_content_length = 1;
            out->content_length = cl;
        } else if (header_is(hdr, hl, "Transfer-Encoding")) {
            out->chunked = 1;
        }
        hdr = next + 2;
    }

    char auth[280];
    if (strncmp(target, "http://", 7) == 0) {
        const char *after = target + 7;
        const char *slash = strchr(after, '/');
        size_t alen = slash ? (size_t)(slash - after) : strlen(after);
        if (alen == 0 || copy_n(auth, sizeof(auth), after, alen) != 0) return -1;
        const char *path = slash ? slash : "/";
        if (copy_n(out->path, sizeof(out->path), path, strlen(path)) != 0) return -1;
        return split_host_port(auth, out->host, sizeof(out->host), &out->port, 80);
    }

    /* Origin-form target with Host header fallback */
    if (target[0] != '/') return -1;
    if (copy_n(out->path, sizeof(out->path), target, strlen(target)) != 0) return -1;
    if (!host_val || host_len == 0 || copy_n(auth, sizeof(auth), host_val, host_len) != 0) return -1;
    return split_host_port(auth, out->host, sizeof(out->host), &out->port, 80);
}

typedef struct {
    char *p;
    size_t cap;
    size_t len;
    int overflow;
} OutBuf;

static void out_put(OutBuf *o, const char *s, size_t n) {
    if (o->overflow || n > o->cap - o->len) {
        o->overflow = 1;
        return;
    }
    memcpy(o->p + o->len, s, n);
    o->len += n;
}

static void out_str(OutBuf *o, const char *s) {
    out_put(o, s, strlen(s));
}

static void out_u16(OutBuf *o, uint16_t v) {
    char digits[6];
    size_t n = 0;
    do {
        digits[n++] = (char)('0' + v % 10);
        v = (uint16_t)(v / 10);
    } while (v != 0);
    while (n > 0) out_put(o, &digits[--n], 1);
}

size_t http_build_upstream_head(const char *buf, const ParsedHttpRequest *req, char *out, size_t cap) {
    OutBuf o = {out, cap, 0, 0};
    out_str(&o, req->method);
    out_str(&o, " ");
    out_str(&o, req->path);
    out_str(&o, " HTTP/1.1\r\n");

    const char *end = buf + req->header_end_offset;
    const char *hdr = strstr(buf, "\r\n");
    int saw_host = 0;
    if (hdr) {
        for (hdr += 2; hdr < end - 2;) {
            const char *next = strstr(hdr, "\r\n");
            if (!next || next > end - 2) break;
            size_t hl = (size_t)(next - hdr);
            if (header_is(hdr, hl, "Connection") || header_is(hdr, hl, "Proxy-Connection") ||
                header_is(hdr, hl, "Keep-Alive")) {
                hdr = next + 2;
                continue;
            }
            if (header_is(hdr, hl, "Host")) saw_host = 1;
            out_put(&o, hdr, hl + 2);
            hdr = next + 2;
        }
    }
    if (!saw_host) {
        int v6 = strchr(req->host, ':') != NULL;
        out_str(&o, "Host: ");
        if (v6) out_str(&o, "[");
        out_str(&o, req->host);
        if (v6) out_str(&o, "]");
        if (req->port != 80) {
            out_str(&o, ":");
            out_u16(&o, req->port);
        }
        out_str(&o, "\r\n");
    }
    /* One request per upstream connection: the proxy closes after the response,
     * so a keep-alive client can never reuse this connection for another host. */
    out_str(&o, "Connection: close\r\n\r\n");
    return o.overflow ? 0 : o.len;
}
