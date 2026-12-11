#define _POSIX_C_SOURCE 200809L
#include "http_parser.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int split_host_port(const char *authority, char *out_host, size_t host_cap, uint16_t *out_port, uint16_t def_port) {
    const char *colon = strrchr(authority, ':');
    if (colon && strchr(authority, ']') == NULL) {
        size_t hlen = (size_t)(colon - authority);
        if (hlen == 0 || hlen >= host_cap) return -1;
        memcpy(out_host, authority, hlen);
        out_host[hlen] = '\0';
        long p = strtol(colon + 1, NULL, 10);
        if (p <= 0 || p > 65535) return -1;
        *out_port = (uint16_t)p;
        return 0;
    }
    if (strlen(authority) >= host_cap || authority[0] == '\0') return -1;
    snprintf(out_host, host_cap, "%s", authority);
    *out_port = def_port;
    return 0;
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

    if (strcmp(out->method, "CONNECT") == 0) {
        out->is_connect = 1;
        if (split_host_port(target, out->host, sizeof(out->host), &out->port, 443) != 0) return -1;
        snprintf(out->path, sizeof(out->path), "/");
        return 0;
    }

    out->is_connect = 0;
    if (strncmp(target, "http://", 7) == 0) {
        const char *after = target + 7;
        const char *slash = strchr(after, '/');
        char auth[280];
        if (slash) {
            size_t alen = (size_t)(slash - after);
            if (alen == 0 || alen >= sizeof(auth)) return -1;
            memcpy(auth, after, alen);
            auth[alen] = '\0';
            snprintf(out->path, sizeof(out->path), "%s", slash);
        } else {
            snprintf(auth, sizeof(auth), "%s", after);
            snprintf(out->path, sizeof(out->path), "/");
        }
        return split_host_port(auth, out->host, sizeof(out->host), &out->port, 80);
    }

    /* Relative path with Host header fallback */
    snprintf(out->path, sizeof(out->path), "%s", target);
    const char *hdr = line_end + 2;
    while (hdr < end - 2) {
        const char *next = strstr(hdr, "\r\n");
        if (!next) break;
        if ((size_t)(next - hdr) > 5 &&
            tolower((unsigned char)hdr[0]) == 'h' &&
            tolower((unsigned char)hdr[1]) == 'o' &&
            tolower((unsigned char)hdr[2]) == 's' &&
            tolower((unsigned char)hdr[3]) == 't' &&
            hdr[4] == ':') {
            const char *val = hdr + 5;
            while (val < next && (*val == ' ' || *val == '\t')) val++;
            size_t vlen = (size_t)(next - val);
            char auth[280];
            if (vlen == 0 || vlen >= sizeof(auth)) return -1;
            memcpy(auth, val, vlen);
            auth[vlen] = '\0';
            return split_host_port(auth, out->host, sizeof(out->host), &out->port, 80);
        }
        hdr = next + 2;
    }
    return -1;
}
