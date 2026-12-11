#ifndef NETSHIELD_HTTP_PARSER_H
#define NETSHIELD_HTTP_PARSER_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    int is_connect;
    char method[16];
    char host[256];
    uint16_t port;
    char path[1024];
    size_t header_end_offset;
} ParsedHttpRequest;

int parse_http_proxy_request(const char *buf, size_t len, ParsedHttpRequest *out);

#endif
