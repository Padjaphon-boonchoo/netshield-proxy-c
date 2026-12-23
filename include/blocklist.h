#ifndef NETSHIELD_BLOCKLIST_H
#define NETSHIELD_BLOCKLIST_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    char *domain;
    uint64_t blocked_hits;
    uint64_t allowed_bytes;
    int in_use;
} DomainEntry;

typedef struct {
    DomainEntry *buckets;
    size_t capacity;
    size_t count;
} DomainTable;

int domain_table_init(DomainTable *tbl, size_t initial_cap);
void domain_table_free(DomainTable *tbl);
int domain_table_insert(DomainTable *tbl, const char *domain);
int domain_table_is_blocked(DomainTable *tbl, const char *host);
int domain_table_load_file(DomainTable *tbl, const char *path);

/* Upper bound on distinct hosts tracked for traffic stats; new hosts beyond it are ignored. */
#define TRAFFIC_MAX_DOMAINS 4096

void traffic_record_domain_bytes(DomainTable *tbl, const char *host, uint64_t bytes);
void traffic_record_blocked_hit(DomainTable *tbl, const char *host);
/* Writes a JSON object into buf; if the domain list does not fit it is cut short
 * (still valid JSON, with "truncated":true). Returns the length written. */
size_t traffic_format_json(const DomainTable *tbl, uint64_t total_allowed, uint64_t total_blocked, char *buf, size_t cap);

#endif
