#define _POSIX_C_SOURCE 200809L
#include "blocklist.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t fnv1a_lower(const char *s, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint8_t)tolower((unsigned char)s[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

static char *dup_lower(const char *s) {
    size_t len = strlen(s);
    char *out = malloc(len + 1);
    if (!out) return NULL;
    for (size_t i = 0; i < len; ++i) {
        out[i] = (char)tolower((unsigned char)s[i]);
    }
    out[len] = '\0';
    return out;
}

int domain_table_init(DomainTable *tbl, size_t initial_cap) {
    size_t cap = initial_cap < 16 ? 16 : initial_cap;
    tbl->buckets = calloc(cap, sizeof(DomainEntry));
    if (!tbl->buckets) return -1;
    tbl->capacity = cap;
    tbl->count = 0;
    return 0;
}

void domain_table_free(DomainTable *tbl) {
    if (!tbl->buckets) return;
    for (size_t i = 0; i < tbl->capacity; ++i) {
        free(tbl->buckets[i].domain);
    }
    free(tbl->buckets);
    tbl->buckets = NULL;
    tbl->capacity = 0;
    tbl->count = 0;
}

static int rehash(DomainTable *tbl, size_t new_cap) {
    DomainEntry *old_buckets = tbl->buckets;
    size_t old_cap = tbl->capacity;

    DomainEntry *nb = calloc(new_cap, sizeof(DomainEntry));
    if (!nb) return -1;

    tbl->buckets = nb;
    tbl->capacity = new_cap;
    tbl->count = 0;

    for (size_t i = 0; i < old_cap; ++i) {
        if (!old_buckets[i].in_use) continue;
        uint64_t h = fnv1a_lower(old_buckets[i].domain, strlen(old_buckets[i].domain));
        size_t idx = (size_t)(h % new_cap);
        while (tbl->buckets[idx].in_use) {
            idx = (idx + 1) % new_cap;
        }
        tbl->buckets[idx] = old_buckets[i];
        tbl->count++;
    }
    free(old_buckets);
    return 0;
}

static DomainEntry *find_or_insert(DomainTable *tbl, const char *key, int create) {
    if (create && (tbl->count + 1) * 10 >= tbl->capacity * 6) {
        if (rehash(tbl, tbl->capacity * 2) != 0) return NULL;
    }

    uint64_t h = fnv1a_lower(key, strlen(key));
    size_t idx = (size_t)(h % tbl->capacity);
    while (tbl->buckets[idx].in_use) {
        if (strcmp(tbl->buckets[idx].domain, key) == 0) {
            return &tbl->buckets[idx];
        }
        idx = (idx + 1) % tbl->capacity;
    }

    if (!create) return NULL;
    char *copy = dup_lower(key);
    if (!copy) return NULL;
    tbl->buckets[idx].domain = copy;
    tbl->buckets[idx].in_use = 1;
    tbl->buckets[idx].blocked_hits = 0;
    tbl->buckets[idx].allowed_bytes = 0;
    tbl->count++;
    return &tbl->buckets[idx];
}

int domain_table_insert(DomainTable *tbl, const char *domain) {
    char *lower = dup_lower(domain);
    if (!lower) return -1;
    DomainEntry *e = find_or_insert(tbl, lower, 1);
    free(lower);
    return e ? 0 : -1;
}

int domain_table_is_blocked(DomainTable *tbl, const char *host) {
    char *lower = dup_lower(host);
    if (!lower) return 0;

    /* Check exact match and every parent domain label (e.g. a.b.com -> b.com) */
    const char *cursor = lower;
    while (cursor && *cursor != '\0') {
        DomainEntry *e = find_or_insert(tbl, cursor, 0);
        if (e != NULL) {
            e->blocked_hits++;
            free(lower);
            return 1;
        }
        const char *dot = strchr(cursor, '.');
        cursor = dot ? dot + 1 : NULL;
    }
    free(lower);
    return 0;
}

int domain_table_load_file(DomainTable *tbl, const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;

    char line[512];
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '\0' || *p == '#') continue;

        /* Strip optional hosts-file IP prefix (e.g. 0.0.0.0 tracker.com) */
        char tok1[256], tok2[256];
        int n = sscanf(p, "%255s %255s", tok1, tok2);
        if (n == 2 && (strcmp(tok1, "0.0.0.0") == 0 || strcmp(tok1, "127.0.0.1") == 0)) {
            domain_table_insert(tbl, tok2);
        } else if (n >= 1) {
            domain_table_insert(tbl, tok1);
        }
    }
    fclose(fp);
    return 0;
}

/* Look up a traffic entry, creating it only while the table is below its cap,
 * so a client cycling through hostnames cannot grow memory without bound. */
static DomainEntry *traffic_entry(DomainTable *tbl, const char *host) {
    char *lower = dup_lower(host);
    if (!lower) return NULL;
    DomainEntry *e = find_or_insert(tbl, lower, 0);
    if (!e && tbl->count < TRAFFIC_MAX_DOMAINS) e = find_or_insert(tbl, lower, 1);
    free(lower);
    return e;
}

void traffic_record_domain_bytes(DomainTable *tbl, const char *host, uint64_t bytes) {
    DomainEntry *e = traffic_entry(tbl, host);
    if (e) e->allowed_bytes += bytes;
}

void traffic_record_blocked_hit(DomainTable *tbl, const char *host) {
    DomainEntry *e = traffic_entry(tbl, host);
    if (e) e->blocked_hits++;
}

size_t traffic_format_json(const DomainTable *tbl, uint64_t total_allowed, uint64_t total_blocked, char *buf, size_t cap) {
    static const char tail_ok[] = "]}";
    static const char tail_cut[] = "],\"truncated\":true}";
    if (cap < sizeof(tail_cut)) return 0;
    size_t limit = cap - sizeof(tail_cut); /* always leave room for the longest tail + NUL */

    int n = snprintf(buf, limit, "{\"allowed_requests\":%llu,\"blocked_requests\":%llu,\"domains\":[",
                     (unsigned long long)total_allowed, (unsigned long long)total_blocked);
    if (n < 0 || (size_t)n >= limit) return 0;
    size_t pos = (size_t)n;

    int first = 1, truncated = 0;
    for (size_t i = 0; i < tbl->capacity; ++i) {
        if (!tbl->buckets[i].in_use) continue;
        const DomainEntry *e = &tbl->buckets[i];
        if (e->blocked_hits == 0 && e->allowed_bytes == 0) continue;
        n = snprintf(buf + pos, limit - pos, "%s{\"domain\":\"%s\",\"blocked_hits\":%llu,\"allowed_bytes\":%llu}",
                     first ? "" : ",", e->domain,
                     (unsigned long long)e->blocked_hits,
                     (unsigned long long)e->allowed_bytes);
        if (n < 0 || (size_t)n >= limit - pos) {
            truncated = 1;
            break;
        }
        pos += (size_t)n;
        first = 0;
    }
    const char *tail = truncated ? tail_cut : tail_ok;
    size_t tlen = strlen(tail);
    memcpy(buf + pos, tail, tlen + 1);
    return pos + tlen;
}
