#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    int64_t id;
    char service[32];
    int64_t latency_us;
    int64_t status;
    bool ok;
    int64_t payload_bytes;
} TelemetryDoc;

static int64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static inline void skip_ws(const char **p) {
    while (**p == ' ' || **p == '\t' || **p == '\n' || **p == '\r') (*p)++;
}

static bool parse_string(const char **p, char *out, size_t cap, size_t *out_len) {
    if (**p != '"') return false;
    (*p)++;
    size_t len = 0;
    while (**p && **p != '"') {
        unsigned char c = (unsigned char)**p;
        if (c < 0x20) return false;
        if (c == '\\') {
            (*p)++;
            char esc = **p;
            if (!esc) return false;
            char rep = esc;
            if (esc == 'n') rep = '\n';
            else if (esc == 'r') rep = '\r';
            else if (esc == 't') rep = '\t';
            else if (esc == 'b') rep = '\b';
            else if (esc == 'f') rep = '\f';
            else if (esc != '"' && esc != '\\' && esc != '/') return false;
            if (out && len + 1 < cap) out[len] = rep;
            len++;
            (*p)++;
        } else {
            if (out && len + 1 < cap) out[len] = (char)c;
            len++;
            (*p)++;
        }
    }
    if (**p != '"') return false;
    (*p)++;
    if (out && cap > 0) out[len < cap ? len : cap - 1] = '\0';
    if (out_len) *out_len = len;
    return true;
}

static bool parse_int64(const char **p, int64_t *val) {
    bool neg = false;
    if (**p == '-') { neg = true; (*p)++; }
    if (!isdigit((unsigned char)**p)) return false;
    if (**p == '0' && isdigit((unsigned char)(*p)[1])) return false;
    int64_t acc = 0;
    while (isdigit((unsigned char)**p)) {
        acc = acc * 10 + (**p - '0');
        (*p)++;
    }
    *val = neg ? -acc : acc;
    return true;
}

static bool parse_bool(const char **p, bool *val) {
    if (strncmp(*p, "true", 4) == 0) { *val = true; *p += 4; return true; }
    if (strncmp(*p, "false", 5) == 0) { *val = false; *p += 5; return true; }
    return false;
}

static bool parse_doc(const char *src, TelemetryDoc *doc) {
    const char *p = src;
    skip_ws(&p);
    if (*p != '{') return false;
    p++;
    int seen = 0;
    while (1) {
        skip_ws(&p);
        if (*p == '}') { p++; break; }
        char key[32];
        size_t klen = 0;
        if (!parse_string(&p, key, sizeof(key), &klen)) return false;
        skip_ws(&p);
        if (*p != ':') return false;
        p++;
        skip_ws(&p);
        if (strcmp(key, "id") == 0) {
            if (!parse_int64(&p, &doc->id)) return false;
            seen |= 1;
        } else if (strcmp(key, "service") == 0) {
            if (!parse_string(&p, doc->service, sizeof(doc->service), NULL)) return false;
            seen |= 2;
        } else if (strcmp(key, "latency_us") == 0) {
            if (!parse_int64(&p, &doc->latency_us)) return false;
            seen |= 4;
        } else if (strcmp(key, "status") == 0) {
            if (!parse_int64(&p, &doc->status)) return false;
            seen |= 8;
        } else if (strcmp(key, "ok") == 0) {
            if (!parse_bool(&p, &doc->ok)) return false;
            seen |= 16;
        } else if (strcmp(key, "payload_bytes") == 0) {
            if (!parse_int64(&p, &doc->payload_bytes)) return false;
            seen |= 32;
        } else {
            return false;
        }
        skip_ws(&p);
        if (*p == ',') { p++; continue; }
        if (*p == '}') { p++; break; }
        return false;
    }
    skip_ws(&p);
    return (*p == '\0') && (seen == 63);
}

int main(void) {
    const int n = 5000;
    char **docs = (char **)malloc((size_t)n * sizeof(char *));
    size_t in_bytes = 0;
    for (int i = 0; i < n; i++) {
        int lat = ((i * 73) + 19) % 400;
        int st = 200;
        if ((i % 19) == 0) st = 503;
        if ((i % 37) == 0) st = 429;
        const char *ok_s = (st == 200) ? "true" : "false";
        int plen = 64 + ((i * 11) % 4096);
        docs[i] = (char *)malloc(160);
        int len = snprintf(docs[i], 160,
            "{\"id\":%d,\"service\":\"svc-%d\",\"latency_us\":%d,\"status\":%d,\"ok\":%s,\"payload_bytes\":%d}",
            i, i % 16, lat, st, ok_s, plen);
        in_bytes += (size_t)len;
    }

    int64_t t0 = now_ns();
    int64_t acc = 0;
    for (int i = 0; i < n; i++) {
        TelemetryDoc d;
        if (!parse_doc(docs[i], &d)) {
            fprintf(stderr, "PARSE_ERROR at %d\n", i);
            return 1;
        }
        int64_t ok_bit = d.ok ? 1 : 0;
        int64_t v = (d.id + d.latency_us * 3 + d.status * 7 + ok_bit * 13 +
                     (int64_t)strlen(d.service) * 17 + d.payload_bytes * 5) & 0x7FFFFFFFLL;
        acc = (acc + v) & 0x7FFFFFFFLL;
    }
    int64_t t1 = now_ns();

    printf("INPUT_BYTES %zu\n", in_bytes);
    printf("CHECKSUM %lld\n", (long long)acc);
    printf("ELAPSED_US %lld\n", (long long)((t1 - t0) / 1000));

    for (int i = 0; i < n; i++) free(docs[i]);
    free(docs);
    return 0;
}
