#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _OPENMP
#include <omp.h>
#endif

typedef struct {
    int64_t id;
    int64_t latency_us;
    int64_t status;
    int64_t payload_bytes;
} TelemetryEvent;

static int64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static int64_t mod_pow_item(int64_t x) {
    int64_t base = (x % 65521) + 3;
    int64_t exp = 65537;
    int64_t res = 1;
    for (int k = 0; k < 17; k++) {
        if ((exp & 1) == 1) {
            res = (res * base) % 65521;
        }
        base = (base * base) % 65521;
        exp >>= 1;
    }
    return res;
}

static int64_t stage1_sieve(int64_t limit) {
    uint8_t *flags = (uint8_t *)calloc((size_t)(limit + 1), 1);
    for (int64_t i = 2; i * i <= limit; i++) {
        if (flags[i] == 0) {
            for (int64_t j = i * i; j <= limit; j += i) {
                flags[j] = 1;
            }
        }
    }
    int64_t count = 0;
    int64_t prev = 0;
    uint64_t gap_hash = 17;
    for (int64_t p = 2; p <= limit; p++) {
        if (flags[p] == 0) {
            count++;
            if (prev > 0) {
                uint64_t gap = (uint64_t)(p - prev);
                gap_hash = ((gap_hash * 31ULL) + gap) & 0x7FFFFFFFFFFFFFFFULL;
            }
            prev = p;
        }
    }
    free(flags);
    return (count * 1000000LL) + (int64_t)(gap_hash % 1000000ULL);
}

static int64_t stage2_parallel_crypto(int64_t n) {
    int64_t *xs = (int64_t *)malloc((size_t)n * sizeof(int64_t));
    int64_t *out = (int64_t *)malloc((size_t)n * sizeof(int64_t));
    for (int64_t i = 0; i < n; i++) {
        xs[i] = i + 1;
    }
#ifdef _OPENMP
    #pragma omp parallel for schedule(static)
#endif
    for (int64_t i = 0; i < n; i++) {
        out[i] = mod_pow_item(xs[i]);
    }
    int64_t total = 0;
#ifdef _OPENMP
    #pragma omp parallel for reduction(+:total)
#endif
    for (int64_t i = 0; i < n; i++) {
        total += out[i];
    }
    free(xs);
    free(out);
    return total;
}

static int64_t stage3_matmul(int dim, int rounds) {
    size_t elems = (size_t)dim * (size_t)dim;
    double *a = (double *)malloc(elems * sizeof(double));
    double *b = (double *)malloc(elems * sizeof(double));
    double *c = (double *)malloc(elems * sizeof(double));
    for (int i = 0; i < dim; i++) {
        for (int j = 0; j < dim; j++) {
            a[i * dim + j] = (double)((i * 131 + j * 17) % 97) * 0.01;
            b[i * dim + j] = (double)((i * 37 + j * 101) % 89) * 0.01;
        }
    }
    double diag_sum = 0.0;
    for (int r = 0; r < rounds; r++) {
        memset(c, 0, elems * sizeof(double));
#ifdef _OPENMP
        #pragma omp parallel for schedule(static)
#endif
        for (int i = 0; i < dim; i++) {
            for (int k = 0; k < dim; k++) {
                double aik = a[i * dim + k];
                for (int j = 0; j < dim; j++) {
                    c[i * dim + j] += aik * b[k * dim + j];
                }
            }
        }
        for (int i = 0; i < dim; i++) {
            diag_sum += c[i * dim + i];
        }
    }
    free(a);
    free(b);
    free(c);
    return (int64_t)(diag_sum * 1000.0);
}

static inline uint64_t fnv_mix(uint64_t h, int64_t v) {
    uint64_t x = (h ^ (uint64_t)v) & 0x7FFFFFFFFFFFFFFFULL;
    return (x * 1099511628211ULL) & 0x7FFFFFFFFFFFFFFFULL;
}

static int64_t stage4_telemetry(int64_t n) {
    uint64_t h = 1469598103934665603ULL;
    int64_t anomalies = 0;
    int64_t max_lat = 0;
    for (int64_t i = 0; i < n; i++) {
        int64_t lat = ((i * 73) + 19) % 400;
        int64_t st = 200;
        if ((i % 19) == 0) st = 503;
        if ((i % 37) == 0) st = 429;
        int64_t plen = 64 + ((i * 11) % 4096);
        TelemetryEvent ev = { i, lat, st, plen };
        if ((ev.latency_us > 250) || (ev.status >= 500)) {
            anomalies++;
        }
        if (ev.latency_us > max_lat) {
            max_lat = ev.latency_us;
        }
        h = fnv_mix(h, ev.id);
        h = fnv_mix(h, ev.latency_us);
        h = fnv_mix(h, ev.status);
        h = fnv_mix(h, ev.payload_bytes);
    }
    return ((anomalies * 10000LL) + max_lat) ^ (int64_t)(h & 0xFFFFFFFFULL);
}

int main(void) {
    int64_t t0 = now_ns();
    int64_t c1 = stage1_sieve(2000000);
    int64_t t1 = now_ns();
    int64_t c2 = stage2_parallel_crypto(500000);
    int64_t t2 = now_ns();
    int64_t c3 = stage3_matmul(256, 3);
    int64_t t3 = now_ns();
    int64_t c4 = stage4_telemetry(100000);
    int64_t t4 = now_ns();

    printf("CHECKSUMS %lld %lld %lld %lld\n",
           (long long)c1, (long long)c2, (long long)c3, (long long)c4);
    printf("TIMINGS_US %lld %lld %lld %lld %lld\n",
           (long long)((t1 - t0) / 1000),
           (long long)((t2 - t1) / 1000),
           (long long)((t3 - t2) / 1000),
           (long long)((t4 - t3) / 1000),
           (long long)((t4 - t0) / 1000));
    return 0;
}
