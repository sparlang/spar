#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

int main(void) {
    int64_t t0 = now_ns();
    int64_t acc = 0;
    for (int i = 0; i < 50000; i++) {
        uint8_t *buf = (uint8_t *)malloc(4096);
        int64_t *hist = (int64_t *)calloc(512, sizeof(int64_t));
        uint64_t h = 2166136261ULL;
        for (int k = 0; k < 128; k++) {
            uint64_t v = (uint64_t)((i + (k * 13)) & 255);
            buf[k] = (uint8_t)v;
            h = ((h ^ v) * 16777619ULL) & 0x7FFFFFFFULL;
            int slot = (int)(v & 511);
            hist[slot] += 1;
        }
        char req_id[32];
        int req_len = snprintf(req_id, sizeof(req_id), "req-%d", i);
        acc = (acc + (int64_t)(h & 65535ULL) + hist[i & 255] + req_len) & 0x7FFFFFFFLL;
        free(buf);
        free(hist);
    }
    int64_t t1 = now_ns();
    printf("CHECKSUM %lld\n", (long long)acc);
    printf("ELAPSED_US %lld\n", (long long)((t1 - t0) / 1000));
    return 0;
}
