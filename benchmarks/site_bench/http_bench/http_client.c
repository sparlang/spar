#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

static int64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc < 2) {
        fprintf(stderr, "usage: http_client <port>\n");
        return 1;
    }
    int port = atoi(argv[1]);
    char req[128];
    int req_len = snprintf(req, sizeof(req),
        "GET /health HTTP/1.1\r\n"
        "Host: 127.0.0.1:%d\r\n"
        "Connection: close\r\n"
        "\r\n", port);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    const int n = 200;
    int64_t t0 = now_ns();
    size_t total_bytes = 0;
    uint64_t h = 2166136261ULL;
    char buf[4096];

    for (int i = 0; i < n; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
            fprintf(stderr, "CONNECT_ERROR at %d\n", i);
            if (fd >= 0) close(fd);
            return 1;
        }
        size_t sent = 0;
        while (sent < (size_t)req_len) {
            ssize_t w = send(fd, req + sent, (size_t)req_len - sent, MSG_NOSIGNAL);
            if (w <= 0) { close(fd); return 1; }
            sent += (size_t)w;
        }
        size_t got = 0;
        while (got + 1 < sizeof(buf)) {
            ssize_t r = recv(fd, buf + got, sizeof(buf) - 1 - got, 0);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(fd);
        buf[got] = '\0';
        if (strncmp(buf, "HTTP/1.1 200", 12) != 0) {
            fprintf(stderr, "BAD_STATUS at %d\n", i);
            return 1;
        }
        char *sep = strstr(buf, "\r\n\r\n");
        if (!sep) {
            fprintf(stderr, "BAD_RESP at %d\n", i);
            return 1;
        }
        const unsigned char *body = (const unsigned char *)(sep + 4);
        size_t blen = got - (size_t)((sep + 4) - buf);
        total_bytes += blen;
        for (size_t k = 0; k < blen; k++) {
            h = ((h ^ (uint64_t)body[k]) * 16777619ULL) & 0x7FFFFFFFULL;
        }
    }
    int64_t t1 = now_ns();
    printf("TOTAL_BYTES %zu\n", total_bytes);
    printf("CHECKSUM %llu\n", (unsigned long long)h);
    printf("ELAPSED_US %lld\n", (long long)((t1 - t0) / 1000));
    return 0;
}
