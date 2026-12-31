#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);

    int req_port = (argc > 1) ? atoi(argv[1]) : 0;
    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)req_port);
    if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(sfd);
        return 1;
    }
    if (listen(sfd, 128) < 0) {
        perror("listen");
        close(sfd);
        return 1;
    }

    socklen_t alen = sizeof(addr);
    if (getsockname(sfd, (struct sockaddr *)&addr, &alen) < 0) {
        perror("getsockname");
        close(sfd);
        return 1;
    }
    int port = ntohs(addr.sin_port);
    printf("READY %d\n", port);
    fflush(stdout);

    const char *body = "{\"status\":\"ok\",\"service\":\"spar-bench\",\"v\":1}";
    char resp[256];
    int resp_len = snprintf(resp, sizeof(resp),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n"
        "%s", strlen(body), body);

    char reqbuf[2048];
    while (!g_stop) {
        int cfd = accept(sfd, NULL, NULL);
        if (cfd < 0) {
            if (g_stop) break;
            continue;
        }
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        size_t total = 0;
        while (total + 1 < sizeof(reqbuf)) {
            ssize_t r = recv(cfd, reqbuf + total, sizeof(reqbuf) - 1 - total, 0);
            if (r <= 0) break;
            total += (size_t)r;
            reqbuf[total] = '\0';
            if (strstr(reqbuf, "\r\n\r\n") != NULL) break;
        }
        size_t sent = 0;
        while (sent < (size_t)resp_len) {
            ssize_t w = send(cfd, resp + sent, (size_t)resp_len - sent, MSG_NOSIGNAL);
            if (w <= 0) break;
            sent += (size_t)w;
        }
        close(cfd);
    }
    close(sfd);
    return 0;
}
