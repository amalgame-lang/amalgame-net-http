/* HTTP/1.1 pipelining end to end (issue #29) — real TCP (and TLS).
 *
 * Several requests are written with ONE send() (or one SSL_write) on a
 * keep-alive connection; every server loop must answer all of them, in
 * order. Before the fix, the bytes read past the end of the first request
 * were dropped and the client waited for its second answer until timeout.
 *
 * Servers (one thread each): Http1.ServeWith, Http1.ServeAsync (fibers,
 * epoll), Http1.ServePool and, when a certificate is given, HTTPS
 * HttpsH1Server.ServePool. Bodies of 1000 bytes or more are spooled to
 * disk (SetBodySpoolThreshold) so that path is covered too.
 *
 * Usage: h1_pipelining_test [cert.pem key.pem]
 * Prints one [PASS]/[FAIL] line per case, then PASS or FAIL (n). */
#include "Amalgame_Net_Http.h"
#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PORT_WITH  18461
#define PORT_ASYNC 18462
#define PORT_POOL  18463
#define PORT_TLS   18464

static int fails = 0;
static void check(int cond, const char* server, const char* label, const char* got) {
    if (cond) printf("[PASS] %s: %s\n", server, label);
    else { printf("[FAIL] %s: %s (got \"%.200s\")\n", server, label, got); fails++; }
    fflush(stdout);
}

static void sleep_ms(long ms) {
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&t, &t) == -1) { }
}

/* Handler: answers "METHOD PATH LEN:BODY", or "METHOD PATH spool:LEN" for
 * a body spooled to disk (the file is removed). */
static void* handler_fn(void* env, void* arg) {
    (void)env;
    AmalgameH1Conn* c = (AmalgameH1Conn*)arg;
    char out[512];
    const char* bf = Amalgame_Net_Http_H1Conn_BodyFile(c);
    if (bf[0]) {
        snprintf(out, sizeof out, "%s %s spool:%lld", c->method, c->path, (long long)c->body_file_len);
        unlink(bf);
    } else {
        snprintf(out, sizeof out, "%s %s %d:%.100s", c->method, c->path, c->body_len, c->body);
    }
    Amalgame_Net_Http_H1Conn_Respond(c, 200, "text/plain", out);
    return NULL;
}

static AmalgameClosure* handler(void) { return AmalgameClosure_new((void*)handler_fn, NULL); }

static AmalgameNetHttpServerConfig* keepalive_config(void) {
    AmalgameNetHttpServerConfig* cfg = Amalgame_Net_Http_HttpServerConfig_Default();
    Amalgame_Net_Http_HttpServerConfig_WithIdleTimeoutSec(cfg, 5);
    Amalgame_Net_Http_HttpServerConfig_WithHeaderTimeoutSec(cfg, 5);
    Amalgame_Net_Http_HttpServerConfig_WithBodyTimeoutSec(cfg, 5);
    return cfg;
}
static void* srv_with(void* p)  { (void)p; Amalgame_Net_Http_Http1_ServeWith(PORT_WITH, keepalive_config(), handler()); return NULL; }
static void* srv_async(void* p) { (void)p; Amalgame_Net_Http_Http1_ServeAsync(PORT_ASYNC, handler()); return NULL; }
static void* srv_pool(void* p)  { (void)p; Amalgame_Net_Http_Http1_ServePool(PORT_POOL, keepalive_config(), handler(), 4); return NULL; }
static char* cert_file; static char* key_file;
static void* srv_tls(void* p) {
    (void)p;
    AmalgameHttpsH1Server* s = Amalgame_Net_Http_HttpsH1Server_Listen(PORT_TLS, cert_file, key_file, 0);
    if (!s || !Amalgame_Net_Http_HttpsH1Server_IsListening(s)) { fprintf(stderr, "TLS listen failed\n"); return NULL; }
    Amalgame_Net_Http_HttpsH1Server_ServePool(s, handler(), 5, 4);
    return NULL;
}

/* ── client ─────────────────────────────────────────────────────── */
typedef struct { int fd; SSL* ssl; } Cli;
static SSL_CTX* cli_ctx;

static int cli_open(Cli* k, int port, int tls) {
    k->ssl = NULL;
    k->fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(k->fd, (struct sockaddr*)&a, sizeof a) != 0) { close(k->fd); return -1; }
    struct timeval tv = { 2, 0 };            /* a dropped request = 2 s wait */
    setsockopt(k->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (tls) {
        k->ssl = SSL_new(cli_ctx);
        SSL_set_fd(k->ssl, k->fd);
        if (SSL_connect(k->ssl) != 1) { SSL_free(k->ssl); close(k->fd); return -1; }
    }
    return 0;
}
static void cli_close(Cli* k) {
    if (k->ssl) { SSL_shutdown(k->ssl); SSL_free(k->ssl); }
    close(k->fd);
}
static int cli_send(Cli* k, const char* p, size_t n) {
    if (k->ssl) return SSL_write(k->ssl, p, (int)n) == (int)n ? 0 : -1;
    while (n > 0) {                          /* one send() unless the kernel splits it */
        ssize_t w = send(k->fd, p, n, 0);
        if (w <= 0) return -1;
        p += w; n -= (size_t)w;
    }
    return 0;
}
/* > 0 bytes, 0 = closed by the server (FIN, close_notify or reset),
 * -2 = nothing within the 2 s receive timeout. */
static ssize_t cli_recv(Cli* k, char* p, size_t n) {
    for (;;) {
        errno = 0;
        ssize_t r = k->ssl ? (ssize_t)SSL_read(k->ssl, p, (int)n) : recv(k->fd, p, n, 0);
        if (r > 0) return r;
        if (r < 0 && errno == EINTR) continue;
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return -2;
        return 0;
    }
}

/* Read up to `want` responses; their bodies joined by '|' go to `out`.
 * Returns the count read; *eof = 1 if the server closed the connection. */
static int read_responses(Cli* k, int want, char* out, size_t outsz, int* eof) {
    static char buf[1 << 20];
    size_t len = 0; int got = 0; out[0] = 0; *eof = 0;
    size_t o = 0;
    while (got < want) {
        buf[len] = 0;
        char* eoh = strstr(buf, "\r\n\r\n");
        if (eoh) {
            char* cl = strstr(buf, "Content-Length: ");
            if (cl && cl < eoh) {
                size_t blen = (size_t)atol(cl + 16);
                size_t hl = (size_t)(eoh + 4 - buf);
                if (len >= hl + blen) {
                    o += (size_t)snprintf(out + o, outsz - o, "%s%.*s", got ? "|" : "", (int)blen, eoh + 4);
                    if (o >= outsz) o = outsz - 1;
                    memmove(buf, buf + hl + blen, len - hl - blen);
                    len -= hl + blen;
                    got++;
                    continue;
                }
            }
        }
        if (len >= sizeof buf - 1) break;
        ssize_t r = cli_recv(k, buf + len, sizeof buf - 1 - len);
        if (r == 0) { *eof = 1; break; }
        if (r < 0) break;                    /* timeout */
        len += (size_t)r;
    }
    return got;
}

/* After the expected responses, the connection must still be usable. */
static int still_alive(Cli* k) {
    const char* r = "GET /alive HTTP/1.1\r\nHost: x\r\n\r\n";
    if (cli_send(k, r, strlen(r)) != 0) return 0;
    char out[256]; int eof;
    return read_responses(k, 1, out, sizeof out, &eof) == 1 && strcmp(out, "GET /alive 0:") == 0;
}

static void run_case(const char* server, int port, int tls, const char* label,
                     const char* part1, size_t n1, const char* part2,
                     int want, const char* expect) {
    Cli k;
    if (cli_open(&k, port, tls) != 0) { check(0, server, label, "connect failed"); return; }
    if (n1 == (size_t)-1) n1 = strlen(part1);
    cli_send(&k, part1, n1);
    if (part2) { sleep_ms(150); cli_send(&k, part2, strlen(part2)); }
    static char out[1 << 16]; int eof;
    int got = read_responses(&k, want, out, sizeof out, &eof);
    int ok = got == want && strcmp(out, expect) == 0 && still_alive(&k);
    check(ok, server, label, out);
    cli_close(&k);
}

static void run_server(const char* server, int port, int tls) {
    run_case(server, port, tls, "POST + Content-Length body, then GET, one send",
             "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc"
             "GET /b HTTP/1.1\r\nHost: x\r\n\r\n", (size_t)-1, NULL,
             2, "POST /a 3:abc|GET /b 0:");
    run_case(server, port, tls, "GET + GET, one send",
             "GET /1 HTTP/1.1\r\nHost: x\r\n\r\nGET /2 HTTP/1.1\r\nHost: x\r\n\r\n", (size_t)-1, NULL,
             2, "GET /1 0:|GET /2 0:");
    run_case(server, port, tls, "three pipelined requests",
             "GET /1 HTTP/1.1\r\n\r\nPOST /2 HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello"
             "GET /3 HTTP/1.1\r\n\r\n", (size_t)-1, NULL,
             3, "GET /1 0:|POST /2 5:hello|GET /3 0:");
    run_case(server, port, tls, "pipelined request split across reads",
             "POST /a HTTP/1.1\r\nContent-Length: 2\r\n\r\nokGET /sp", (size_t)-1,
             "lit HTTP/1.1\r\nHost: x\r\n\r\n",
             2, "POST /a 2:ok|GET /split 0:");
    {   /* spooled body (>= 1000 bytes), then a GET, one send */
        static char r[4096];
        size_t n = (size_t)snprintf(r, sizeof r, "POST /up HTTP/1.1\r\nContent-Length: 1500\r\n\r\n");
        memset(r + n, 'b', 1500); n += 1500;
        n += (size_t)snprintf(r + n, sizeof r - n, "GET /after HTTP/1.1\r\n\r\n");
        run_case(server, port, tls, "spooled body, then GET, one send", r, n, NULL,
                 2, "POST /up spool:1500|GET /after 0:");
    }
    {   /* 50 pipelined GETs */
        static char r[8192], e[8192];
        size_t n = 0, m = 0;
        for (int i = 0; i < 50; i++) {
            n += (size_t)snprintf(r + n, sizeof r - n, "GET /r%d HTTP/1.1\r\nHost: x\r\n\r\n", i);
            m += (size_t)snprintf(e + m, sizeof e - m, "%sGET /r%d 0:", i ? "|" : "", i);
        }
        run_case(server, port, tls, "50 pipelined GETs, in order", r, n, NULL, 50, e);
    }
    {   /* the next head never ends: first answered, then closed (bounded).
         * Exactly what the server reads before giving up (the first
         * request + a 64 KiB head buffer), so it closes with nothing
         * unread: a FIN, not a reset that could discard the answer. */
        const char* g1 = "GET /1 HTTP/1.1\r\n\r\n";
        const char* g = "GET /1 HTTP/1.1\r\n\r\nGET /2 HTTP/1.1\r\nX-Pad: ";
        size_t n = strlen(g1) + AMALGAME_H1_RECV_BUF;
        char* r = (char*)malloc(n);
        memcpy(r, g, strlen(g));
        memset(r + strlen(g), 'a', n - strlen(g));
        Cli k;
        if (cli_open(&k, port, tls) == 0) {
            size_t off = 0;
            while (off < n) {               /* SSL_write records are <= 16 KiB */
                size_t chunk = n - off > 16384 ? 16384 : n - off;
                if (cli_send(&k, r + off, chunk) != 0) break;
                off += chunk;
            }
            static char out[4096]; int eof;
            int got = read_responses(&k, 2, out, sizeof out, &eof);
            check(got == 1 && strcmp(out, "GET /1 0:") == 0 && eof, server,
                  "next head over 64 KiB: first answered, then connection closed", out);
            cli_close(&k);
        } else {
            check(0, server, "next head over 64 KiB", "connect failed");
        }
        free(r);
    }
}

int main(int argc, char** argv) {
    GC_INIT();
    signal(SIGPIPE, SIG_IGN);
    char dir[] = "/tmp/amh1-pipeline-XXXXXX";
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 2; }
    amalgame_net_http_body_spool_threshold = 1000;
    amalgame_net_http_body_spool_dir = dir;
    SSL_library_init(); SSL_load_error_strings(); OpenSSL_add_all_algorithms();

    pthread_t t;
    GC_pthread_create(&t, NULL, srv_with, NULL);
    GC_pthread_create(&t, NULL, srv_async, NULL);
    GC_pthread_create(&t, NULL, srv_pool, NULL);
    int tls = argc >= 3;
    if (tls) {
        cert_file = argv[1]; key_file = argv[2];
        cli_ctx = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_verify(cli_ctx, SSL_VERIFY_NONE, NULL);
        GC_pthread_create(&t, NULL, srv_tls, NULL);
    }
    sleep_ms(500);

    run_server("Http1.ServeWith", PORT_WITH, 0);
    run_server("Http1.ServeAsync", PORT_ASYNC, 0);
    run_server("Http1.ServePool", PORT_POOL, 0);
    if (tls) run_server("HttpsH1Server.ServePool (TLS)", PORT_TLS, 1);
    else printf("[SKIP] TLS (no certificate given)\n");

    rmdir(dir);
    if (fails == 0) { printf("PASS\n"); return 0; }
    printf("FAIL (%d)\n", fails);
    return 1;
}
