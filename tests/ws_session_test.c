/* WebSocket sessions (v0.35.0): WsOptions / WsHandshake / WsSession /
 * WsSessions, end to end over real sockets.
 *
 *   ws_session_test <port-base> [cert.pem key.pem ca.pem client.pem client.key]
 *
 * Async server (fibers) on port-base, thread server on port-base+1,
 * wss server with required client certificates on port-base+2 (when
 * the TLS files are given), Http1.SpawnAsync on port-base+3 beside the
 * async WebSocket server. Prints one [PASS]/[FAIL] line per check,
 * then PASS or FAIL (n). */
#include "Amalgame_Net_Http.h"
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <pthread.h>

static int fails = 0;
static void check(int cond, const char* label) {
    if (cond) printf("[PASS] %s\n", label);
    else { printf("[FAIL] %s\n", label); fails++; }
    fflush(stdout);
}

/* ── a tiny blocking client (plain or TLS) ──────────────────────── */
typedef struct { int fd; SSL* ssl; SSL_CTX* ctx; } cli;

/* The collector stops the world with signals: a blocking call on a
 * socket with SO_RCVTIMEO is not restarted (EINTR), so retry here. */
static int cli_write(cli* c, const void* b, size_t n) {
    size_t off = 0;
    while (off < n) {
        int w;
        errno = 0;
        if (c->ssl) w = SSL_write(c->ssl, (const char*) b + off, (int) (n - off));
        else w = (int) send(c->fd, (const char*) b + off, n - off, MSG_NOSIGNAL);
        if (w > 0) { off += (size_t) w; continue; }
        if (errno == EINTR) continue;
        return -1;
    }
    return 0;
}
static int cli_read(cli* c, void* b, size_t n) {
    for (;;) {
        int r;
        errno = 0;
        if (c->ssl) r = SSL_read(c->ssl, b, (int) n);
        else r = (int) recv(c->fd, b, n, 0);
        if (r < 0 && errno == EINTR) continue;
        return r;
    }
}
static int cli_read_full(cli* c, void* b, size_t n) {
    size_t g = 0;
    while (g < n) { int r = cli_read(c, (char*) b + g, n - g); if (r <= 0) return -1; g += (size_t) r; }
    return 0;
}

static int cli_connect(cli* c, int port, const char* cert, const char* key) {
    memset(c, 0, sizeof *c);
    c->fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons((uint16_t) port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    struct timeval tv = { 5, 0 };
    setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    for (int i = 0; i < 50; i++) {
        if (connect(c->fd, (struct sockaddr*) &a, sizeof a) == 0) break;
        if (i == 49) return -1;
        usleep(50000);
        close(c->fd);
        c->fd = socket(AF_INET, SOCK_STREAM, 0);
        setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    }
    if (cert) {
        c->ctx = SSL_CTX_new(TLS_client_method());
        if (cert[0]) {
            SSL_CTX_use_certificate_file(c->ctx, cert, SSL_FILETYPE_PEM);
            SSL_CTX_use_PrivateKey_file(c->ctx, key, SSL_FILETYPE_PEM);
        }
        c->ssl = SSL_new(c->ctx);
        SSL_set_fd(c->ssl, c->fd);
        if (SSL_connect(c->ssl) != 1) return -2;
    }
    return 0;
}
static void cli_close(cli* c) {
    if (c->ssl) { SSL_shutdown(c->ssl); SSL_free(c->ssl); }
    if (c->ctx) SSL_CTX_free(c->ctx);
    close(c->fd);
}

/* Send an upgrade request; returns the HTTP status, fills `hdrs`. */
static int cli_upgrade(cli* c, const char* target, const char* protos, const char* extra,
                       char* hdrs, size_t hn) {
    char req[2048];
    int n = snprintf(req, sizeof req,
        "GET %s HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n%s%s%s%s\r\n",
        target, protos ? "Sec-WebSocket-Protocol: " : "", protos ? protos : "",
        protos ? "\r\n" : "", extra ? extra : "");
    if (cli_write(c, req, (size_t) n) < 0) return -1;
    size_t got = 0;
    hdrs[0] = 0;
    while (got + 1 < hn) {
        int r = cli_read(c, hdrs + got, 1);
        if (r <= 0) return -1;
        got++;
        hdrs[got] = 0;
        if (got >= 4 && memcmp(hdrs + got - 4, "\r\n\r\n", 4) == 0) break;
    }
    int status = 0;
    sscanf(hdrs, "HTTP/1.1 %d", &status);
    return status;
}

static int cli_send_frame(cli* c, int b0, int masked, const char* p, size_t n) {
    unsigned char f[256]; size_t k = 0;
    static const unsigned char key[4] = { 1, 2, 3, 4 };
    f[k++] = (unsigned char) b0;
    f[k++] = (unsigned char)((masked ? 0x80 : 0) | n);
    if (masked) { memcpy(f + k, key, 4); k += 4; }
    for (size_t i = 0; i < n; i++) f[k++] = (unsigned char)(p[i] ^ (masked ? key[i & 3] : 0));
    return cli_write(c, f, k);
}
static int cli_send_text(cli* c, const char* s) { return cli_send_frame(c, 0x81, 1, s, strlen(s)); }

/* Read one server frame: returns opcode, payload in buf (NUL-terminated). */
static int cli_recv(cli* c, char* buf, size_t bn) {
    unsigned char h[2];
    if (cli_read_full(c, h, 2) < 0) return -1;
    size_t n = h[1] & 0x7F;
    if (n == 126) { unsigned char e[2]; if (cli_read_full(c, e, 2) < 0) return -1; n = ((size_t) e[0] << 8) | e[1]; }
    if (n + 1 > bn) return -1;
    if (n && cli_read_full(c, buf, n) < 0) return -1;
    buf[n] = 0;
    return h[0] & 0x0F;
}

/* ── server side ────────────────────────────────────────────────── */
static char seen_path[256], seen_user[64], seen_pass[64], seen_proto[64], seen_cn[128], seen_query[64];

/* acceptor: /ocpp/<id> only, Basic auth user == id and password "s3cret"
 * when an Authorization header is present; "/open/..." needs none. */
static void* acceptor_fn(void* env, void* arg) {
    (void) env;
    AmalgameWsHandshake* h = (AmalgameWsHandshake*) arg;
    snprintf(seen_path, sizeof seen_path, "%s", Amalgame_Net_Http_WsHandshake_Path(h));
    snprintf(seen_query, sizeof seen_query, "%s", Amalgame_Net_Http_WsHandshake_Query(h));
    snprintf(seen_user, sizeof seen_user, "%s", Amalgame_Net_Http_WsHandshake_BasicUser(h));
    snprintf(seen_pass, sizeof seen_pass, "%s", Amalgame_Net_Http_WsHandshake_BasicPassword(h));
    snprintf(seen_proto, sizeof seen_proto, "%s", Amalgame_Net_Http_WsHandshake_Subprotocol(h));
    snprintf(seen_cn, sizeof seen_cn, "%s", Amalgame_Net_Http_WsHandshake_PeerCertCommonName(h));
    const char* path = Amalgame_Net_Http_WsHandshake_Path(h);
    if (strncmp(path, "/open/", 6) == 0) return (void*) (intptr_t) 0;
    if (strncmp(path, "/ocpp/", 6) != 0) return (void*) (intptr_t) 404;
    if (strcmp(Amalgame_Net_Http_WsHandshake_Header(h, "Authorization"), "") != 0) {
        if (strcmp(Amalgame_Net_Http_WsHandshake_BasicUser(h),
                   Amalgame_Net_Http_WsHandshake_LastPathSegment(h)) != 0 ||
            strcmp(Amalgame_Net_Http_WsHandshake_BasicPassword(h), "s3cret") != 0) {
            Amalgame_Net_Http_WsHandshake_AddResponseHeader(h, "WWW-Authenticate", "Basic realm=\"ocpp\"");
            return (void*) (intptr_t) 401;
        }
    }
    if (strcmp(Amalgame_Net_Http_WsHandshake_Query(h), "pick=ocpp1.6") == 0)
        Amalgame_Net_Http_WsHandshake_SelectProtocol(h, "ocpp1.6");
    Amalgame_Net_Http_WsHandshake_AddResponseHeader(h, "X-Station", Amalgame_Net_Http_WsHandshake_LastPathSegment(h));
    return (void*) (intptr_t) 0;
}

typedef struct { AmalgameWsSession* s; } push_arg;
static void* pusher_fn(void* env, void* arg) {
    (void) env;
    AmalgameWsSession* s = (AmalgameWsSession*) (intptr_t) arg;
    Amalgame_Async_FiberSleep(100);
    Amalgame_Net_Http_WsSession_SendText(s, "push");
    return NULL;
}

static volatile int last_close_code = -1;
static volatile int timeouts_seen = 0;

/* handler protocol, driven by the first message:
 *   "echo"      echo every message until close
 *   "slow"      receive with 150 ms timeouts, count them, echo the next
 *               message, then "timeouts=<n>"
 *   "push"      (async) another fiber sends "push" while this one waits
 *   "info"      reply "<subprotocol>|<path>|<cn>|<tls>"                  */
static void* handler_fn(void* env, void* arg) {
    (void) env;
    AmalgameWsSession* s = (AmalgameWsSession*) arg;
    code_string first = Amalgame_Net_Http_WsSession_ReceiveText(s, 5000);
    if (Amalgame_Net_Http_WsSession_LastStatus(s) != 0) return NULL;
    if (strcmp(first, "echo") == 0) {
        for (;;) {
            code_string m = Amalgame_Net_Http_WsSession_ReceiveText(s, 5000);
            if (Amalgame_Net_Http_WsSession_LastStatus(s) != 0) break;
            Amalgame_Net_Http_WsSession_SendText(s, m);
        }
        last_close_code = (int) Amalgame_Net_Http_WsSession_CloseCode(s);
    } else if (strcmp(first, "slow") == 0) {
        int t = 0;
        for (;;) {
            code_string m = Amalgame_Net_Http_WsSession_ReceiveText(s, 150);
            if (Amalgame_Net_Http_WsSession_TimedOut(s)) { t++; continue; }
            if (Amalgame_Net_Http_WsSession_LastStatus(s) != 0) return NULL;
            Amalgame_Net_Http_WsSession_SendText(s, m);
            break;
        }
        timeouts_seen = t;
        char b[32]; snprintf(b, sizeof b, "timeouts=%d", t);
        Amalgame_Net_Http_WsSession_SendText(s, b);
        Amalgame_Net_Http_WsSession_ReceiveText(s, 2000);
    } else if (strcmp(first, "push") == 0) {
        AmalgameClosure* p = AmalgameClosure_new((void*) pusher_fn, NULL);
        Amalgame_Async_FiberSpawn(p, (i64) (intptr_t) s);
        code_string m = Amalgame_Net_Http_WsSession_ReceiveText(s, 3000);
        if (Amalgame_Net_Http_WsSession_LastStatus(s) == 0) Amalgame_Net_Http_WsSession_SendText(s, m);
    } else if (strcmp(first, "info") == 0) {
        char b[512];
        snprintf(b, sizeof b, "%s|%s|%s|%d|%lld", Amalgame_Net_Http_WsSession_Subprotocol(s),
                 Amalgame_Net_Http_WsSession_Path(s), Amalgame_Net_Http_WsSession_PeerCertCommonName(s),
                 (int) Amalgame_Net_Http_WsSession_IsTls(s), (long long) Amalgame_Net_Http_WsSessions_ActiveCount());
        Amalgame_Net_Http_WsSession_SendText(s, b);
        Amalgame_Net_Http_WsSession_ReceiveText(s, 2000);
    } else if (strcmp(first, "close4001") == 0) {
        Amalgame_Net_Http_WsSession_Close(s, 4001, "bye");
    }
    return NULL;
}

static void* http_fn(void* env, void* arg) {
    (void) env;
    AmalgameH1Conn* c = (AmalgameH1Conn*) arg;
    Amalgame_Net_Http_H1Conn_Respond(c, 200, "text/plain", "admin-ok");
    return NULL;
}

static int base;
static const char *tls_cert, *tls_key, *tls_ca, *cli_cert, *cli_key;
static void* async_thread(void* p) {
    (void) p;
    AmalgameWsOptions* o = Amalgame_Net_Http_WsOptions_New(base);
    Amalgame_Net_Http_WsOptions_WithProtocols(o, "ocpp2.1,ocpp2.0.1,ocpp1.6");
    Amalgame_Net_Http_WsOptions_WithAcceptor(o, AmalgameClosure_new((void*) acceptor_fn, NULL));
    Amalgame_Net_Http_WsOptions_WithRequireProtocol(o, 1);
    Amalgame_Net_Http_WsOptions_WithQuiet(o, 1);
    if (Amalgame_Net_Http_WsSessions_SpawnAsync(o, AmalgameClosure_new((void*) handler_fn, NULL)) != 0) {
        printf("[FAIL] SpawnAsync\n"); return NULL;
    }
    if (Amalgame_Net_Http_Http1_SpawnAsync(base + 3, NULL, AmalgameClosure_new((void*) http_fn, NULL)) != 0) {
        printf("[FAIL] Http1.SpawnAsync\n"); return NULL;
    }
    if (tls_cert) {   /* wss on fibers, client certificate optional */
        AmalgameWsOptions* t = Amalgame_Net_Http_WsOptions_New(base + 4);
        Amalgame_Net_Http_WsOptions_WithProtocols(t, "ocpp2.0.1");
        Amalgame_Net_Http_WsOptions_WithTls(t, (code_string) tls_cert, (code_string) tls_key);
        Amalgame_Net_Http_WsOptions_WithClientCa(t, (code_string) tls_ca, 1);
        Amalgame_Net_Http_WsOptions_WithAcceptor(t, AmalgameClosure_new((void*) acceptor_fn, NULL));
        Amalgame_Net_Http_WsOptions_WithQuiet(t, 1);
        if (Amalgame_Net_Http_WsSessions_SpawnAsync(t, AmalgameClosure_new((void*) handler_fn, NULL)) != 0)
            printf("[FAIL] SpawnAsync wss\n");
    }
    Amalgame_Async_SchedulerRun();
    return NULL;
}
static void* threads_thread(void* p) {
    (void) p;
    AmalgameWsOptions* o = Amalgame_Net_Http_WsOptions_New(base + 1);
    Amalgame_Net_Http_WsOptions_WithProtocols(o, "ocpp2.0.1,ocpp1.6");
    Amalgame_Net_Http_WsOptions_WithAcceptor(o, AmalgameClosure_new((void*) acceptor_fn, NULL));
    Amalgame_Net_Http_WsOptions_WithQuiet(o, 1);
    Amalgame_Net_Http_WsSessions_ServeThreads(o, AmalgameClosure_new((void*) handler_fn, NULL));
    return NULL;
}
static void* tls_thread(void* p) {
    (void) p;
    AmalgameWsOptions* o = Amalgame_Net_Http_WsOptions_New(base + 2);
    Amalgame_Net_Http_WsOptions_WithProtocols(o, "ocpp2.0.1");
    Amalgame_Net_Http_WsOptions_WithTls(o, (code_string) tls_cert, (code_string) tls_key);
    Amalgame_Net_Http_WsOptions_WithClientCa(o, (code_string) tls_ca, 2);
    Amalgame_Net_Http_WsOptions_WithAcceptor(o, AmalgameClosure_new((void*) acceptor_fn, NULL));
    Amalgame_Net_Http_WsOptions_WithQuiet(o, 1);
    Amalgame_Net_Http_WsSessions_ServeThreads(o, AmalgameClosure_new((void*) handler_fn, NULL));
    return NULL;
}

static void basic_suite(int port, const char* tag, int async) {
    char h[2048], b[1024], label[256];
    cli c;

    /* subprotocol: server preference order */
    cli_connect(&c, port, NULL, NULL);
    int st = cli_upgrade(&c, "/ocpp/CP001", "ocpp1.6, ocpp2.0.1", NULL, h, sizeof h);
    snprintf(label, sizeof label, "%s: 101 with the server's preferred common subprotocol", tag);
    check(st == 101 && strstr(h, "Sec-WebSocket-Protocol: ocpp2.0.1\r\n") != NULL, label);
    snprintf(label, sizeof label, "%s: acceptor saw the path and added a response header", tag);
    check(strcmp(seen_path, "/ocpp/CP001") == 0 && strstr(h, "X-Station: CP001\r\n") != NULL, label);
    cli_send_text(&c, "info");
    int op = cli_recv(&c, b, sizeof b);
    snprintf(label, sizeof label, "%s: session exposes subprotocol + path (%s)", tag, b);
    check(op == 1 && strncmp(b, "ocpp2.0.1|/ocpp/CP001||0|", 25) == 0, label);
    cli_close(&c);

    /* acceptor overrides the choice */
    cli_connect(&c, port, NULL, NULL);
    st = cli_upgrade(&c, "/ocpp/CP002?pick=ocpp1.6", "ocpp2.0.1,ocpp1.6", NULL, h, sizeof h);
    snprintf(label, sizeof label, "%s: acceptor SelectProtocol + query", tag);
    check(st == 101 && strstr(h, "Sec-WebSocket-Protocol: ocpp1.6\r\n") && strcmp(seen_query, "pick=ocpp1.6") == 0, label);
    cli_close(&c);

    /* Basic auth ok / bad */
    cli_connect(&c, port, NULL, NULL);
    /* CP003:s3cret */
    st = cli_upgrade(&c, "/ocpp/CP003", "ocpp1.6", "Authorization: Basic Q1AwMDM6czNjcmV0\r\n", h, sizeof h);
    snprintf(label, sizeof label, "%s: Basic auth accepted (user=%s)", tag, seen_user);
    check(st == 101 && strcmp(seen_user, "CP003") == 0 && strcmp(seen_pass, "s3cret") == 0, label);
    cli_close(&c);
    cli_connect(&c, port, NULL, NULL);
    /* CP003:wrong */
    st = cli_upgrade(&c, "/ocpp/CP003", "ocpp1.6", "Authorization: Basic Q1AwMDM6d3Jvbmc=\r\n", h, sizeof h);
    snprintf(label, sizeof label, "%s: bad password -> 401 + WWW-Authenticate", tag);
    check(st == 401 && strstr(h, "WWW-Authenticate: Basic realm=\"ocpp\"") != NULL, label);
    cli_close(&c);

    /* wrong path -> 404 */
    cli_connect(&c, port, NULL, NULL);
    st = cli_upgrade(&c, "/other/CP1", "ocpp1.6", NULL, h, sizeof h);
    snprintf(label, sizeof label, "%s: acceptor 404 on an unknown path", tag);
    check(st == 404, label);
    cli_close(&c);

    /* bad version -> 426 */
    cli_connect(&c, port, NULL, NULL);
    const char* bad = "GET /ocpp/x HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n";
    cli_write(&c, bad, strlen(bad));
    int n = cli_read(&c, h, sizeof h - 1); h[n > 0 ? n : 0] = 0;
    snprintf(label, sizeof label, "%s: Sec-WebSocket-Version 8 -> 426", tag);
    check(strncmp(h, "HTTP/1.1 426", 12) == 0 && strstr(h, "Sec-WebSocket-Version: 13"), label);
    cli_close(&c);

    /* echo + fragmentation + close code */
    cli_connect(&c, port, NULL, NULL);
    st = cli_upgrade(&c, "/open/e", "ocpp1.6", NULL, h, sizeof h);
    cli_send_text(&c, "echo");
    cli_send_frame(&c, 0x01, 1, "[2,\"1\",", 7);           /* text, FIN=0 */
    cli_send_frame(&c, 0x89, 1, "pp", 2);                  /* ping between fragments */
    cli_send_frame(&c, 0x80, 1, "\"Heartbeat\",{}]", 15);  /* continuation, FIN */
    op = cli_recv(&c, b, sizeof b);
    int op2 = cli_recv(&c, b + 100, sizeof b - 100);
    snprintf(label, sizeof label, "%s: PONG + reassembled fragmented message", tag);
    check(op == 0xA && op2 == 1 && strcmp(b + 100, "[2,\"1\",\"Heartbeat\",{}]") == 0, label);
    last_close_code = -1;
    cli_send_frame(&c, 0x88, 1, "\x03\xe8", 2);           /* Close 1000 */
    op = cli_recv(&c, b, sizeof b);
    usleep(100000);
    snprintf(label, sizeof label, "%s: Close 1000 echoed, CloseCode() = %d", tag, last_close_code);
    check(op == 8 && last_close_code == 1000, label);
    cli_close(&c);

    /* unmasked frame -> 1002 */
    cli_connect(&c, port, NULL, NULL);
    cli_upgrade(&c, "/open/u", "ocpp1.6", NULL, h, sizeof h);
    cli_send_text(&c, "echo");
    cli_send_frame(&c, 0x81, 0, "x", 1);
    op = cli_recv(&c, b, sizeof b);
    snprintf(label, sizeof label, "%s: unmasked client frame -> Close 1002", tag);
    check(op == 8 && (unsigned char) b[0] == 0x03 && (unsigned char) b[1] == 0xEA, label);
    cli_close(&c);

    /* timeout keeps a partial frame */
    cli_connect(&c, port, NULL, NULL);
    cli_upgrade(&c, "/open/s", "ocpp1.6", NULL, h, sizeof h);
    cli_send_text(&c, "slow");
    usleep(400000);
    {   /* "hello" split: header now, payload 400 ms later */
        unsigned char f[16] = { 0x81, 0x85, 1, 2, 3, 4 };
        const char* p = "hello";
        for (int i = 0; i < 5; i++) f[6 + i] = (unsigned char) (p[i] ^ f[2 + (i & 3)]);
        cli_write(&c, f, 8);
        usleep(400000);
        cli_write(&c, f + 8, 3);
    }
    op = cli_recv(&c, b, sizeof b);
    op2 = cli_recv(&c, b + 200, sizeof b - 200);
    snprintf(label, sizeof label, "%s: ReceiveText timeouts (%s) keep a partial frame", tag, b + 200);
    check(op == 1 && strcmp(b, "hello") == 0 && timeouts_seen >= 4, label);
    cli_close(&c);

    /* application close code */
    cli_connect(&c, port, NULL, NULL);
    cli_upgrade(&c, "/open/c", "ocpp1.6", NULL, h, sizeof h);
    cli_send_text(&c, "close4001");
    op = cli_recv(&c, b, sizeof b);
    snprintf(label, sizeof label, "%s: Close(4001, \"bye\")", tag);
    check(op == 8 && (unsigned char) b[0] == 0x0F && (unsigned char) b[1] == 0xA1 && strcmp(b + 2, "bye") == 0, label);
    cli_close(&c);

    if (async) {
        /* send from another fiber while the reader is parked */
        cli_connect(&c, port, NULL, NULL);
        cli_upgrade(&c, "/open/p", "ocpp1.6", NULL, h, sizeof h);
        cli_send_text(&c, "push");
        op = cli_recv(&c, b, sizeof b);
        cli_send_text(&c, "after");
        op2 = cli_recv(&c, b + 100, sizeof b - 100);
        snprintf(label, sizeof label, "%s: another fiber sends while the reader waits", tag);
        check(op == 1 && strcmp(b, "push") == 0 && op2 == 1 && strcmp(b + 100, "after") == 0, label);
        cli_close(&c);

        /* require_protocol */
        cli_connect(&c, port, NULL, NULL);
        st = cli_upgrade(&c, "/open/n", "mqtt", NULL, h, sizeof h);
        snprintf(label, sizeof label, "%s: no common subprotocol (required) -> 400", tag);
        check(st == 400, label);
        cli_close(&c);
    } else {
        cli_connect(&c, port, NULL, NULL);
        st = cli_upgrade(&c, "/open/n", "mqtt", NULL, h, sizeof h);
        snprintf(label, sizeof label, "%s: no common subprotocol (optional) -> 101 without the header", tag);
        check(st == 101 && strstr(h, "Sec-WebSocket-Protocol") == NULL, label);
        cli_close(&c);
    }
}

/* many concurrent sessions on the fiber server */
static void many(int port, int count) {
    cli* cs = (cli*) calloc((size_t) count, sizeof(cli));
    char h[1024], b[256];
    int ok = 0;
    for (int i = 0; i < count; i++) {
        if (cli_connect(&cs[i], port, NULL, NULL) != 0) break;
        if (cli_upgrade(&cs[i], "/open/m", "ocpp1.6", NULL, h, sizeof h) != 101) break;
        cli_send_text(&cs[i], "echo");
    }
    usleep(200000);
    long long active = Amalgame_Net_Http_WsSessions_ActiveCount();
    for (int i = 0; i < count; i++) {
        char m[32]; snprintf(m, sizeof m, "m%d", i);
        cli_send_text(&cs[i], m);
    }
    for (int i = 0; i < count; i++) {
        char m[32]; snprintf(m, sizeof m, "m%d", i);
        if (cli_recv(&cs[i], b, sizeof b) == 1 && strcmp(b, m) == 0) ok++;
    }
    for (int i = 0; i < count; i++) cli_close(&cs[i]);
    char label[128];
    snprintf(label, sizeof label, "async: %d concurrent sessions (%d echoed, ActiveCount %lld)", count, ok, active);
    check(ok == count && active >= count, label);
    free(cs);
}

int main(int argc, char** argv) {
    base = argc > 1 ? atoi(argv[1]) : 18320;
    if (argc > 6) { tls_cert = argv[2]; tls_key = argv[3]; tls_ca = argv[4]; cli_cert = argv[5]; cli_key = argv[6]; }
    pthread_t t1, t2, t3;
    GC_pthread_create(&t1, NULL, async_thread, NULL);
    GC_pthread_create(&t2, NULL, threads_thread, NULL);
    usleep(300000);
    basic_suite(base, "async", 1);
    basic_suite(base + 1, "threads", 0);
    many(base, 300);

    /* Http1.SpawnAsync beside the WebSocket server */
    {
        cli c; char h[1024];
        cli_connect(&c, base + 3, NULL, NULL);
        const char* get = "GET /admin HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        cli_write(&c, get, strlen(get));
        size_t g = 0; int r;
        while ((r = cli_read(&c, h + g, sizeof h - 1 - g)) > 0) g += (size_t) r;
        h[g] = 0;
        check(strstr(h, "200") && strstr(h, "admin-ok"), "Http1.SpawnAsync serves HTTP in the same scheduler");
        cli_close(&c);
    }

    if (argc > 6) {
        GC_pthread_create(&t3, NULL, tls_thread, NULL);
        usleep(300000);
        cli c; char h[2048], b[512];
        int r = cli_connect(&c, base + 2, cli_cert, cli_key);
        int st = r == 0 ? cli_upgrade(&c, "/ocpp/CP-TLS", "ocpp2.0.1", NULL, h, sizeof h) : -1;
        cli_send_text(&c, "info");
        int op = cli_recv(&c, b, sizeof b);
        char label[1400];
        snprintf(label, sizeof label, "wss + client certificate: CN seen by acceptor (%s) and session (%s)", seen_cn, b);
        check(st == 101 && op == 1 && strcmp(seen_cn, "CP-TLS") == 0 &&
              strncmp(b, "ocpp2.0.1|/ocpp/CP-TLS|CP-TLS|1|", 32) == 0, label);
        cli_close(&c);
        /* no client certificate: the TLS handshake must fail */
        r = cli_connect(&c, base + 2, "", NULL);
        if (r == 0) {   /* TLS 1.3: the alert may only arrive on the first read */
            st = cli_upgrade(&c, "/ocpp/CP-TLS", "ocpp2.0.1", NULL, h, sizeof h);
            check(st != 101, "wss: no client certificate -> refused");
        } else {
            check(1, "wss: no client certificate -> refused");
        }
        cli_close(&c);

        /* wss on fibers: with and without the optional client certificate */
        r = cli_connect(&c, base + 4, cli_cert, cli_key);
        st = r == 0 ? cli_upgrade(&c, "/ocpp/CP-TLS", "ocpp2.0.1", NULL, h, sizeof h) : -1;
        cli_send_text(&c, "echo");
        cli_send_text(&c, "over-tls");
        op = cli_recv(&c, b, sizeof b);
        check(st == 101 && op == 1 && strcmp(b, "over-tls") == 0 && strcmp(seen_cn, "CP-TLS") == 0,
              "wss on fibers + client certificate: echo, CN seen");
        cli_close(&c);
        r = cli_connect(&c, base + 4, "", NULL);
        st = r == 0 ? cli_upgrade(&c, "/open/x", "ocpp2.0.1", NULL, h, sizeof h) : -1;
        cli_send_text(&c, "info");
        op = cli_recv(&c, b, sizeof b);
        snprintf(label, sizeof label, "wss on fibers, optional client certificate absent (%s)", b);
        check(st == 101 && op == 1 && strncmp(b, "ocpp2.0.1|/open/x||1|", 21) == 0, label);
        cli_close(&c);
    }

    if (fails) printf("FAIL (%d)\n", fails); else printf("PASS\n");
    return fails ? 1 : 0;
}
