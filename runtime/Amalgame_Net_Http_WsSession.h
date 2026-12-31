/* ════════════════════════════════════════════════════════════════════
 *  amalgame-net-http — WebSocket sessions (v0.35.0)
 * ════════════════════════════════════════════════════════════════════
 *
 * Included at the end of Amalgame_Net_Http.h. Additive only: nothing
 * here changes an existing struct, signature or behaviour. The
 * Ws / Wss / WsConn API keeps working exactly as before.
 *
 * What this adds, for servers that keep many long-lived WebSocket
 * connections (device gateways, chargers, IoT, chat):
 *
 *   WsOptions    — one configuration object: port, TLS (cert + key),
 *                  client certificates (mTLS), subprotocols, origins,
 *                  timeouts, connection cap, an acceptor callback.
 *   WsHandshake  — the upgrade request, seen BEFORE the 101: path,
 *                  query, any header (Authorization...), offered
 *                  subprotocols, peer certificate. The acceptor picks
 *                  the subprotocol and accepts (0) or rejects with an
 *                  HTTP status (400, 401, 403, 404...).
 *   WsSession    — the connection after the upgrade: ReceiveText with a
 *                  timeout (a partial frame is kept, never lost),
 *                  SendText that several fibers / threads may call at
 *                  once (frames never interleave), Ping, Close(code,
 *                  reason), the negotiated subprotocol and the
 *                  handshake data.
 *   WsSessions   — the servers:
 *                    ServeAsync(opts, handler)   one OS thread, one fiber
 *                                                per connection (Linux
 *                                                epoll, amalgame-async);
 *                    SpawnAsync(opts, handler)   same, but only spawns the
 *                                                accept fiber: run
 *                                                Async.SchedulerRun()
 *                                                yourself, next to other
 *                                                fibers (an HTTP API...);
 *                    ServeThreads(opts, handler) one thread per connection
 *                                                (portable fallback).
 *
 * Reading is buffered: bytes are read in blocks into a per-session
 * buffer and frames are parsed from it, so a receive that times out
 * in the middle of a frame resumes where it stopped. The frame rules
 * are the v0.34.0 ones (RFC 6455: masking, RSV, opcodes, control
 * frames, fragmentation with reassembly, strict UTF-8, close codes).
 *
 * The socket is non-blocking after accept in both modes. Async mode
 * parks the fiber on epoll for reads. A writer never registers the fd
 * with epoll (amalgame-async keeps one waiter per fd and the reading
 * fiber owns it): on a full socket buffer it polls and sleeps 1-2 ms.
 * Thread mode serialises OpenSSL calls with a per-session mutex (an
 * SSL object is not thread-safe) and waits with poll() outside it.
 * ════════════════════════════════════════════════════════════════════ */
#ifndef AMALGAME_NET_HTTP_WSSESSION_H
#define AMALGAME_NET_HTTP_WSSESSION_H

#define AMWS_STATUS_MESSAGE  0
#define AMWS_STATUS_TIMEOUT  1
#define AMWS_STATUS_CLOSED   2
#define AMWS_STATUS_PROTOCOL 3

#if defined(AMALGAME_HAS_OPENSSL) && !defined(_WIN32)

#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>

typedef struct AmalgameWsOptions {
    i64              port;
    i64              backlog;
    char*            protocols;          /* CSV, server preference order */
    char*            origins;            /* CSV allow-list, "" = any */
    int32_t          require_protocol;   /* 1: no common subprotocol -> 400 */
    char*            cert_file;          /* TLS when both set */
    char*            key_file;
    char*            client_ca_file;     /* mTLS: CA file to verify clients */
    int32_t          client_cert_mode;   /* 0 none, 1 optional, 2 required */
    int32_t          tls_min_version;    /* 12 or 13 */
    i64              handshake_timeout_ms;
    i64              write_timeout_ms;
    i64              max_connections;    /* 0 = unlimited */
    i64              max_message_bytes;  /* 0 = Ws.SetMaxMessageBytes / 1 MiB */
    AmalgameClosure* acceptor;           /* Closure<AmalgameWsHandshake, int> */
    int32_t          quiet;              /* 1: no "listening" line */
    SSL_CTX*         ssl_ctx;            /* built by the server */
} AmalgameWsOptions;

#define AMWS_MAX_HEADERS 64

typedef struct AmalgameWsHandshake {
    char*   method;
    char*   target;          /* raw request target: /ocpp/CP001?x=1 */
    char*   path;            /* target without the query, percent-decoded */
    char*   query;           /* after '?', "" if none */
    int32_t nhdr;
    char*   hname[AMWS_MAX_HEADERS];
    char*   hval[AMWS_MAX_HEADERS];
    char*   remote;          /* "ip:port" */
    char*   chosen;          /* subprotocol to echo, "" = none */
    int32_t tls;
    char*   peer_subject;    /* "" when no client certificate */
    char*   peer_cn;
    int32_t peer_verified;   /* chain verified against client_ca_file */
    char*   extra;           /* response header block "N: v\r\n"... */
    int32_t reject_status;
} AmalgameWsHandshake;

typedef struct AmalgameWsSession {
    i64                  id;
    AmalgameWsConn*      conn;       /* fd, ssl, closed, subprotocol */
    AmalgameWsHandshake* hs;
    AmalgameWsOptions*   opts;
    int32_t              async_io;
    unsigned char*       rbuf;
    size_t               rpos, rlen, rcap;
    char*                msg;
    size_t               mlen, mcap;
    int32_t              msg_op;
    int32_t              last_status;
    int32_t              close_code;
    int32_t              writing;     /* async: a frame is being written */
    pthread_mutex_t      wlock;      /* threads: one frame at a time */
    pthread_mutex_t      iolock;     /* threads: SSL calls */
    AmalgameFiber*       fiber;
    struct AmalgameWsSession* next;
    struct AmalgameWsSession* prev;
    i64                  opened_ms;
    i64                  last_rx_ms;
    i64                  rx_messages;
    i64                  tx_messages;
} AmalgameWsSession;

/* ── shared state ─────────────────────────────────────────────────── */

static i64 amws_next_id = 0;
static volatile long amws_active = 0;
static AmalgameWsSession* amws_live_head = NULL;   /* every open session */
static pthread_mutex_t amws_live_lock = PTHREAD_MUTEX_INITIALIZER;
static int amws_ssl_inited = 0;

static inline i64 amws_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (i64) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static inline char* amws_strdup(const char* s) {
    if (!s) s = "";
    size_t n = strlen(s);
    char* d = (char*) GC_MALLOC_ATOMIC(n + 1);
    memcpy(d, s, n + 1);
    return d;
}

static inline char* amws_strndup(const char* s, size_t n) {
    char* d = (char*) GC_MALLOC_ATOMIC(n + 1);
    memcpy(d, s, n);
    d[n] = 0;
    return d;
}

/* ── WsOptions ────────────────────────────────────────────────────── */

static inline AmalgameWsOptions* Amalgame_Net_Http_WsOptions_New(i64 port) {
    AmalgameWsOptions* o = (AmalgameWsOptions*) GC_MALLOC(sizeof(*o));
    memset(o, 0, sizeof(*o));
    o->port = port;
    o->protocols = "";
    o->origins = "";
    o->cert_file = "";
    o->key_file = "";
    o->client_ca_file = "";
    o->tls_min_version = 12;
    o->handshake_timeout_ms = 10000;
    o->write_timeout_ms = 10000;
    return o;
}
static inline AmalgameWsOptions* Amalgame_Net_Http_WsOptions_WithProtocols(
        AmalgameWsOptions* o, code_string csv) {
    if (o) o->protocols = amws_strdup(csv);
    return o;
}
static inline AmalgameWsOptions* Amalgame_Net_Http_WsOptions_WithRequireProtocol(
        AmalgameWsOptions* o, code_bool on) {
    if (o) o->require_protocol = on ? 1 : 0;
    return o;
}
static inline AmalgameWsOptions* Amalgame_Net_Http_WsOptions_WithOrigins(
        AmalgameWsOptions* o, code_string csv) {
    if (o) o->origins = amws_strdup(csv);
    return o;
}
static inline AmalgameWsOptions* Amalgame_Net_Http_WsOptions_WithTls(
        AmalgameWsOptions* o, code_string cert_file, code_string key_file) {
    if (o) { o->cert_file = amws_strdup(cert_file); o->key_file = amws_strdup(key_file); }
    return o;
}
/* mode: 0 = no client certificate asked, 1 = asked, optional,
 * 2 = required (handshake fails without a valid one). */
static inline AmalgameWsOptions* Amalgame_Net_Http_WsOptions_WithClientCa(
        AmalgameWsOptions* o, code_string ca_file, i64 mode) {
    if (o) { o->client_ca_file = amws_strdup(ca_file); o->client_cert_mode = (int32_t) mode; }
    return o;
}
static inline AmalgameWsOptions* Amalgame_Net_Http_WsOptions_WithTlsMinVersion(
        AmalgameWsOptions* o, i64 v) {
    if (o) o->tls_min_version = (v == 13) ? 13 : 12;
    return o;
}
static inline AmalgameWsOptions* Amalgame_Net_Http_WsOptions_WithHandshakeTimeoutMs(
        AmalgameWsOptions* o, i64 ms) {
    if (o && ms > 0) o->handshake_timeout_ms = ms;
    return o;
}
static inline AmalgameWsOptions* Amalgame_Net_Http_WsOptions_WithWriteTimeoutMs(
        AmalgameWsOptions* o, i64 ms) {
    if (o && ms > 0) o->write_timeout_ms = ms;
    return o;
}
static inline AmalgameWsOptions* Amalgame_Net_Http_WsOptions_WithMaxConnections(
        AmalgameWsOptions* o, i64 n) {
    if (o) o->max_connections = n > 0 ? n : 0;
    return o;
}
static inline AmalgameWsOptions* Amalgame_Net_Http_WsOptions_WithMaxMessageBytes(
        AmalgameWsOptions* o, i64 n) {
    if (o) o->max_message_bytes = n > 0 ? n : 0;
    return o;
}
static inline AmalgameWsOptions* Amalgame_Net_Http_WsOptions_WithBacklog(
        AmalgameWsOptions* o, i64 n) {
    if (o) o->backlog = n > 0 ? n : 0;
    return o;
}
static inline AmalgameWsOptions* Amalgame_Net_Http_WsOptions_WithAcceptor(
        AmalgameWsOptions* o, AmalgameClosure* acceptor) {
    if (o) o->acceptor = acceptor;
    return o;
}
static inline AmalgameWsOptions* Amalgame_Net_Http_WsOptions_WithQuiet(
        AmalgameWsOptions* o, code_bool on) {
    if (o) o->quiet = on ? 1 : 0;
    return o;
}

/* ── low-level I/O on a session ───────────────────────────────────── */

/* >0 bytes, 0 EOF, -1 would block (read), -3 would block (write), -2 error */
static int amws_raw_read(AmalgameWsSession* s, void* buf, size_t n) {
    SSL* ssl = s->conn->ssl;
    if (ssl) {
        if (!s->async_io) pthread_mutex_lock(&s->iolock);
        ERR_clear_error();
        errno = 0;
        int r = SSL_read(ssl, buf, (int) n);
        int err = r > 0 ? SSL_ERROR_NONE : SSL_get_error(ssl, r);
        int e = errno;
        if (!s->async_io) pthread_mutex_unlock(&s->iolock);
        if (r > 0) return r;
        if (err == SSL_ERROR_ZERO_RETURN) return 0;
        if (err == SSL_ERROR_WANT_READ) return -1;
        if (err == SSL_ERROR_WANT_WRITE) return -3;
        if (err == SSL_ERROR_SYSCALL) {
            if (e == EINTR || e == EAGAIN || e == EWOULDBLOCK) return -1;
            if (r == 0 && e == 0) return 0;
        }
        return -2;
    }
    for (;;) {
        ssize_t r = recv(s->conn->fd, buf, n, MSG_DONTWAIT);
        if (r > 0) return (int) r;
        if (r == 0) return 0;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return -1;
        return -2;
    }
}

/* Wait until the fd is readable / writable. 1 ready, 0 timeout,
 * -1 cancelled / shutting down / error. timeout_ms < 0: no limit. */
static int amws_wait(AmalgameWsSession* s, int want_write, i64 timeout_ms) {
    int fd = s->conn->fd;
    i64 deadline = timeout_ms < 0 ? -1 : amws_now_ms() + timeout_ms;
    if (s->async_io && !want_write) {
        code_bool ok = Amalgame_Async_WaitFdReadable((i64) fd, timeout_ms);
        if (ok) return 1;
        if (Amalgame_Async_IsCancelled()) return -1;
        return 0;
    }
    for (;;) {
        if (amalgame_net_http_stopping && !s->async_io) return -1;
        i64 left = deadline < 0 ? 1000 : deadline - amws_now_ms();
        if (deadline >= 0 && left <= 0) return 0;
        struct pollfd p;
        p.fd = fd; p.events = want_write ? POLLOUT : POLLIN; p.revents = 0;
        if (s->async_io) {
            /* A writer in async mode: never touch the epoll registration
             * (owned by the reading fiber). Poll without blocking, then
             * let the other fibers run for a moment. */
            int pr = poll(&p, 1, 0);
            if (pr > 0) return 1;
            if (pr < 0 && errno != EINTR) return -1;
            if (Amalgame_Async_IsCancelled()) return -1;
            if (_amasync_sched.current) Amalgame_Async_FiberSleep(left < 2 ? 1 : 2);
            else { struct timespec ts = {0, 1000000}; nanosleep(&ts, NULL); }
            continue;
        }
        int slice = left > 1000 ? 1000 : (int) left;
        int pr = poll(&p, 1, slice);
        if (pr > 0) return 1;
        if (pr < 0 && errno != EINTR) return -1;
    }
}

/* Read more bytes into rbuf. 1 got data, 0 EOF, -1 timeout, -2 error. */
static int amws_fill(AmalgameWsSession* s, i64 deadline) {
    if (s->rpos > 0 && s->rpos == s->rlen) { s->rpos = 0; s->rlen = 0; }
    if (s->rcap - s->rlen < 4096) {
        if (s->rpos > 0) {                       /* compact first */
            memmove(s->rbuf, s->rbuf + s->rpos, s->rlen - s->rpos);
            s->rlen -= s->rpos;
            s->rpos = 0;
        }
        if (s->rcap - s->rlen < 4096) {
            size_t ncap = s->rcap ? s->rcap * 2 : 16384;
            unsigned char* nb = (unsigned char*) GC_MALLOC_ATOMIC(ncap);
            if (!nb) return -2;
            if (s->rlen) memcpy(nb, s->rbuf, s->rlen);
            s->rbuf = nb;
            s->rcap = ncap;
        }
    }
    for (;;) {
        int r = amws_raw_read(s, s->rbuf + s->rlen, s->rcap - s->rlen);
        if (r > 0) { s->rlen += (size_t) r; return 1; }
        if (r == 0) return 0;
        if (r == -2) return -2;
        i64 left = deadline < 0 ? -1 : deadline - amws_now_ms();
        if (deadline >= 0 && left <= 0) return -1;
        int w = amws_wait(s, r == -3, left);
        if (w == 0) return -1;
        if (w < 0) return -2;
    }
}

static int amws_write_all(AmalgameWsSession* s, const void* buf, size_t n) {
    const char* p = (const char*) buf;
    size_t left = n;
    i64 to = s->opts && s->opts->write_timeout_ms > 0 ? s->opts->write_timeout_ms : 10000;
    i64 deadline = amws_now_ms() + to;
    SSL* ssl = s->conn->ssl;
    while (left > 0) {
        int want_write = 1;
        if (ssl) {
            if (!s->async_io) pthread_mutex_lock(&s->iolock);
            ERR_clear_error();
            errno = 0;
            int w = SSL_write(ssl, p, (int) left);
            int err = w > 0 ? SSL_ERROR_NONE : SSL_get_error(ssl, w);
            int e = errno;
            if (!s->async_io) pthread_mutex_unlock(&s->iolock);
            if (w > 0) { p += w; left -= (size_t) w; continue; }
            if (err == SSL_ERROR_WANT_READ) want_write = 0;
            else if (err == SSL_ERROR_WANT_WRITE) want_write = 1;
            else if (err == SSL_ERROR_SYSCALL && (e == EINTR || e == EAGAIN)) want_write = 1;
            else return -1;
        } else {
            ssize_t w = send(s->conn->fd, p, left, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (w > 0) { p += w; left -= (size_t) w; continue; }
            if (w < 0 && errno == EINTR) continue;
            if (!(w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) return -1;
        }
        i64 rem = deadline - amws_now_ms();
        if (rem <= 0) return -1;
        /* WANT_READ while writing (TLS renegotiation / key update): in
         * async mode poll like a writer, never steal the reader's epoll. */
        int wr;
        if (!want_write && s->async_io) {
            struct pollfd pf; pf.fd = s->conn->fd; pf.events = POLLIN; pf.revents = 0;
            if (poll(&pf, 1, 0) > 0) wr = 1;
            else { if (_amasync_sched.current) Amalgame_Async_FiberSleep(1); wr = 1; }
        } else {
            wr = amws_wait(s, want_write, rem);
        }
        if (wr < 0) return -1;
        if (wr == 0) return -1;
    }
    return 0;
}

static void amws_wlock(AmalgameWsSession* s) {
    if (s->async_io) {
        while (s->writing && _amasync_sched.current) Amalgame_Async_FiberSleep(1);
        s->writing = 1;
    } else {
        pthread_mutex_lock(&s->wlock);
    }
}
static void amws_wunlock(AmalgameWsSession* s) {
    if (s->async_io) s->writing = 0;
    else pthread_mutex_unlock(&s->wlock);
}

/* One unmasked server frame, written in one piece. */
static int amws_send_frame(AmalgameWsSession* s, int opcode, const char* payload, size_t plen) {
    if (!s || !s->conn || s->conn->fd < 0) return -1;
    size_t hl = plen < 126 ? 2 : (plen <= 0xFFFF ? 4 : 10);
    unsigned char stackbuf[256];
    unsigned char* f = (hl + plen <= sizeof stackbuf) ? stackbuf
                     : (unsigned char*) GC_MALLOC_ATOMIC(hl + plen);
    if (!f) return -1;
    f[0] = (unsigned char)(0x80 | (opcode & 0x0F));
    if (plen < 126) {
        f[1] = (unsigned char) plen;
    } else if (plen <= 0xFFFF) {
        f[1] = 126; f[2] = (unsigned char)(plen >> 8); f[3] = (unsigned char)(plen & 0xFF);
    } else {
        f[1] = 127;
        uint64_t pl = plen;
        for (int i = 0; i < 8; i++) f[2 + i] = (unsigned char)(pl >> ((7 - i) * 8));
    }
    if (plen) memcpy(f + hl, payload, plen);
    amws_wlock(s);
    int r = amws_write_all(s, f, hl + plen);
    amws_wunlock(s);
    return r;
}

static void amws_send_close(AmalgameWsSession* s, int code, const char* reason) {
    char p[125];
    size_t n = 0;
    if (code > 0) {
        p[0] = (char)((code >> 8) & 0xFF);
        p[1] = (char)(code & 0xFF);
        n = 2;
        if (reason) {
            size_t rl = strlen(reason);
            if (rl > 123) rl = 123;
            memcpy(p + 2, reason, rl);
            n += rl;
        }
    }
    amws_send_frame(s, 0x8, p, n);
}

static void amws_fail(AmalgameWsSession* s, int code) {
    amws_send_close(s, code, NULL);
    amalgame_ws_discard_pending(s->conn->fd, s->conn->ssl);
    s->conn->closed = 1;
    s->close_code = code;
    s->last_status = AMWS_STATUS_PROTOCOL;
}

static inline uint64_t amws_max_message(AmalgameWsSession* s) {
    if (s->opts && s->opts->max_message_bytes > 0) return (uint64_t) s->opts->max_message_bytes;
    return amalgame_ws_max_message_bytes();
}

/* ── WsSession: receive / send ────────────────────────────────────── */

/* Next text message, waiting at most timeout_ms (< 0: no limit).
 * Returns the text, or "" with LastStatus = 1 timeout, 2 closed (peer
 * Close, EOF, shutdown), 3 protocol error (a Close with 1002 / 1007 /
 * 1009 was sent). LastStatus = 0 for a message (which may be empty).
 * PING is answered, PONG noted, binary messages are skipped. */
static inline code_string Amalgame_Net_Http_WsSession_ReceiveText(
        AmalgameWsSession* s, i64 timeout_ms) {
    if (!s) return "";
    if (s->conn->closed || s->conn->fd < 0) { s->last_status = AMWS_STATUS_CLOSED; return ""; }
    i64 deadline = timeout_ms < 0 ? -1 : amws_now_ms() + timeout_ms;
    const uint64_t max = amws_max_message(s);
    for (;;) {
        unsigned char* b = s->rbuf + s->rpos;
        size_t avail = s->rlen - s->rpos;
        int need_more = 0;
        size_t hl = 2;
        uint64_t plen = 0;
        int fin = 0, opcode = 0, control = 0;
        if (avail < 2) {
            need_more = 1;
        } else {
            fin = (b[0] & 0x80) != 0;
            int rsv = b[0] & 0x70;
            opcode = b[0] & 0x0F;
            int masked = (b[1] & 0x80) != 0;
            control = (opcode & 0x8) != 0;
            plen = b[1] & 0x7F;
            if (rsv) { amws_fail(s, AMALGAME_WS_CLOSE_PROTOCOL_ERROR); return ""; }
            if (control) {
                if (opcode > 0xA || !fin || plen > 125) { amws_fail(s, AMALGAME_WS_CLOSE_PROTOCOL_ERROR); return ""; }
            } else if (opcode == 0x0) {
                if (!s->msg_op) { amws_fail(s, AMALGAME_WS_CLOSE_PROTOCOL_ERROR); return ""; }
            } else if (opcode == 0x1 || opcode == 0x2) {
                if (s->msg_op) { amws_fail(s, AMALGAME_WS_CLOSE_PROTOCOL_ERROR); return ""; }
            } else {
                amws_fail(s, AMALGAME_WS_CLOSE_PROTOCOL_ERROR); return "";
            }
            if (!masked) { amws_fail(s, AMALGAME_WS_CLOSE_PROTOCOL_ERROR); return ""; }
            if (plen == 126) {
                if (avail < 4) need_more = 1;
                else { plen = ((uint64_t) b[2] << 8) | b[3]; hl = 4; }
            } else if (plen == 127) {
                if (avail < 10) need_more = 1;
                else {
                    plen = 0;
                    for (int i = 0; i < 8; i++) plen = (plen << 8) | b[2 + i];
                    hl = 10;
                }
            }
            if (!need_more) {
                if (!control && (plen > max || plen > max - (uint64_t) s->mlen)) {
                    amws_fail(s, AMALGAME_WS_CLOSE_TOO_BIG); return "";
                }
                hl += 4;                                  /* mask key */
                if ((uint64_t) avail < hl + plen) need_more = 1;
            }
        }
        if (need_more) {
            int f = amws_fill(s, deadline);
            if (f == 1) continue;
            if (f == -1) { s->last_status = AMWS_STATUS_TIMEOUT; return ""; }
            s->conn->closed = 1;
            s->last_status = AMWS_STATUS_CLOSED;
            return "";
        }
        /* a whole frame is in the buffer */
        unsigned char* mask = b + hl - 4;
        unsigned char* pl = b + hl;
        for (uint64_t i = 0; i < plen; i++) pl[i] ^= mask[i & 3];
        s->rpos += hl + (size_t) plen;

        if (control) {
            s->last_rx_ms = amws_now_ms();
            if (opcode == 0x9) { amws_send_frame(s, 0xA, (const char*) pl, (size_t) plen); continue; }
            if (opcode == 0xA) continue;
            /* Close */
            unsigned code = 1005;
            if (plen == 1) { amws_fail(s, AMALGAME_WS_CLOSE_PROTOCOL_ERROR); return ""; }
            if (plen >= 2) {
                code = ((unsigned) pl[0] << 8) | pl[1];
                if (!amalgame_ws_close_code_valid(code)) { amws_fail(s, AMALGAME_WS_CLOSE_PROTOCOL_ERROR); return ""; }
                if (!amalgame_ws_utf8_valid(pl + 2, (size_t) plen - 2)) { amws_fail(s, AMALGAME_WS_CLOSE_INVALID_PAYLOAD); return ""; }
            }
            amws_send_frame(s, 0x8, (const char*) pl, plen >= 2 ? 2 : 0);
            s->conn->closed = 1;
            s->close_code = (int32_t) code;
            s->last_status = AMWS_STATUS_CLOSED;
            return "";
        }
        /* data frame: append */
        size_t need = s->mlen + (size_t) plen + 1;
        if (need > s->mcap) {
            size_t ncap = s->mcap ? s->mcap * 2 : (need < 256 ? 256 : need);
            if (ncap < need) ncap = need;
            char* nb = (char*) GC_MALLOC_ATOMIC(ncap);
            if (!nb) { amws_fail(s, AMALGAME_WS_CLOSE_INTERNAL_ERROR); return ""; }
            if (s->mlen) memcpy(nb, s->msg, s->mlen);
            s->msg = nb;
            s->mcap = ncap;
        }
        if (plen) memcpy(s->msg + s->mlen, pl, (size_t) plen);
        s->mlen += (size_t) plen;
        if (opcode != 0x0) s->msg_op = opcode;
        if (!fin) continue;
        int op = s->msg_op;
        char* m = s->msg;
        size_t ml = s->mlen;
        m[ml] = 0;
        s->msg = NULL; s->mlen = 0; s->mcap = 0; s->msg_op = 0;
        if (op == 0x1) {
            if (!amalgame_ws_utf8_valid((const unsigned char*) m, ml)) {
                amws_fail(s, AMALGAME_WS_CLOSE_INVALID_PAYLOAD); return "";
            }
            s->last_rx_ms = amws_now_ms();
            s->rx_messages++;
            s->last_status = AMWS_STATUS_MESSAGE;
            return m;
        }
        /* binary: skipped */
    }
}

static inline i64 Amalgame_Net_Http_WsSession_LastStatus(AmalgameWsSession* s) {
    return s ? s->last_status : AMWS_STATUS_CLOSED;
}
static inline code_bool Amalgame_Net_Http_WsSession_TimedOut(AmalgameWsSession* s) {
    return s && s->last_status == AMWS_STATUS_TIMEOUT ? 1 : 0;
}
/* Close code received from the peer (or sent on a protocol error); 0 if none. */
static inline i64 Amalgame_Net_Http_WsSession_CloseCode(AmalgameWsSession* s) {
    return s ? s->close_code : 0;
}

static inline code_bool Amalgame_Net_Http_WsSession_SendText(
        AmalgameWsSession* s, code_string msg) {
    if (!s || s->conn->closed || s->conn->fd < 0 || !msg) return 0;
    if (amws_send_frame(s, 0x1, msg, strlen(msg)) < 0) {
        s->conn->closed = 1;
        return 0;
    }
    s->tx_messages++;
    return 1;
}

static inline code_bool Amalgame_Net_Http_WsSession_Ping(
        AmalgameWsSession* s, code_string payload) {
    if (!s || s->conn->closed || s->conn->fd < 0) return 0;
    size_t n = payload ? strlen(payload) : 0;
    if (n > 125) n = 125;
    if (amws_send_frame(s, 0x9, payload ? payload : "", n) < 0) {
        s->conn->closed = 1;
        return 0;
    }
    return 1;
}

static inline code_bool Amalgame_Net_Http_WsSession_IsClosed(AmalgameWsSession* s) {
    return !s || s->conn->closed || s->conn->fd < 0 ? 1 : 0;
}

/* Send a Close frame with a status code (1000 normal, 1001 going away,
 * 1008 policy violation, 4000-4999 application) and mark the session
 * closed. The socket itself is closed when the handler returns. */
static inline void Amalgame_Net_Http_WsSession_Close(AmalgameWsSession* s,
        i64 code, code_string reason) {
    if (!s || s->conn->closed || s->conn->fd < 0) return;
    amws_send_close(s, code > 0 ? (int) code : 1000, reason);
    s->conn->closed = 1;
    if (!s->close_code) s->close_code = (int32_t) (code > 0 ? code : 1000);
}

static inline i64 Amalgame_Net_Http_WsSession_Id(AmalgameWsSession* s) { return s ? s->id : 0; }
static inline AmalgameWsConn* Amalgame_Net_Http_WsSession_Conn(AmalgameWsSession* s) { return s ? s->conn : NULL; }
static inline AmalgameWsHandshake* Amalgame_Net_Http_WsSession_Handshake(AmalgameWsSession* s) { return s ? s->hs : NULL; }
static inline code_string Amalgame_Net_Http_WsSession_Subprotocol(AmalgameWsSession* s) {
    return s && s->hs && s->hs->chosen ? (code_string) s->hs->chosen : "";
}
static inline code_string Amalgame_Net_Http_WsSession_Path(AmalgameWsSession* s) {
    return s && s->hs ? (code_string) s->hs->path : "";
}
static inline code_string Amalgame_Net_Http_WsSession_RemoteAddr(AmalgameWsSession* s) {
    return s && s->hs ? (code_string) s->hs->remote : "";
}
static inline code_string Amalgame_Net_Http_WsSession_PeerCertSubject(AmalgameWsSession* s) {
    return s && s->hs ? (code_string) s->hs->peer_subject : "";
}
static inline code_string Amalgame_Net_Http_WsSession_PeerCertCommonName(AmalgameWsSession* s) {
    return s && s->hs ? (code_string) s->hs->peer_cn : "";
}
static inline code_bool Amalgame_Net_Http_WsSession_IsTls(AmalgameWsSession* s) {
    return s && s->conn->ssl ? 1 : 0;
}
static inline code_bool Amalgame_Net_Http_WsSession_IsAsync(AmalgameWsSession* s) {
    return s && s->async_io ? 1 : 0;
}
static inline i64 Amalgame_Net_Http_WsSession_MillisSinceLastReceive(AmalgameWsSession* s) {
    return s ? amws_now_ms() - s->last_rx_ms : 0;
}
static inline i64 Amalgame_Net_Http_WsSession_ReceivedMessages(AmalgameWsSession* s) { return s ? s->rx_messages : 0; }
static inline i64 Amalgame_Net_Http_WsSession_SentMessages(AmalgameWsSession* s) { return s ? s->tx_messages : 0; }

/* Sleep in the session's mode: a fiber sleep (other fibers keep
 * running) in async mode, a thread sleep otherwise. */
static inline void Amalgame_Net_Http_WsSession_Sleep(AmalgameWsSession* s, i64 ms) {
    if (ms <= 0) ms = 0;
    if (s && s->async_io && _amasync_sched.current) { Amalgame_Async_FiberSleep(ms); return; }
    struct timespec ts; ts.tv_sec = (time_t)(ms / 1000); ts.tv_nsec = (long)((ms % 1000) * 1000000L);
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
}

/* ── WsHandshake accessors ────────────────────────────────────────── */

static inline code_string Amalgame_Net_Http_WsHandshake_Header(AmalgameWsHandshake* h, code_string name) {
    if (!h || !name) return "";
    for (int i = 0; i < h->nhdr; i++)
        if (strcasecmp(h->hname[i], name) == 0) return h->hval[i];
    return "";
}
static inline code_string Amalgame_Net_Http_WsHandshake_Method(AmalgameWsHandshake* h) { return h ? (code_string) h->method : ""; }
static inline code_string Amalgame_Net_Http_WsHandshake_Target(AmalgameWsHandshake* h) { return h ? (code_string) h->target : ""; }
static inline code_string Amalgame_Net_Http_WsHandshake_Path(AmalgameWsHandshake* h) { return h ? (code_string) h->path : ""; }
static inline code_string Amalgame_Net_Http_WsHandshake_Query(AmalgameWsHandshake* h) { return h ? (code_string) h->query : ""; }
static inline code_string Amalgame_Net_Http_WsHandshake_RemoteAddr(AmalgameWsHandshake* h) { return h ? (code_string) h->remote : ""; }
static inline code_string Amalgame_Net_Http_WsHandshake_OfferedProtocols(AmalgameWsHandshake* h) {
    return Amalgame_Net_Http_WsHandshake_Header(h, "Sec-WebSocket-Protocol");
}
static inline code_string Amalgame_Net_Http_WsHandshake_Subprotocol(AmalgameWsHandshake* h) { return h && h->chosen ? (code_string) h->chosen : ""; }
static inline code_bool Amalgame_Net_Http_WsHandshake_IsTls(AmalgameWsHandshake* h) { return h && h->tls ? 1 : 0; }
static inline code_string Amalgame_Net_Http_WsHandshake_PeerCertSubject(AmalgameWsHandshake* h) { return h ? (code_string) h->peer_subject : ""; }
static inline code_string Amalgame_Net_Http_WsHandshake_PeerCertCommonName(AmalgameWsHandshake* h) { return h ? (code_string) h->peer_cn : ""; }
static inline code_bool Amalgame_Net_Http_WsHandshake_PeerCertVerified(AmalgameWsHandshake* h) { return h && h->peer_verified ? 1 : 0; }

/* Does the client offer `proto` (case-insensitive token match)? */
static inline code_bool Amalgame_Net_Http_WsHandshake_Offers(AmalgameWsHandshake* h, code_string proto) {
    char out[128];
    if (!h || !proto || !proto[0]) return 0;
    return amalgame_ws_pick_subprotocol(Amalgame_Net_Http_WsHandshake_OfferedProtocols(h),
                                        proto, out, sizeof out) ? 1 : 0;
}
/* Pick the subprotocol to echo. Must be one the client offered (the
 * client fails the connection otherwise); "" removes it. Returns
 * false (and changes nothing) when `proto` was not offered. */
static inline code_bool Amalgame_Net_Http_WsHandshake_SelectProtocol(AmalgameWsHandshake* h, code_string proto) {
    if (!h) return 0;
    if (!proto || !proto[0]) { h->chosen = ""; return 1; }
    if (!Amalgame_Net_Http_WsHandshake_Offers(h, proto)) return 0;
    h->chosen = amws_strdup(proto);
    return 1;
}
/* Extra header on the response (101 or rejection). CR / LF refused. */
static inline code_bool Amalgame_Net_Http_WsHandshake_AddResponseHeader(AmalgameWsHandshake* h,
        code_string name, code_string value) {
    if (!h || !name || !name[0] || !value) return 0;
    if (strpbrk(name, "\r\n:") || strpbrk(value, "\r\n")) return 0;
    size_t a = strlen(h->extra), n = strlen(name), v = strlen(value);
    char* e = (char*) GC_MALLOC_ATOMIC(a + n + v + 5);
    memcpy(e, h->extra, a);
    memcpy(e + a, name, n);
    memcpy(e + a + n, ": ", 2);
    memcpy(e + a + n + 2, value, v);
    memcpy(e + a + n + 2 + v, "\r\n", 3);
    h->extra = e;
    return 1;
}
/* HTTP Basic credentials of the Authorization header ("" if absent or
 * not Basic). The user is the text before the FIRST ':'. */
static inline code_string amws_basic_part(AmalgameWsHandshake* h, int want_pass) {
    const char* a = Amalgame_Net_Http_WsHandshake_Header(h, "Authorization");
    if (strncasecmp(a, "Basic ", 6) != 0) return "";
    a += 6;
    while (*a == ' ') a++;
    size_t n = strlen(a);
    while (n > 0 && (a[n - 1] == ' ' || a[n - 1] == '\t')) n--;
    if (n == 0 || n % 4 != 0 || n > 4096) return "";
    unsigned char* out = (unsigned char*) GC_MALLOC_ATOMIC(n + 1);
    int m = EVP_DecodeBlock(out, (const unsigned char*) a, (int) n);
    if (m < 0) return "";
    if (n >= 1 && a[n - 1] == '=') m--;
    if (n >= 2 && a[n - 2] == '=') m--;
    out[m] = 0;
    if ((int) strlen((char*) out) != m) return "";     /* NUL inside */
    char* colon = strchr((char*) out, ':');
    if (!colon) return "";
    if (want_pass) return amws_strdup(colon + 1);
    return amws_strndup((char*) out, (size_t)(colon - (char*) out));
}
static inline code_string Amalgame_Net_Http_WsHandshake_BasicUser(AmalgameWsHandshake* h) { return h ? amws_basic_part(h, 0) : ""; }
static inline code_string Amalgame_Net_Http_WsHandshake_BasicPassword(AmalgameWsHandshake* h) { return h ? amws_basic_part(h, 1) : ""; }
/* Last path segment ("/ocpp/CP001" -> "CP001"), "" for "/". */
static inline code_string Amalgame_Net_Http_WsHandshake_LastPathSegment(AmalgameWsHandshake* h) {
    if (!h || !h->path) return "";
    const char* p = h->path;
    size_t n = strlen(p);
    while (n > 0 && p[n - 1] == '/') n--;
    size_t i = n;
    while (i > 0 && p[i - 1] != '/') i--;
    return amws_strndup(p + i, n - i);
}

/* ── upgrade request parsing ──────────────────────────────────────── */

static inline int amws_hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
/* Percent-decode a path; NUL (%00) and invalid escapes kept literally. */
static inline char* amws_pct_decode(const char* s, size_t n) {
    char* d = (char*) GC_MALLOC_ATOMIC(n + 1);
    size_t j = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '%' && i + 2 < n) {
            int hi = amws_hexval(s[i + 1]);
            int lo = amws_hexval(s[i + 2]);
            if (hi >= 0 && lo >= 0 && (hi | lo)) { d[j++] = (char)(hi * 16 + lo); i += 2; continue; }
        }
        d[j++] = s[i];
    }
    d[j] = 0;
    return d;
}

static inline int amws_token_in(const char* list, const char* tok) {
    size_t tl = strlen(tok);
    const char* p = list;
    while (*p) {
        while (*p == ' ' || *p == ',' || *p == '\t') p++;
        const char* st = p;
        while (*p && *p != ',') p++;
        const char* en = p;
        while (en > st && (en[-1] == ' ' || en[-1] == '\t')) en--;
        if ((size_t)(en - st) == tl && strncasecmp(st, tok, tl) == 0) return 1;
    }
    return 0;
}

/* Read the request head into rbuf. 1 ok (rpos = first byte after it),
 * 0 EOF / error / timeout, -1 too large. */
static int amws_read_head(AmalgameWsSession* s, i64 deadline, size_t* head_len) {
    const size_t limit = 16384;
    size_t scanned = 0;
    for (;;) {
        for (size_t i = scanned; i + 3 < s->rlen; i++) {
            if (s->rbuf[i] == '\r' && s->rbuf[i + 1] == '\n' &&
                s->rbuf[i + 2] == '\r' && s->rbuf[i + 3] == '\n') {
                *head_len = i + 4;
                return 1;
            }
        }
        scanned = s->rlen > 3 ? s->rlen - 3 : 0;
        if (s->rlen > limit) return -1;
        int f = amws_fill(s, deadline);
        if (f != 1) return 0;
    }
}

static int amws_has_header_line(const char* block, const char* name) {
    if (!block) return 0;
    size_t nl = strlen(name);
    const char* p = block;
    while (*p) {
        if (strncasecmp(p, name, nl) == 0 && p[nl] == ':') return 1;
        const char* e = strstr(p, "\r\n");
        if (!e) break;
        p = e + 2;
    }
    return 0;
}

static void amws_respond_status(AmalgameWsSession* s, int status, const char* extra) {
    const char* reason = "Bad Request";
    switch (status) {
        case 401: reason = "Unauthorized"; break;
        case 403: reason = "Forbidden"; break;
        case 404: reason = "Not Found"; break;
        case 405: reason = "Method Not Allowed"; break;
        case 426: reason = "Upgrade Required"; break;
        case 429: reason = "Too Many Requests"; break;
        case 500: reason = "Internal Server Error"; break;
        case 503: reason = "Service Unavailable"; break;
        default: break;
    }
    char head[512];
    const char* add = "";
    if (status == 401 && !amws_has_header_line(extra, "WWW-Authenticate"))
        add = "WWW-Authenticate: Basic realm=\"websocket\"\r\n";
    if (status == 426) add = "Sec-WebSocket-Version: 13\r\n";
    int n = snprintf(head, sizeof head,
        "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n%s",
        status, reason, add);
    if (n < 0 || n >= (int) sizeof head) return;
    size_t el = extra ? strlen(extra) : 0;
    char* out = (char*) GC_MALLOC_ATOMIC((size_t) n + el + 3);
    memcpy(out, head, (size_t) n);
    if (el) memcpy(out + n, extra, el);
    memcpy(out + n + el, "\r\n", 3);
    amws_write_all(s, out, (size_t) n + el + 2);
}

static void amws_fill_peer_cert(AmalgameWsSession* s) {
    AmalgameWsHandshake* h = s->hs;
    h->peer_subject = ""; h->peer_cn = ""; h->peer_verified = 0;
    if (!s->conn->ssl) return;
    X509* cert = SSL_get_peer_certificate(s->conn->ssl);
    if (!cert) return;
    char buf[512];
    X509_NAME* nm = X509_get_subject_name(cert);
    if (nm) {
        X509_NAME_oneline(nm, buf, sizeof buf);
        h->peer_subject = amws_strdup(buf);
        int cl = X509_NAME_get_text_by_NID(nm, NID_commonName, buf, sizeof buf);
        if (cl > 0) h->peer_cn = amws_strdup(buf);
    }
    h->peer_verified = SSL_get_verify_result(s->conn->ssl) == X509_V_OK ? 1 : 0;
    X509_free(cert);
}

/* Parse + validate the head, run the acceptor, answer 101 or an error.
 * 1 upgraded, 0 refused / failed (response already sent if possible). */
static int amws_upgrade_checks(AmalgameWsSession* s);

static int amws_upgrade(AmalgameWsSession* s, i64 deadline) {
    size_t hlen = 0;
    int r = amws_read_head(s, deadline, &hlen);
    if (r < 0) { amws_respond_status(s, 400, NULL); return 0; }
    if (r == 0) return 0;
    char* head = amws_strndup((const char*) s->rbuf, hlen);
    s->rpos = hlen;
    AmalgameWsHandshake* h = s->hs;
    /* request line */
    char* eol = strstr(head, "\r\n");
    *eol = 0;
    char* sp1 = strchr(head, ' ');
    char* sp2 = sp1 ? strchr(sp1 + 1, ' ') : NULL;
    if (!sp1 || !sp2 || strchr(sp2 + 1, ' ') || strncmp(sp2 + 1, "HTTP/1.1", 8) != 0) {
        amws_respond_status(s, 400, NULL); return 0;
    }
    h->method = amws_strndup(head, (size_t)(sp1 - head));
    h->target = amws_strndup(sp1 + 1, (size_t)(sp2 - sp1 - 1));
    {
        const char* q = strchr(h->target, '?');
        size_t pl = q ? (size_t)(q - h->target) : strlen(h->target);
        h->path = amws_pct_decode(h->target, pl);
        h->query = amws_strdup(q ? q + 1 : "");
    }
    /* header lines */
    char* line = eol + 2;
    while (*line) {
        char* le = strstr(line, "\r\n");
        if (!le) break;
        *le = 0;
        if (le == line) break;
        char* colon = strchr(line, ':');
        if (!colon || colon == line || line[0] == ' ' || line[0] == '\t' ||
            colon[-1] == ' ' || colon[-1] == '\t') {
            amws_respond_status(s, 400, NULL); return 0;
        }
        *colon = 0;
        char* v = colon + 1;
        while (*v == ' ' || *v == '\t') v++;
        size_t vl = strlen(v);
        while (vl > 0 && (v[vl - 1] == ' ' || v[vl - 1] == '\t')) v[--vl] = 0;
        int merged = 0;
        for (int i = 0; i < h->nhdr; i++) {
            if (strcasecmp(h->hname[i], line) == 0) {     /* repeated: join with ", " */
                size_t a = strlen(h->hval[i]);
                char* j = (char*) GC_MALLOC_ATOMIC(a + vl + 3);
                memcpy(j, h->hval[i], a); memcpy(j + a, ", ", 2); memcpy(j + a + 2, v, vl + 1);
                h->hval[i] = j;
                merged = 1;
                break;
            }
        }
        if (!merged) {
            if (h->nhdr >= AMWS_MAX_HEADERS) { amws_respond_status(s, 400, NULL); return 0; }
            h->hname[h->nhdr] = amws_strdup(line);
            h->hval[h->nhdr] = amws_strdup(v);
            h->nhdr++;
        }
        line = le + 2;
    }
    return amws_upgrade_checks(s);
}

/* v0.38.0: the checks once the request head is parsed, shared with
 * WsSessions.UpgradeH1 (a head the H1 server already read): validate the
 * upgrade, run the acceptor, answer 101 or an error. 1 upgraded, 0
 * refused / failed (the answer, if any, is sent). */
static int amws_upgrade_checks(AmalgameWsSession* s) {
    AmalgameWsHandshake* h = s->hs;
    if (strcmp(h->method, "GET") != 0) { amws_respond_status(s, 405, "Allow: GET\r\n"); return 0; }
    const char* up = Amalgame_Net_Http_WsHandshake_Header(h, "Upgrade");
    const char* key = Amalgame_Net_Http_WsHandshake_Header(h, "Sec-WebSocket-Key");
    const char* ver = Amalgame_Net_Http_WsHandshake_Header(h, "Sec-WebSocket-Version");
    if (!amws_token_in(up, "websocket") || strlen(key) != 24) { amws_respond_status(s, 400, NULL); return 0; }
    if (strcmp(ver, "13") != 0) { amws_respond_status(s, 426, NULL); return 0; }
    if (s->opts->origins && s->opts->origins[0] &&
        !amalgame_ws_origin_allowed(Amalgame_Net_Http_WsHandshake_Header(h, "Origin"), s->opts->origins)) {
        amws_respond_status(s, 403, NULL); return 0;
    }
    /* default subprotocol: the first of the SERVER list the client offers */
    h->chosen = "";
    if (s->opts->protocols && s->opts->protocols[0]) {
        const char* offered = Amalgame_Net_Http_WsHandshake_OfferedProtocols(h);
        const char* p = s->opts->protocols;
        while (*p) {
            while (*p == ' ' || *p == ',' || *p == '\t') p++;
            const char* st = p;
            while (*p && *p != ',') p++;
            const char* en = p;
            while (en > st && (en[-1] == ' ' || en[-1] == '\t')) en--;
            if (en > st) {
                char* tok = amws_strndup(st, (size_t)(en - st));
                if (amws_token_in(offered, tok)) { h->chosen = tok; break; }
            }
        }
    }
    amws_fill_peer_cert(s);
    if (s->opts->max_connections > 0 && amws_active > s->opts->max_connections) {
        amws_respond_status(s, 503, NULL); return 0;
    }
    if (s->opts->acceptor) {
        intptr_t st = (intptr_t) AmalgameClosure_call1(s->opts->acceptor, (void*) h);
        if (st != 0 && st != 101) {
            amws_respond_status(s, (st >= 400 && st <= 599) ? (int) st : 403, h->extra);
            return 0;
        }
    }
    if (s->opts->require_protocol && !h->chosen[0]) {
        amws_respond_status(s, 400, h->extra); return 0;
    }
    char acc[40];
    if (amalgame_ws_compute_accept(key, strlen(key), acc, sizeof acc) < 0) { amws_respond_status(s, 400, NULL); return 0; }
    size_t el = strlen(h->extra), cl = strlen(h->chosen);
    char* resp = (char*) GC_MALLOC_ATOMIC(200 + el + cl);
    int n = sprintf(resp,
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Accept: %s\r\n", acc);
    if (cl) n += sprintf(resp + n, "Sec-WebSocket-Protocol: %s\r\n", h->chosen);
    memcpy(resp + n, h->extra, el); n += (int) el;
    memcpy(resp + n, "\r\n", 3); n += 2;
    if (amws_write_all(s, resp, (size_t) n) < 0) return 0;
    if (cl) {
        size_t m = cl < sizeof(s->conn->subprotocol) - 1 ? cl : sizeof(s->conn->subprotocol) - 1;
        memcpy(s->conn->subprotocol, h->chosen, m);
        s->conn->subprotocol[m] = 0;
    }
    return 1;
}

/* ── TLS ──────────────────────────────────────────────────────────── */

static int amws_tls_ctx(AmalgameWsOptions* o, const char* name) {
    if (!o->cert_file[0] || !o->key_file[0]) return 0;
    if (o->ssl_ctx) return 0;
    if (!amws_ssl_inited) {
        SSL_library_init(); SSL_load_error_strings(); OpenSSL_add_all_algorithms();
        amws_ssl_inited = 1;
    }
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return -1;
    SSL_CTX_set_min_proto_version(ctx, o->tls_min_version == 13 ? TLS1_3_VERSION : TLS1_2_VERSION);
    SSL_CTX_set_mode(ctx, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    if (SSL_CTX_use_certificate_chain_file(ctx, o->cert_file) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, o->key_file, SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        fprintf(stderr, "%s: cannot load certificate / key\n", name);
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return -1;
    }
    if (o->client_cert_mode > 0) {
        if (!o->client_ca_file[0] ||
            SSL_CTX_load_verify_locations(ctx, o->client_ca_file, NULL) != 1) {
            fprintf(stderr, "%s: cannot load client CA file '%s'\n", name, o->client_ca_file);
            ERR_print_errors_fp(stderr);
            SSL_CTX_free(ctx);
            return -1;
        }
        STACK_OF(X509_NAME)* names = SSL_load_client_CA_file(o->client_ca_file);
        if (names) SSL_CTX_set_client_CA_list(ctx, names);
        int mode = SSL_VERIFY_PEER;
        if (o->client_cert_mode >= 2) mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        SSL_CTX_set_verify(ctx, mode, NULL);
        static const unsigned char sid[] = "amalgame-ws";
        SSL_CTX_set_session_id_context(ctx, sid, sizeof sid - 1);
    }
    o->ssl_ctx = ctx;
    return 0;
}

static int amws_tls_accept(AmalgameWsSession* s, i64 deadline) {
    SSL* ssl = SSL_new(s->opts->ssl_ctx);
    if (!ssl) return 0;
    SSL_set_fd(ssl, s->conn->fd);
    s->conn->ssl = ssl;
    for (;;) {
        ERR_clear_error();
        errno = 0;
        int rv = SSL_accept(ssl);
        if (rv == 1) return 1;
        int err = SSL_get_error(ssl, rv);
        int want_write;
        if (err == SSL_ERROR_WANT_READ) want_write = 0;
        else if (err == SSL_ERROR_WANT_WRITE) want_write = 1;
        else if (err == SSL_ERROR_SYSCALL && (errno == EINTR || errno == EAGAIN)) want_write = 0;
        else return 0;
        i64 left = deadline - amws_now_ms();
        if (left <= 0) return 0;
        int w;
        if (s->async_io) {
            /* the handshake runs in the connection's own fiber: nobody
             * else waits on this fd yet, epoll is fine both ways */
            code_bool ok = want_write ? Amalgame_Async_WaitFdWritable((i64) s->conn->fd, left)
                                      : Amalgame_Async_WaitFdReadable((i64) s->conn->fd, left);
            w = ok ? 1 : 0;
            if (!ok && Amalgame_Async_IsCancelled()) return 0;
        } else {
            w = amws_wait(s, want_write, left);
        }
        if (w <= 0) return 0;
    }
}

/* ── per-connection driver (both modes) ───────────────────────────── */

typedef struct {
    AmalgameWsOptions* opts;
    AmalgameClosure*   handler;     /* Closure<AmalgameWsSession, int> */
    int                fd;
    int                listening;
    char               remote[64];
    int                async_io;
    const char*        name;
} amws_server;

static void amws_track(AmalgameWsSession* s) {
    pthread_mutex_lock(&amws_live_lock);
    s->prev = NULL;
    s->next = amws_live_head;
    if (amws_live_head) amws_live_head->prev = s;
    amws_live_head = s;
    pthread_mutex_unlock(&amws_live_lock);
}
static void amws_untrack(AmalgameWsSession* s) {
    pthread_mutex_lock(&amws_live_lock);
    if (s->prev) s->prev->next = s->next;
    if (s->next) s->next->prev = s->prev;
    if (amws_live_head == s) amws_live_head = s->next;
    s->next = s->prev = NULL;
    pthread_mutex_unlock(&amws_live_lock);
}

/* The open session with this Id (WsSession.Id), NULL if it is gone.
 * Lets other code (another fiber, an HTTP handler, a thread) reach a
 * connected peer to push a message. Linear in the number of sessions. */
static inline AmalgameWsSession* Amalgame_Net_Http_WsSessions_Find(i64 id) {
    AmalgameWsSession* found = NULL;
    pthread_mutex_lock(&amws_live_lock);
    for (AmalgameWsSession* s = amws_live_head; s; s = s->next)
        if (s->id == id) { found = s; break; }
    pthread_mutex_unlock(&amws_live_lock);
    return found;
}

/* A new session on `cfd`, counted and tracked (WsSessions.Find). */
static AmalgameWsSession* amws_session_new(AmalgameWsOptions* opts, int cfd, const char* remote, int async_io) {
    AmalgameWsSession* s = (AmalgameWsSession*) GC_MALLOC(sizeof(*s));
    memset(s, 0, sizeof(*s));
    s->conn = (AmalgameWsConn*) GC_MALLOC(sizeof(AmalgameWsConn));
    memset(s->conn, 0, sizeof(AmalgameWsConn));
    s->conn->fd = cfd;
    s->hs = (AmalgameWsHandshake*) GC_MALLOC(sizeof(AmalgameWsHandshake));
    memset(s->hs, 0, sizeof(AmalgameWsHandshake));
    s->hs->remote = amws_strdup(remote);
    s->hs->extra = "";
    s->hs->chosen = "";
    s->hs->method = ""; s->hs->target = ""; s->hs->path = ""; s->hs->query = "";
    s->hs->peer_subject = ""; s->hs->peer_cn = "";
    s->opts = opts;
    s->async_io = async_io;
    pthread_mutex_init(&s->wlock, NULL);
    pthread_mutex_init(&s->iolock, NULL);
    s->opened_ms = s->last_rx_ms = amws_now_ms();
    __atomic_add_fetch(&amws_active, 1, __ATOMIC_SEQ_CST);
    s->id = __atomic_add_fetch(&amws_next_id, 1, __ATOMIC_SEQ_CST);
    if (async_io) s->fiber = _amasync_sched.current;
    amws_track(s);
    return s;
}

static void amws_run_conn(amws_server* srv, int cfd, const char* remote, int async_io) {
    AmalgameWsSession* s = amws_session_new(srv->opts, cfd, remote, async_io);

    i64 deadline = amws_now_ms() + srv->opts->handshake_timeout_ms;
    int ok = 1;
    if (srv->opts->ssl_ctx) {
        s->hs->tls = 1;
        ok = amws_tls_accept(s, deadline);
    }
    if (ok) ok = amws_upgrade(s, deadline);
    if (ok) {
        AmalgameClosure_call1(srv->handler, (void*) s);
        if (!s->conn->closed && s->conn->fd >= 0) amws_send_close(s, 1000, NULL);
    }
    s->conn->closed = 1;
    if (s->conn->ssl) {
        if (!async_io) pthread_mutex_lock(&s->iolock);
        SSL_shutdown(s->conn->ssl);
        SSL_free(s->conn->ssl);
        s->conn->ssl = NULL;
        if (!async_io) pthread_mutex_unlock(&s->iolock);
    }
    if (s->conn->fd >= 0) { close(s->conn->fd); s->conn->fd = -1; }
    amws_untrack(s);
    s->fiber = NULL;
    __atomic_sub_fetch(&amws_active, 1, __ATOMIC_SEQ_CST);
    s->rbuf = NULL; s->msg = NULL;
}

/* v0.38.0 — WebSocket on an HTTP/1.1 connection the H1 server has
 * already read: an endpoint served on the same port, by the same worker
 * and in the same fiber as the HTTP routes (amalgame-web's WebApp.Ws).
 *
 *   conn          the H1Conn handle of the server handler (the int it gets)
 *   opts          subprotocols, origins, acceptor, write timeout, message
 *                 cap, connection cap; port / TLS / backlog are not used
 *                 (the connection is already there, TLS included); NULL =
 *                 defaults
 *   extraHeaders  header lines added to the 101 or to a refusal, each
 *                 ending with CRLF ("Set-Cookie: ...\r\n"); "" or NULL = none
 *   handler       Closure<AmalgameWsSession, int>, as for ServeAsync
 *
 * Returns 1 when the connection was upgraded (the handler ran and has
 * returned), 0 when the request was refused or the connection failed
 * (the HTTP answer, if any, is sent). Either way the session owned the
 * connection: the caller writes nothing more, and the H1 server closes
 * it after its handler returns (keep-alive off). Inside a fiber
 * (Http1.ServeAsync*) the session parks that fiber; on a thread server
 * (ServeMt, ServePool, HTTPS) it uses the thread. Bytes the client sent
 * right after its request (a first frame) are kept. */
static inline i64 Amalgame_Net_Http_WsSessions_UpgradeH1(i64 conn, AmalgameWsOptions* opts,
                                                         code_string extraHeaders,
                                                         AmalgameClosure* handler) {
    AmalgameH1Conn* c = (AmalgameH1Conn*)(intptr_t) conn;
    if (!c || c->fd < 0 || !handler) return 0;
    if (!opts) opts = Amalgame_Net_Http_WsOptions_New(0);
    /* The connection ends with the session: the H1 loop must neither
     * answer this request nor read another one. */
    c->keep_alive = 0;
    c->response_sent = 1;
    c->streaming = 1;
    int fl = fcntl(c->fd, F_GETFL, 0);
    if (fl >= 0) fcntl(c->fd, F_SETFL, fl | O_NONBLOCK);

    AmalgameWsSession* s = amws_session_new(opts, c->fd, c->remote_addr, c->async_io ? 1 : 0);
    AmalgameWsHandshake* h = s->hs;
    s->conn->ssl = c->ssl;
    h->tls = c->ssl ? 1 : 0;
    h->method = amws_strdup(c->method ? c->method : "");
    h->target = amws_strdup(c->raw_target ? c->raw_target : (c->path ? c->path : ""));
    {
        const char* q = strchr(h->target, '?');
        size_t pl = q ? (size_t)(q - h->target) : strlen(h->target);
        h->path = amws_pct_decode(h->target, pl);
        h->query = amws_strdup(q ? q + 1 : "");
    }
    for (int i = 0; i < c->header_count && i < AMALGAME_H1_MAX_HEADERS; i++) {
        const char* name = c->headers[i].name;
        const char* v = c->headers[i].value ? c->headers[i].value : "";
        if (!name || !name[0]) continue;
        int merged = 0;
        for (int j = 0; j < h->nhdr; j++) {
            if (strcasecmp(h->hname[j], name) == 0) {        /* repeated: join with ", " */
                size_t a = strlen(h->hval[j]), vl = strlen(v);
                char* jn = (char*) GC_MALLOC_ATOMIC(a + vl + 3);
                memcpy(jn, h->hval[j], a); memcpy(jn + a, ", ", 2); memcpy(jn + a + 2, v, vl + 1);
                h->hval[j] = jn;
                merged = 1;
                break;
            }
        }
        if (!merged && h->nhdr < AMWS_MAX_HEADERS) {
            h->hname[h->nhdr] = amws_strdup(name);
            h->hval[h->nhdr] = amws_strdup(v);
            h->nhdr++;
        }
    }
    if (extraHeaders && extraHeaders[0]) {
        size_t el = strlen(extraHeaders);
        if (el >= 2 && extraHeaders[el - 2] == '\r' && extraHeaders[el - 1] == '\n') {
            h->extra = amws_strdup(extraHeaders);
        } else {
            char* e = (char*) GC_MALLOC_ATOMIC(el + 3);
            memcpy(e, extraHeaders, el); memcpy(e + el, "\r\n", 3);
            h->extra = e;
        }
    }
    /* What the client sent after its request (no Content-Length on a
     * GET): the start of its first frame. The H1 parser kept it twice,
     * for the handler (pending) and for its next request (carry). */
    if (c->pending && c->pending_len > 0) {
        size_t n = (size_t) c->pending_len;
        s->rcap = n > 16384 ? n : 16384;
        s->rbuf = (unsigned char*) GC_MALLOC_ATOMIC(s->rcap);
        memcpy(s->rbuf, c->pending, n);
        s->rlen = n;
        s->rpos = 0;
    }
    amalgame_h1_carry_drop(c);

    int ok = amws_upgrade_checks(s);
    if (ok) {
        AmalgameClosure_call1(handler, (void*) s);
        if (!s->conn->closed && s->conn->fd >= 0) amws_send_close(s, 1000, NULL);
    }
    /* The H1 server closes the socket (and frees its SSL) afterwards:
     * detach them from the session, under the I/O lock a thread pushing
     * to this session (WsSessions.Find) would hold. */
    if (!s->async_io) pthread_mutex_lock(&s->iolock);
    s->conn->closed = 1;
    s->conn->ssl = NULL;
    s->conn->fd = -1;
    if (!s->async_io) pthread_mutex_unlock(&s->iolock);
    amws_untrack(s);
    s->fiber = NULL;
    __atomic_sub_fetch(&amws_active, 1, __ATOMIC_SEQ_CST);
    s->rbuf = NULL; s->msg = NULL;
    return ok ? 1 : 0;
}

static inline i64 Amalgame_Net_Http_WsSessions_ActiveCount(void) {
    return (i64) __atomic_load_n(&amws_active, __ATOMIC_SEQ_CST);
}

static int amws_listen(amws_server* srv) {
    if (amws_tls_ctx(srv->opts, srv->name) < 0) return -4;
    int fd = amalgame_net_http_listen_dual(srv->opts->port,
                                           srv->opts->backlog > 0 ? srv->opts->backlog : 1024);
    if (fd < 0) {
        fprintf(stderr, "%s: failed to listen on :%lld (%s)\n", srv->name,
                (long long) srv->opts->port, strerror(errno));
        return -2;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    srv->fd = fd;
    srv->listening = 1;
    Amalgame_Net_Http_InstallShutdownSignals();
    amalgame_net_http_register_listen_fd(fd);
    if (!srv->opts->quiet) {
        fprintf(stdout, "%s: listening on :%lld (%s%s, %s)\n", srv->name,
                (long long) srv->opts->port, srv->opts->ssl_ctx ? "wss" : "ws",
                srv->opts->client_cert_mode ? " + client certificates" : "",
                srv->async_io ? "fibers" : "threads");
        fflush(stdout);
    }
    return 0;
}

static int amws_accept_one(amws_server* srv, char* remote, size_t rn) {
    struct sockaddr_storage ss; socklen_t alen = sizeof ss;
    int cfd = accept(srv->fd, (struct sockaddr*) &ss, &alen);
    if (cfd < 0) return -1;
    amalgame_net_http_set_nodelay(cfd);
    int fl = fcntl(cfd, F_GETFL, 0);
    if (fl >= 0) fcntl(cfd, F_SETFL, fl | O_NONBLOCK);
    int fdfl = fcntl(cfd, F_GETFD, 0);
    if (fdfl >= 0) fcntl(cfd, F_SETFD, fdfl | FD_CLOEXEC);
    amalgame_net_http_peer_str(&ss, remote, rn);
    return cfd;
}

/* ── async mode ───────────────────────────────────────────────────── */

typedef struct { amws_server* srv; int fd; char remote[64]; } amws_async_arg;

static void* amws_async_conn_fn(void* env, void* arg) {
    (void) env;
    amws_async_arg* a = (amws_async_arg*) arg;
    amws_run_conn(a->srv, a->fd, a->remote, 1);
    return NULL;
}

static void* amws_async_accept_fn(void* env, void* arg) {
    (void) arg;
    amws_server* srv = (amws_server*) env;
    AmalgameClosure* per_conn = AmalgameClosure_new((void*) amws_async_conn_fn, srv);
    while (srv->listening && !amalgame_net_http_stopping) {
        code_bool ready = Amalgame_Async_WaitFdReadable((i64) srv->fd, 1000);
        if (!ready) { if (Amalgame_Async_IsCancelled()) break; continue; }
        for (int burst = 0; burst < 64; burst++) {
            amws_async_arg* a = (amws_async_arg*) GC_MALLOC(sizeof(*a));
            a->srv = srv;
            a->fd = amws_accept_one(srv, a->remote, sizeof a->remote);
            if (a->fd < 0) break;
            Amalgame_Async_FiberSpawn(per_conn, (i64)(intptr_t) a);
        }
    }
    /* graceful stop: wake every connection fiber */
    pthread_mutex_lock(&amws_live_lock);
    for (AmalgameWsSession* s = amws_live_head; s; s = s->next)
        if (s->fiber) Amalgame_Async_FiberCancel(s->fiber);
    pthread_mutex_unlock(&amws_live_lock);
    amalgame_net_http_unregister_listen_fd(srv->fd);
    close(srv->fd);
    srv->fd = -1;
    srv->listening = 0;
    return NULL;
}

static inline i64 Amalgame_Net_Http_WsSessions_ServeThreads(AmalgameWsOptions* opts,
                                                            AmalgameClosure* handler);

/* Spawn the accept fiber and return at once (0 ok, < 0 error); the
 * caller runs the scheduler (Async.SchedulerRun()). Linux only. */
static inline i64 Amalgame_Net_Http_WsSessions_SpawnAsync(AmalgameWsOptions* opts,
                                                          AmalgameClosure* handler) {
    if (!opts || !handler) return -1;
#if !AMASYNC_HAS_EPOLL
    fprintf(stderr, "WsSessions.SpawnAsync: async I/O is Linux-only\n");
    return -5;
#else
    amws_server* srv = (amws_server*) GC_MALLOC(sizeof(*srv));
    memset(srv, 0, sizeof(*srv));
    srv->opts = opts; srv->handler = handler; srv->async_io = 1;
    srv->name = "WsSessions.ServeAsync";
    int r = amws_listen(srv);
    if (r < 0) return r;
    AmalgameClosure* loop = AmalgameClosure_new((void*) amws_async_accept_fn, srv);
    Amalgame_Async_FiberSpawn(loop, 0);
    return 0;
#endif
}

/* Serve until SIGTERM / SIGINT / Http1.RequestShutdown, one fiber per
 * connection on the calling thread. Off Linux: ServeThreads. */
static inline i64 Amalgame_Net_Http_WsSessions_ServeAsync(AmalgameWsOptions* opts,
                                                          AmalgameClosure* handler) {
#if !AMASYNC_HAS_EPOLL
    fprintf(stderr, "WsSessions.ServeAsync: async I/O is Linux-only; serving with threads\n");
    return Amalgame_Net_Http_WsSessions_ServeThreads(opts, handler);
#else
    i64 r = Amalgame_Net_Http_WsSessions_SpawnAsync(opts, handler);
    if (r < 0) return r;
    Amalgame_Async_SchedulerRun();
    return 0;
#endif
}

/* ── thread mode ──────────────────────────────────────────────────── */

typedef struct { amws_server* srv; int fd; char remote[64]; } amws_thread_arg;

static void* amws_thread_fn(void* p) {
    amws_thread_arg* a = (amws_thread_arg*) p;
    amws_run_conn(a->srv, a->fd, a->remote, 0);
    return NULL;
}

static inline i64 Amalgame_Net_Http_WsSessions_ServeThreads(AmalgameWsOptions* opts,
                                                            AmalgameClosure* handler) {
    if (!opts || !handler) return -1;
    amws_server* srv = (amws_server*) GC_MALLOC(sizeof(*srv));
    memset(srv, 0, sizeof(*srv));
    srv->opts = opts; srv->handler = handler; srv->async_io = 0;
    srv->name = "WsSessions.ServeThreads";
    int r = amws_listen(srv);
    if (r < 0) return r;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 1024 * 1024);
    while (srv->listening && !amalgame_net_http_stopping) {
        struct pollfd p; p.fd = srv->fd; p.events = POLLIN; p.revents = 0;
        int pr = poll(&p, 1, 1000);
        if (pr <= 0) continue;
        amws_thread_arg* a = (amws_thread_arg*) GC_MALLOC(sizeof(*a));
        a->srv = srv;
        a->fd = amws_accept_one(srv, a->remote, sizeof a->remote);
        if (a->fd < 0) continue;
        pthread_t t;
        if (GC_pthread_create(&t, &attr, amws_thread_fn, a) != 0) {
            const char* busy = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            ssize_t w = send(a->fd, busy, strlen(busy), MSG_NOSIGNAL | MSG_DONTWAIT);
            (void) w;
            close(a->fd);
        }
    }
    pthread_attr_destroy(&attr);
    amalgame_net_http_unregister_listen_fd(srv->fd);
    close(srv->fd);
    return 0;
}

#else  /* no OpenSSL, or Windows: the session API is not available */

typedef struct AmalgameWsOptions   { i64 port; } AmalgameWsOptions;
typedef struct AmalgameWsHandshake { int unused; } AmalgameWsHandshake;
typedef struct AmalgameWsSession   { int unused; } AmalgameWsSession;
#define AMWS_STUB_OPT(name, ...) static inline AmalgameWsOptions* Amalgame_Net_Http_WsOptions_##name(AmalgameWsOptions* o, __VA_ARGS__) { return o; }
static inline AmalgameWsOptions* Amalgame_Net_Http_WsOptions_New(i64 port) {
    AmalgameWsOptions* o = (AmalgameWsOptions*) GC_MALLOC(sizeof(*o)); o->port = port; return o;
}
AMWS_STUB_OPT(WithProtocols, code_string a)
AMWS_STUB_OPT(WithRequireProtocol, code_bool a)
AMWS_STUB_OPT(WithOrigins, code_string a)
AMWS_STUB_OPT(WithTls, code_string a, code_string b)
AMWS_STUB_OPT(WithClientCa, code_string a, i64 b)
AMWS_STUB_OPT(WithTlsMinVersion, i64 a)
AMWS_STUB_OPT(WithHandshakeTimeoutMs, i64 a)
AMWS_STUB_OPT(WithWriteTimeoutMs, i64 a)
AMWS_STUB_OPT(WithMaxConnections, i64 a)
AMWS_STUB_OPT(WithMaxMessageBytes, i64 a)
AMWS_STUB_OPT(WithBacklog, i64 a)
AMWS_STUB_OPT(WithAcceptor, AmalgameClosure* a)
AMWS_STUB_OPT(WithQuiet, code_bool a)
static inline i64 Amalgame_Net_Http_WsSessions_ServeAsync(AmalgameWsOptions* o, AmalgameClosure* h) { (void)o; (void)h; fprintf(stderr, "WsSessions: needs OpenSSL on a POSIX system\n"); return -3; }
static inline i64 Amalgame_Net_Http_WsSessions_SpawnAsync(AmalgameWsOptions* o, AmalgameClosure* h) { (void)o; (void)h; return -3; }
static inline i64 Amalgame_Net_Http_WsSessions_ServeThreads(AmalgameWsOptions* o, AmalgameClosure* h) { (void)o; (void)h; fprintf(stderr, "WsSessions: needs OpenSSL on a POSIX system\n"); return -3; }
static inline i64 Amalgame_Net_Http_WsSessions_ActiveCount(void) { return 0; }
static inline AmalgameWsSession* Amalgame_Net_Http_WsSessions_Find(i64 id) { (void)id; return NULL; }
static inline i64 Amalgame_Net_Http_WsSessions_UpgradeH1(i64 c, AmalgameWsOptions* o, code_string e, AmalgameClosure* h) { (void)c; (void)o; (void)e; (void)h; return -1; }   /* -1: not available here, nothing sent */
static inline code_string Amalgame_Net_Http_WsSession_ReceiveText(AmalgameWsSession* s, i64 t) { (void)s; (void)t; return ""; }
static inline i64 Amalgame_Net_Http_WsSession_LastStatus(AmalgameWsSession* s) { (void)s; return 2; }
static inline code_bool Amalgame_Net_Http_WsSession_TimedOut(AmalgameWsSession* s) { (void)s; return 0; }
static inline i64 Amalgame_Net_Http_WsSession_CloseCode(AmalgameWsSession* s) { (void)s; return 0; }
static inline code_bool Amalgame_Net_Http_WsSession_SendText(AmalgameWsSession* s, code_string m) { (void)s; (void)m; return 0; }
static inline code_bool Amalgame_Net_Http_WsSession_Ping(AmalgameWsSession* s, code_string m) { (void)s; (void)m; return 0; }
static inline code_bool Amalgame_Net_Http_WsSession_IsClosed(AmalgameWsSession* s) { (void)s; return 1; }
static inline void Amalgame_Net_Http_WsSession_Close(AmalgameWsSession* s, i64 c, code_string r) { (void)s; (void)c; (void)r; }
static inline i64 Amalgame_Net_Http_WsSession_Id(AmalgameWsSession* s) { (void)s; return 0; }
static inline void* Amalgame_Net_Http_WsSession_Conn(AmalgameWsSession* s) { (void)s; return NULL; }
static inline AmalgameWsHandshake* Amalgame_Net_Http_WsSession_Handshake(AmalgameWsSession* s) { (void)s; return NULL; }
#define AMWS_STUB_STR(cls, name) static inline code_string Amalgame_Net_Http_##cls##_##name(void* x) { (void)x; return ""; }
AMWS_STUB_STR(WsSession, Subprotocol)
AMWS_STUB_STR(WsSession, Path)
AMWS_STUB_STR(WsSession, RemoteAddr)
AMWS_STUB_STR(WsSession, PeerCertSubject)
AMWS_STUB_STR(WsSession, PeerCertCommonName)
static inline code_bool Amalgame_Net_Http_WsSession_IsTls(AmalgameWsSession* s) { (void)s; return 0; }
static inline code_bool Amalgame_Net_Http_WsSession_IsAsync(AmalgameWsSession* s) { (void)s; return 0; }
static inline i64 Amalgame_Net_Http_WsSession_MillisSinceLastReceive(AmalgameWsSession* s) { (void)s; return 0; }
static inline i64 Amalgame_Net_Http_WsSession_ReceivedMessages(AmalgameWsSession* s) { (void)s; return 0; }
static inline i64 Amalgame_Net_Http_WsSession_SentMessages(AmalgameWsSession* s) { (void)s; return 0; }
static inline void Amalgame_Net_Http_WsSession_Sleep(AmalgameWsSession* s, i64 ms) { (void)s; (void)ms; }
static inline code_string Amalgame_Net_Http_WsHandshake_Header(AmalgameWsHandshake* h, code_string n) { (void)h; (void)n; return ""; }
AMWS_STUB_STR(WsHandshake, Method)
AMWS_STUB_STR(WsHandshake, Target)
AMWS_STUB_STR(WsHandshake, Path)
AMWS_STUB_STR(WsHandshake, Query)
AMWS_STUB_STR(WsHandshake, RemoteAddr)
AMWS_STUB_STR(WsHandshake, OfferedProtocols)
AMWS_STUB_STR(WsHandshake, Subprotocol)
AMWS_STUB_STR(WsHandshake, PeerCertSubject)
AMWS_STUB_STR(WsHandshake, PeerCertCommonName)
AMWS_STUB_STR(WsHandshake, BasicUser)
AMWS_STUB_STR(WsHandshake, BasicPassword)
AMWS_STUB_STR(WsHandshake, LastPathSegment)
static inline code_bool Amalgame_Net_Http_WsHandshake_IsTls(AmalgameWsHandshake* h) { (void)h; return 0; }
static inline code_bool Amalgame_Net_Http_WsHandshake_PeerCertVerified(AmalgameWsHandshake* h) { (void)h; return 0; }
static inline code_bool Amalgame_Net_Http_WsHandshake_Offers(AmalgameWsHandshake* h, code_string p) { (void)h; (void)p; return 0; }
static inline code_bool Amalgame_Net_Http_WsHandshake_SelectProtocol(AmalgameWsHandshake* h, code_string p) { (void)h; (void)p; return 0; }
static inline code_bool Amalgame_Net_Http_WsHandshake_AddResponseHeader(AmalgameWsHandshake* h, code_string n, code_string v) { (void)h; (void)n; (void)v; return 0; }

#endif

/* ── Http1.SpawnAsync (v0.35.0) ───────────────────────────────────────
 * Http1.ServeAsyncWith without running the scheduler: listens, spawns
 * the accept fiber and returns 0 (< 0 on error). Lets one thread serve
 * HTTP/1.1 next to WsSessions.SpawnAsync (an admin / REST API beside
 * a WebSocket gateway); the caller runs Async.SchedulerRun(). Linux. */
static inline i64 Amalgame_Net_Http_Http1_SpawnAsync(i64 port,
        AmalgameNetHttpServerConfig* config, AmalgameClosure* handler) {
    if (!handler) return -1;
#if !AMASYNC_HAS_EPOLL
    (void) port; (void) config;
    fprintf(stderr, "Http1.SpawnAsync: async I/O is Linux-only\n");
    return -5;
#else
    AmalgameH1Server* srv = Amalgame_Net_Http_H1Server_Listen(
        port, config ? config->listen_backlog : 0);
    if (!srv || !srv->listening) {
        fprintf(stderr, "Http1.SpawnAsync: failed to listen on :%lld (%s)\n",
                (long long) port, strerror(errno));
        return -2;
    }
    if (!Amalgame_Async_MakeNonBlocking((i64) srv->fd)) {
        amalgame_net_http_unregister_listen_fd(srv->fd);
        Amalgame_Net_Http_H1Server_Close(srv);
        return -3;
    }
    amalgame_h1_async_ctx* ctx =
        (amalgame_h1_async_ctx*) GC_MALLOC(sizeof(amalgame_h1_async_ctx));
    ctx->srv     = srv;
    ctx->handler = handler;
    ctx->config  = config;
    AmalgameClosure* accept_loop = AmalgameClosure_new(
        (void*) amalgame_h1_async_accept_fn, ctx);
    Amalgame_Async_FiberSpawn(accept_loop, 0);
    return 0;
#endif
}

#endif /* AMALGAME_NET_HTTP_WSSESSION_H */
