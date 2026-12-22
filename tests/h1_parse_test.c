/* HTTP/1.1 request-head parsing (amalgame_h1_parse_request) — v0.33.2.
 *
 * Regression tests for what fuzzing (tests/fuzz/) found: request heads that
 * the parser accepted while framing them differently from a strict or a
 * lenient peer (request smuggling / desync), a spooled body path left over
 * on a keep-alive connection, and a body cap of 2 GiB or more wrapping.
 * v0.34.1: pipelined requests on one keep-alive connection (issue #29).
 * Each request is written into a socketpair and parsed from the other end.
 * Prints one [PASS]/[FAIL] line per case, then PASS or FAIL (n). */
#include "Amalgame_Net_Http.h"
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

static int fails = 0;
static void check(int cond, const char* label) {
    if (cond) printf("[PASS] %s\n", label);
    else { printf("[FAIL] %s\n", label); fails++; }
}

static AmalgameH1Conn* new_conn(int fd) {
    AmalgameH1Conn* c = (AmalgameH1Conn*)GC_MALLOC(sizeof(AmalgameH1Conn));
    memset(c, 0, sizeof *c);
    c->fd = fd;
    return c;
}

/* Parse `len` bytes of `req` (then EOF) on a fresh connection. */
static int parse_bytes(const char* req, size_t len, AmalgameH1Conn** out) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -99;
    if (send(sv[1], req, len, 0) != (ssize_t)len) return -98;
    shutdown(sv[1], SHUT_WR);
    AmalgameH1Conn* c = new_conn(sv[0]);
    int r = amalgame_h1_parse_request(c);
    Amalgame_Net_Http_H1Conn_Close(c);   /* closes sv[0], drops kept bytes */
    close(sv[1]);
    if (out) *out = c;
    return r;
}
static int parse(const char* req, AmalgameH1Conn** out) { return parse_bytes(req, strlen(req), out); }

/* ── Pipelining (issue #29) ────────────────────────────────────────
 * Several requests written at once on one keep-alive connection. The
 * socket is switched to non-blocking once everything is written, so a
 * parse that needs the socket for a request already read (and dropped)
 * fails at once with EAGAIN instead of waiting. */
static int pipe_sv[2];
/* H1Conn_Close, as the serve loops do: also forgets bytes kept for it. */
static AmalgameH1Conn* pipe_conn;
static AmalgameH1Conn* pipe_open(const char* bytes, size_t len) {
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pipe_sv) != 0) return NULL;
    int big = 1 << 20;
    setsockopt(pipe_sv[1], SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
    setsockopt(pipe_sv[0], SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    if (len && send(pipe_sv[1], bytes, len, 0) != (ssize_t)len) return NULL;
    fcntl(pipe_sv[0], F_SETFL, fcntl(pipe_sv[0], F_GETFL, 0) | O_NONBLOCK);
    pipe_conn = new_conn(pipe_sv[0]);
    return pipe_conn;
}
static void pipe_close(void) { Amalgame_Net_Http_H1Conn_Close(pipe_conn); close(pipe_sv[1]); }
/* Parse the next request (after ResetForReuse, like the serve loops). */
static int parse_next(AmalgameH1Conn* k) {
    Amalgame_Net_Http_H1Conn_ResetForReuse(k);
    return amalgame_h1_parse_request(k);
}
static int is_req(AmalgameH1Conn* k, const char* m, const char* p, const char* body) {
    return strcmp(k->method, m) == 0 && strcmp(k->path, p) == 0
        && k->body_len == (int)strlen(body) && memcmp(k->body, body, strlen(body)) == 0;
}

static void pipelining_tests(void) {
    AmalgameH1Conn* k;

    /* the issue's repro: POST + Content-Length body, then GET, one write */
    const char* r1 = "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc"
                     "GET /b HTTP/1.1\r\nHost: x\r\n\r\n";
    k = pipe_open(r1, strlen(r1));
    int a = amalgame_h1_parse_request(k);
    int ok1 = a == 1 && is_req(k, "POST", "/a", "abc");
    int b = parse_next(k);
    check(ok1 && b == 1 && is_req(k, "GET", "/b", ""), "pipelined: POST + Content-Length body, then GET");
    check(parse_next(k) == -1, "pipelined: nothing left after the last request");
    pipe_close();

    /* GET + GET: the bytes after a request without a body were dropped by
     * ResetForReuse; still exposed to the handler as Pending */
    const char* r2 = "GET /1 HTTP/1.1\r\nHost: x\r\n\r\nGET /2 HTTP/1.1\r\nHost: x\r\n\r\n";
    k = pipe_open(r2, strlen(r2));
    a = amalgame_h1_parse_request(k);
    int pend_ok = Amalgame_Net_Http_H1Conn_PendingLen(k) == (i64)strlen(r2) / 2;
    b = parse_next(k);
    check(a == 1 && b == 1 && is_req(k, "GET", "/2", ""), "pipelined: GET + GET");
    check(pend_ok && Amalgame_Net_Http_H1Conn_PendingLen(k) == 0,
          "pipelined: Pending still returns the bytes after a request without a body");
    pipe_close();

    /* three requests, a body in the middle */
    const char* r3 = "GET /1 HTTP/1.1\r\n\r\n"
                     "POST /2 HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello"
                     "GET /3 HTTP/1.1\r\nConnection: close\r\n\r\n";
    k = pipe_open(r3, strlen(r3));
    a = amalgame_h1_parse_request(k);
    ok1 = a == 1 && is_req(k, "GET", "/1", "");
    b = parse_next(k);
    int ok2 = b == 1 && is_req(k, "POST", "/2", "hello");
    int c3 = parse_next(k);
    check(ok1 && ok2 && c3 == 1 && is_req(k, "GET", "/3", ""), "pipelined: three requests");
    pipe_close();

    /* the second request split across reads: its first half arrives with
     * the first request, the rest later */
    {
        const char* p1 = "POST /a HTTP/1.1\r\nContent-Length: 2\r\n\r\nokGET /sp";
        const char* p2 = "lit HTTP/1.1\r\nHost: x\r\n\r\n";
        k = pipe_open(p1, strlen(p1));
        fcntl(pipe_sv[0], F_SETFL, fcntl(pipe_sv[0], F_GETFL, 0) & ~O_NONBLOCK);
        a = amalgame_h1_parse_request(k);
        ok1 = a == 1 && is_req(k, "POST", "/a", "ok");
        send(pipe_sv[1], p2, strlen(p2), 0);
        b = parse_next(k);
        check(ok1 && b == 1 && is_req(k, "GET", "/split", ""), "pipelined: next request split across reads");
        pipe_close();
    }

    /* a spooled body (SetBodySpoolThreshold) followed by a request */
    {
        char dir[] = "/tmp/amh1-pipe-XXXXXX";
        if (mkdtemp(dir)) {
            amalgame_net_http_body_spool_threshold = 4;
            amalgame_net_http_body_spool_dir = dir;
            const char* r = "POST /u HTTP/1.1\r\nContent-Length: 6\r\n\r\nabcdef"
                            "GET /after HTTP/1.1\r\n\r\n";
            k = pipe_open(r, strlen(r));
            a = amalgame_h1_parse_request(k);
            const char* f = Amalgame_Net_Http_H1Conn_BodyFile(k);
            int spooled = a == 1 && f[0] != 0 && k->body_file_len == 6;
            if (f[0]) unlink(f);
            b = parse_next(k);
            check(spooled && b == 1 && is_req(k, "GET", "/after", ""), "pipelined: spooled body, then GET");
            pipe_close();
            rmdir(dir);
            amalgame_net_http_body_spool_threshold = 0;
            amalgame_net_http_body_spool_dir = NULL;
        } else {
            check(0, "mkdtemp for the spool pipelining test");
        }
    }

    /* a head over 4 KiB (stack buffer -> 64 KiB heap buffer), then two more */
    {
        static char r[16384];
        size_t n = (size_t)snprintf(r, sizeof r, "GET /big HTTP/1.1\r\nX-Pad: ");
        memset(r + n, 'a', 6000); n += 6000;
        n += (size_t)snprintf(r + n, sizeof r - n,
                              "\r\n\r\nPOST /n HTTP/1.1\r\nContent-Length: 1\r\n\r\nz"
                              "GET /last HTTP/1.1\r\n\r\n");
        k = pipe_open(r, n);
        a = amalgame_h1_parse_request(k);
        b = parse_next(k);
        ok2 = b == 1 && is_req(k, "POST", "/n", "z");
        c3 = parse_next(k);
        check(a == 1 && ok2 && c3 == 1 && is_req(k, "GET", "/last", ""),
              "pipelined: after a head that needed the heap buffer");
        pipe_close();
    }

    /* the carried-over bytes are bounded by the head buffer: a pipelined
     * "head" with no end is rejected once it reaches 64 KiB, as any head */
    {
        size_t n = 100000;
        char* r = (char*)malloc(n);
        const char* g = "GET /1 HTTP/1.1\r\n\r\nGET /2 HTTP/1.1\r\nX-Pad: ";
        memcpy(r, g, strlen(g));
        memset(r + strlen(g), 'a', n - strlen(g));
        k = pipe_open(r, n);
        fcntl(pipe_sv[0], F_SETFL, fcntl(pipe_sv[0], F_GETFL, 0) & ~O_NONBLOCK);
        a = amalgame_h1_parse_request(k);
        b = parse_next(k);
        check(a == 1 && b == -1,
              "pipelined: next head over 64 KiB -> reject");
        pipe_close();
        free(r);
    }

    /* ... and by max_header_bytes when configured */
    {
        AmalgameNetHttpServerConfig* cfg = Amalgame_Net_Http_HttpServerConfig_Default();
        Amalgame_Net_Http_HttpServerConfig_WithMaxHeaderBytes(cfg, 256);
        static char r[4096];
        size_t n = (size_t)snprintf(r, sizeof r, "GET /1 HTTP/1.1\r\n\r\nGET /2 HTTP/1.1\r\nX-Pad: ");
        memset(r + n, 'a', 1000); n += 1000;
        n += (size_t)snprintf(r + n, sizeof r - n, "\r\n\r\n");
        k = pipe_open(r, n);
        k->config = cfg;
        a = amalgame_h1_parse_request(k);
        b = parse_next(k);
        check(a == 1 && b == -1, "pipelined: next head over max_header_bytes -> reject");
        pipe_close();
    }

    /* an incomplete pipelined request, then EOF -> -1 (not a request) */
    {
        const char* r = "GET /1 HTTP/1.1\r\n\r\nGET /2 HTT";
        k = pipe_open(r, strlen(r));
        shutdown(pipe_sv[1], SHUT_WR);
        a = amalgame_h1_parse_request(k);
        b = parse_next(k);
        check(a == 1 && b == -1, "pipelined: truncated next request then EOF -> reject");
        pipe_close();
    }

#ifdef AMALGAME_H1_CARRY_SLOTS
    /* the kept bytes live in a side table (AmalgameH1Conn is unchanged):
     * H1Conn_Close forgets them, and they are bound to the conn's fd */
    {
        k = pipe_open(r1, strlen(r1));
        a = amalgame_h1_parse_request(k);
        int kept = a == 1 && amalgame_h1_carry_live == 1;
        pipe_close();
        check(kept && amalgame_h1_carry_live == 0, "side table: H1Conn_Close drops the kept bytes");

        k = pipe_open(r1, strlen(r1));
        a = amalgame_h1_parse_request(k);
        int sv2[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv2);
        fcntl(sv2[0], F_SETFL, fcntl(sv2[0], F_GETFL, 0) | O_NONBLOCK);
        int fd0 = k->fd;
        k->fd = sv2[0];                       /* same conn address, another fd */
        b = parse_next(k);
        k->fd = fd0;
        check(a == 1 && b == -1, "side table: kept bytes are not served on another fd");
        pipe_close();
        close(sv2[0]); close(sv2[1]);
        check(amalgame_h1_carry_live == 0, "side table: empty after the tests");
    }
#endif
}

int main(void) {
    GC_INIT();
    AmalgameH1Conn* c = NULL;

    /* well-formed requests still parse */
    check(parse("GET /a?b=1 HTTP/1.1\r\nHost: x\r\n\r\n", &c) == 1
          && strcmp(c->method, "GET") == 0 && strcmp(c->path, "/a") == 0
          && strcmp(c->version, "HTTP/1.1") == 0 && c->header_count == 1, "plain GET");
    check(parse("POST /p HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello", &c) == 1
          && c->body_len == 5 && memcmp(c->body, "hello", 5) == 0, "POST with Content-Length body");
    check(parse("GET / HTTP/1.1\r\n\r\n", &c) == 1 && c->header_count == 0, "no header field");
    check(parse("GET / HTTP/1.1\r\nX-Empty:\r\nX-Sp:  v \r\n\r\n", &c) == 1 && c->header_count == 2,
          "empty value / spaces around value");

    /* request line confined to the first line */
    check(parse("GET /x\r\nHost: a b\r\n\r\n", NULL) == -1, "request line without version spanning into a header -> reject");
    check(parse("GET / HTTP/1.1 extra\r\nHost: x\r\n\r\n", NULL) == -1, "third space in request line -> reject");
    check(parse("PO\tST / HTTP/1.1\r\nHost: x\r\n\r\n", NULL) == -1, "tab in request line -> reject");

    /* bytes that end or split lines differently for another parser */
    check(parse_bytes("GET / HTTP/1.1\r\nX: a\0b\r\nTransfer-Encoding: chunked\r\n\r\n", 54, NULL) == -1,
          "NUL in the head (hid the next header) -> reject");
    check(parse("GET / HTTP/1.1\r\nX: a\nTransfer-Encoding: chunked\r\n\r\n", NULL) == -1, "bare LF in the head -> reject");
    check(parse("GET / HTTP/1.1\r\nX: a\rb\r\n\r\n", NULL) == -1, "bare CR in the head -> reject");

    /* field lines that were skipped silently */
    check(parse("POST / HTTP/1.1\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n", NULL) == -1,
          "space before the colon (Transfer-Encoding : chunked) -> reject");
    check(parse("POST / HTTP/1.1\r\nHost: x\r\n Transfer-Encoding: chunked\r\n\r\n", NULL) == -1,
          "folded line ( Transfer-Encoding: ...) -> reject");
    check(parse("GET / HTTP/1.1\r\nno colon here\r\n\r\n", NULL) == -1, "field line without colon -> reject");
    check(parse("GET / HTTP/1.1\r\n: v\r\n\r\n", NULL) == -1, "empty field name -> reject");
    {
        char req[8192]; size_t n = 0;
        n += (size_t)snprintf(req + n, sizeof req - n, "GET / HTTP/1.1\r\n");
        for (int i = 0; i < AMALGAME_H1_MAX_HEADERS; i++)
            n += (size_t)snprintf(req + n, sizeof req - n, "X-%d: v\r\n", i);
        char ok[8192]; memcpy(ok, req, n); memcpy(ok + n, "\r\n", 3);
        check(parse(ok, &c) == 1 && c->header_count == AMALGAME_H1_MAX_HEADERS, "exactly MAX_HEADERS fields -> ok");
        n += (size_t)snprintf(req + n, sizeof req - n, "Transfer-Encoding: chunked\r\n\r\n");
        check(parse(req, NULL) == -1, "more than MAX_HEADERS fields (TE beyond the cap) -> reject");
    }

    /* a spooled body path does not outlive its request on a keep-alive conn */
    {
        char dir[] = "/tmp/amh1-test-XXXXXX";
        if (mkdtemp(dir)) {
            amalgame_net_http_body_spool_threshold = 4;
            amalgame_net_http_body_spool_dir = dir;
            int sv[2];
            socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
            AmalgameH1Conn* k = new_conn(sv[0]);
            const char* r1 = "POST /u HTTP/1.1\r\nContent-Length: 6\r\n\r\nabcdef";
            send(sv[1], r1, strlen(r1), 0);
            int a = amalgame_h1_parse_request(k);
            const char* f1 = Amalgame_Net_Http_H1Conn_BodyFile(k);
            int spooled = a == 1 && f1[0] != 0;
            if (spooled) unlink(f1);
            Amalgame_Net_Http_H1Conn_ResetForReuse(k);
            const char* r2 = "GET /next HTTP/1.1\r\nHost: x\r\n\r\n";
            send(sv[1], r2, strlen(r2), 0);
            int b = amalgame_h1_parse_request(k);
            check(spooled && b == 1 && Amalgame_Net_Http_H1Conn_BodyFile(k)[0] == 0,
                  "keep-alive: BodyFile of a spooled request not left on the next one");
            Amalgame_Net_Http_H1Conn_Close(k); close(sv[1]);
            rmdir(dir);
            amalgame_net_http_body_spool_threshold = 0;
            amalgame_net_http_body_spool_dir = NULL;
        } else {
            check(0, "mkdtemp for the spool test");
        }
    }

    /* body caps of 2 GiB and more no longer wrap when narrowed to int */
    {
        AmalgameNetHttpServerConfig* cfg = Amalgame_Net_Http_HttpServerConfig_Default();
        Amalgame_Net_Http_HttpServerConfig_WithMaxBodyBytes(cfg, 4294967297LL);   /* 4 GiB + 1: was 1 */
        int sv[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
        const char* r = "POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\n0123456789";
        send(sv[1], r, strlen(r), 0);
        shutdown(sv[1], SHUT_WR);
        AmalgameH1Conn* k = new_conn(sv[0]);
        k->config = cfg;
        check(amalgame_h1_parse_request(k) == 1 && k->body_len == 10, "MaxBodyBytes 4 GiB + 1 accepts a 10-byte body");
        Amalgame_Net_Http_H1Conn_Close(k); close(sv[1]);
    }

    pipelining_tests();

    if (fails == 0) { printf("PASS\n"); return 0; }
    printf("FAIL (%d)\n", fails);
    return 1;
}
