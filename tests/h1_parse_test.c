/* HTTP/1.1 request-head parsing (amalgame_h1_parse_request) — v0.33.2.
 *
 * Regression tests for what fuzzing (tests/fuzz/) found: request heads that
 * the parser accepted while framing them differently from a strict or a
 * lenient peer (request smuggling / desync), a spooled body path left over
 * on a keep-alive connection, and a body cap of 2 GiB or more wrapping.
 * Each request is written into a socketpair and parsed from the other end.
 * Prints one [PASS]/[FAIL] line per case, then PASS or FAIL (n). */
#include "Amalgame_Net_Http.h"
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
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
    close(sv[0]); close(sv[1]);
    if (out) *out = c;
    return r;
}
static int parse(const char* req, AmalgameH1Conn** out) { return parse_bytes(req, strlen(req), out); }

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
            close(sv[0]); close(sv[1]);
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
        close(sv[0]); close(sv[1]);
    }

    if (fails == 0) { printf("PASS\n"); return 0; }
    printf("FAIL (%d)\n", fails);
    return 1;
}
