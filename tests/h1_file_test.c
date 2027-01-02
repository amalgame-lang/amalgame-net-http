/* HTTP/1.1 file responses and "Expect: 100-continue" — v0.38.5.
 *
 * H1Conn_RespondFile / H1Conn_RespondFileRange now stream the file in
 * AMALGAME_H1_FILE_CHUNK slices instead of reading it whole into memory
 * (a 500 MB video used to cost 500 MB+ of heap per download), and a
 * range response may cover an empty file. The parser answers an interim
 * "100 Continue" to a client that waits for it before sending the body.
 * Each response is written into a socketpair and drained by a reader
 * thread, so multi-slice writes never block. Prints one [PASS]/[FAIL]
 * line per case, then PASS or FAIL (n). */
#include "Amalgame_Net_Http.h"
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/time.h>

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

/* ── reader thread: everything the peer receives, until EOF ── */
typedef struct { int fd; char* buf; size_t len, cap; } Drain;
static void* drain_main(void* p) {
    Drain* d = (Drain*)p;
    char tmp[65536];
    for (;;) {
        ssize_t n = recv(d->fd, tmp, sizeof tmp, 0);
        if (n <= 0) break;
        if (d->len + (size_t)n + 1 > d->cap) {
            d->cap = (d->len + (size_t)n + 1) * 2;
            d->buf = (char*)realloc(d->buf, d->cap);
        }
        memcpy(d->buf + d->len, tmp, (size_t)n);
        d->len += (size_t)n;
    }
    if (d->buf) d->buf[d->len] = 0;
    return NULL;
}

/* Runs one responder on a fresh socketpair; returns what the peer got. */
typedef i64 (*Responder)(AmalgameH1Conn* c, void* arg);
static i64 run(Responder fn, void* arg, Drain* out) {
    int sv[2];
    memset(out, 0, sizeof *out);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -99;
    out->fd = sv[1];
    pthread_t th;
    pthread_create(&th, NULL, drain_main, out);
    AmalgameH1Conn* c = new_conn(sv[0]);
    i64 rc = fn(c, arg);
    shutdown(sv[0], SHUT_WR);
    pthread_join(th, NULL);
    close(sv[0]);
    close(sv[1]);
    return rc;
}

static const char* body_of(Drain* d, size_t* blen) {
    if (!d->buf) { *blen = 0; return NULL; }
    char* e = strstr(d->buf, "\r\n\r\n");
    if (!e) { *blen = 0; return NULL; }
    *blen = d->len - (size_t)(e + 4 - d->buf);
    return e + 4;
}
static int has_header(Drain* d, const char* line) {
    return d->buf && strstr(d->buf, line) != NULL;
}

/* ── test files ── */
static char path_big[256], path_empty[256], path_missing[256];
static unsigned char* big_data;
static const size_t BIG = 700001;   /* > 2 slices of 256 KiB, not a multiple */

typedef struct { const char* path; i64 status; const char* hdrs; i64 off, len; } Req;
static i64 do_file(AmalgameH1Conn* c, void* a) {
    Req* r = (Req*)a;
    return Amalgame_Net_Http_H1Conn_RespondFile(c, r->status, (code_string)"video/mp4", (code_string)r->path);
}
static i64 do_range(AmalgameH1Conn* c, void* a) {
    Req* r = (Req*)a;
    return Amalgame_Net_Http_H1Conn_RespondFileRange(c, r->status, (code_string)r->hdrs, (code_string)r->path, r->off, r->len);
}

static void file_tests(void) {
    Drain d; size_t blen; const char* b; i64 rc;

    Req whole = { path_big, 200, NULL, 0, 0 };
    rc = run(do_file, &whole, &d);
    b = body_of(&d, &blen);
    check(rc == 0 && has_header(&d, "HTTP/1.1 200 OK\r\n") && has_header(&d, "Content-Length: 700001\r\n")
          && has_header(&d, "Content-Type: video/mp4\r\n") && blen == BIG && b && memcmp(b, big_data, BIG) == 0,
          "RespondFile 700001 bytes (3 slices) → head + identical body");
    free(d.buf);

    Req empty = { path_empty, 200, NULL, 0, 0 };
    rc = run(do_file, &empty, &d);
    body_of(&d, &blen);
    check(rc == 0 && has_header(&d, "Content-Length: 0\r\n") && blen == 0, "RespondFile empty file → Content-Length: 0, no body");
    free(d.buf);

    Req missing = { path_missing, 200, NULL, 0, 0 };
    rc = run(do_file, &missing, &d);
    check(rc == -1 && d.len == 0, "RespondFile missing file → -1, nothing sent");
    free(d.buf);

    Req mid = { path_big, 206, "Content-Range: bytes 300000-600000/700001\r\nAccept-Ranges: bytes\r\n", 300000, 300001 };
    rc = run(do_range, &mid, &d);
    b = body_of(&d, &blen);
    check(rc == 0 && has_header(&d, "HTTP/1.1 206 Partial Content\r\n") && has_header(&d, "Content-Length: 300001\r\n")
          && has_header(&d, "Content-Range: bytes 300000-600000/700001\r\n")
          && blen == 300001 && b && memcmp(b, big_data + 300000, 300001) == 0,
          "RespondFileRange across a slice boundary → exact bytes");
    free(d.buf);

    Req tail = { path_big, 206, NULL, 650000, 0 };
    rc = run(do_range, &tail, &d);
    b = body_of(&d, &blen);
    check(rc == 0 && has_header(&d, "Content-Length: 50001\r\n") && blen == 50001 && b
          && memcmp(b, big_data + 650000, 50001) == 0, "RespondFileRange len 0 → to end of file");
    free(d.buf);

    Req over = { path_big, 206, NULL, 690000, 999999 };
    rc = run(do_range, &over, &d);
    body_of(&d, &blen);
    check(rc == 0 && blen == 10001, "RespondFileRange len past the end → clamped");
    free(d.buf);

    Req emptyr = { path_empty, 200, "Accept-Ranges: bytes\r\n", 0, 0 };
    rc = run(do_range, &emptyr, &d);
    body_of(&d, &blen);
    check(rc == 0 && has_header(&d, "HTTP/1.1 200 OK\r\n") && has_header(&d, "Content-Length: 0\r\n") && blen == 0,
          "RespondFileRange empty file, off 0 → 200, Content-Length: 0");
    free(d.buf);

    Req atend = { path_big, 206, NULL, (i64)BIG, 0 };
    rc = run(do_range, &atend, &d);
    check(rc == -2 && d.len == 0, "RespondFileRange off == size (non-empty) → -2, nothing sent");
    free(d.buf);

    Req past = { path_empty, 206, NULL, 1, 0 };
    rc = run(do_range, &past, &d);
    check(rc == -2 && d.len == 0, "RespondFileRange off past an empty file → -2");
    free(d.buf);
}

/* ── Expect: 100-continue ── */
typedef struct { int fd; const char* head; const char* body; int delay_ms; char got[64]; int got_len; } Client;
static void* expect_client(void* p) {
    Client* k = (Client*)p;
    send(k->fd, k->head, strlen(k->head), 0);
    if (k->delay_ms > 0) usleep((useconds_t)k->delay_ms * 1000);
    else {
        /* wait for the interim answer before sending the body */
        int n = 0;
        while (n < 25) {
            ssize_t r = recv(k->fd, k->got + n, (size_t)(25 - n), 0);
            if (r <= 0) break;
            n += (int)r;
        }
        k->got_len = n;
    }
    send(k->fd, k->body, strlen(k->body), 0);
    return NULL;
}

static int parse_with(Client* k, AmalgameH1Conn** out) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -99;
    k->fd = sv[1];
    /* A server that never answers 100 must fail the test, not hang it. */
    struct timeval tv = { 2, 0 };
    setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    pthread_t th;
    pthread_create(&th, NULL, expect_client, k);
    AmalgameH1Conn* c = new_conn(sv[0]);
    int r = amalgame_h1_parse_request(c);
    pthread_join(th, NULL);
    if (k->delay_ms > 0) {
        /* nothing must have been sent back: non-blocking peek */
        fcntl(sv[1], F_SETFL, fcntl(sv[1], F_GETFL, 0) | O_NONBLOCK);
        ssize_t n = recv(sv[1], k->got, sizeof k->got, 0);
        k->got_len = n > 0 ? (int)n : 0;
    }
    close(sv[1]);
    *out = c;
    return r;
}

static void expect_tests(void) {
    AmalgameH1Conn* c;
    Client k1 = { -1, "PUT /up HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n", "hello", 0, {0}, 0 };
    int r = parse_with(&k1, &c);
    check(r == 1 && k1.got_len == 25 && memcmp(k1.got, "HTTP/1.1 100 Continue\r\n\r\n", 25) == 0
          && c->body_len == 5 && memcmp(c->body, "hello", 5) == 0,
          "Expect: 100-continue → interim 100 sent, then the body is read");
    Amalgame_Net_Http_H1Conn_Close(c);

    Client k2 = { -1, "PUT /up HTTP/1.1\r\nHost: a\r\nExpect: 100-Continue\r\nContent-Length: 3\r\n\r\n", "abc", 0, {0}, 0 };
    r = parse_with(&k2, &c);
    check(r == 1 && k2.got_len == 25 && c->body_len == 3, "Expect value is case-insensitive");
    Amalgame_Net_Http_H1Conn_Close(c);

    Client k3 = { -1, "PUT /up HTTP/1.0\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n", "abc", 100, {0}, 0 };
    r = parse_with(&k3, &c);
    check(r == 1 && k3.got_len == 0 && c->body_len == 3, "HTTP/1.0 → no interim 100");
    Amalgame_Net_Http_H1Conn_Close(c);

    Client k4 = { -1, "PUT /up HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n", "abc", 100, {0}, 0 };
    r = parse_with(&k4, &c);
    check(r == 1 && k4.got_len == 0 && c->body_len == 3, "no Expect header → no interim 100");
    Amalgame_Net_Http_H1Conn_Close(c);

    Client k5 = { -1, "PUT /up HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\nabc", "", 100, {0}, 0 };
    r = parse_with(&k5, &c);
    check(r == 1 && k5.got_len == 0 && c->body_len == 3, "body already sent with the head → no interim 100");
    Amalgame_Net_Http_H1Conn_Close(c);

    Client k6 = { -1, "GET /x HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n\r\n", "", 100, {0}, 0 };
    r = parse_with(&k6, &c);
    check(r == 1 && k6.got_len == 0, "no body expected (no Content-Length) → no interim 100");
    Amalgame_Net_Http_H1Conn_Close(c);
}

int main(void) {
    GC_INIT();
    char dir[] = "/tmp/amalgame-h1-file-XXXXXX";
    if (!mkdtemp(dir)) { printf("FAIL (mkdtemp)\n"); return 1; }
    snprintf(path_big, sizeof path_big, "%s/big.bin", dir);
    snprintf(path_empty, sizeof path_empty, "%s/empty.bin", dir);
    snprintf(path_missing, sizeof path_missing, "%s/missing.bin", dir);
    big_data = (unsigned char*)malloc(BIG);
    unsigned int x = 2463534242u;
    for (size_t i = 0; i < BIG; i++) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; big_data[i] = (unsigned char)x; }
    FILE* f = fopen(path_big, "wb"); fwrite(big_data, 1, BIG, f); fclose(f);
    f = fopen(path_empty, "wb"); fclose(f);

    file_tests();
    expect_tests();

    unlink(path_big); unlink(path_empty); rmdir(dir);
    free(big_data);
    if (fails == 0) printf("PASS\n"); else printf("FAIL (%d)\n", fails);
    return fails == 0 ? 0 : 1;
}
