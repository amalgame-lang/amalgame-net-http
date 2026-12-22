/* libFuzzer-style harness for the HTTP/1.1 request reader/parser
 * amalgame_h1_parse_request (runtime/Amalgame_Net_Http.h).
 *
 * The parser reads from a socket, so each input is written into one end
 * of an AF_UNIX socketpair (then shut down for writing) and parsed from
 * the other end, up to 4 pipelined requests. No declaration of the
 * header is changed or bypassed.
 *
 * Input layout: byte 0 = options, the rest = bytes on the wire.
 *   bit 0: attach an HttpServerConfig with small header / URL / body caps
 *   bit 1: spool bodies of >= 8 bytes to a temp file (v0.28.0 path)
 *   bit 2: global SetMaxBodyBytes(64)
 *
 * Oracle, beyond "no sanitizer report": when a request is accepted,
 *   - method / target / version hold no CR, LF or whitespace;
 *   - header names are non-empty, without CR, LF or whitespace;
 *   - every Content-Length / Transfer-Encoding line of the request head,
 *     spelled any way a lenient front end could read it (case, spaces
 *     before the colon, a folded line), was parsed as that exact header:
 *     a framing header the parser silently skips is a request-smuggling
 *     desync with any proxy that honours it;
 *   - the body length equals Content-Length;
 *   - pipelined requests (issue #29) are read back to back: each starts on
 *     the wire exactly where the previous body ended, and an in-RAM body
 *     holds exactly the wire bytes after its head.
 */
#define _GNU_SOURCE
#include "Amalgame_Net_Http.h"
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

void amfuzz_fail(const char* msg) __attribute__((weak));

static char spool_dir[256];

int LLVMFuzzerInitialize(int* argc, char*** argv) {
    (void)argc; (void)argv;
    GC_INIT();
    signal(SIGPIPE, SIG_IGN);
    snprintf(spool_dir, sizeof spool_dir, "/tmp/amfuzz-h1-spool-%d", (int)getpid());
    mkdir(spool_dir, 0700);
#ifdef AMFUZZ_GC_ARENA
    amfuzz_gc_arena_enable();
#endif
    return 0;
}

static void fail(const char* msg) {
    if (amfuzz_fail) amfuzz_fail(msg);
    fprintf(stderr, "FUZZ ORACLE FAILURE: %s\n", msg);
    abort();
}

static int has_bad_char(const char* s, int allow_space) {
    for (const unsigned char* p = (const unsigned char*)s; *p; p++) {
        if (*p == '\r' || *p == '\n') return 1;
        if (!allow_space && (*p == ' ' || *p == '\t')) return 1;
    }
    return 0;
}

/* Count, in the raw request head [p, end), the field lines a lenient
 * reader would take for `name` (case-insensitive, optional leading and
 * trailing whitespace around the name). The request line is skipped. */
static int lenient_count(const char* p, const char* end, const char* name) {
    size_t nl = strlen(name);
    int count = 0;
    const char* line = memmem(p, (size_t)(end - p), "\r\n", 2);
    if (!line) return 0;
    line += 2;
    while (line < end) {
        const char* e = memmem(line, (size_t)(end - line), "\r\n", 2);
        if (!e) e = end;
        const char* q = line;
        while (q < e && (*q == ' ' || *q == '\t')) q++;
        if ((size_t)(e - q) > nl && strncasecmp(q, name, nl) == 0) {
            const char* r = q + nl;
            while (r < e && (*r == ' ' || *r == '\t')) r++;
            if (r < e && *r == ':') count++;
        }
        line = e + 2;
    }
    return count;
}

static void check_request(AmalgameH1Conn* c, const char* head, const char* head_end) {
    if (!c->method || !c->raw_target || !c->version || !c->path)
        fail("accepted request with a NULL request-line field");
    if (has_bad_char(c->method, 0) || has_bad_char(c->raw_target, 0) || has_bad_char(c->version, 0))
        fail("request-line field holds CR / LF / whitespace");
    int cl = 0, te = 0;
    const char* clv = NULL;
    for (int i = 0; i < c->header_count; i++) {
        const char* n = c->headers[i].name;
        if (!n || !n[0]) fail("accepted an empty header name");
        if (has_bad_char(n, 0)) fail("header name holds CR / LF / whitespace");
        if (!c->headers[i].value) fail("NULL header value");
        if (strcmp(n, "content-length") == 0) { cl++; clv = c->headers[i].value; }
        if (strcmp(n, "transfer-encoding") == 0) te++;
    }
    if (head) {
        if (lenient_count(head, head_end, "content-length") != cl)
            fail("a Content-Length line of the request was not parsed as Content-Length");
        if (lenient_count(head, head_end, "transfer-encoding") != te)
            fail("a Transfer-Encoding line of the request was not parsed as Transfer-Encoding");
    }
    if (te) fail("accepted a request with Transfer-Encoding");
    long want = clv ? atol(clv) : 0;
    if (c->body_file && c->body_file[0]) {
        if (c->body_file_len != want) fail("spooled body length differs from Content-Length");
        unlink(c->body_file);
    } else if (c->body_len != want) {
        fail("body length differs from Content-Length");
    }
    /* accessors used by every handler */
    (void)Amalgame_Net_Http_H1Conn_Header(c, "Host");
    (void)Amalgame_Net_Http_H1Conn_Header(c, "content-type");
    (void)Amalgame_Net_Http_H1Conn_Method(c);
    (void)Amalgame_Net_Http_H1Conn_Path(c);
    (void)Amalgame_Net_Http_H1Conn_RawTarget(c);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1 || size > 150000) return 0;
    uint8_t flags = data[0];
    const char* wire = (const char*)data + 1;
    size_t wlen = size - 1;

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) { perror("socketpair"); abort(); }
    int big = 1 << 20;
    setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
    setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    struct timeval tv = { 2, 0 };
    setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    size_t off = 0;
    while (off < wlen) {
        ssize_t w = send(sv[1], wire + off, wlen - off, MSG_DONTWAIT);
        if (w <= 0) break;                 /* buffer full: the rest is just not sent */
        off += (size_t)w;
    }
    shutdown(sv[1], SHUT_WR);

    AmalgameH1Conn* c = (AmalgameH1Conn*)GC_MALLOC(sizeof(AmalgameH1Conn));
    memset(c, 0, sizeof *c);
    c->fd = sv[0];
    if (flags & 1) {
        AmalgameNetHttpServerConfig* cfg = Amalgame_Net_Http_HttpServerConfig_Default();
        Amalgame_Net_Http_HttpServerConfig_WithMaxHeaderBytes(cfg, 64 + (flags >> 4) * 16);
        Amalgame_Net_Http_HttpServerConfig_WithMaxUrlBytes(cfg, 8 + (flags >> 4));
        Amalgame_Net_Http_HttpServerConfig_WithMaxBodyBytes(cfg, 16);
        c->config = cfg;
    }
    amalgame_net_http_body_spool_threshold = (flags & 2) ? 8 : 0;
    amalgame_net_http_body_spool_dir = spool_dir;
    amalgame_net_http_max_body = (flags & 4) ? 64 : 0;

    /* Pipelining (issue #29): request i must be the bytes on the wire right
     * after request i-1 (its head, then exactly Content-Length body bytes):
     * nothing dropped, nothing read twice. `pos` is where it starts. */
    size_t pos = 0;
    for (int i = 0; i < 4; i++) {
        int r = amalgame_h1_parse_request(c);
        if (r <= 0) break;
        if (pos >= off) fail("parsed a request past the end of the wire bytes");
        const char* head = wire + pos;
        const char* head_end = memmem(head, off - pos, "\r\n\r\n", 4);
        if (!head_end) fail("parsed a request whose head is not complete on the wire");
        size_t ml = strlen(c->method);
        if ((size_t)(head_end - head) <= ml || memcmp(head, c->method, ml) != 0 || head[ml] != ' ')
            fail("pipelined request does not start where the previous one ended");
        size_t body_at = (size_t)(head_end + 4 - wire);
        int spooled = c->body_file && c->body_file[0];
        size_t blen = spooled ? (size_t)c->body_file_len : (size_t)c->body_len;
        if (body_at + blen > off) fail("body longer than the bytes on the wire");
        if (!spooled && blen && memcmp(c->body, wire + body_at, blen) != 0)
            fail("body bytes differ from the wire");
        check_request(c, head, head_end + 2);
        pos = body_at + blen;
        Amalgame_Net_Http_H1Conn_ResetForReuse(c);
        c->body_file = NULL; c->body_file_len = 0;
    }
    Amalgame_Net_Http_H1Conn_Close(c);   /* closes sv[0], forgets kept bytes */
    close(sv[1]);
    amalgame_net_http_body_spool_threshold = 0;
    amalgame_net_http_max_body = 0;
    return 0;
}
