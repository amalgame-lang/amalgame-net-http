/* libFuzzer-style harness for the WebSocket server side of
 * runtime/Amalgame_Net_Http.h: the upgrade handshake reader
 * (amalgame_ws_do_upgrade_ex) and the frame parser
 * (amalgame_ws_recv_message, through WsConn.ReceiveText).
 *
 * Input layout: byte 0 = options, the rest = bytes the client sends,
 * written into one end of an AF_UNIX socketpair; a thread drains what
 * the server writes back.
 *   bit 0: run the HTTP upgrade handshake first (else frames only)
 *   bit 1: the server offers subprotocols "chat, superchat"
 *   bit 2: the server restricts Origin to "https://a.example"
 *
 * Oracle (frames-only mode): an independent decoder of the same byte
 * stream (RFC 6455 §5.2 header, 7/16/64-bit lengths, masking) predicts
 * the text messages ReceiveText must return, in order, and the exact
 * bytes the server writes back; any difference — a payload unmasked
 * wrongly, a length misread, a missing PONG, a frame accepted that
 * RFC 6455 rejects (unmasked, RSV bits, reserved opcode, control frame
 * over 125 bytes or fragmented, orphan continuation, invalid UTF-8,
 * bad Close code, message over the cap) or the wrong close code — is a
 * failure.
 */
#include "Amalgame_Net_Http.h"
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <pthread.h>

void amfuzz_fail(const char* msg) __attribute__((weak));

int LLVMFuzzerInitialize(int* argc, char*** argv) {
    (void)argc; (void)argv;
    GC_INIT();
    signal(SIGPIPE, SIG_IGN);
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

#define MAX_MSGS 64

/* What the server writes back, captured by drain() (frames-only mode). */
typedef struct { uint8_t* p; size_t len, cap; int overflow; } Bytes;

static void bytes_put(Bytes* b, const void* d, size_t n) {
    if (b->len + n > b->cap) {
        size_t c = b->cap ? b->cap * 2 : 4096;
        while (c < b->len + n) c *= 2;
        b->p = (uint8_t*)realloc(b->p, c);
        b->cap = c;
    }
    if (n) memcpy(b->p + b->len, d, n);
    b->len += n;
}

/* A server frame (FIN, unmasked). Only short payloads are sent back:
 * PONGs (<= 125 bytes) and Close frames (0 or 2 bytes). */
static void put_frame(Bytes* b, int op, const uint8_t* p, size_t n) {
    uint8_t h[2] = { (uint8_t)(0x80 | op), (uint8_t)n };
    bytes_put(b, h, 2);
    bytes_put(b, p, n);
}
static void put_close(Bytes* b, int code) {
    uint8_t p[2] = { (uint8_t)(code >> 8), (uint8_t)code };
    put_frame(b, 0x8, p, 2);
}

typedef struct { int fd; Bytes got; } Drain;

/* Reads what the server writes back — PONGs, the 101, close frames — so
 * the server never blocks on a full socket buffer, and keeps the first
 * MiB for the oracle. */
__attribute__((no_sanitize_coverage)) static void* drain(void* arg) {
    Drain* d = (Drain*)arg;
    char b[65536];
    ssize_t r;
    while ((r = recv(d->fd, b, sizeof b, 0)) > 0) {
        if (d->got.len + (size_t)r <= (1u << 20)) bytes_put(&d->got, b, (size_t)r);
        else d->got.overflow = 1;
    }
    return NULL;
}

/* UTF-8 by decoding code points (independent of the server's
 * byte-range table): reject truncation, overlong forms, surrogates and
 * anything above U+10FFFF. */
static int ref_utf8_ok(const uint8_t* s, size_t n) {
    size_t i = 0;
    while (i < n) {
        uint32_t c = s[i];
        size_t len; uint32_t min;
        if (c < 0x80) { i++; continue; }
        else if ((c & 0xE0) == 0xC0) { len = 2; c &= 0x1F; min = 0x80; }
        else if ((c & 0xF0) == 0xE0) { len = 3; c &= 0x0F; min = 0x800; }
        else if ((c & 0xF8) == 0xF0) { len = 4; c &= 0x07; min = 0x10000; }
        else return 0;
        if (n - i < len) return 0;
        for (size_t j = 1; j < len; j++) {
            if ((s[i + j] & 0xC0) != 0x80) return 0;
            c = (c << 6) | (s[i + j] & 0x3F);
        }
        if (c < min || c > 0x10FFFF || (c >= 0xD800 && c <= 0xDFFF)) return 0;
        i += len;
    }
    return 1;
}

static int ref_close_code_ok(unsigned c) {
    return (c >= 1000 && c <= 1003) || (c >= 1007 && c <= 1014) || (c >= 3000 && c <= 4999);
}

/* Reference decoder: what ReceiveText returns for each call (returns the
 * number of calls whose result is predicted) and the exact bytes the
 * server writes back (`wire_out`), per RFC 6455: PONG per PING, an echoed
 * Close, or a Close 1002 / 1007 / 1009 when the client breaks a rule. */
typedef struct { const uint8_t* p; size_t len; int is_text; } Expect;

static int reference(const uint8_t* d, size_t n, Expect* out, uint8_t** bufs, Bytes* wire_out) {
    const uint64_t max = amalgame_ws_max_message_bytes();
    size_t pos = 0;
    int k = 0;
    int frag_op = 0;                       /* opcode of the message in progress */
    Bytes msg = {0};
    while (k < MAX_MSGS) {
        if (n - pos < 2) break;
        uint8_t b0 = d[pos], b1 = d[pos + 1];
        pos += 2;
        int fin = b0 >> 7, rsv = (b0 >> 4) & 7, op = b0 & 15, masked = b1 >> 7;
        uint64_t plen = b1 & 127;
        int bad = 0;
        if (rsv) bad = 1;
        else if (op == 0x8 || op == 0x9 || op == 0xA) bad = !fin || plen > 125;
        else if (op == 0x0) bad = !frag_op;
        else if (op == 0x1 || op == 0x2) bad = frag_op != 0;
        else bad = 1;                       /* 0x3-0x7, 0xB-0xF */
        if (!bad && !masked) bad = 1;
        if (bad) { put_close(wire_out, 1002); break; }
        if (plen == 126) {
            if (n - pos < 2) break;
            plen = ((uint64_t)d[pos] << 8) | d[pos + 1];
            pos += 2;
        } else if (plen == 127) {
            if (n - pos < 8) break;
            plen = 0;
            for (int i = 0; i < 8; i++) plen = (plen << 8) | d[pos + i];
            pos += 8;
        }
        if (op < 8 && plen > max - msg.len) { put_close(wire_out, 1009); break; }
        if (n - pos < 4) break;
        uint8_t mask[4];
        memcpy(mask, d + pos, 4);
        pos += 4;
        if (n - pos < plen) break;
        uint8_t* b = (uint8_t*)malloc(plen + 1);
        for (uint64_t i = 0; i < plen; i++) b[i] = d[pos + i] ^ mask[i & 3];
        b[plen] = 0;
        pos += plen;
        if (op == 0x9) { put_frame(wire_out, 0xA, b, plen); free(b); continue; }
        if (op == 0xA) { free(b); continue; }
        if (op == 0x8) {
            int code = 0;
            if (plen == 1) code = 1002;
            else if (plen >= 2 && !ref_close_code_ok(((unsigned)b[0] << 8) | b[1])) code = 1002;
            else if (plen >= 2 && !ref_utf8_ok(b + 2, plen - 2)) code = 1007;
            if (code) { put_close(wire_out, code); free(b); break; }
            put_frame(wire_out, 0x8, b, plen >= 2 ? 2 : 0);   /* echo the status code */
            free(b);
            bufs[k] = NULL;
            out[k].p = (const uint8_t*)""; out[k].len = 0; out[k].is_text = 0;
            k++;
            break;
        }
        bytes_put(&msg, b, plen);
        free(b);
        if (op != 0) frag_op = op;
        if (!fin) continue;
        if (frag_op == 0x1 && !ref_utf8_ok(msg.p, msg.len)) { put_close(wire_out, 1007); break; }
        uint8_t* m = (uint8_t*)malloc(msg.len + 1);
        if (msg.len) memcpy(m, msg.p, msg.len);
        m[msg.len] = 0;
        bufs[k] = m;
        out[k].p = m; out[k].len = msg.len; out[k].is_text = (frag_op == 0x1);
        k++;
        frag_op = 0;
        msg.len = 0;
    }
    free(msg.p);
    return k;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1 || size > 150000) return 0;
    uint8_t flags = data[0];
    const uint8_t* wire = data + 1;
    size_t wlen = size - 1;

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) { perror("socketpair"); abort(); }
    int big = 1 << 20;
    setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
    setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &big, sizeof big);   /* PONG echoes */
    struct timeval tv = { 2, 0 };
    setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(sv[0], SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    size_t off = 0;
    while (off < wlen) {
        ssize_t w = send(sv[1], wire + off, wlen - off, MSG_DONTWAIT);
        if (w <= 0) break;
        off += (size_t)w;
    }
    shutdown(sv[1], SHUT_WR);
    pthread_t drainer;
    Drain dr;
    memset(&dr, 0, sizeof dr);
    dr.fd = sv[1];
    pthread_create(&drainer, NULL, drain, &dr);

    AmalgameWsConn* c;
    int oracle = 0;
    if (flags & 1) {
        c = amalgame_ws_do_upgrade_ex(sv[0], NULL,
                                      (flags & 2) ? "chat, superchat" : NULL,
                                      (flags & 4) ? "https://a.example" : NULL);
        if (!c) {                                     /* it closed sv[0] */
            pthread_join(drainer, NULL);
            close(sv[1]);
            free(dr.got.p);
            return 0;
        }
        (void)Amalgame_Net_Http_WsConn_Subprotocol(c);
    } else {
        c = (AmalgameWsConn*)GC_MALLOC(sizeof(AmalgameWsConn));
        memset(c, 0, sizeof *c);
        c->fd = sv[0]; c->ssl = NULL; c->closed = 0;
        oracle = (off == wlen);
    }

    Expect exp[MAX_MSGS];
    uint8_t* bufs[MAX_MSGS] = {0};
    Bytes want_wire = {0};
    int nexp = oracle ? reference(wire, wlen, exp, bufs, &want_wire) : 0;

    for (int i = 0; i < MAX_MSGS && !Amalgame_Net_Http_WsConn_IsClosed(c); i++) {
        code_string s = Amalgame_Net_Http_WsConn_ReceiveText(c);
        if (!s) fail("ReceiveText returned NULL");
        if (oracle) {
            if (i < nexp) {
                /* text → the payload (as a C string); close / other → "" */
                const char* want = (exp[i].is_text) ? (const char*)exp[i].p : "";
                if (strcmp(s, want) != 0) fail("ReceiveText result differs from the reference decoder");
            } else if (s[0]) {
                fail("ReceiveText returned a message the reference decoder did not see");
            }
        }
    }
    for (int i = 0; i < nexp; i++) free(bufs[i]);
    if (c->fd >= 0) close(c->fd);
    pthread_join(drainer, NULL);
    close(sv[1]);
    if (oracle && !dr.got.overflow &&
        (dr.got.len != want_wire.len ||
         (want_wire.len && memcmp(dr.got.p, want_wire.p, want_wire.len) != 0)))
        fail("server output (PONGs / Close frame and status code) differs from the reference decoder");
    free(dr.got.p);
    free(want_wire.p);
    return 0;
}
