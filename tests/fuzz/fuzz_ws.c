/* libFuzzer-style harness for the WebSocket server side of
 * runtime/Amalgame_Net_Http.h: the upgrade handshake reader
 * (amalgame_ws_do_upgrade_ex) and the frame parser
 * (amalgame_ws_recv_frame, through WsConn.ReceiveText).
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
 * the text messages ReceiveText must return, in order; any difference
 * — a payload unmasked wrongly, a length misread — is a failure.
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

/* Reads (and drops) what the server writes back — PONGs, the 101, the
 * close frame — so the server never blocks on a full socket buffer. */
__attribute__((no_sanitize_coverage)) static void* drain(void* arg) {
    int fd = *(int*)arg;
    char b[65536];
    while (recv(fd, b, sizeof b, 0) > 0) {}
    return NULL;
}

/* Reference decoder: what ReceiveText returns for each call, until the
 * stream ends or the parser must stop (returns the number of calls whose
 * result is predicted; `closed_after` = 1 when the last one closes). */
typedef struct { const uint8_t* p; size_t len; int is_text; } Expect;

static int reference(const uint8_t* d, size_t n, Expect* out, uint8_t** bufs) {
    size_t pos = 0;
    int k = 0;
    while (k < MAX_MSGS) {
        if (n - pos < 2) return k;
        uint8_t b0 = d[pos], b1 = d[pos + 1];
        pos += 2;
        int fin = b0 >> 7, op = b0 & 15, masked = b1 >> 7;
        uint64_t plen = b1 & 127;
        if (plen == 126) {
            if (n - pos < 2) return k;
            plen = ((uint64_t)d[pos] << 8) | d[pos + 1];
            pos += 2;
        } else if (plen == 127) {
            if (n - pos < 8) return k;
            plen = 0;
            for (int i = 0; i < 8; i++) plen = (plen << 8) | d[pos + i];
            pos += 8;
        }
        if (plen > AMALGAME_WS_MAX_PAYLOAD) return k;
        uint8_t mask[4] = {0};
        if (masked) {
            if (n - pos < 4) return k;
            memcpy(mask, d + pos, 4);
            pos += 4;
        }
        if (n - pos < plen) return k;
        uint8_t* b = (uint8_t*)malloc(plen + 1);
        for (uint64_t i = 0; i < plen; i++) b[i] = d[pos + i] ^ mask[i & 3];
        b[plen] = 0;
        pos += plen;
        if (op == 0x9 || op == 0xA) { free(b); continue; }
        if (!fin) { free(b); return k; }
        bufs[k] = b;
        out[k].p = b; out[k].len = plen; out[k].is_text = (op == 0x1);
        k++;
        if (op == 0x8) return k;
    }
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
    int peer = sv[1];
    pthread_create(&drainer, NULL, drain, &peer);

    AmalgameWsConn* c;
    int oracle = 0;
    if (flags & 1) {
        c = amalgame_ws_do_upgrade_ex(sv[0], NULL,
                                      (flags & 2) ? "chat, superchat" : NULL,
                                      (flags & 4) ? "https://a.example" : NULL);
        if (!c) {                                     /* it closed sv[0] */
            pthread_join(drainer, NULL);
            close(sv[1]);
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
    int nexp = oracle ? reference(wire, wlen, exp, bufs) : 0;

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
    return 0;
}
