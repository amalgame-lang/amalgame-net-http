/* WebSocket frame rules (RFC 6455) enforced by WsConn.ReceiveText — v0.34.0.
 *
 * Each case writes client frames into a socketpair, then calls
 * ReceiveText until the connection is closed (or the input runs out),
 * and checks the messages returned and what the server wrote back:
 * PONGs, an echoed Close, or a Close with 1002 (protocol error),
 * 1007 (invalid UTF-8) or 1009 (message too big).
 * Prints one [PASS]/[FAIL] line per case, then PASS or FAIL (n). */
#include "Amalgame_Net_Http.h"
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <pthread.h>

static int fails = 0;
static void check(int cond, const char* label) {
    if (cond) printf("[PASS] %s\n", label);
    else { printf("[FAIL] %s\n", label); fails++; }
}

/* ── client frame builder ───────────────────────────────────────── */
static unsigned char wire[1 << 21];
static size_t wlen;

static void frame_raw(int b0, int masked, const void* payload, size_t n) {
    static const unsigned char key[4] = { 0x37, 0xfa, 0x21, 0x3d };
    wire[wlen++] = (unsigned char)b0;
    unsigned char m = masked ? 0x80 : 0;
    if (n < 126) wire[wlen++] = m | (unsigned char)n;
    else if (n <= 0xFFFF) {
        wire[wlen++] = m | 126;
        wire[wlen++] = (unsigned char)(n >> 8); wire[wlen++] = (unsigned char)n;
    } else {
        wire[wlen++] = m | 127;
        for (int i = 7; i >= 0; i--) wire[wlen++] = (unsigned char)((uint64_t)n >> (i * 8));
    }
    if (masked) { memcpy(wire + wlen, key, 4); wlen += 4; }
    for (size_t i = 0; i < n; i++)
        wire[wlen++] = ((const unsigned char*)payload)[i] ^ (masked ? key[i & 3] : 0);
}
/* masked frame; fin = 0/1, op = opcode */
static void frame(int fin, int op, const void* p, size_t n) { frame_raw((fin ? 0x80 : 0) | op, 1, p, n); }
static void text(const char* s) { frame(1, 0x1, s, strlen(s)); }

/* ── run: feed `wire`, collect messages + server output ─────────── */
static char got_msgs[4096];          /* returned messages joined by '|' */
static unsigned char srv[1 << 16];   /* what the server wrote back */
static size_t srv_len;
static int closed_after;

static int writer_fd;
static void* writer(void* arg) {
    (void)arg;
    size_t off = 0;
    while (off < wlen) {
        ssize_t w = send(writer_fd, wire + off, wlen - off, MSG_NOSIGNAL);
        if (w <= 0) break;                 /* the server stopped reading */
        off += (size_t)w;
    }
    shutdown(writer_fd, SHUT_WR);
    return NULL;
}

static void run(void) {
    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    writer_fd = sv[1];
    pthread_t wt;
    pthread_create(&wt, NULL, writer, NULL);
    AmalgameWsConn* c = (AmalgameWsConn*)GC_MALLOC(sizeof(AmalgameWsConn));
    memset(c, 0, sizeof *c);
    c->fd = sv[0];
    got_msgs[0] = 0;
    int n = 0;
    for (int i = 0; i < 32 && !Amalgame_Net_Http_WsConn_IsClosed(c); i++) {
        code_string s = Amalgame_Net_Http_WsConn_ReceiveText(c);
        if (Amalgame_Net_Http_WsConn_IsClosed(c)) break;
        if (n++) strcat(got_msgs, "|");
        strncat(got_msgs, s, 1000);
    }
    closed_after = Amalgame_Net_Http_WsConn_IsClosed(c);
    shutdown(sv[0], SHUT_WR);              /* the server is done writing */
    srv_len = 0;
    ssize_t r;
    while ((r = recv(sv[1], srv + srv_len, sizeof srv - srv_len, 0)) > 0) srv_len += (size_t)r;
    close(sv[0]);                          /* unblocks a writer the server stopped reading */
    pthread_join(wt, NULL);
    close(sv[1]);
    wlen = 0;
}

/* Close code of the last server frame if it is a Close with 2 bytes,
 * 0 for an empty Close, -1 when the server sent no Close. */
static int server_close_code(void) {
    size_t p = 0; int code = -1;
    while (p + 2 <= srv_len) {
        int op = srv[p] & 0x0F; size_t n = srv[p + 1] & 0x7F; p += 2;
        if (n == 126) { n = ((size_t)srv[p] << 8) | srv[p + 1]; p += 2; }
        if (op == 0x8) code = n >= 2 ? (srv[p] << 8) | srv[p + 1] : 0;
        p += n;
    }
    return code;
}
static int server_pongs(void) {
    size_t p = 0; int k = 0;
    while (p + 2 <= srv_len) {
        int op = srv[p] & 0x0F; size_t n = srv[p + 1] & 0x7F; p += 2;
        if (n == 126) { n = ((size_t)srv[p] << 8) | srv[p + 1]; p += 2; }
        if (op == 0xA) k++;
        p += n;
    }
    return k;
}

static void expect(const char* label, const char* msgs, int close_code) {
    run();
    int ok = strcmp(got_msgs, msgs) == 0 && server_close_code() == close_code
             && (close_code < 0 || closed_after);
    if (!ok) printf("       got msgs='%s' close=%d\n", got_msgs, server_close_code());
    check(ok, label);
}

int main(void) {
    GC_INIT();
    char big[300];
    memset(big, 'p', sizeof big);

    /* accepted */
    text("hello"); text("world");
    expect("two masked text frames", "hello|world", -1);
    frame(1, 0x9, big, 125); text("after");
    run();
    check(strcmp(got_msgs, "after") == 0 && server_pongs() == 1 && srv_len == 127 && server_close_code() == -1,
          "125-byte PING answered with a 125-byte PONG");
    frame(0, 0x1, "hel", 3); frame(1, 0x9, "x", 1); frame(0, 0x0, "l", 1); frame(1, 0x0, "o", 1);
    run();
    check(strcmp(got_msgs, "hello") == 0 && server_pongs() == 1, "fragmented text reassembled, PING between fragments");
    frame(0, 0x1, "caf\xC3", 4); frame(1, 0x0, "\xA9!", 2);
    expect("UTF-8 sequence split across fragments -> accepted", "caf\xC3\xA9!", -1);
    text("\xF0\x9F\x98\x80 \xE2\x82\xAC \xC3\xA9 \xEF\xBF\xBF \xF4\x8F\xBF\xBF");
    expect("valid 2/3/4-byte UTF-8 (incl. U+FFFF, U+10FFFF) -> accepted",
           "\xF0\x9F\x98\x80 \xE2\x82\xAC \xC3\xA9 \xEF\xBF\xBF \xF4\x8F\xBF\xBF", -1);
    frame(1, 0x2, "\xFF\xFE", 2); text("t");
    expect("binary message with non-UTF-8 bytes -> accepted (dropped)", "|t", -1);
    frame(1, 0xA, "unsolicited", 11); text("t");
    expect("unsolicited PONG ignored", "t", -1);
    frame(1, 0x1, "", 0);
    expect("empty text message", "", -1);

    /* §5.1 masking, §5.2 RSV / opcodes */
    frame_raw(0x81, 0, "hi", 2);
    expect("unmasked client frame -> 1002", "", 1002);
    frame_raw(0xC1, 1, "hi", 2);
    expect("RSV1 set (no extension) -> 1002", "", 1002);
    frame_raw(0xA1, 1, "hi", 2);
    expect("RSV2 set -> 1002", "", 1002);
    frame_raw(0x91, 1, "hi", 2);
    expect("RSV3 set -> 1002", "", 1002);
    frame(1, 0x3, "x", 1);
    expect("reserved data opcode 0x3 -> 1002", "", 1002);
    frame(1, 0x7, "x", 1);
    expect("reserved data opcode 0x7 -> 1002", "", 1002);
    frame(1, 0xB, "x", 1);
    expect("reserved control opcode 0xB -> 1002", "", 1002);
    frame(1, 0xF, "x", 1);
    expect("reserved control opcode 0xF -> 1002", "", 1002);

    /* §5.5 control frames */
    frame(1, 0x9, big, 126);
    run();
    check(server_close_code() == 1002 && server_pongs() == 0 && closed_after, "126-byte PING -> 1002, no PONG");
    frame(0, 0x9, "x", 1);
    run();
    check(server_close_code() == 1002 && server_pongs() == 0 && closed_after, "fragmented PING (FIN=0) -> 1002");
    frame(0, 0x8, "", 0);
    expect("fragmented CLOSE -> 1002", "", 1002);
    frame(1, 0xA, big, 200);
    expect("200-byte PONG -> 1002", "", 1002);

    /* §5.4 fragmentation */
    frame(1, 0x0, "x", 1);
    expect("orphan continuation frame -> 1002", "", 1002);
    text("ok"); frame(1, 0x0, "x", 1);
    expect("continuation after a complete message -> 1002", "ok", 1002);
    frame(0, 0x1, "a", 1); frame(1, 0x1, "b", 1);
    expect("new text frame inside a fragmented message -> 1002", "", 1002);
    frame(0, 0x2, "a", 1); frame(1, 0x2, "b", 1);
    expect("new binary frame inside a fragmented message -> 1002", "", 1002);

    /* §8.1 UTF-8 */
    text("\xFF");
    expect("invalid byte 0xFF in text -> 1007", "", 1007);
    text("\xC0\xAF");
    expect("overlong 2-byte '/' -> 1007", "", 1007);
    text("\xE0\x80\xAF");
    expect("overlong 3-byte '/' -> 1007", "", 1007);
    text("\xF0\x80\x80\xAF");
    expect("overlong 4-byte '/' -> 1007", "", 1007);
    text("\xED\xA0\x80");
    expect("UTF-16 surrogate U+D800 -> 1007", "", 1007);
    text("\xED\xBF\xBF");
    expect("UTF-16 surrogate U+DFFF -> 1007", "", 1007);
    text("\xF4\x90\x80\x80");
    expect("code point above U+10FFFF -> 1007", "", 1007);
    text("ab\xE2\x82");
    expect("truncated sequence at end of message -> 1007", "", 1007);
    text("\x80");
    expect("lone continuation byte -> 1007", "", 1007);
    frame(0, 0x1, "ok\xC3", 3); frame(1, 0x0, "", 0);
    expect("sequence cut by the end of the last fragment -> 1007", "", 1007);

    /* §7.4 Close */
    frame(1, 0x8, "", 0);
    run();
    check(server_close_code() == 0 && closed_after, "empty CLOSE -> empty CLOSE echoed");
    frame(1, 0x8, "\x03\xE8" "bye", 5);
    expect("CLOSE 1000 + reason -> 1000 echoed", "", 1000);
    frame(1, 0x8, "\x0B\xB8", 2);
    expect("CLOSE 3000 (registered range) -> echoed", "", 3000);
    frame(1, 0x8, "\x13\x87", 2);
    expect("CLOSE 4999 (private range) -> echoed", "", 4999);
    frame(1, 0x8, "\x03", 1);
    expect("1-byte CLOSE payload -> 1002", "", 1002);
    frame(1, 0x8, "\x03\xE7", 2);
    expect("CLOSE code 999 -> 1002", "", 1002);
    frame(1, 0x8, "\x03\xEC", 2);
    expect("CLOSE code 1004 (reserved) -> 1002", "", 1002);
    frame(1, 0x8, "\x03\xED", 2);
    expect("CLOSE code 1005 (never on the wire) -> 1002", "", 1002);
    frame(1, 0x8, "\x03\xEE", 2);
    expect("CLOSE code 1006 (never on the wire) -> 1002", "", 1002);
    frame(1, 0x8, "\x03\xF7", 2);
    expect("CLOSE code 1015 (never on the wire) -> 1002", "", 1002);
    frame(1, 0x8, "\x07\xD0", 2);
    expect("CLOSE code 2000 (unassigned) -> 1002", "", 1002);
    frame(1, 0x8, "\x13\x88", 2);
    expect("CLOSE code 5000 -> 1002", "", 1002);
    frame(1, 0x8, "\x03\xE8\xC0\xAF", 4);
    expect("CLOSE reason not UTF-8 -> 1007", "", 1007);

    /* message size cap (Ws.SetMaxMessageBytes, 1009) */
    Amalgame_Net_Http_Ws_SetMaxMessageBytes(16);
    text("0123456789abcdef");
    expect("16-byte message at a 16-byte cap -> accepted", "0123456789abcdef", -1);
    text("0123456789abcdefg");
    expect("17-byte message over a 16-byte cap -> 1009", "", 1009);
    frame(0, 0x1, "0123456789", 10); frame(1, 0x0, "0123456789", 10);
    expect("fragments adding up over the cap -> 1009", "", 1009);
    frame(1, 0x9, big, 100); text("ok");
    run();
    check(strcmp(got_msgs, "ok") == 0 && server_pongs() == 1, "control frames are not limited by the message cap");
    Amalgame_Net_Http_Ws_SetMaxMessageBytes(0);
    {
        static char m[AMALGAME_WS_MAX_PAYLOAD + 1];
        memset(m, 'm', sizeof m);
        frame(1, 0x2, m, AMALGAME_WS_MAX_PAYLOAD); text("t");
        expect("1 MiB binary message at the default cap -> accepted", "|t", -1);
        frame(1, 0x2, m, AMALGAME_WS_MAX_PAYLOAD + 1);
        expect("1 MiB + 1 message over the default cap -> 1009", "", 1009);
    }
    wire[wlen++] = 0x82; wire[wlen++] = 0xFF;
    for (int i = 0; i < 8; i++) wire[wlen++] = i == 0 ? 0x80 : 0;
    expect("64-bit length with the most significant bit set -> 1009", "", 1009);

    /* truncated input: EOF, no Close sent */
    wire[wlen++] = 0x81; wire[wlen++] = 0x85; wire[wlen++] = 1;
    run();
    check(closed_after && srv_len == 0, "frame cut by EOF -> closed, nothing sent");

    if (fails == 0) { printf("PASS\n"); return 0; }
    printf("FAIL (%d)\n", fails);
    return 1;
}
